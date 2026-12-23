use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::Instant;
use tokio::time::Duration;

mod core;
pub(crate) use core::{CohortRecord, EndpointHealthCore, PassivePolicyView};
mod success_rate;
pub(crate) use success_rate::*;

#[derive(Debug, Clone, Copy)]
pub(crate) struct HalfOpenPolicy {
    pub(crate) max_probes: usize,
    pub(crate) successes_to_close: u32,
    pub(crate) probe_timeout_ms: Option<u64>,
}

impl Default for HalfOpenPolicy {
    fn default() -> Self {
        Self::from_config(None)
    }
}

impl HalfOpenPolicy {
    pub(crate) fn from_config(cfg: Option<&qpx_core::config::HalfOpenConfig>) -> Self {
        Self {
            max_probes: cfg.and_then(|c| c.max_probes).unwrap_or(1),
            successes_to_close: cfg.and_then(|c| c.successes_to_close).unwrap_or(1),
            probe_timeout_ms: cfg.and_then(|c| c.probe_timeout_ms),
        }
    }
}

/// None denotes a healthy admission. Only a probe in the current window
/// can contribute to recovery, even if two ejections have the same deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Probe(u64);

#[derive(Debug, Default)]
struct Window {
    generation: u64,
    start: u64,
    inflight: usize,
    streak: u32,
}

impl Window {
    fn restart(&mut self, start: u64) {
        *self = Self {
            generation: self.generation.wrapping_add(1),
            start,
            ..Self::default()
        };
    }

    fn expired(&self, policy: HalfOpenPolicy, now: u64) -> bool {
        policy
            .probe_timeout_ms
            .is_some_and(|limit| now.saturating_sub(self.start) > limit)
    }
}

/// Keep healthy admissions lock-free. Serialize ejection, window renewal and
/// probe accounting so a stale completion cannot mutate a newer generation.
#[derive(Debug, Default)]
pub(crate) struct HalfOpenState {
    until: AtomicU64,
    window: Mutex<Window>,
}

impl HalfOpenState {
    fn window(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn until(&self) -> u64 {
        self.until.load(Ordering::Acquire)
    }

    pub(crate) fn eject(&self, until: u64) {
        let mut w = self.window();
        let until = self.until().max(until);
        w.restart(until);
        self.until.store(until, Ordering::Release);
    }

    pub(crate) fn reset_streak(&self) {
        if self.until() != 0 {
            self.window().streak = 0;
        }
    }

    pub(crate) fn admits(&self, policy: HalfOpenPolicy, now: u64) -> bool {
        if self.until() == 0 {
            return true;
        }
        let w = self.window();
        now >= self.until() && (w.inflight < policy.max_probes || w.expired(policy, now))
    }

    /// Renew only on actual admission. A new window starts with neither
    /// outstanding probes nor partial successes from the expired window.
    pub(crate) fn reserve(
        &self,
        policy: HalfOpenPolicy,
        now: u64,
        inflight: &std::sync::atomic::AtomicUsize,
        max: Option<usize>,
    ) -> Result<Option<Probe>, ()> {
        let reserve = || {
            inflight
                .try_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                    max.is_none_or(|cap| n < cap).then_some(n + 1)
                })
                .map_err(|_| ())
        };
        if self.until() == 0 {
            reserve()?;
            return Ok(None);
        }
        let mut w = self.window();
        let until = self.until();
        if until == 0 {
            reserve()?;
            return Ok(None);
        }
        let renew = w.expired(policy, now);
        if now < until || (!renew && w.inflight >= policy.max_probes) {
            return Err(());
        }
        reserve()?;
        if renew {
            w.restart(now);
        }
        w.inflight += 1;
        Ok(Some(Probe(w.generation)))
    }

    pub(crate) fn release(&self, probe: Option<Probe>) {
        if let Some(Probe(generation)) = probe {
            let mut w = self.window();
            if generation == w.generation {
                w.inflight -= 1;
            }
        }
    }

    pub(crate) fn active_probe(&self, policy: HalfOpenPolicy, now: u64) -> Option<Probe> {
        let mut w = self.window();
        if self.until() == 0 {
            return None;
        }
        if w.expired(policy, now) {
            w.restart(now);
        }
        Some(Probe(w.generation))
    }

    /// Timeout limits admission, not completion. Only eligible active health
    /// checks may short-circuit the cooldown.
    pub(crate) fn recover(
        &self,
        policy: HalfOpenPolicy,
        probe: Option<Probe>,
        active: bool,
        now: u64,
    ) -> bool {
        let Some(Probe(generation)) = probe else {
            return false;
        };
        let mut w = self.window();
        let until = self.until();
        if generation != w.generation || until == 0 {
            return false;
        }
        if now < until {
            if !active {
                return false;
            }
        } else {
            w.streak += 1;
            if w.streak < policy.successes_to_close {
                return false;
            }
        }
        w.streak = 0;
        self.until.store(0, Ordering::Release);
        true
    }
}

/// Trailing per-endpoint latencies kept for the outlier p95. Bounded: one
/// slow request must not eject while the empirical p95 stays fast.
pub(crate) const LATENCY_P95_WINDOW: usize = 100;
/// Default requests observed before the trailing p95 can eject. A percentile
/// needs a full window; override with `outlier_detection.latency.min_requests`.
pub(crate) const LATENCY_P95_DEFAULT_MIN_SAMPLES: u64 = LATENCY_P95_WINDOW as u64;

/// The adaptive counters an endpoint owner keeps for its ejection decisions.
///
/// The counters, the thresholds, the decisions and the backoff live here. The
/// ejection itself stays with each owner, because the forward cluster and the
/// reverse endpoint eject for different spans.
#[derive(Debug)]
pub(crate) struct AdaptiveEjection {
    successes: AtomicU32,
    failures: AtomicU32,
    latency_total_ms: AtomicU64,
    latency_samples: AtomicU32,
    latency_lock: Mutex<()>,
    backoff_shift: AtomicU32,
}

/// Requests observed before the success rate can eject.
pub(crate) const ADAPTIVE_MIN_SAMPLES: u32 = 8;
/// Failures per request that count as a falling success rate.
const ADAPTIVE_FAILURE_RATE_NUM: u32 = 1;
const ADAPTIVE_FAILURE_RATE_DEN: u32 = 2;
/// How far the average latency may exceed the threshold before it ejects.
const ADAPTIVE_LATENCY_MULTIPLIER: u64 = 2;
/// Requests above which the counters are halved instead of kept.
const ADAPTIVE_MAX_SAMPLES: u32 = 32;
/// The largest backoff shift a run of ejections may reach.
const ADAPTIVE_MAX_BACKOFF_SHIFT: u32 = 5;

impl AdaptiveEjection {
    pub(crate) const fn new() -> Self {
        Self {
            successes: AtomicU32::new(0),
            failures: AtomicU32::new(0),
            latency_total_ms: AtomicU64::new(0),
            latency_samples: AtomicU32::new(0),
            latency_lock: Mutex::new(()),
            backoff_shift: AtomicU32::new(0),
        }
    }

    /// The successful requests observed so far.
    #[cfg(test)]
    pub(crate) fn successes(&self) -> u32 {
        self.successes.load(Ordering::Relaxed)
    }

    /// Records a successful request and clears the ejection backoff.
    pub(crate) fn note_success(&self) {
        self.successes.fetch_add(1, Ordering::Relaxed);
        self.backoff_shift.store(0, Ordering::Relaxed);
    }

    /// Records a success and trims the adaptive counters if needed.
    pub(crate) fn note_success_and_maybe_trim(&self) {
        self.note_success();
        self.maybe_trim();
    }

    /// The backoff shift for the next ejection, one step past the last one.
    ///
    /// The shift grows with every consecutive ejection and is capped, so a
    /// long outage cannot grow the backoff without bound.
    pub(crate) fn next_backoff_shift(&self) -> u32 {
        self.backoff_shift
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some((current + 1).min(ADAPTIVE_MAX_BACKOFF_SHIFT))
            })
            .unwrap_or(0)
            .min(ADAPTIVE_MAX_BACKOFF_SHIFT)
    }

    /// Records a failed request and reports whether the success rate fell too
    /// far.
    pub(crate) fn note_failure(&self) -> bool {
        let failures = self
            .failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let successes = self.successes.load(Ordering::Relaxed);
        let total = successes.saturating_add(failures);
        total >= ADAPTIVE_MIN_SAMPLES
            && failures.saturating_mul(ADAPTIVE_FAILURE_RATE_DEN)
                >= total.saturating_mul(ADAPTIVE_FAILURE_RATE_NUM)
    }

    /// Records a latency sample and reports whether the average latency rose
    /// too far.
    pub(crate) fn note_latency(&self, elapsed: Duration, threshold: Duration) -> bool {
        let sample = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        let _guard = self
            .latency_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let samples = self
            .latency_samples
            .load(Ordering::Relaxed)
            .saturating_add(1);
        self.latency_samples.store(samples, Ordering::Relaxed);
        let total_ms = self
            .latency_total_ms
            .load(Ordering::Relaxed)
            .saturating_add(sample);
        self.latency_total_ms.store(total_ms, Ordering::Relaxed);
        if samples < ADAPTIVE_MIN_SAMPLES {
            return false;
        }
        let avg_ms = total_ms / u64::from(samples.max(1));
        let threshold_ms = threshold.as_millis().min(u128::from(u64::MAX)) as u64;
        avg_ms >= threshold_ms.saturating_mul(ADAPTIVE_LATENCY_MULTIPLIER)
    }

    /// Trims the counters above the sample bound.
    pub(crate) fn maybe_trim(&self) {
        maybe_trim_adaptive_window(
            &self.successes,
            &self.failures,
            &self.latency_total_ms,
            &self.latency_samples,
            &self.latency_lock,
            ADAPTIVE_MAX_SAMPLES,
        );
    }

    /// Clears the counters.
    pub(crate) fn reset(&self) {
        self.successes.store(0, Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
        let _guard = self
            .latency_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.latency_total_ms.store(0, Ordering::Relaxed);
        self.latency_samples.store(0, Ordering::Relaxed);
    }
}

/// Trim adaptive counters above the owner's sample bound. Only atomic mechanics
/// are shared; the bound and decisions about when to trim stay with each owner.
fn maybe_trim_adaptive_window(
    successes: &AtomicU32,
    failures: &AtomicU32,
    latency_total_ms: &AtomicU64,
    latency_samples: &AtomicU32,
    latency_lock: &Mutex<()>,
    max_samples: u32,
) {
    let success_count = successes.load(Ordering::Relaxed);
    let failure_count = failures.load(Ordering::Relaxed);
    if success_count.saturating_add(failure_count) <= max_samples {
        return;
    }
    successes.store(success_count / 2, Ordering::Relaxed);
    failures.store(failure_count / 2, Ordering::Relaxed);
    let _guard = latency_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let old_samples = latency_samples.load(Ordering::Relaxed);
    let new_samples = old_samples / 2;
    let new_total = if new_samples == 0 {
        0
    } else {
        let old_total = latency_total_ms.load(Ordering::Relaxed);
        (u128::from(old_total) * u128::from(new_samples) / u128::from(old_samples)) as u64
    };
    latency_samples.store(new_samples, Ordering::Relaxed);
    latency_total_ms.store(new_total, Ordering::Relaxed);
}

impl EjectionReason {
    /// The metric label of this reason.
    pub(crate) fn as_label(self) -> &'static str {
        match self {
            Self::ActiveFailure => "active_failure",
            Self::Http5xx => "http_5xx",
            Self::Timeout => "timeout",
            Self::ConnectError => "connect_error",
            Self::Reset => "reset",
            Self::Latency => "latency",
            Self::SuccessRate => "success_rate",
        }
    }

    /// The reason a passive failure maps to.
    pub(crate) fn from_passive_failure(kind: PassiveFailureKind) -> Self {
        match kind {
            PassiveFailureKind::Http5xx => Self::Http5xx,
            PassiveFailureKind::Timeout => Self::Timeout,
            PassiveFailureKind::ConnectError => Self::ConnectError,
            PassiveFailureKind::Reset => Self::Reset,
        }
    }
}

// Passive failure kinds shared by forward-cluster and reverse endpoints.
// Only the kind discriminant and the consecutive-counter mechanics live here;
// thresholds, ejection, backoff, recovery, lifecycle, and all policy mapping
// stay with each endpoint owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassiveFailureKind {
    Http5xx,
    Timeout,
    ConnectError,
    Reset,
}

impl PassiveFailureKind {
    /// Whether the failure originated locally (transport) rather than as an
    /// upstream HTTP status. `Http5xx` is the only upstream-status kind;
    /// timeouts, connect errors and resets never produced a status.
    pub(crate) fn is_local_origin(self) -> bool {
        !matches!(self, Self::Http5xx)
    }
}

/// Per-endpoint consecutive passive-failure counters. Each owner keeps one
/// instance and still decides when to reset or increment; this helper owns
/// only the four atomics and the reset/increment mechanics.
#[derive(Debug)]
pub(crate) struct PassiveFailureCounters {
    http_5xx: AtomicU32,
    timeouts: AtomicU32,
    connect_errors: AtomicU32,
    resets: AtomicU32,
}

impl PassiveFailureCounters {
    pub(crate) fn new() -> Self {
        Self {
            http_5xx: AtomicU32::new(0),
            timeouts: AtomicU32::new(0),
            connect_errors: AtomicU32::new(0),
            resets: AtomicU32::new(0),
        }
    }

    pub(crate) fn reset_all(&self) {
        self.http_5xx.store(0, Ordering::Relaxed);
        self.timeouts.store(0, Ordering::Relaxed);
        self.connect_errors.store(0, Ordering::Relaxed);
        self.resets.store(0, Ordering::Relaxed);
    }

    pub(crate) fn reset_except(&self, keep: PassiveFailureKind) {
        if keep != PassiveFailureKind::Http5xx {
            self.http_5xx.store(0, Ordering::Relaxed);
        }
        if keep != PassiveFailureKind::Timeout {
            self.timeouts.store(0, Ordering::Relaxed);
        }
        if keep != PassiveFailureKind::ConnectError {
            self.connect_errors.store(0, Ordering::Relaxed);
        }
        if keep != PassiveFailureKind::Reset {
            self.resets.store(0, Ordering::Relaxed);
        }
    }

    pub(crate) fn increment(&self, kind: PassiveFailureKind) -> u32 {
        match kind {
            PassiveFailureKind::Http5xx => self.http_5xx.fetch_add(1, Ordering::Relaxed),
            PassiveFailureKind::Timeout => self.timeouts.fetch_add(1, Ordering::Relaxed),
            PassiveFailureKind::ConnectError => self.connect_errors.fetch_add(1, Ordering::Relaxed),
            PassiveFailureKind::Reset => self.resets.fetch_add(1, Ordering::Relaxed),
        }
        .saturating_add(1)
    }
}

/// Bounded trailing latency window shared by forward-cluster and reverse
/// endpoints. The surrounding health, ejection, and lifecycle policy stays
/// with each owner; only the window accumulation and p95 rank live here.
#[derive(Debug)]
pub(crate) struct LatencyWindow {
    samples_ms: Mutex<VecDeque<u64>>,
    total: AtomicU64,
}

impl LatencyWindow {
    pub(crate) fn new() -> Self {
        Self {
            samples_ms: Mutex::new(VecDeque::new()),
            total: AtomicU64::new(0),
        }
    }

    pub(crate) fn observe(&self, elapsed: Duration) {
        let sample = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        self.total.fetch_add(1, Ordering::Relaxed);
        let mut window = self
            .samples_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        window.push_back(sample);
        while window.len() > LATENCY_P95_WINDOW {
            window.pop_front();
        }
    }

    /// Observe one sample and determine whether it meets the shared passive
    /// latency-ejection threshold against the trailing p95 window.
    pub(crate) fn observe_and_meets_p95_threshold(
        &self,
        elapsed: Duration,
        threshold: Duration,
        min_samples: u64,
    ) -> bool {
        self.observe(elapsed);
        let threshold_ms = threshold.as_millis().min(u128::from(u64::MAX)) as u64;
        elapsed >= threshold && self.total() >= min_samples && self.p95_ms() >= threshold_ms
    }

    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub(crate) fn p95_ms(&self) -> u64 {
        let window = self
            .samples_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let n = window.len();
        if n == 0 {
            return 0;
        }
        let mut sorted: Vec<u64> = window.iter().copied().collect();
        drop(window);
        let rank = (n as u64).saturating_mul(95).saturating_add(99) / 100;
        let rank = rank.clamp(1, n as u64) as usize;
        let (_, pivot, _) = sorted.select_nth_unstable(rank - 1);
        *pivot
    }
}

#[cfg(test)]
mod tests;
