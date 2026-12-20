use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::Instant;
use tokio::time::Duration;

mod core;
pub(crate) use core::{CohortRecord, EndpointHealthCore, PassivePolicyView};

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

static SUCCESS_RATE_CLOCK_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Monotonic milliseconds for success-rate interval buckets.
///
/// Production callers capture this timestamp before acquiring each endpoint's
/// bucket mutex, so the values must distinguish an older concurrent outcome
/// from a newer one without depending on SystemTime wall-clock adjustments.
/// The deterministic `*_at` owner APIs remain available for tests.
pub(crate) fn monotonic_now_ms() -> u64 {
    SUCCESS_RATE_CLOCK_EPOCH
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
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

/// Peer-relative success-rate policy resolved from
/// `outlier_detection.success_rate`. `None` means the knob is unset and no
/// peer comparison runs; the always-on fixed 50% rule in
/// [`AdaptiveEjection::note_failure`] is independent and unaffected.
///
/// The peer comparison counts only data-plane outcomes inside
/// [`Self::interval_ms`]. Probe and mirror outcomes never feed the interval.
/// Local-origin transport failures (`Timeout`, `ConnectError`, `Reset`) are
/// tracked separately from upstream `Http5xx` and counted only when
/// [`Self::include_local_failures`] holds; [`Self::allow_probe_uneject`]
/// gates whether an active probe success may clear an ejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SuccessRatePolicy {
    pub(crate) min_requests: u32,
    pub(crate) min_hosts: u32,
    pub(crate) stdev_factor_milli: u32,
    pub(crate) interval_ms: u64,
    pub(crate) include_local_failures: bool,
    pub(crate) allow_probe_uneject: bool,
}

impl SuccessRatePolicy {
    pub(crate) fn from_config(
        config: Option<&qpx_core::config::AdaptiveThresholdConfig>,
    ) -> Option<Self> {
        let config = config?;
        Some(Self {
            min_requests: config.resolved_min_requests().max(1),
            min_hosts: config.resolved_min_hosts().max(2),
            stdev_factor_milli: config.resolved_stdev_factor_milli().max(1),
            interval_ms: config.resolved_interval_ms().max(1),
            include_local_failures: config.resolved_include_local_failures(),
            allow_probe_uneject: config.resolved_allow_probe_uneject(),
        })
    }

    /// Outlier indices for one peer cohort; the peer rates are calculated
    /// once regardless of the number of eligible targets.
    pub(crate) fn outliers(&self, counters: &[(u32, u32)]) -> Vec<usize> {
        success_rate_outlier_indices(
            counters,
            self.min_requests,
            self.min_hosts,
            self.stdev_factor_milli,
        )
    }
}

/// Bounded per-host interval counters for the success-rate comparison.
///
/// Two bounded buckets per endpoint: the current aligned interval and the
/// immediately preceding one, plus upstream (`Http5xx`) and local-origin
/// (`Timeout`/`ConnectError`/`Reset`) failure splits. The prior bucket remains
/// available for the one close-time comparison, then ages out at the next
/// boundary. Current-window snapshots outside their boundary report `(0, 0)`;
/// no per-request storage is retained.
#[derive(Debug)]
pub(crate) struct SuccessRateWindow {
    buckets: Mutex<SuccessRateBuckets>,
}

#[derive(Debug, Default)]
struct SuccessRateBuckets {
    current: SuccessRateBucket,
    previous: Option<SuccessRateBucket>,
}

#[derive(Debug, Default, Clone, Copy)]
struct SuccessRateBucket {
    start_ms: Option<u64>,
    successes: u32,
    http_failures: u32,
    local_failures: u32,
}

/// Exact-once gate for comparing the completed interval of one peer group.
/// Owners share one gate per endpoint set, so a cohort is scanned only once
/// even when many endpoints receive outcomes after the same boundary.
#[derive(Debug, Default)]
pub(crate) struct SuccessRateCohort {
    outcomes: RwLock<()>,
    last_completed_start_plus_one: AtomicU64,
}

impl SuccessRateCohort {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Records one data-plane success and, when this outcome closes an
    /// interval, compares the group-chosen completed interval exactly once
    /// while still holding the exclusive gate.
    ///
    /// The `compare` closure chooses the completed interval from group
    /// state: it receives `(completed_start, cursor)` where `completed_start`
    /// is the aligned interval immediately preceding the recording outcome
    /// and `cursor` is the exclusive lower bound (`last_completed_start + 1`)
    /// of still-unscanned intervals. It returns `Some((scan_start, result))`
    /// to run one scan, or `None` to decline (no scan runs, the cursor is
    /// unchanged, and this call returns `(accepted, None)`).
    ///
    /// The record and the close-time comparison are atomic with respect to
    /// later interval rollovers: a second boundary cannot replace the
    /// retained prior bucket between them. Ordinary outcomes in an already
    /// compared interval keep the shared fast path; only a still-pending
    /// completed interval takes the exclusive path. Returns
    /// `(accepted, comparison)`, where `accepted` is false for delayed or
    /// out-of-order outcomes that entered neither bucket, and `comparison`
    /// is `Some` only for the single scan of each completed interval.
    pub(crate) fn record_success_and_compare<T, F>(
        &self,
        window: &SuccessRateWindow,
        now_ms: u64,
        interval_ms: u64,
        compare: Option<F>,
    ) -> (bool, Option<T>)
    where
        F: FnOnce(u64, u64) -> Option<(u64, T)>,
    {
        self.record_and_compare(window, None, now_ms, interval_ms, compare)
    }

    /// Records one data-plane failure (split into upstream vs local origin)
    /// and, when this outcome closes an interval, compares the group-chosen
    /// completed interval exactly once while still holding the exclusive
    /// gate.
    ///
    /// Same atomicity, fast-path, and decline contract as
    /// [`Self::record_success_and_compare`].
    pub(crate) fn record_failure_and_compare<T, F>(
        &self,
        window: &SuccessRateWindow,
        kind: PassiveFailureKind,
        now_ms: u64,
        interval_ms: u64,
        compare: Option<F>,
    ) -> (bool, Option<T>)
    where
        F: FnOnce(u64, u64) -> Option<(u64, T)>,
    {
        self.record_and_compare(window, Some(kind), now_ms, interval_ms, compare)
    }

    fn record_and_compare<T, F>(
        &self,
        window: &SuccessRateWindow,
        failure: Option<PassiveFailureKind>,
        now_ms: u64,
        interval_ms: u64,
        compare: Option<F>,
    ) -> (bool, Option<T>)
    where
        F: FnOnce(u64, u64) -> Option<(u64, T)>,
    {
        let interval_ms = interval_ms.max(1);
        let current_start = now_ms - now_ms % interval_ms;
        let Some(completed_start) = current_start.checked_sub(interval_ms) else {
            // No completed interval exists yet (first bucket). Record only;
            // there is nothing to compare.
            let _gate = self
                .outcomes
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buckets = window
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
                return (false, None);
            }
            Self::record_locked(&mut buckets, failure);
            return (true, None);
        };
        let completed_start_plus_one = completed_start.saturating_add(1);
        // Fast-path check only; re-checked under the exclusive gate. A stale
        // relaxed read may take the slow path unnecessarily, never skip a
        // pending comparison.
        let pending = compare.is_some()
            && self.last_completed_start_plus_one.load(Ordering::Relaxed)
                < completed_start_plus_one;
        if !pending {
            let _gate = self
                .outcomes
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buckets = window
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
                return (false, None);
            }
            Self::record_locked(&mut buckets, failure);
            return (true, None);
        }
        // Boundary-only exclusive path: close the interval and run its
        // exact-once comparison while holding the write gate, so a later
        // rollover cannot replace the retained prior bucket in between.
        let Some(compare) = compare else {
            let _gate = self
                .outcomes
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buckets = window
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let accepted = SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms);
            if accepted {
                Self::record_locked(&mut buckets, failure);
            }
            return (accepted, None);
        };
        let _gate = self
            .outcomes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut buckets = window
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let accepted = SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms);
        if accepted {
            Self::record_locked(&mut buckets, failure);
        }
        // Release this window before snapshotting peers: the peer scan
        // re-locks each window (including this one) while still holding the
        // cohort write gate, which is what keeps later rollovers out. Holding
        // this window across that scan would risk locking windows in a
        // different order.
        drop(buckets);
        // Re-load the cursor after recording: a concurrent boundary may have
        // scanned while this outcome waited on the write gate.
        let cursor = self.last_completed_start_plus_one.load(Ordering::Relaxed);
        if cursor >= completed_start_plus_one {
            return (accepted, None);
        }
        let Some((scan_start, result)) = compare(completed_start, cursor) else {
            return (accepted, None);
        };
        let scan_start_plus_one = scan_start.saturating_add(1);
        // Owners guarantee `scan_start + 1 > cursor`; clamp defensively so a
        // buggy closure cannot move the cursor backwards.
        let cursor_now = self.last_completed_start_plus_one.load(Ordering::Relaxed);
        self.last_completed_start_plus_one
            .store(cursor_now.max(scan_start_plus_one), Ordering::Relaxed);
        (accepted, Some(result))
    }

    fn record_locked(buckets: &mut SuccessRateBuckets, failure: Option<PassiveFailureKind>) {
        if let Some(kind) = failure {
            if kind.is_local_origin() {
                buckets.current.local_failures = buckets.current.local_failures.saturating_add(1);
            } else {
                buckets.current.http_failures = buckets.current.http_failures.saturating_add(1);
            }
        } else {
            buckets.current.successes = buckets.current.successes.saturating_add(1);
        }
    }
}

impl SuccessRateWindow {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Mutex::new(SuccessRateBuckets::default()),
        }
    }

    fn rotate_if_needed(buckets: &mut SuccessRateBuckets, now_ms: u64, interval_ms: u64) -> bool {
        let interval_ms = interval_ms.max(1);
        // Use a shared epoch-aligned interval boundary, rather than starting
        // each host's window at its first request. This keeps peer rates on
        // the same sample even when their traffic arrives at different times.
        let start_ms = now_ms - now_ms % interval_ms;
        match buckets.current.start_ms {
            // Callers capture timestamps before taking this mutex, so an older
            // request may arrive after a newer interval has already been
            // recorded. Ignore that stale outcome rather than rotating back
            // and destroying the newer interval's observations.
            Some(current) if start_ms < current => false,
            Some(current) if start_ms == current => true,
            _ => {
                buckets.previous = buckets.current.start_ms.map(|_| buckets.current);
                buckets.current = SuccessRateBucket {
                    start_ms: Some(start_ms),
                    ..SuccessRateBucket::default()
                };
                true
            }
        }
    }

    /// Records one data-plane success in the current interval. Returns false
    /// for an out-of-order outcome that did not enter either bucket.
    pub(crate) fn record_success(&self, now_ms: u64, interval_ms: u64) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Self::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
            buckets.current.successes = buckets.current.successes.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Records one data-plane failure, split into upstream vs local origin.
    /// Returns false for an out-of-order outcome that did not enter either
    /// bucket.
    pub(crate) fn record_failure(
        &self,
        kind: PassiveFailureKind,
        now_ms: u64,
        interval_ms: u64,
    ) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Self::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
            if kind.is_local_origin() {
                buckets.current.local_failures = buckets.current.local_failures.saturating_add(1);
            } else {
                buckets.current.http_failures = buckets.current.http_failures.saturating_add(1);
            }
            true
        } else {
            false
        }
    }

    /// Interval-filtered `(successes, failures)` for the peer comparison.
    /// Stale windows (never written or idle for a full interval) report
    /// `(0, 0)` and never qualify for `min_requests`.
    #[cfg(test)]
    pub(crate) fn snapshot(
        &self,
        now_ms: u64,
        interval_ms: u64,
        include_local: bool,
    ) -> (u32, u32) {
        let buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let interval_ms = interval_ms.max(1);
        let start_ms = now_ms - now_ms % interval_ms;
        if buckets.current.start_ms != Some(start_ms) {
            return (0, 0);
        }
        let failures = buckets
            .current
            .http_failures
            .saturating_add(if include_local {
                buckets.current.local_failures
            } else {
                0
            });
        (buckets.current.successes, failures)
    }

    /// Latest sampled interval start in `[lo, hi]` from the current and
    /// previous buckets. A bucket counts only when it holds at least one
    /// data-plane outcome. Returns the maximum qualifying start, if any.
    pub(crate) fn latest_sampled_start(&self, lo: u64, hi: u64) -> Option<u64> {
        let buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut best: Option<u64> = None;
        for bucket in [buckets.current, buckets.previous.unwrap_or_default()] {
            let Some(start) = bucket.start_ms else {
                continue;
            };
            if start < lo || start > hi {
                continue;
            }
            if bucket
                .successes
                .saturating_add(bucket.http_failures)
                .saturating_add(bucket.local_failures)
                == 0
            {
                continue;
            }
            best = Some(best.map_or(start, |current: u64| current.max(start)));
        }
        best
    }

    /// Snapshot an exact interval whether it is still current on an idle host
    /// or has just moved into the retained previous bucket.
    pub(crate) fn snapshot_interval(&self, start_ms: u64, include_local: bool) -> (u32, u32) {
        let buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bucket = if buckets.current.start_ms == Some(start_ms) {
            Some(buckets.current)
        } else {
            buckets
                .previous
                .filter(|previous| previous.start_ms == Some(start_ms))
        };
        let Some(bucket) = bucket else {
            return (0, 0);
        };
        let failures = bucket.http_failures.saturating_add(if include_local {
            bucket.local_failures
        } else {
            0
        });
        (bucket.successes, failures)
    }
}

/// Whether the target host is a success-rate outlier against its peers.
///
/// `counters` holds `(successes, failures)` per host and `target` is the
/// index of the host that just failed. Only hosts with at least
/// `min_requests` total requests qualify; if fewer than `min_hosts` qualify,
/// the calculation is skipped (`false`). Otherwise the target ejects iff it
/// qualifies and its rate is below `mean - k * sigma` over the qualifying
/// hosts' rates, with `k = stdev_factor_milli / 1000`. `sigma` is the
/// population standard deviation. A zero deviation means every qualifying
/// host shares the same rate, so the target equals the mean and `rate <
/// mean` is false. A target that does not qualify itself never ejects, no
/// matter how bad its thin sample looks.
#[cfg(test)]
pub(crate) fn success_rate_is_outlier(
    counters: &[(u32, u32)],
    target: usize,
    min_requests: u32,
    min_hosts: u32,
    stdev_factor_milli: u32,
) -> bool {
    success_rate_outlier_indices(counters, min_requests, min_hosts, stdev_factor_milli)
        .contains(&target)
}

fn success_rate_outlier_indices(
    counters: &[(u32, u32)],
    min_requests: u32,
    min_hosts: u32,
    stdev_factor_milli: u32,
) -> Vec<usize> {
    let mut rates = Vec::with_capacity(counters.len());
    for (index, &(successes, failures)) in counters.iter().enumerate() {
        let total = successes.saturating_add(failures);
        if total >= min_requests.max(1) {
            rates.push((index, f64::from(successes) / f64::from(total.max(1))));
        }
    }
    if (rates.len() as u64) < u64::from(min_hosts.max(2)) {
        return Vec::new();
    }
    let mean = rates.iter().map(|(_, rate)| rate).sum::<f64>() / rates.len() as f64;
    let variance = rates
        .iter()
        .map(|(_, rate)| (rate - mean) * (rate - mean))
        .sum::<f64>()
        / rates.len() as f64;
    let threshold = mean - (f64::from(stdev_factor_milli) / 1000.0) * variance.sqrt();
    rates
        .into_iter()
        .filter_map(|(index, rate)| (rate < threshold).then_some(index))
        .collect()
}

/// Why an endpoint was ejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EjectionReason {
    /// The active health check failed.
    ActiveFailure,
    /// The endpoint answered with a server error.
    Http5xx,
    /// The endpoint did not answer in time.
    Timeout,
    /// The connection to the endpoint failed.
    ConnectError,
    /// The connection was reset.
    Reset,
    /// The endpoint was too slow.
    Latency,
    /// Too many of the recent requests failed.
    SuccessRate,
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
mod tests {
    use super::*;

    #[test]
    fn half_open_passive_success_waits_for_cooldown() {
        let policy = HalfOpenPolicy {
            successes_to_close: 2,
            ..Default::default()
        };
        let state = HalfOpenState::default();
        let inflight = std::sync::atomic::AtomicUsize::new(0);
        let reserve = |now| state.reserve(policy, now, &inflight, None).unwrap();
        let healthy = reserve(1);
        state.eject(100);
        assert!(!state.recover(policy, healthy, false, 99));
        assert!(!state.recover(policy, healthy, false, 101));
        assert_eq!(state.window().streak, 0);
        for i in 1..=policy.successes_to_close {
            let probe = reserve(102);
            assert!(state.reserve(policy, 102, &inflight, None).is_err());
            state.release(probe);
            assert_eq!(
                state.recover(policy, probe, false, 103),
                i == policy.successes_to_close
            );
        }
        assert_eq!(state.until(), 0);
        state.eject(200);
        let active = state.active_probe(policy, 110);
        state.eject(200);
        assert!(!state.recover(policy, active, true, 111));
        assert!(state.recover(policy, state.active_probe(policy, 112), true, 113));
    }

    #[test]
    fn half_open_renews_only_on_admission_and_ignores_expired_generation() {
        let policy = HalfOpenPolicy {
            successes_to_close: 2,
            probe_timeout_ms: Some(10),
            ..Default::default()
        };
        let state = HalfOpenState::default();
        let inflight = std::sync::atomic::AtomicUsize::new(0);
        let reserve = |now| state.reserve(policy, now, &inflight, None).unwrap();
        state.eject(100);
        let first = reserve(200);
        state.release(first);
        assert!(!state.recover(policy, first, false, 201));
        let old = reserve(210);
        assert!(state.admits(policy, 211));
        let fresh = reserve(211);
        state.release(old);
        assert!(!state.admits(policy, 211));
        assert!(!state.recover(policy, old, false, 212));
        state.release(fresh);
        assert!(!state.recover(policy, fresh, false, 213));
        let last = reserve(214);
        assert!(state.admits(policy, 222));
        assert!(state.recover(policy, last, false, 223));
        assert_eq!(state.until(), 0);
    }

    #[test]
    fn adaptive_window_is_unchanged_at_or_below_bound() {
        for (success_count, failure_count) in [(0, 0), (7, 4), (15, 17)] {
            let successes = AtomicU32::new(success_count);
            let failures = AtomicU32::new(failure_count);
            let latency_total_ms = AtomicU64::new(101);
            let latency_samples = AtomicU32::new(37);
            let latency_lock = Mutex::new(());
            maybe_trim_adaptive_window(
                &successes,
                &failures,
                &latency_total_ms,
                &latency_samples,
                &latency_lock,
                32,
            );
            assert_eq!(successes.load(Ordering::Relaxed), success_count);
            assert_eq!(failures.load(Ordering::Relaxed), failure_count);
            assert_eq!(latency_total_ms.load(Ordering::Relaxed), 101);
            assert_eq!(latency_samples.load(Ordering::Relaxed), 37);
        }
    }

    #[test]
    fn adaptive_window_halves_all_counters_above_caller_bound() {
        for max_samples in [0, 16, 32] {
            let successes = AtomicU32::new(17);
            let failures = AtomicU32::new(18);
            let latency_total_ms = AtomicU64::new(101);
            let latency_samples = AtomicU32::new(36);
            let latency_lock = Mutex::new(());
            maybe_trim_adaptive_window(
                &successes,
                &failures,
                &latency_total_ms,
                &latency_samples,
                &latency_lock,
                max_samples,
            );
            assert_eq!(successes.load(Ordering::Relaxed), 8);
            assert_eq!(failures.load(Ordering::Relaxed), 9);
            assert_eq!(latency_total_ms.load(Ordering::Relaxed), 50);
            assert_eq!(latency_samples.load(Ordering::Relaxed), 18);
        }
    }

    #[test]
    fn adaptive_window_trim_keeps_odd_sample_latency_average() {
        let successes = AtomicU32::new(17);
        let failures = AtomicU32::new(18);
        let latency_total_ms = AtomicU64::new(3300);
        let latency_samples = AtomicU32::new(33);
        let latency_lock = Mutex::new(());
        maybe_trim_adaptive_window(
            &successes,
            &failures,
            &latency_total_ms,
            &latency_samples,
            &latency_lock,
            32,
        );
        assert_eq!(latency_total_ms.load(Ordering::Relaxed), 1600);
        assert_eq!(latency_samples.load(Ordering::Relaxed), 16);
    }

    #[test]
    fn adaptive_stats_reset_to_zero_without_changing_backoff() {
        let adaptive = AdaptiveEjection {
            successes: AtomicU32::new(17),
            failures: AtomicU32::new(18),
            latency_total_ms: AtomicU64::new(101),
            latency_samples: AtomicU32::new(36),
            latency_lock: Mutex::new(()),
            backoff_shift: AtomicU32::new(3),
        };
        adaptive.reset();
        assert_eq!(adaptive.successes.load(Ordering::Relaxed), 0);
        assert_eq!(adaptive.failures.load(Ordering::Relaxed), 0);
        assert_eq!(adaptive.latency_total_ms.load(Ordering::Relaxed), 0);
        assert_eq!(adaptive.latency_samples.load(Ordering::Relaxed), 0);
        assert_eq!(adaptive.backoff_shift.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn the_component_answers_the_success_rate_and_the_latency_decisions() {
        let adaptive = AdaptiveEjection::new();
        for _ in 0..7 {
            adaptive.note_success();
        }
        // The failures are still fewer than the successes, so no ejection yet.
        for _ in 0..6 {
            assert!(!adaptive.note_failure());
        }
        // The seventh failure makes the failures half of the requests.
        assert!(adaptive.note_failure());

        // The latency decision needs a full sample floor before it answers.
        for _ in 0..7 {
            assert!(!adaptive.note_latency(Duration::from_millis(90), Duration::from_millis(1)));
        }
        assert!(adaptive.note_latency(Duration::from_millis(90), Duration::from_millis(1)));
    }

    #[test]
    fn empty_window_p95_is_zero() {
        let window = LatencyWindow::new();
        assert_eq!(window.total(), 0);
        assert_eq!(window.p95_ms(), 0);
    }

    #[test]
    fn window_is_bounded_but_count_is_cumulative() {
        let window = LatencyWindow::new();
        for _ in 0..(LATENCY_P95_WINDOW + 50) {
            window.observe(Duration::from_millis(7));
        }
        assert_eq!(window.total(), (LATENCY_P95_WINDOW + 50) as u64);
        let guarded = window
            .samples_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(guarded.len(), LATENCY_P95_WINDOW);
    }

    #[test]
    fn count_never_resets_and_p95_tracks_trailing_window() {
        let window = LatencyWindow::new();
        for _ in 0..LATENCY_P95_WINDOW {
            window.observe(Duration::from_millis(1));
        }
        assert_eq!(window.total(), LATENCY_P95_WINDOW as u64);
        assert_eq!(window.p95_ms(), 1);
        for _ in 0..LATENCY_P95_WINDOW {
            window.observe(Duration::from_millis(50));
        }
        assert_eq!(window.total(), (2 * LATENCY_P95_WINDOW) as u64);
        assert_eq!(window.p95_ms(), 50);
    }

    #[test]
    fn p95_ejection_predicate_requires_slow_sample_minimum_and_window_tail() {
        let threshold = Duration::from_millis(10);
        let window = LatencyWindow::new();
        assert!(!window.observe_and_meets_p95_threshold(threshold, threshold, 2));
        assert!(window.observe_and_meets_p95_threshold(threshold, threshold, 2));
        assert!(!window.observe_and_meets_p95_threshold(Duration::from_millis(9), threshold, 2));

        let window = LatencyWindow::new();
        let min_samples = LATENCY_P95_WINDOW as u64;
        for _ in 0..LATENCY_P95_WINDOW - 1 {
            window.observe(Duration::from_millis(1));
        }
        assert!(!window.observe_and_meets_p95_threshold(threshold, threshold, min_samples));
        // With a 100-sample window, five slow samples still leave p95 below
        // the threshold; the sixth makes the rank meet it.
        for _ in 0..4 {
            assert!(!window.observe_and_meets_p95_threshold(threshold, threshold, min_samples));
        }
        assert!(window.observe_and_meets_p95_threshold(threshold, threshold, min_samples));
    }

    #[test]
    fn peer_success_rate_ejects_clear_outlier() {
        // Five healthy hosts at 100% over 10 requests each, one failing host
        // at 0% over 10 requests: the failing host sits far below
        // mean - 1.9 * sigma.
        let counters = vec![(10, 0), (10, 0), (10, 0), (10, 0), (10, 0), (0, 10)];
        assert!(success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
        for healthy in 0..5 {
            assert!(
                !success_rate_is_outlier(&counters, healthy, 8, 5, 1_900),
                "healthy host {healthy} must stay"
            );
        }
    }

    #[test]
    fn peer_success_rate_skips_thin_samples() {
        // The failing host has only 3 requests, below the 8-request floor.
        let counters = vec![(10, 0), (10, 0), (10, 0), (10, 0), (10, 0), (0, 3)];
        assert!(!success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
    }

    #[test]
    fn peer_success_rate_skips_small_populations() {
        // Only two hosts qualify, below the five-host floor.
        let counters = vec![(10, 0), (0, 10)];
        assert!(!success_rate_is_outlier(&counters, 1, 8, 5, 1_900));
        // ... but the same pair is decided when the floor allows two hosts.
        // With k = 0.1 the threshold is 0.45: the failing host ejects.
        assert!(success_rate_is_outlier(&counters, 1, 8, 2, 100));
        assert!(!success_rate_is_outlier(&counters, 0, 8, 2, 100));
    }

    #[test]
    fn peer_success_rate_keeps_hosts_at_or_above_threshold() {
        // All hosts share the same rate: nobody is below the mean.
        let counters = vec![(5, 5), (5, 5), (5, 5), (5, 5), (5, 5)];
        for target in 0..5 {
            assert!(!success_rate_is_outlier(&counters, target, 8, 5, 1_900));
        }
        // A middling host inside the band stays even while a worse sibling
        // would eject: spread keeps the threshold below it.
        let counters = vec![(10, 0), (10, 0), (10, 0), (10, 0), (9, 1), (0, 10)];
        assert!(!success_rate_is_outlier(&counters, 4, 8, 5, 1_900));
        assert!(success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
    }

    #[test]
    fn peer_success_rate_zero_deviation_ejects_nobody() {
        // Identical rates give sigma = 0, so rate < mean - 0 is false for
        // every host, including out-of-range targets.
        let counters = vec![(8, 2), (8, 2), (8, 2), (8, 2), (8, 2)];
        for target in 0..5 {
            assert!(!success_rate_is_outlier(&counters, target, 8, 5, 1_900));
        }
        assert!(!success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
    }

    #[test]
    fn passive_counters_track_kinds_independently() {
        let counters = PassiveFailureCounters::new();
        assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 1);
        assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 2);
        assert_eq!(counters.increment(PassiveFailureKind::Timeout), 1);
        counters.reset_except(PassiveFailureKind::Timeout);
        assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 1);
        assert_eq!(counters.increment(PassiveFailureKind::Timeout), 2);
        counters.reset_all();
        assert_eq!(counters.increment(PassiveFailureKind::ConnectError), 1);
        assert_eq!(counters.increment(PassiveFailureKind::Reset), 1);
        assert_eq!(counters.increment(PassiveFailureKind::Timeout), 1);
        assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 1);
    }

    #[test]
    fn adaptive_latency_trim_preserves_constant_stream_average() {
        let adaptive = AdaptiveEjection::new();
        for response in 1..=50 {
            adaptive.note_success_and_maybe_trim();
            assert!(
                !adaptive.note_latency(Duration::from_millis(100), Duration::from_millis(51)),
                "constant 100ms latency ejected on response {response}"
            );
        }
    }

    #[test]
    fn success_window_splits_local_and_upstream_failures() {
        let window = SuccessRateWindow::new();
        let now = 1_000_000u64;
        window.record_success(now, 10_000);
        window.record_failure(PassiveFailureKind::Http5xx, now, 10_000);
        window.record_failure(PassiveFailureKind::ConnectError, now, 10_000);
        window.record_failure(PassiveFailureKind::Timeout, now, 10_000);
        window.record_failure(PassiveFailureKind::Reset, now, 10_000);
        // One success, one upstream failure, three local failures.
        assert_eq!(window.snapshot(now, 10_000, true), (1, 4));
        // Excluding local origin leaves only the 5xx failure.
        assert_eq!(window.snapshot(now, 10_000, false), (1, 1));
        assert!(!PassiveFailureKind::Http5xx.is_local_origin());
        assert!(PassiveFailureKind::Timeout.is_local_origin());
        assert!(PassiveFailureKind::ConnectError.is_local_origin());
        assert!(PassiveFailureKind::Reset.is_local_origin());
    }

    #[test]
    fn success_window_expires_after_idle_interval() {
        let window = SuccessRateWindow::new();
        let start = 1_000_000u64;
        for _ in 0..10 {
            window.record_success(start, 1_000);
        }
        assert_eq!(window.snapshot(start + 999, 1_000, true), (10, 0));
        // A full idle interval expires the bucket: the host stops qualifying.
        assert_eq!(window.snapshot(start + 1_000, 1_000, true), (0, 0));
        assert_eq!(window.snapshot(start + 60_000, 1_000, true), (0, 0));
    }

    #[test]
    fn success_windows_share_epoch_aligned_interval_boundaries() {
        let first = SuccessRateWindow::new();
        let second = SuccessRateWindow::new();
        // The records arrive at opposite ends of the same one-second bucket.
        first.record_success(1_001, 1_000);
        second.record_failure(PassiveFailureKind::Http5xx, 1_999, 1_000);
        assert_eq!(first.snapshot(1_999, 1_000, true), (1, 0));
        assert_eq!(second.snapshot(1_999, 1_000, true), (0, 1));
        // Both become stale at the same boundary, independent of when their
        // last request arrived in the preceding bucket.
        assert_eq!(first.snapshot(2_000, 1_000, true), (0, 0));
        assert_eq!(second.snapshot(2_000, 1_000, true), (0, 0));
    }

    #[test]
    fn delayed_previous_interval_outcomes_do_not_rotate_bucket_backwards() {
        let window = SuccessRateWindow::new();
        for _ in 0..8 {
            window.record_success(10_000, 10_000);
        }
        // A request that captured a prior-interval timestamp before acquiring
        // the mutex must not replace the current bucket or become current data.
        window.record_failure(PassiveFailureKind::Http5xx, 9_999, 10_000);
        assert_eq!(window.snapshot(10_001, 10_000, true), (8, 0));

        window.record_failure(PassiveFailureKind::Http5xx, 10_000, 10_000);
        window.record_success(9_999, 10_000);
        assert_eq!(window.snapshot(10_001, 10_000, true), (8, 1));
    }

    #[test]
    fn success_window_rotates_on_next_record_after_interval() {
        let window = SuccessRateWindow::new();
        let start = 5_000u64;
        window.record_success(start, 1_000);
        window.record_failure(PassiveFailureKind::Http5xx, start, 1_000);
        assert_eq!(window.snapshot(start + 500, 1_000, true), (1, 1));
        // The next record after the interval starts a fresh bucket with only
        // the new outcome; the old interval never leaks into the new one.
        window.record_success(start + 1_000, 1_000);
        assert_eq!(window.snapshot(start + 1_000, 1_000, true), (1, 0));
        assert_eq!(window.snapshot_interval(start, true), (1, 1));
    }

    #[test]
    fn success_rate_cohort_compares_each_closed_interval_once() {
        let cohort = SuccessRateCohort::new();
        let window = SuccessRateWindow::new();
        let mut comparisons = 0;
        for (now_ms, expected) in [
            (999, None),
            (1_000, Some(())),
            (1_999, None),
            (2_000, Some(())),
        ] {
            let (_, comparison) = cohort.record_success_and_compare(
                &window,
                now_ms,
                1_000,
                Some(|completed_start: u64, _cursor: u64| {
                    comparisons += 1;
                    Some((completed_start, ()))
                }),
            );
            assert_eq!(comparison, expected, "at {now_ms}ms");
        }
        assert_eq!(comparisons, 2);
    }

    #[test]
    fn success_rate_cohort_scans_retained_interval_after_idle_gap() {
        let cohort = SuccessRateCohort::new();
        let window = SuccessRateWindow::new();
        assert_eq!(
            cohort.record_success_and_compare(
                &window,
                0,
                1_000,
                None::<fn(u64, u64) -> Option<(u64, (u32, u32))>>,
            ),
            (true, None)
        );
        // No outcome arrives in the interval starting at 1_000; the next
        // outcome two boundaries later must still compare the retained
        // interval starting at 0, not the empty interval starting at 1_000.
        // The closure picks the interval from group state, as owners do.
        assert_eq!(
            cohort.record_success_and_compare(
                &window,
                2_000,
                1_000,
                Some(|completed_start: u64, cursor: u64| {
                    let scan_start = window
                        .latest_sampled_start(cursor, completed_start)
                        .unwrap_or(completed_start);
                    Some((scan_start, window.snapshot_interval(scan_start, true)))
                }),
            ),
            (true, Some((1, 0)))
        );
    }

    #[test]
    fn success_rate_policy_resolves_new_defaults() {
        let policy = SuccessRatePolicy::from_config(Some(
            &qpx_core::config::AdaptiveThresholdConfig::default(),
        ))
        .expect("defaults");
        assert_eq!(
            policy.interval_ms,
            qpx_core::config::AdaptiveThresholdConfig::DEFAULT_INTERVAL_MS
        );
        assert_eq!(
            policy.include_local_failures,
            qpx_core::config::AdaptiveThresholdConfig::DEFAULT_INCLUDE_LOCAL_FAILURES
        );
        assert_eq!(
            policy.allow_probe_uneject,
            qpx_core::config::AdaptiveThresholdConfig::DEFAULT_ALLOW_PROBE_UNEJECT
        );
        assert!(policy.interval_ms >= 1);
    }
}
