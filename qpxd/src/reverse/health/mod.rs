use crate::upstream::health::{
    CohortRecord, EjectionReason, EndpointHealthCore, HalfOpenPolicy, PassiveFailureKind,
    PassivePolicyView, Probe, SuccessRateCohort, SuccessRatePolicy, monotonic_now_ms,
};
use qpx_core::config::{
    DEFAULT_HEALTH_CHECK_COOLDOWN_MS, DEFAULT_HEALTH_CHECK_FAIL_THRESHOLD,
    DEFAULT_HEALTH_CHECK_INTERVAL_MS, DEFAULT_HEALTH_CHECK_TIMEOUT_MS, EndpointLifecycleConfig,
    HealthCheckConfig, HttpHealthCheckConfig,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use tokio::time::Duration;

use crate::upstream::origin::OriginEndpoint;

mod probe;

pub(super) use self::probe::{probe_applies, probe_upstream};
pub(super) use crate::runtime::now_millis;

#[derive(Debug, Clone)]
pub(super) struct HealthCheckRuntime {
    pub(super) interval: Duration,
    pub(super) timeout: Duration,
    pub(super) fail_threshold: u32,
    pub(super) cooldown: Duration,
    pub(super) http: Option<Arc<HttpHealthCheckRuntime>>,
}

#[derive(Debug, Clone)]
pub(super) struct HttpHealthCheckRuntime {
    pub(super) method: http::Method,
    pub(super) path: Arc<str>,
    pub(super) expected_status: Option<Arc<Vec<u16>>>,
}

#[derive(Debug, Clone)]
pub(super) struct PassiveHealthRuntime {
    pub(super) consecutive_5xx: u32,
    pub(super) consecutive_timeouts: u32,
    pub(super) consecutive_connect_errors: u32,
    pub(super) consecutive_resets: u32,
    pub(super) ejection_base: Duration,
    pub(super) ejection_max: Duration,
    pub(super) latency_threshold: Option<Duration>,
    pub(super) latency_min_samples: u64,
    pub(super) success_rate: Option<SuccessRatePolicy>,
}

impl<'a> From<&'a PassiveHealthRuntime> for PassivePolicyView<'a> {
    fn from(policy: &'a PassiveHealthRuntime) -> Self {
        Self {
            consecutive_5xx: policy.consecutive_5xx,
            consecutive_timeouts: policy.consecutive_timeouts,
            consecutive_connect_errors: policy.consecutive_connect_errors,
            consecutive_resets: policy.consecutive_resets,
            ejection_base: policy.ejection_base,
            ejection_max: Some(policy.ejection_max),
            latency_threshold: policy.latency_threshold,
            latency_min_samples: policy.latency_min_samples,
            success_rate: policy.success_rate.as_ref(),
            reset_passive_on_fast_latency: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct EndpointLifecycleRuntime {
    pub(super) half_open: HalfOpenPolicy,
    pub(super) slow_start: Option<Duration>,
    pub(super) warmup: Option<Duration>,
    pub(super) drain_timeout: Option<Duration>,
}

impl HealthCheckRuntime {
    pub(super) fn from_config(config: Option<&HealthCheckConfig>) -> Self {
        if let Some(cfg) = config {
            return Self {
                interval: Duration::from_millis(cfg.interval_ms),
                timeout: Duration::from_millis(cfg.timeout_ms),
                fail_threshold: cfg.fail_threshold.max(1),
                cooldown: Duration::from_millis(cfg.cooldown_ms),
                http: cfg
                    .http
                    .as_ref()
                    .map(|h| Arc::new(HttpHealthCheckRuntime::from_config(h))),
            };
        }
        Self {
            interval: Duration::from_millis(DEFAULT_HEALTH_CHECK_INTERVAL_MS),
            timeout: Duration::from_millis(DEFAULT_HEALTH_CHECK_TIMEOUT_MS),
            fail_threshold: DEFAULT_HEALTH_CHECK_FAIL_THRESHOLD,
            cooldown: Duration::from_millis(DEFAULT_HEALTH_CHECK_COOLDOWN_MS),
            http: None,
        }
    }
}

impl HttpHealthCheckRuntime {
    fn from_config(cfg: &HttpHealthCheckConfig) -> Self {
        let method = cfg
            .method
            .as_deref()
            .unwrap_or("HEAD")
            .trim()
            .to_ascii_uppercase();
        let method = if method == "GET" {
            http::Method::GET
        } else {
            http::Method::HEAD
        };
        let path = cfg.path.as_deref().unwrap_or("/").trim();
        let expected_status = cfg
            .expected_status
            .as_ref()
            .filter(|v| !v.is_empty())
            .map(|v| Arc::new(v.clone()));
        Self {
            method,
            path: Arc::<str>::from(if path.is_empty() { "/" } else { path }),
            expected_status,
        }
    }
}

impl EndpointLifecycleRuntime {
    pub(super) fn from_config(
        config: Option<&EndpointLifecycleConfig>,
        half_open: Option<&qpx_core::config::HalfOpenConfig>,
    ) -> Self {
        let half_open = HalfOpenPolicy::from_config(half_open);
        let Some(cfg) = config else {
            return Self {
                half_open,
                ..Self::default()
            };
        };
        Self {
            half_open,
            slow_start: cfg
                .slow_start_ms
                .map(|value| Duration::from_millis(value.max(1))),
            warmup: cfg
                .warmup_ms
                .map(|value| Duration::from_millis(value.max(1))),
            drain_timeout: cfg
                .drain_timeout_ms
                .map(|value| Duration::from_millis(value.max(1))),
        }
    }

    pub(super) fn is_enabled(&self) -> bool {
        self.slow_start.is_some() || self.warmup.is_some() || self.drain_timeout.is_some()
    }
}

#[derive(Debug)]
pub(super) struct UpstreamEndpoint {
    pub(super) target: String,
    pub(super) origin: OriginEndpoint,
    failures: AtomicU32,
    health: EndpointHealthCore,
    pub(super) inflight: AtomicUsize,
    recovery_start_ms: AtomicU64,
    warmup_until_ms: AtomicU64,
    drain_deadline_ms: AtomicU64,
    admission_state_active: AtomicBool,
}

impl UpstreamEndpoint {
    pub(super) fn new(target: String) -> Self {
        Self::from_origin(OriginEndpoint::direct(target))
    }

    pub(super) fn from_origin(origin: OriginEndpoint) -> Self {
        Self {
            target: origin.label().to_string(),
            origin,
            failures: AtomicU32::new(0),
            health: EndpointHealthCore::new(),
            inflight: AtomicUsize::new(0),
            recovery_start_ms: AtomicU64::new(0),
            warmup_until_ms: AtomicU64::new(0),
            drain_deadline_ms: AtomicU64::new(0),
            admission_state_active: AtomicBool::new(false),
        }
    }

    pub(super) fn is_healthy(&self, now_ms: u64) -> bool {
        self.health.is_healthy(now_ms)
    }

    pub(super) fn admits_probe(&self, policy: HalfOpenPolicy, now_ms: u64) -> bool {
        self.health.recovery().admits(policy, now_ms)
    }

    /// Hold one in-flight attempt count, released exactly once: explicitly
    /// at the normal completion point via [`InflightAttemptGuard::release`],
    /// or on drop for early returns, `?`, loop breaks, and task
    /// cancellation. Mirrors the acquire/release pairing of
    /// `EndpointConcurrencyPermit`, but the release point stays explicit so
    /// normal-path limit accounting is unchanged.
    /// Selection is only a snapshot; reserve atomically before dispatch.
    pub(super) fn try_hold_inflight(
        self: &Arc<Self>,
        policy: HalfOpenPolicy,
    ) -> Option<InflightAttemptGuard> {
        let now = if self.health.recovery().until() == 0 {
            0
        } else {
            now_millis()
        };
        let probe = self
            .health
            .recovery()
            .reserve(policy, now, &self.inflight, None)
            .ok()?;
        Some(InflightAttemptGuard {
            endpoint: self.clone(),
            probe,
        })
    }

    /// Background refreshes and TLS tunnels normally do not affect load
    /// balancing. Reserve a slot only when they are recovery probes.
    pub(super) fn reserve_if_recovering(
        self: &Arc<Self>,
        policy: HalfOpenPolicy,
    ) -> Result<Option<InflightAttemptGuard>, ()> {
        if self.health.recovery().until() == 0 {
            return Ok(None);
        }
        self.try_hold_inflight(policy).map(Some).ok_or(())
    }

    pub(super) fn has_time_dependent_admission_state(&self) -> bool {
        self.admission_state_active.load(Ordering::Acquire)
    }

    fn refresh_admission_state(&self) {
        let active = self.health.recovery().until() != 0
            || self.recovery_start_ms.load(Ordering::Relaxed) != 0
            || self.warmup_until_ms.load(Ordering::Relaxed) != 0
            || self.drain_deadline_ms.load(Ordering::Relaxed) != 0;
        self.admission_state_active.store(active, Ordering::Release);
    }

    fn allows_active_recovery(passive: Option<&PassiveHealthRuntime>) -> bool {
        passive
            .and_then(|p| p.success_rate)
            .is_none_or(|p| p.allow_probe_uneject)
    }

    pub(super) fn active_probe(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
    ) -> Option<Probe> {
        if !Self::allows_active_recovery(passive) {
            return None;
        }
        self.health
            .recovery()
            .active_probe(lifecycle.half_open, now_millis())
    }

    /// Active health-check probe success. Probe outcomes never feed the
    /// interval window or the fixed adaptive counters; they only reset the
    /// active consecutive-failure count. Unejection follows
    /// `success_rate.allow_probe_uneject`: without a success-rate policy, or
    /// when the knob allows it, the endpoint recovers as before; otherwise
    /// an ejected host stays out until data-plane traffic recovers it.
    pub(super) fn mark_success(
        &self,
        probe: Option<Probe>,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
    ) {
        // Active streak always resets: a passing probe means the prober saw
        // the host alive, even while a passive ejection holds the host out.
        self.failures.store(0, Ordering::Relaxed);
        if !Self::allows_active_recovery(passive) {
            return;
        }
        let recovered =
            self.health
                .recovery()
                .recover(lifecycle.half_open, probe, true, now_millis());
        self.health.reset_passive();
        if recovered {
            self.begin_recovery_window(lifecycle);
            super::metrics::upstream_probe_success();
        }
    }

    pub(super) fn mark_response_success(
        &self,
        probe: Option<Probe>,
        lifecycle: &EndpointLifecycleRuntime,
    ) {
        if self.failures.load(Ordering::Relaxed) == 0 && probe.is_none() {
            return;
        }
        let recovered =
            self.health
                .recovery()
                .recover(lifecycle.half_open, probe, false, now_millis());
        self.failures.store(0, Ordering::Relaxed);
        if recovered {
            self.begin_recovery_window(lifecycle);
            super::metrics::upstream_probe_success();
        }
    }

    pub(super) fn mark_failure(&self, policy: &HealthCheckRuntime) {
        self.mark_failure_at(policy, now_millis());
    }

    pub(super) fn mark_failure_at(&self, policy: &HealthCheckRuntime, now_ms: u64) {
        self.health.recovery().reset_streak();
        let fails = self
            .failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if fails >= policy.fail_threshold {
            self.eject_at(policy.cooldown, None, EjectionReason::ActiveFailure, now_ms);
        }
    }

    #[cfg(test)]
    pub(super) fn mark_passive_success(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
    ) {
        self.mark_passive_success_with_cohort(None, lifecycle, passive, None, None);
    }

    /// Data-plane success: records interval evidence, follows the existing
    /// recovery path, then evaluates a newly completed peer cohort once.
    pub(super) fn mark_passive_success_with_cohort(
        &self,
        probe: Option<Probe>,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
    ) {
        self.mark_passive_success_at_with_cohort(
            probe,
            lifecycle,
            passive,
            peers,
            cohort,
            monotonic_now_ms(),
        );
    }

    pub(super) fn mark_passive_success_at_with_cohort(
        &self,
        probe: Option<Probe>,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) {
        let compare = peers.and_then(|peers| {
            let passive = passive?;
            let success_rate = passive.success_rate?;
            if !peers
                .iter()
                .any(|peer| std::ptr::eq(Arc::as_ptr(peer), self))
            {
                return None;
            }
            Some(move |completed_start: u64, cursor: u64| {
                let start =
                    Self::scan_outliers(peers, passive, success_rate, completed_start, cursor);
                Some((start, ()))
            })
        });
        self.health.mark_passive_success_at_with_cohort(
            lifecycle.half_open,
            probe,
            passive.map(PassivePolicyView::from),
            CohortRecord { cohort, compare },
            now_ms,
            || {
                self.begin_recovery_window(lifecycle);
                super::metrics::upstream_probe_success();
            },
        );
    }

    fn scan_outliers(
        peers: &[Arc<Self>],
        policy: &PassiveHealthRuntime,
        success_rate: SuccessRatePolicy,
        completed_start: u64,
        cursor: u64,
    ) -> u64 {
        let scan_start = peers
            .iter()
            .filter_map(|peer| peer.latest_sampled_start(cursor, completed_start))
            .max()
            .unwrap_or(completed_start);
        let counters: Vec<_> = peers
            .iter()
            .map(|peer| peer.completed_success_snapshot(policy, scan_start))
            .collect();
        // Bucket starts are monotonic; cooldowns use the admission wall clock.
        for index in success_rate.outliers(&counters) {
            let endpoint = &peers[index];
            let now = now_millis();
            if endpoint.is_healthy(now) {
                endpoint.eject_at(
                    policy.ejection_base,
                    Some(policy.ejection_max),
                    EjectionReason::SuccessRate,
                    now,
                );
            }
        }
        scan_start
    }

    /// Current interval `(successes, failures)` for diagnostics and tests.
    #[cfg(test)]
    pub(super) fn success_snapshot(
        &self,
        policy: &PassiveHealthRuntime,
        now_ms: u64,
    ) -> (u32, u32) {
        self.health
            .success_snapshot(&PassivePolicyView::from(policy), now_ms)
    }

    pub(super) fn latest_sampled_start(&self, lo: u64, hi: u64) -> Option<u64> {
        self.health.latest_sampled_start(lo, hi)
    }

    fn completed_success_snapshot(
        &self,
        policy: &PassiveHealthRuntime,
        start_ms: u64,
    ) -> (u32, u32) {
        self.health
            .completed_success_snapshot(&PassivePolicyView::from(policy), start_ms)
    }

    #[cfg(test)]
    pub(super) fn mark_passive_failure(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
    ) {
        self.mark_passive_failure_at(policy, kind, peers, monotonic_now_ms());
    }

    #[cfg(test)]
    pub(super) fn mark_passive_failure_at(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        now_ms: u64,
    ) {
        self.mark_passive_failure_at_with_cohort(policy, kind, peers, None, now_ms);
    }

    pub(super) fn mark_passive_failure_with_cohort(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
    ) {
        self.mark_passive_failure_at_with_cohort(policy, kind, peers, cohort, monotonic_now_ms());
    }

    pub(super) fn mark_passive_failure_at_with_cohort(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) {
        let compare = peers.and_then(|peers| {
            let policy = policy?;
            let success_rate = policy.success_rate?;
            if !peers
                .iter()
                .any(|peer| std::ptr::eq(Arc::as_ptr(peer), self))
            {
                return None;
            }
            Some(move |completed_start: u64, cursor: u64| {
                let start =
                    Self::scan_outliers(peers, policy, success_rate, completed_start, cursor);
                Some((start, ()))
            })
        });
        self.health.mark_passive_failure_at_with_cohort(
            policy.map(PassivePolicyView::from),
            kind,
            CohortRecord { cohort, compare },
            now_ms,
            |reason| self.note_ejection(reason),
        );
    }

    pub(super) fn mark_passive_latency(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        elapsed: Duration,
    ) {
        self.health
            .mark_passive_latency(policy.map(PassivePolicyView::from), elapsed, |reason| {
                self.note_ejection(reason)
            });
    }

    fn note_ejection(&self, reason: EjectionReason) {
        self.admission_state_active.store(true, Ordering::Release);
        super::metrics::upstream_ejection(reason.as_label());
    }

    fn eject_at(&self, base: Duration, cap: Option<Duration>, reason: EjectionReason, now_ms: u64) {
        self.health.eject_at(base, cap, reason, now_ms, |reason| {
            self.note_ejection(reason);
        });
    }

    pub(super) fn begin_recovery_window(&self, lifecycle: &EndpointLifecycleRuntime) {
        self.begin_recovery_window_at(lifecycle, now_millis());
    }

    pub(super) fn begin_recovery_window_at(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        now_ms: u64,
    ) {
        let now = now_ms;
        let warmup_until = lifecycle
            .warmup
            .map(|duration| now.saturating_add(duration.as_millis() as u64))
            .unwrap_or(0);
        self.warmup_until_ms.store(warmup_until, Ordering::Relaxed);
        let recovery_start = if lifecycle.slow_start.is_some() {
            warmup_until.max(now)
        } else {
            0
        };
        self.recovery_start_ms
            .store(recovery_start, Ordering::Relaxed);
        self.refresh_admission_state();
    }

    pub(super) fn mark_draining_at(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        now_ms: u64,
    ) -> bool {
        let Some(timeout) = lifecycle.drain_timeout else {
            return false;
        };
        let until = now_ms.saturating_add(timeout.as_millis() as u64).max(1);
        // Set the deadline only on the transition into draining. Renewing it
        // on every discovery refresh would keep removed endpoints past their
        // drain timeout whenever refreshes outpace it.
        let _ =
            self.drain_deadline_ms
                .compare_exchange(0, until, Ordering::Relaxed, Ordering::Relaxed);
        self.admission_state_active.store(true, Ordering::Release);
        true
    }

    pub(super) fn reactivate_at(&self, lifecycle: &EndpointLifecycleRuntime, now_ms: u64) {
        let was_draining = self.drain_deadline_ms.swap(0, Ordering::Relaxed) != 0;
        if was_draining {
            self.begin_recovery_window_at(lifecycle, now_ms);
        }
    }

    pub(super) fn is_draining(&self) -> bool {
        self.drain_deadline_ms.load(Ordering::Relaxed) != 0
    }

    pub(super) fn drain_deadline(&self) -> u64 {
        self.drain_deadline_ms.load(Ordering::Relaxed)
    }

    pub(super) fn should_retain_draining(&self, now_ms: u64) -> bool {
        let drain_deadline = self.drain_deadline_ms.load(Ordering::Relaxed);
        drain_deadline != 0
            && (now_ms < drain_deadline || self.inflight.load(Ordering::Relaxed) > 0)
    }

    pub(super) fn warmup_until_ms(&self) -> u64 {
        self.warmup_until_ms.load(Ordering::Relaxed)
    }

    pub(super) fn recovery_start_ms(&self) -> u64 {
        self.recovery_start_ms.load(Ordering::Relaxed)
    }
}

/// Owns one in-flight attempt count on an endpoint; see
/// `UpstreamEndpoint::try_hold_inflight`.
pub(super) struct InflightAttemptGuard {
    endpoint: Arc<UpstreamEndpoint>,
    pub(super) probe: Option<Probe>,
}

impl InflightAttemptGuard {
    pub(super) fn release(self) -> Option<Probe> {
        self.probe
    }
}

impl Drop for InflightAttemptGuard {
    fn drop(&mut self) {
        self.endpoint.health.recovery().release(self.probe);
        self.endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod inflight_guard_tests;
