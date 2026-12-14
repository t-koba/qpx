use crate::upstream::health::{
    AdaptiveEjection, EjectionReason, LatencyWindow, PassiveFailureCounters, PassiveFailureKind,
    SuccessRatePolicy, SuccessRateWindow, monotonic_now_ms,
};
use qpx_core::config::{EndpointLifecycleConfig, HealthCheckConfig, HttpHealthCheckConfig};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use tokio::time::Duration;

use crate::upstream::origin::OriginEndpoint;

mod probe;

pub(super) use self::probe::probe_upstream;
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

#[derive(Debug, Clone, Default)]
pub(super) struct EndpointLifecycleRuntime {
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
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(1),
            fail_threshold: 3,
            cooldown: Duration::from_secs(30),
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
    pub(super) fn from_config(config: Option<&EndpointLifecycleConfig>) -> Self {
        let Some(cfg) = config else {
            return Self::default();
        };
        Self {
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
    unhealthy_until_ms: AtomicU64,
    pub(super) inflight: AtomicUsize,
    passive: PassiveFailureCounters,
    adaptive: AdaptiveEjection,
    success_window: SuccessRateWindow,
    latency_window: LatencyWindow,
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
            unhealthy_until_ms: AtomicU64::new(0),
            inflight: AtomicUsize::new(0),
            passive: PassiveFailureCounters::new(),
            adaptive: AdaptiveEjection::new(),
            success_window: SuccessRateWindow::new(),
            latency_window: LatencyWindow::new(),
            recovery_start_ms: AtomicU64::new(0),
            warmup_until_ms: AtomicU64::new(0),
            drain_deadline_ms: AtomicU64::new(0),
            admission_state_active: AtomicBool::new(false),
        }
    }

    /// Hold one in-flight attempt count, released exactly once: explicitly
    /// at the normal completion point via [`InflightAttemptGuard::release`],
    /// or on drop for early returns, `?`, loop breaks, and task
    /// cancellation. Mirrors the acquire/release pairing of
    /// `EndpointConcurrencyPermit`, but the release point stays explicit so
    /// normal-path limit accounting is unchanged.
    pub(super) fn hold_inflight(self: &Arc<Self>) -> InflightAttemptGuard {
        self.inflight.fetch_add(1, Ordering::Relaxed);
        InflightAttemptGuard {
            endpoint: Some(Arc::clone(self)),
        }
    }

    pub(super) fn is_healthy(&self, now_ms: u64) -> bool {
        self.unhealthy_until_ms.load(Ordering::Relaxed) <= now_ms
    }

    pub(super) fn is_half_open(&self, now_ms: u64) -> bool {
        let unhealthy_until = self.unhealthy_until_ms.load(Ordering::Relaxed);
        unhealthy_until != 0 && unhealthy_until <= now_ms
    }

    pub(super) fn has_time_dependent_admission_state(&self) -> bool {
        self.admission_state_active.load(Ordering::Acquire)
    }

    fn refresh_admission_state(&self) {
        let active = self.unhealthy_until_ms.load(Ordering::Relaxed) != 0
            || self.recovery_start_ms.load(Ordering::Relaxed) != 0
            || self.warmup_until_ms.load(Ordering::Relaxed) != 0
            || self.drain_deadline_ms.load(Ordering::Relaxed) != 0;
        self.admission_state_active.store(active, Ordering::Release);
    }

    /// Active health-check probe success. Probe outcomes never feed the
    /// interval window or the fixed adaptive counters; they only reset the
    /// active consecutive-failure count. Unejection follows
    /// `success_rate.allow_probe_uneject`: without a success-rate policy, or
    /// when the knob allows it, the endpoint recovers as before; otherwise
    /// an ejected host stays out until data-plane traffic recovers it.
    pub(super) fn mark_success(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
    ) {
        let allow = passive
            .and_then(|policy| policy.success_rate)
            .is_none_or(|success_rate| success_rate.allow_probe_uneject);
        // Active streak always resets: a passing probe means the prober saw
        // the host alive, even while a passive ejection holds the host out.
        self.failures.store(0, Ordering::Relaxed);
        if !allow {
            return;
        }
        let recovered = self.unhealthy_until_ms.swap(0, Ordering::Relaxed) != 0;
        self.passive.reset_all();
        if recovered {
            self.begin_recovery_window(lifecycle);
            super::metrics::upstream_probe_success();
        }
    }

    pub(super) fn mark_response_success(&self, lifecycle: &EndpointLifecycleRuntime) {
        if self.failures.load(Ordering::Relaxed) == 0 {
            return;
        }
        let recovered = self.unhealthy_until_ms.swap(0, Ordering::Relaxed) != 0;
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
        let fails = self
            .failures
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if fails >= policy.fail_threshold {
            self.eject_at(policy.cooldown, None, EjectionReason::ActiveFailure, now_ms);
        }
    }

    /// Data-plane success: feeds the interval window (when enabled) and the
    /// always-on fixed 50% counters, then follows the existing recovery path.
    pub(super) fn mark_passive_success(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
    ) {
        self.mark_passive_success_at(lifecycle, passive, monotonic_now_ms());
    }

    pub(super) fn mark_passive_success_at(
        &self,
        lifecycle: &EndpointLifecycleRuntime,
        passive: Option<&PassiveHealthRuntime>,
        now_ms: u64,
    ) {
        if let Some(success_rate) = passive.and_then(|policy| policy.success_rate) {
            self.success_window
                .record_success(now_ms, success_rate.interval_ms);
        }
        let recovered = self.unhealthy_until_ms.swap(0, Ordering::Relaxed) != 0;
        self.passive.reset_all();
        self.adaptive.note_success_and_maybe_trim();
        if recovered {
            self.begin_recovery_window(lifecycle);
            super::metrics::upstream_probe_success();
        }
    }

    /// Interval-filtered `(successes, failures)` for the peer comparison.
    /// Returns `(0, 0)` without a success-rate policy so the host never
    /// qualifies; stale windows also report `(0, 0)` via the window itself.
    pub(super) fn success_snapshot(
        &self,
        policy: &PassiveHealthRuntime,
        now_ms: u64,
    ) -> (u32, u32) {
        let Some(success_rate) = policy.success_rate else {
            return (0, 0);
        };
        self.success_window.snapshot(
            now_ms,
            success_rate.interval_ms,
            success_rate.include_local_failures,
        )
    }

    pub(super) fn mark_passive_failure(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
    ) {
        self.mark_passive_failure_at(policy, kind, peers, monotonic_now_ms());
    }

    pub(super) fn mark_passive_failure_at(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        now_ms: u64,
    ) {
        let Some(policy) = policy else {
            return;
        };
        // Data-plane outcome for the interval comparison, recorded before the
        // consecutive/adaptive decisions so the current failure participates.
        if let Some(success_rate) = policy.success_rate {
            self.success_window
                .record_failure(kind, now_ms, success_rate.interval_ms);
        }
        let threshold = match kind {
            PassiveFailureKind::Http5xx => policy.consecutive_5xx,
            PassiveFailureKind::Timeout => policy.consecutive_timeouts,
            PassiveFailureKind::ConnectError => policy.consecutive_connect_errors,
            PassiveFailureKind::Reset => policy.consecutive_resets,
        };
        // A failure of another kind interrupts consecutive streaks even when
        // that kind has no configured threshold of its own.
        self.passive.reset_except(kind);
        if threshold == 0 {
            // Without consecutive tracking this kind records nothing, but a
            // peer-relative policy still needs the interval failure above to
            // compare rates. Latency-only policies keep the old return.
            if policy.success_rate.is_some() {
                self.note_adaptive_failure(
                    policy.ejection_base,
                    policy.ejection_max,
                    EjectionReason::from_passive_failure(kind),
                );
                self.check_peer_success_rate_at(policy, peers, now_ms);
            }
            return;
        }
        let count = self.passive.increment(kind);
        let reason = EjectionReason::from_passive_failure(kind);
        self.note_adaptive_failure(policy.ejection_base, policy.ejection_max, reason);
        if count >= threshold {
            self.eject(policy.ejection_base, Some(policy.ejection_max), reason);
            self.passive.reset_all();
            return;
        }
        self.check_peer_success_rate_at(policy, peers, now_ms);
    }

    /// Peer-relative success-rate ejection on failure recording. Snapshots
    /// every sibling endpoint's interval window at one `now_ms` (including
    /// the current failure, already recorded above) and ejects through the
    /// existing backoff path when the pure decision fires. No peer list, no
    /// policy, or too few qualifying hosts all skip silently; the always-on
    /// fixed 50% rule in [`Self::note_adaptive_failure`] is independent.
    /// The interval window is time-based and never reset by ejection; only
    /// the fixed counters reset in [`Self::eject_at`].
    fn check_peer_success_rate_at(
        &self,
        policy: &PassiveHealthRuntime,
        peers: Option<&[Arc<UpstreamEndpoint>]>,
        now_ms: u64,
    ) {
        let Some(success_rate) = policy.success_rate else {
            return;
        };
        let Some(peers) = peers else {
            return;
        };
        let Some(target) = peers
            .iter()
            .position(|peer| std::ptr::eq(Arc::as_ptr(peer), self))
        else {
            return;
        };
        let counters: Vec<(u32, u32)> = peers
            .iter()
            .map(|peer| peer.success_snapshot(policy, now_ms))
            .collect();
        if success_rate.is_outlier(&counters, target) {
            self.eject(
                policy.ejection_base,
                Some(policy.ejection_max),
                EjectionReason::SuccessRate,
            );
        }
    }

    pub(super) fn mark_passive_latency(
        &self,
        policy: Option<&PassiveHealthRuntime>,
        elapsed: Duration,
    ) {
        let Some(policy) = policy else {
            return;
        };
        let Some(threshold) = policy.latency_threshold else {
            return;
        };
        self.note_adaptive_latency(
            policy.ejection_base,
            policy.ejection_max,
            threshold,
            elapsed,
        );
        if self.latency_window.observe_and_meets_p95_threshold(
            elapsed,
            threshold,
            policy.latency_min_samples,
        ) {
            self.eject(
                policy.ejection_base,
                Some(policy.ejection_max),
                EjectionReason::Latency,
            );
        } else if elapsed < threshold {
            self.passive.reset_all();
        }
    }

    fn eject(&self, base: Duration, cap: Option<Duration>, reason: EjectionReason) {
        self.eject_at(base, cap, reason, now_millis());
    }

    fn eject_at(&self, base: Duration, cap: Option<Duration>, reason: EjectionReason, now_ms: u64) {
        let shift = self.adaptive.next_backoff_shift();
        let scaled_ms = (base.as_millis() as u64).saturating_mul(1u64 << shift);
        let scaled_ms = match cap {
            Some(cap) => scaled_ms.min(cap.as_millis().min(u128::from(u64::MAX)) as u64),
            None => scaled_ms,
        };
        let until = now_ms.saturating_add(scaled_ms);
        self.unhealthy_until_ms.fetch_max(until, Ordering::Relaxed);
        self.admission_state_active.store(true, Ordering::Release);
        self.adaptive.reset();
        super::metrics::upstream_ejection(reason.as_label());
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

    fn note_adaptive_failure(
        &self,
        ejection_base: Duration,
        ejection_cap: Duration,
        _reason: EjectionReason,
    ) {
        if self.adaptive.note_failure() {
            self.eject(
                ejection_base,
                Some(ejection_cap),
                EjectionReason::SuccessRate,
            );
        } else {
            self.adaptive.maybe_trim();
        }
    }

    fn note_adaptive_latency(
        &self,
        ejection_base: Duration,
        ejection_cap: Duration,
        threshold: Duration,
        elapsed: Duration,
    ) {
        if self.adaptive.note_latency(elapsed, threshold) {
            self.eject(ejection_base, Some(ejection_cap), EjectionReason::Latency);
        } else {
            self.adaptive.maybe_trim();
        }
    }
}

/// Owns one in-flight attempt count on an endpoint; see
/// [`UpstreamEndpoint::hold_inflight`].
pub(super) struct InflightAttemptGuard {
    endpoint: Option<Arc<UpstreamEndpoint>>,
}

impl InflightAttemptGuard {
    pub(super) fn release(mut self) {
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for InflightAttemptGuard {
    fn drop(&mut self) {
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::reverse::health::*;
    use crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES;
    use crate::upstream::health::PassiveFailureKind;

    fn passive_policy() -> PassiveHealthRuntime {
        PassiveHealthRuntime {
            consecutive_5xx: 100,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_secs(30),
            ejection_max: Duration::from_secs(30),
            latency_threshold: Some(Duration::from_millis(10)),
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: None,
        }
    }

    #[test]
    fn adaptive_failure_rate_ejects_endpoint() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let policy = passive_policy();
        for _ in 0..4 {
            endpoint.mark_passive_success(&EndpointLifecycleRuntime::default(), Some(&policy));
        }
        for _ in 0..4 {
            endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::ConnectError, None);
        }
        assert!(!endpoint.is_healthy(now_millis()));
    }

    #[test]
    fn peer_success_rate_ejects_failing_sibling() {
        use crate::upstream::health::SuccessRatePolicy;

        fn endpoint() -> Arc<UpstreamEndpoint> {
            Arc::new(UpstreamEndpoint::new("http://example".to_string()))
        }
        let healthy: Vec<Arc<UpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let policy = PassiveHealthRuntime {
            consecutive_5xx: 100,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_secs(30),
            ejection_max: Duration::from_secs(30),
            latency_threshold: None,
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: Some(SuccessRatePolicy {
                min_requests: 8,
                min_hosts: 5,
                stdev_factor_milli: 1_900,
                interval_ms: 10_000,
                include_local_failures: true,
                allow_probe_uneject: false,
            }),
        };
        let lifecycle = EndpointLifecycleRuntime::default();
        for peer in &healthy {
            for _ in 0..20 {
                peer.mark_passive_success(&lifecycle, Some(&policy));
            }
        }
        for _ in 0..9 {
            failing.mark_passive_success(&lifecycle, Some(&policy));
        }
        assert!(failing.is_healthy(now_millis()));
        // Nine successes keep the fixed 50% rule quiet (failures <
        // successes); only the peer comparison can eject here.
        for _ in 0..8 {
            failing.mark_passive_failure(
                Some(&policy),
                PassiveFailureKind::ConnectError,
                Some(peers.as_slice()),
            );
        }
        assert!(
            !failing.is_healthy(now_millis()),
            "a sibling far below its peers must eject"
        );
        for peer in &healthy {
            assert!(
                peer.is_healthy(now_millis()),
                "healthy siblings must stay selectable"
            );
        }
    }

    #[test]
    fn adaptive_latency_ejects_endpoint() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let policy = passive_policy();
        for _ in 0..8 {
            endpoint.mark_passive_success(&EndpointLifecycleRuntime::default(), Some(&policy));
            endpoint.mark_passive_latency(Some(&policy), Duration::from_millis(25));
        }
        assert!(!endpoint.is_healthy(now_millis()));
    }

    fn success_policy_with(now_opts: impl FnOnce(&mut SuccessRatePolicy)) -> PassiveHealthRuntime {
        use crate::upstream::health::SuccessRatePolicy;
        let mut success_rate = SuccessRatePolicy {
            min_requests: 8,
            min_hosts: 5,
            stdev_factor_milli: 1_900,
            interval_ms: 10_000,
            include_local_failures: true,
            allow_probe_uneject: false,
        };
        now_opts(&mut success_rate);
        PassiveHealthRuntime {
            consecutive_5xx: 100,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_secs(30),
            ejection_max: Duration::from_secs(30),
            latency_threshold: None,
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: Some(success_rate),
        }
    }

    #[test]
    fn interval_expiry_stops_outlier_without_new_traffic() {
        fn endpoint() -> Arc<UpstreamEndpoint> {
            Arc::new(UpstreamEndpoint::new("http://example".to_string()))
        }
        let healthy: Vec<Arc<UpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let policy = success_policy_with(|policy| {
            policy.interval_ms = 1_000;
        });
        let lifecycle = EndpointLifecycleRuntime::default();
        let start = 1_000_000u64;
        for peer in &healthy {
            for _ in 0..10 {
                peer.mark_passive_success_at(&lifecycle, Some(&policy), start);
            }
        }
        for _ in 0..8 {
            failing.mark_passive_success_at(&lifecycle, Some(&policy), start);
        }
        for _ in 0..8 {
            failing.mark_passive_failure_at(
                Some(&policy),
                PassiveFailureKind::Http5xx,
                Some(peers.as_slice()),
                start + 10,
            );
        }
        assert!(
            !failing.is_healthy(start + 10),
            "interval outlier must eject within its window"
        );
        // After a full idle interval every window expires without new writes.
        let idle = start + 1_000 + 10;
        for peer in &healthy {
            assert_eq!(
                peer.success_snapshot(&policy, idle),
                (0, 0),
                "idle hosts expire even without new records"
            );
        }
        assert_eq!(
            failing.success_snapshot(&policy, idle),
            (0, 0),
            "ejected host's window also expires by time, not by reset"
        );
    }

    #[test]
    fn probe_success_does_not_feed_interval_or_uneject_by_default() {
        fn endpoint() -> Arc<UpstreamEndpoint> {
            Arc::new(UpstreamEndpoint::new("http://example".to_string()))
        }
        let healthy: Vec<Arc<UpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let policy = success_policy_with(|_| {});
        let lifecycle = EndpointLifecycleRuntime::default();
        let now = 2_000_000u64;
        for peer in &healthy {
            for _ in 0..10 {
                peer.mark_passive_success_at(&lifecycle, Some(&policy), now);
            }
        }
        for _ in 0..8 {
            failing.mark_passive_success_at(&lifecycle, Some(&policy), now);
        }
        for _ in 0..8 {
            failing.mark_passive_failure_at(
                Some(&policy),
                PassiveFailureKind::Http5xx,
                Some(peers.as_slice()),
                now,
            );
        }
        assert!(
            !failing.is_healthy(now),
            "setup must eject the outlier before probing"
        );
        let before = failing.success_snapshot(&policy, now);
        // Active probe success must neither feed the interval nor clear the
        // passive ejection when the knob is at its default (false).
        failing.mark_success(&lifecycle, Some(&policy));
        assert!(
            !failing.is_healthy(now),
            "probe success must not uneject a success-rate ejection by default"
        );
        assert_eq!(
            failing.success_snapshot(&policy, now),
            before,
            "probe success must not feed interval counters"
        );
        // Data-plane recovery still unejects through the normal path.
        failing.mark_passive_success_at(&lifecycle, Some(&policy), now);
        assert!(
            failing.is_healthy(now),
            "data-plane success must still recover the host"
        );
    }

    #[test]
    fn probe_success_unejects_only_when_explicitly_allowed() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let lifecycle = EndpointLifecycleRuntime::default();
        let denied = success_policy_with(|_| {});
        let allowed = success_policy_with(|policy| {
            policy.allow_probe_uneject = true;
        });
        let denied_policy = PassiveHealthRuntime {
            consecutive_5xx: 100,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_secs(30),
            ejection_max: Duration::from_secs(30),
            latency_threshold: None,
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: denied.success_rate,
        };
        let allowed_policy = PassiveHealthRuntime {
            success_rate: allowed.success_rate,
            ..denied_policy.clone()
        };
        // Eject via the consecutive path so the test does not need peers.
        let eject_policy = PassiveHealthRuntime {
            consecutive_5xx: 1,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_secs(30),
            ejection_max: Duration::from_secs(30),
            latency_threshold: None,
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: denied_policy.success_rate,
        };
        endpoint.mark_passive_failure(Some(&eject_policy), PassiveFailureKind::Http5xx, None);
        assert!(!endpoint.is_healthy(now_millis()));
        endpoint.mark_success(&lifecycle, Some(&denied_policy));
        assert!(
            !endpoint.is_healthy(now_millis()),
            "default must keep the ejection"
        );
        let allowed_eject_policy = PassiveHealthRuntime {
            consecutive_5xx: 1,
            ..allowed_policy.clone()
        };
        // Re-eject under the allowing policy, then let the probe clear it.
        endpoint.mark_passive_failure(
            Some(&allowed_eject_policy),
            PassiveFailureKind::Http5xx,
            None,
        );
        assert!(!endpoint.is_healthy(now_millis()));
        endpoint.mark_success(&lifecycle, Some(&allowed_policy));
        assert!(
            endpoint.is_healthy(now_millis()),
            "allow_probe_uneject=true must let probes recover"
        );
    }

    #[test]
    fn local_failures_follow_include_flag_on_reverse() {
        fn endpoint() -> Arc<UpstreamEndpoint> {
            Arc::new(UpstreamEndpoint::new("http://example".to_string()))
        }
        let lifecycle = EndpointLifecycleRuntime::default();
        let now = 3_000_000u64;
        for include_local in [true, false] {
            let healthy: Vec<Arc<UpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
            let failing = endpoint();
            let mut peers = healthy.clone();
            peers.push(failing.clone());
            let policy = success_policy_with(|policy| {
                policy.stdev_factor_milli = 100;
                policy.include_local_failures = include_local;
            });
            for peer in &healthy {
                for _ in 0..10 {
                    peer.mark_passive_success_at(&lifecycle, Some(&policy), now);
                }
            }
            for _ in 0..9 {
                failing.mark_passive_success_at(&lifecycle, Some(&policy), now);
            }
            for _ in 0..8 {
                failing.mark_passive_failure_at(
                    Some(&policy),
                    PassiveFailureKind::Timeout,
                    Some(peers.as_slice()),
                    now,
                );
            }
            if include_local {
                assert!(
                    !failing.is_healthy(now),
                    "local failures must eject when included"
                );
            } else {
                assert!(
                    failing.is_healthy(now),
                    "local failures must not eject when excluded"
                );
                assert_eq!(
                    failing.success_snapshot(&policy, now),
                    (9, 0),
                    "excluded local failures contribute neither volume nor rate"
                );
            }
        }
    }

    fn bounded_policy() -> PassiveHealthRuntime {
        PassiveHealthRuntime {
            consecutive_5xx: 1,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_millis(1_000),
            ejection_max: Duration::from_millis(5_000),
            latency_threshold: None,
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: None,
        }
    }

    fn latency_policy() -> PassiveHealthRuntime {
        PassiveHealthRuntime {
            consecutive_5xx: 100,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            ejection_base: Duration::from_millis(1_000),
            ejection_max: Duration::from_millis(5_000),
            latency_threshold: Some(Duration::from_millis(100)),
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: None,
        }
    }

    fn observe(endpoint: &UpstreamEndpoint, policy: &PassiveHealthRuntime, ms: u64) {
        endpoint.mark_passive_latency(Some(policy), Duration::from_millis(ms));
    }

    #[test]
    fn rare_latency_outlier_does_not_trip_p95() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let policy = latency_policy();
        for _ in 0..99 {
            observe(&endpoint, &policy, 1);
        }
        observe(&endpoint, &policy, 101);
        assert!(
            endpoint.is_healthy(now_millis()),
            "single 101ms sample ejected an endpoint with p95 1ms"
        );
    }

    #[test]
    fn sustained_slow_latency_trips_p95() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let policy = latency_policy();
        for _ in 0..100 {
            observe(&endpoint, &policy, 150);
        }
        assert!(!endpoint.is_healthy(now_millis()));
    }

    #[test]
    fn p95_waits_for_min_requests() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let mut policy = latency_policy();
        policy.latency_min_samples = 10_000;
        for _ in 0..100 {
            observe(&endpoint, &policy, 150);
        }
        assert!(
            endpoint.is_healthy(now_millis()),
            "p95 ejected before min_requests observations"
        );
    }

    fn ejection_span_ms(endpoint: &UpstreamEndpoint) -> u64 {
        endpoint
            .unhealthy_until_ms
            .load(Ordering::Relaxed)
            .saturating_sub(now_millis())
    }

    #[test]
    fn passive_ejection_starts_at_base_and_never_exceeds_max() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let policy = bounded_policy();
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
        let first = ejection_span_ms(&endpoint);
        assert!(
            first <= 1_000,
            "first ejection {first}ms exceeds base_ms 1000"
        );
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
        let second = ejection_span_ms(&endpoint);
        assert!(
            second > first,
            "backoff stalled: first {first}ms second {second}ms"
        );
        for _ in 0..8 {
            endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
        }
        let worst = ejection_span_ms(&endpoint);
        assert!(worst <= 5_000, "ejection {worst}ms exceeds max_ms 5000");
    }

    #[test]
    fn response_success_keeps_the_clean_path_free_of_adaptive_updates() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());

        endpoint.mark_response_success(&EndpointLifecycleRuntime::default());

        assert_eq!(endpoint.adaptive.successes(), 0);
        assert!(!endpoint.has_time_dependent_admission_state());
        assert!(endpoint.is_healthy(now_millis()));
    }

    #[test]
    fn response_success_recovers_a_failed_endpoint() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let policy = HealthCheckRuntime {
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            fail_threshold: 1,
            cooldown: Duration::from_secs(30),
            http: None,
        };
        endpoint.mark_failure(&policy);
        assert!(!endpoint.is_healthy(now_millis()));

        endpoint.mark_response_success(&EndpointLifecycleRuntime::default());

        assert!(endpoint.is_healthy(now_millis()));
        assert_eq!(endpoint.failures.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn mark_draining_sets_deadline_only_on_transition() {
        // The drain deadline must be fixed at the removal transition: a later
        // refresh must not renew it, or removed endpoints would never retire
        // while refreshes outpace the timeout. Uses a synthetic clock instead
        // of sleeping between the two marks.
        let lifecycle = EndpointLifecycleRuntime {
            slow_start: None,
            warmup: None,
            drain_timeout: Some(Duration::from_secs(10)),
        };
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let marked_at = 1_000_000u64;
        assert!(endpoint.mark_draining_at(&lifecycle, marked_at));
        let first = endpoint.drain_deadline_ms.load(Ordering::Relaxed);
        assert_ne!(first, 0);
        assert!(endpoint.mark_draining_at(&lifecycle, marked_at.saturating_add(50)));
        let second = endpoint.drain_deadline_ms.load(Ordering::Relaxed);
        assert_eq!(
            first, second,
            "second mark_draining must not renew the drain deadline"
        );
        assert!(endpoint.should_retain_draining(first.saturating_sub(1)));
        assert!(!endpoint.should_retain_draining(first));
        assert!(!endpoint.should_retain_draining(first.saturating_add(1)));
    }

    #[test]
    fn unconfigured_failure_kind_breaks_other_consecutive_streaks() {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let mut policy = bounded_policy();
        policy.consecutive_5xx = 2;
        policy.consecutive_resets = 0;

        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Reset, None);
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
        assert_eq!(
            endpoint.unhealthy_until_ms.load(Ordering::Relaxed),
            0,
            "an unconfigured reset interrupts the 5xx streak"
        );

        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
        assert_ne!(
            endpoint.unhealthy_until_ms.load(Ordering::Relaxed),
            0,
            "two adjacent 5xx failures still eject"
        );
    }
}

#[cfg(test)]
mod inflight_guard_tests {
    use super::*;

    #[test]
    fn inflight_guard_releases_on_explicit_release() {
        let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
        let guard = endpoint.hold_inflight();
        assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 1);
        guard.release();
        assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn inflight_guard_releases_on_drop() {
        let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
        {
            let _guard = endpoint.hold_inflight();
            assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 1);
        }
        assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn inflight_guard_releases_on_task_abort() {
        let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
        let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn({
            let endpoint = endpoint.clone();
            async move {
                let _guard = endpoint.hold_inflight();
                let _ = held_tx.send(());
                std::future::pending::<()>().await;
            }
        });
        held_rx.await.expect("guard held");
        assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 1);
        task.abort();
        let _ = task.await;
        assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 0);
    }
}
