use super::ConnectionPool;
use super::resolved::{EndpointConcurrencyPermit, ResolvedUpstreamProxy};
use crate::runtime::now_millis;
use crate::upstream::health::{
    AdaptiveEjection, EjectionReason, HalfOpenPolicy, HalfOpenState,
    LATENCY_P95_DEFAULT_MIN_SAMPLES, LatencyWindow, PassiveFailureCounters, PassiveFailureKind,
    Probe, SuccessRateCohort, SuccessRatePolicy, SuccessRateWindow, monotonic_now_ms,
};
use crate::upstream::http1::{UpstreamProxyEndpoint, parse_upstream_proxy_endpoint};
use crate::upstream::origin::discover_origin_endpoints;
use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use qpx_core::config::{ResilienceConfig, UpstreamConfig};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use tokio::time::Duration;
use tracing::warn;

#[derive(Debug, Clone)]
pub(super) struct PassiveHealthPolicy {
    pub(super) half_open: HalfOpenPolicy,
    pub(super) consecutive_5xx: u32,
    pub(super) consecutive_timeouts: u32,
    pub(super) consecutive_connect_errors: u32,
    pub(super) consecutive_resets: u32,
    pub(super) max_ejection: Duration,
    pub(super) latency_threshold: Option<Duration>,
    pub(super) latency_min_samples: u64,
    pub(super) success_rate: Option<SuccessRatePolicy>,
}

impl PassiveHealthPolicy {
    fn from_resilience(config: Option<&ResilienceConfig>) -> Option<Self> {
        let cfg = config?;
        let consecutive = cfg
            .outlier_detection
            .as_ref()
            .and_then(|policy| policy.consecutive_failures.as_ref());
        let latency = cfg
            .outlier_detection
            .as_ref()
            .and_then(|policy| policy.latency.as_ref());
        let ejection = cfg.ejection.as_ref();
        let success_rate = cfg
            .outlier_detection
            .as_ref()
            .and_then(|policy| policy.success_rate.as_ref());
        let derived = Self {
            half_open: HalfOpenPolicy::from_config(cfg.half_open.as_ref()),
            consecutive_5xx: consecutive
                .and_then(|policy| policy.http_5xx)
                .unwrap_or_default(),
            consecutive_timeouts: consecutive
                .and_then(|policy| policy.timeouts)
                .unwrap_or_default(),
            consecutive_connect_errors: consecutive
                .and_then(|policy| policy.connect_errors)
                .unwrap_or_default(),
            consecutive_resets: consecutive
                .and_then(|policy| policy.resets)
                .unwrap_or_default(),
            max_ejection: Duration::from_millis(
                ejection
                    .and_then(|policy| policy.max_ms.or(policy.base_ms))
                    .unwrap_or(30_000)
                    .max(1),
            ),
            latency_threshold: latency
                .and_then(|policy| policy.p95_ms)
                .map(|threshold| Duration::from_millis(threshold.max(1))),
            latency_min_samples: latency
                .and_then(|policy| policy.min_requests)
                .map(u64::from)
                .unwrap_or(LATENCY_P95_DEFAULT_MIN_SAMPLES)
                .max(1),
            success_rate: SuccessRatePolicy::from_config(success_rate),
        };
        if derived.consecutive_5xx == 0
            && derived.consecutive_timeouts == 0
            && derived.consecutive_connect_errors == 0
            && derived.consecutive_resets == 0
            && derived.latency_threshold.is_none()
            && derived.success_rate.is_none()
        {
            return None;
        }
        Some(derived)
    }
}

#[derive(Debug, Clone)]
pub(super) struct DynamicDiscovery {
    nameserver_ttl: Duration,
    query_timeout: Duration,
    ttl_fallback: Duration,
    base_upstream: Arc<str>,
    config: qpx_core::config::UpstreamDiscoveryConfig,
}

#[derive(Debug)]
pub(super) struct ManagedUpstreamEndpoint {
    pub(super) endpoint: UpstreamProxyEndpoint,
    pub(super) recovery: HalfOpenState,
    passive: PassiveFailureCounters,
    adaptive: AdaptiveEjection,
    success_window: SuccessRateWindow,
    latency_window: LatencyWindow,
    pub(super) inflight: AtomicUsize,
}

impl ManagedUpstreamEndpoint {
    pub(super) fn new(endpoint: UpstreamProxyEndpoint) -> Self {
        Self {
            endpoint,
            recovery: HalfOpenState::default(),
            passive: PassiveFailureCounters::new(),
            adaptive: AdaptiveEjection::new(),
            success_window: SuccessRateWindow::new(),
            latency_window: LatencyWindow::new(),
            inflight: AtomicUsize::new(0),
        }
    }

    pub(super) fn is_healthy(&self, now_ms: u64) -> bool {
        self.recovery.until() <= now_ms
    }

    /// Track inflight even without a concurrency cap for half-open recovery.
    fn try_reserve(
        &self,
        now_ms: u64,
        max_concurrency: Option<usize>,
        half_open: HalfOpenPolicy,
    ) -> Result<Option<Probe>, ()> {
        self.recovery
            .reserve(half_open, now_ms, &self.inflight, max_concurrency)
    }

    #[cfg(test)]
    pub(super) fn mark_passive_success(&self, policy: Option<&PassiveHealthPolicy>) {
        self.mark_passive_success_at(policy, monotonic_now_ms());
    }

    #[cfg(test)]
    pub(super) fn mark_passive_success_at(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        now_ms: u64,
    ) {
        self.mark_passive_success_at_with_cohort(
            None,
            policy,
            None::<fn(u64, u64) -> Option<(u64, ())>>,
            None,
            now_ms,
        );
    }

    /// Data-plane success: records interval evidence, follows the existing
    /// recovery path, then evaluates a newly completed peer cohort once.
    /// The completed interval is chosen by the `compare` closure from group
    /// state; `None` declines a pending scan without consuming it.
    pub(super) fn mark_passive_success_with_cohort<F>(
        &self,
        probe: Option<Probe>,
        policy: Option<&PassiveHealthPolicy>,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.mark_passive_success_at_with_cohort(
            probe,
            policy,
            compare,
            cohort,
            monotonic_now_ms(),
        );
    }

    pub(super) fn mark_passive_success_at_with_cohort<F>(
        &self,
        probe: Option<Probe>,
        policy: Option<&PassiveHealthPolicy>,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        // Recover before closing any cohort: the close-time scan checks
        // `is_healthy` and must see this recovery. Recording and scanning
        // happen atomically below, so the order between recovery and the
        // record itself does not affect bucket contents.
        let recovered = self.recovery.recover(
            policy.map(|p| p.half_open).unwrap_or_default(),
            probe,
            false,
            now_millis(),
        );
        self.passive.reset_all();
        self.adaptive.note_success_and_maybe_trim();
        if recovered {
            super::metrics::probe_success();
        }
        let Some(policy) = policy else {
            return;
        };
        let Some(success_rate) = policy.success_rate else {
            return;
        };
        let Some(cohort) = cohort else {
            self.success_window
                .record_success(now_ms, success_rate.interval_ms);
            return;
        };
        // Atomically close the interval and run its exact-once peer scan:
        // a later rollover cannot replace the retained prior bucket between
        // the record and the comparison. Same-interval outcomes without a
        // pending cohort stay on the shared fast path inside the cohort.
        // The completed interval is chosen by `compare` from group state.
        let _: (bool, Option<()>) = cohort.record_success_and_compare(
            &self.success_window,
            now_ms,
            success_rate.interval_ms,
            compare,
        );
    }

    /// Current interval `(successes, failures)` for diagnostics and tests.
    #[cfg(test)]
    pub(super) fn success_snapshot(&self, policy: &PassiveHealthPolicy, now_ms: u64) -> (u32, u32) {
        let Some(success_rate) = policy.success_rate else {
            return (0, 0);
        };
        self.success_window.snapshot(
            now_ms,
            success_rate.interval_ms,
            success_rate.include_local_failures,
        )
    }

    pub(super) fn latest_sampled_start(&self, lo: u64, hi: u64) -> Option<u64> {
        self.success_window.latest_sampled_start(lo, hi)
    }

    pub(super) fn completed_success_snapshot(
        &self,
        policy: &PassiveHealthPolicy,
        start_ms: u64,
    ) -> (u32, u32) {
        let Some(success_rate) = policy.success_rate else {
            return (0, 0);
        };
        self.success_window
            .snapshot_interval(start_ms, success_rate.include_local_failures)
    }

    #[cfg(test)]
    pub(super) fn mark_passive_failure(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
    ) {
        self.mark_passive_failure_at(policy, kind, monotonic_now_ms());
    }

    #[cfg(test)]
    pub(super) fn mark_passive_failure_at(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        now_ms: u64,
    ) {
        self.mark_passive_failure_at_with_cohort(
            policy,
            kind,
            None::<fn(u64, u64) -> Option<(u64, ())>>,
            None,
            now_ms,
        );
    }

    pub(super) fn mark_passive_failure_with_cohort<F>(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.mark_passive_failure_at_with_cohort(policy, kind, compare, cohort, monotonic_now_ms());
    }

    pub(super) fn mark_passive_failure_at_with_cohort<F>(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.recovery.reset_streak();
        let Some(policy) = policy else {
            return;
        };
        // Keep the consecutive/adaptive path before the close-time scan so
        // the scan's `is_healthy` check sees these ejections, as before.
        // Bucket recording happens atomically with the scan below.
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
            // peer-relative policy still needs the fixed adaptive decision.
            if policy.success_rate.is_some() {
                self.note_adaptive_failure(policy.max_ejection);
            }
        } else {
            let count = self.passive.increment(kind);
            let reason = EjectionReason::from_passive_failure(kind);
            self.note_adaptive_failure(policy.max_ejection);
            if count >= threshold {
                self.eject(policy.max_ejection, reason);
                self.passive.reset_all();
            }
        }
        let Some(success_rate) = policy.success_rate else {
            return;
        };
        let Some(cohort) = cohort else {
            self.success_window
                .record_failure(kind, now_ms, success_rate.interval_ms);
            return;
        };
        // Atomically close the interval and run its exact-once peer scan.
        // The completed interval is chosen by `compare` from group state.
        let _: (bool, Option<()>) = cohort.record_failure_and_compare(
            &self.success_window,
            kind,
            now_ms,
            success_rate.interval_ms,
            compare,
        );
    }

    pub(super) fn mark_passive_latency(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        elapsed: Duration,
    ) {
        let Some(policy) = policy else {
            return;
        };
        let Some(threshold) = policy.latency_threshold else {
            return;
        };
        self.note_adaptive_latency(policy.max_ejection, threshold, elapsed);
        if self.latency_window.observe_and_meets_p95_threshold(
            elapsed,
            threshold,
            policy.latency_min_samples,
        ) {
            self.eject(policy.max_ejection, EjectionReason::Latency);
        }
    }

    pub(super) fn eject(&self, duration: Duration, reason: EjectionReason) {
        let shift = self.adaptive.next_backoff_shift();
        let scaled_ms = (duration.as_millis() as u64).saturating_mul(1u64 << shift);
        let until = now_millis().saturating_add(scaled_ms);
        self.recovery.eject(until);
        self.adaptive.reset();
        super::metrics::ejection(reason.as_label());
    }

    fn note_adaptive_failure(&self, max_ejection: Duration) {
        if self.adaptive.note_failure() {
            self.eject(max_ejection, EjectionReason::SuccessRate);
        } else {
            self.adaptive.maybe_trim();
        }
    }

    fn note_adaptive_latency(
        &self,
        max_ejection: Duration,
        threshold: Duration,
        elapsed: Duration,
    ) {
        if self.adaptive.note_latency(elapsed, threshold) {
            self.eject(max_ejection, EjectionReason::Latency);
        } else {
            self.adaptive.maybe_trim();
        }
    }
}

#[derive(Debug)]
pub(crate) struct UpstreamProxyCluster {
    pub(super) key: Arc<str>,
    pub(super) static_endpoints: Arc<Vec<Arc<ManagedUpstreamEndpoint>>>,
    pub(super) endpoints: ArcSwap<Vec<Arc<ManagedUpstreamEndpoint>>>,
    pub(super) discovery: Option<DynamicDiscovery>,
    pub(super) trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    pub(super) discovery_started: AtomicBool,
    pub(super) passive_health: Option<PassiveHealthPolicy>,
    pub(super) success_rate_cohort: Arc<SuccessRateCohort>,
    pub(super) max_concurrency: Option<usize>,
    pub(super) rr_counter: AtomicUsize,
}

impl UpstreamProxyCluster {
    pub(super) fn from_config(
        cfg: &UpstreamConfig,
        nameserver_ttl: Duration,
        query_timeout: Duration,
        ttl_fallback: Duration,
    ) -> Result<Arc<Self>> {
        let seed_endpoint = Arc::new(ManagedUpstreamEndpoint::new(parse_upstream_proxy_endpoint(
            cfg.url.as_str(),
        )?));
        let static_endpoints = if cfg.discovery.is_some() {
            Vec::new()
        } else {
            vec![seed_endpoint.clone()]
        };
        let seed_endpoints = vec![seed_endpoint];
        Ok(Arc::new(Self {
            key: Arc::<str>::from(cfg.name.as_str()),
            static_endpoints: Arc::new(static_endpoints),
            endpoints: ArcSwap::from_pointee(seed_endpoints),
            discovery: cfg.discovery.as_ref().map(|config| DynamicDiscovery {
                nameserver_ttl,
                query_timeout,
                ttl_fallback,
                base_upstream: Arc::<str>::from(cfg.url.as_str()),
                config: config.clone(),
            }),
            trust: CompiledUpstreamTlsTrust::from_config(cfg.tls_trust.as_ref())?,
            discovery_started: AtomicBool::new(false),
            passive_health: PassiveHealthPolicy::from_resilience(cfg.resilience.as_ref()),
            success_rate_cohort: Arc::new(SuccessRateCohort::new()),
            max_concurrency: cfg
                .resilience
                .as_ref()
                .and_then(|resilience| resilience.max_upstream_concurrency)
                .map(|value| value.max(1)),
            rr_counter: AtomicUsize::new(0),
        }))
    }

    pub(crate) fn select(self: &Arc<Self>) -> Result<ResolvedUpstreamProxy> {
        self.spawn_discovery();
        let endpoints = self.endpoints.load_full();
        if endpoints.is_empty() {
            return Err(anyhow!(
                "no healthy upstream proxy endpoints available for {}",
                self.key
            ));
        }
        let now_ms = now_millis();
        let start = self.rr_counter.fetch_add(1, Ordering::Relaxed) % endpoints.len();
        for offset in 0..endpoints.len() {
            let endpoint = endpoints[(start + offset) % endpoints.len()].clone();
            if let Ok(probe) = endpoint.try_reserve(
                now_ms,
                self.max_concurrency,
                self.passive_health
                    .as_ref()
                    .map(|p| p.half_open)
                    .unwrap_or_default(),
            ) {
                return Ok(ResolvedUpstreamProxy {
                    key: self.key.clone(),
                    endpoint: endpoint.clone(),
                    trust: self.trust.clone(),
                    passive_health: self.passive_health.clone(),
                    success_rate_cohort: self.success_rate_cohort.clone(),
                    cluster: Some(Arc::downgrade(self)),
                    permit: Some(EndpointConcurrencyPermit { endpoint, probe }),
                });
            }
        }
        Err(anyhow!(
            "no healthy upstream proxy endpoints available for {}",
            self.key
        ))
    }

    fn spawn_discovery(self: &Arc<Self>) {
        let Some(discovery) = self.discovery.clone() else {
            return;
        };
        if self.discovery_started.swap(true, Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(self);
        let config = discovery.config.clone();
        let d = discovery.clone();
        tokio::spawn(Self::run_discovery_loop(
            weak,
            config,
            move || {
                let d = d.clone();
                async move { refresh_dynamic_endpoints(&d).await }
            },
            monotonic_now_ms,
        ));
    }

    pub(super) async fn run_discovery_loop<F, Fut, N>(
        weak: Weak<UpstreamProxyCluster>,
        config: qpx_core::config::UpstreamDiscoveryConfig,
        mut refresh: F,
        now: N,
    ) -> ()
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = anyhow::Result<(Vec<UpstreamProxyEndpoint>, Duration)>>
            + Send
            + 'static,
        N: Fn() -> u64 + Send + Sync + 'static,
    {
        // Overall per-attempt budget for one refresh (all lookups): expiry
        // counts as a failed refresh. Independent of stale_hold_ms (retention
        // after failures) and interval_ms (refresh cadence).
        let budget_ms = config.refresh_timeout_ms.max(1);
        let mut delay = Duration::ZERO;
        let mut hold = DiscoveryStaleHold::new();
        loop {
            tokio::time::sleep(delay).await;
            let Some(cluster) = weak.upgrade() else {
                break;
            };
            if hold.withdraw_if_expired(now()) {
                cluster.withdraw_dynamic_endpoints(config.stale_hold_ms);
            }
            let attempt_start_ms = now();
            let mut refresh_future = Box::pin(refresh());
            let outcome = loop {
                let now1 = now();
                let deadline_remaining = if hold.is_withdrawn() {
                    None
                } else {
                    hold.remaining_ms(now1)
                };
                let attempt_remaining =
                    budget_ms.saturating_sub(now1.saturating_sub(attempt_start_ms));
                let race_sleep_ms: Option<u64> = match (deadline_remaining, Some(attempt_remaining))
                {
                    (Some(deadline), Some(attempt)) => Some(deadline.min(attempt)),
                    (Some(deadline), None) => Some(deadline),
                    (None, Some(attempt)) => Some(attempt),
                    (None, None) => None,
                };
                let Some(race_ms) = race_sleep_ms else {
                    break refresh_future.as_mut().await;
                };
                tokio::select! {
                    biased;
                    result = refresh_future.as_mut() => break result,
                    _ = tokio::time::sleep(Duration::from_millis(race_ms)) => {
                        let now2 = now();
                        if hold.withdraw_if_expired(now2) {
                            cluster.withdraw_dynamic_endpoints(config.stale_hold_ms);
                            continue;
                        }
                        if now2.saturating_sub(attempt_start_ms) >= budget_ms {
                            break Err(anyhow!(
                                "forward dynamic upstream proxy discovery refresh timed out"
                            ));
                        }
                        continue;
                    }
                }
            };
            match outcome {
                Ok((resolved, next_delay)) => {
                    if !resolved.is_empty() {
                        // One clock reading for the valid instant and the
                        // delay computation, so a deschedule between them
                        // cannot silently expire a positive hold.
                        let now_ms = now();
                        hold.on_valid(now_ms);
                        let combined = cluster.reconcile_dynamic_endpoints(resolved);
                        cluster.endpoints.store(Arc::new(combined));
                        delay = hold.delay(next_delay, now_ms, config.stale_hold_ms);
                    } else {
                        let now_ms = now();
                        if hold.on_failure(now_ms, config.stale_hold_ms) {
                            cluster.withdraw_dynamic_endpoints(config.stale_hold_ms);
                        }
                        delay = hold.delay(next_delay, now_ms, config.stale_hold_ms);
                    }
                }
                Err(err) => {
                    warn!(
                        error = ?err,
                        upstream = %cluster.key,
                        "forward dynamic upstream proxy discovery failed"
                    );
                    let now_ms = now();
                    if hold.on_failure(now_ms, config.stale_hold_ms) {
                        cluster.withdraw_dynamic_endpoints(config.stale_hold_ms);
                    }
                    delay = hold.delay(
                        Duration::from_millis(config.interval_ms.max(1)),
                        now_ms,
                        config.stale_hold_ms,
                    );
                }
            }
        }
    }

    fn withdraw_dynamic_endpoints(&self, stale_hold_ms: u64) {
        let combined = self.reconcile_dynamic_endpoints(Vec::new());
        self.endpoints.store(Arc::new(combined));
        warn!(
            upstream = %self.key,
            stale_hold_ms,
            "forward dynamic upstream proxy discovery stale hold expired; withdrawing dynamic endpoints"
        );
    }

    pub(super) fn reconcile_dynamic_endpoints(
        &self,
        resolved: Vec<UpstreamProxyEndpoint>,
    ) -> Vec<Arc<ManagedUpstreamEndpoint>> {
        let static_keys = self
            .static_endpoints
            .iter()
            .map(|endpoint| upstream_proxy_endpoint_identity(&endpoint.endpoint))
            .collect::<std::collections::HashSet<_>>();
        let mut reusable = self
            .endpoints
            .load_full()
            .iter()
            .filter(|endpoint| {
                !static_keys.contains(&upstream_proxy_endpoint_identity(&endpoint.endpoint))
            })
            .map(|endpoint| {
                (
                    upstream_proxy_endpoint_identity(&endpoint.endpoint),
                    endpoint.clone(),
                )
            })
            .collect::<HashMap<_, _>>();
        let mut combined = self.static_endpoints.as_ref().clone();
        for endpoint in resolved {
            let key = upstream_proxy_endpoint_identity(&endpoint);
            if let Some(existing) = reusable.remove(&key) {
                combined.push(existing);
            } else {
                combined.push(Arc::new(ManagedUpstreamEndpoint::new(endpoint)));
            }
        }
        combined
    }
}

impl ConnectionPool<ResolvedUpstreamProxy> for Arc<UpstreamProxyCluster> {
    type Acquire = ();
    type Error = anyhow::Error;

    fn acquire_connection(&self, (): Self::Acquire) -> Result<ResolvedUpstreamProxy> {
        self.select()
    }
}

/// Forward discovery stale-hold state: the hold arms only after a failed or
/// empty refresh, so `None` before the first valid answer (seed endpoints are
/// then retained indefinitely). Only an armed deadline (`Some`) can expire; an
/// unarmed (`None`) deadline never expires, so waiting for the next scheduled
/// refresh or a refresh still in flight does not by itself withdraw endpoints.
pub(crate) struct DiscoveryStaleHold {
    last_valid_ms: Option<u64>,
    stale_deadline_ms: Option<u64>,
    withdrawn: bool,
}

impl DiscoveryStaleHold {
    pub(crate) fn new() -> Self {
        Self {
            last_valid_ms: None,
            stale_deadline_ms: None,
            withdrawn: false,
        }
    }

    pub(crate) fn on_valid(&mut self, now_ms: u64) {
        self.last_valid_ms = Some(now_ms);
        self.stale_deadline_ms = None;
        self.withdrawn = false;
    }

    pub(crate) fn on_failure(&mut self, now_ms: u64, stale_hold_ms: u64) -> bool {
        if self.withdrawn {
            return false;
        }
        self.stale_deadline_ms = self
            .last_valid_ms
            .map(|last| last.saturating_add(stale_hold_ms));
        if self
            .stale_deadline_ms
            .map(|deadline| now_ms >= deadline)
            .unwrap_or(false)
        {
            self.withdrawn = true;
            self.stale_deadline_ms = None;
            return true;
        }
        false
    }

    pub(crate) fn withdraw_if_expired(&mut self, now_ms: u64) -> bool {
        if !self.withdrawn
            && self.stale_deadline_ms.is_some()
            && self
                .stale_deadline_ms
                .map(|deadline| now_ms >= deadline)
                .unwrap_or(false)
        {
            self.withdrawn = true;
            self.stale_deadline_ms = None;
            return true;
        }
        false
    }

    pub(crate) fn remaining_ms(&self, now_ms: u64) -> Option<u64> {
        self.stale_deadline_ms
            .map(|deadline| deadline.saturating_sub(now_ms))
    }

    pub(crate) fn is_withdrawn(&self) -> bool {
        self.withdrawn
    }

    /// Whether any valid nonempty answer has been recorded. A hold that never
    /// saw one is unarmed: failures before the first valid answer must retain
    /// seed endpoints instead of withdrawing.
    pub(crate) fn has_valid(&self) -> bool {
        self.last_valid_ms.is_some()
    }

    #[cfg(test)]
    pub(crate) fn deadline_ms(&self) -> Option<u64> {
        self.stale_deadline_ms
    }

    #[cfg(test)]
    pub(crate) fn last_valid_ms(&self) -> Option<u64> {
        self.last_valid_ms
    }

    pub(crate) fn delay(&self, normal: Duration, now_ms: u64, stale_hold_ms: u64) -> Duration {
        if self.withdrawn {
            return normal;
        }
        match self.remaining_ms(now_ms) {
            // Expired positive hold: wake immediately so the loop-top check
            // withdraws now instead of sleeping a full refresh interval.
            Some(0) if stale_hold_ms > 0 => Duration::ZERO,
            // Zero hold: keep the normal cadence (withdrawal is handled by the
            // outcome checks, wake-time check, and in-flight race) rather than
            // hot-looping refreshes.
            Some(0) | None => normal,
            Some(remaining) => normal.min(Duration::from_millis(remaining)),
        }
    }
}

async fn refresh_dynamic_endpoints(
    discovery: &DynamicDiscovery,
) -> Result<(Vec<UpstreamProxyEndpoint>, Duration)> {
    let (origins, delay) = discover_origin_endpoints(
        discovery.base_upstream.as_ref(),
        &discovery.config,
        discovery.nameserver_ttl,
        discovery.query_timeout,
        discovery.ttl_fallback,
    )
    .await?;
    let endpoints = origins
        .iter()
        .map(UpstreamProxyEndpoint::from_origin)
        .collect::<Result<Vec<_>>>()?;
    Ok((endpoints, delay))
}

fn upstream_proxy_endpoint_identity(endpoint: &UpstreamProxyEndpoint) -> String {
    let proxy_authorization = endpoint
        .proxy_authorization
        .as_ref()
        .map(|value| String::from_utf8_lossy(value.as_bytes()))
        .unwrap_or_default();
    format!(
        "{}|host={}|logical={}|auth={}",
        endpoint.cache_key(),
        endpoint.host,
        endpoint.logical_authority.as_deref().unwrap_or_default(),
        proxy_authorization
    )
}

#[cfg(test)]
mod half_open_tests {
    use super::*;

    #[test]
    fn half_open_probes_are_bounded_and_require_consecutive_successes() {
        let cfg: ResilienceConfig = serde_json::from_value(serde_json::json!({
            "outlier_detection": {"consecutive_failures": {"http_5xx": 3}},
            "half_open": {"max_probes": 2, "successes_to_close": 2, "probe_timeout_ms": 10}
        }))
        .unwrap();
        let policy = PassiveHealthPolicy::from_resilience(Some(&cfg)).unwrap();
        let endpoint = ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").unwrap(),
        );
        endpoint.recovery.eject(100);
        let reserve = |now| endpoint.try_reserve(now, None, policy.half_open);
        assert!(reserve(99).is_err());
        // No traffic in the initial window. The next attempt opens a fresh one.
        let first = reserve(111).unwrap();
        let second = reserve(121).unwrap();
        assert!(reserve(121).is_err());
        let success = |probe| {
            endpoint.mark_passive_success_with_cohort(
                probe,
                Some(&policy),
                None::<fn(u64, u64) -> Option<(u64, ())>>,
                None,
            )
        };
        success(first);
        assert!(reserve(121).is_err());
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx);
        success(second);
        assert!(reserve(121).is_err());
        endpoint.recovery.release(first);
        endpoint.inflight.fetch_sub(1, Ordering::Relaxed);
        success(reserve(121).unwrap());
        assert_eq!(reserve(122), Ok(None));
    }

    #[test]
    fn half_open_allows_one_probe_without_concurrency_cap() {
        let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ));
        let cluster = Arc::new(UpstreamProxyCluster {
            key: Arc::<str>::from("half-open"),
            static_endpoints: Arc::new(vec![endpoint.clone()]),
            endpoints: ArcSwap::from_pointee(vec![endpoint]),
            discovery: None,
            trust: None,
            discovery_started: AtomicBool::new(false),
            passive_health: None,
            success_rate_cohort: Arc::new(SuccessRateCohort::new()),
            max_concurrency: None,
            rr_counter: AtomicUsize::new(0),
        });

        let healthy = cluster.select().unwrap();
        healthy.endpoint.recovery.eject(1);
        healthy.mark_http_response(hyper::StatusCode::OK, Duration::ZERO);
        drop(healthy);
        let first = cluster.select().expect("first half-open probe");
        assert!(
            cluster.select().is_err(),
            "a second half-open probe must wait for the first to finish"
        );
        drop(first);
        let next = cluster
            .select()
            .expect("a new probe after the first finishes");
        next.mark_http_response(hyper::StatusCode::OK, Duration::ZERO);
        assert_eq!(next.endpoint.recovery.until(), 0);
        assert!(cluster.select().is_ok());
    }
}
