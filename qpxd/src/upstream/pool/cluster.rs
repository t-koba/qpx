use super::ConnectionPool;
use super::resolved::{EndpointConcurrencyPermit, ResolvedUpstreamProxy};
use crate::runtime::now_millis;
use crate::upstream::health::{
    AdaptiveEjection, EjectionReason, LATENCY_P95_DEFAULT_MIN_SAMPLES, LatencyWindow,
    PassiveFailureCounters, PassiveFailureKind, SuccessRateCohort, SuccessRatePolicy,
    SuccessRateWindow, monotonic_now_ms,
};
use crate::upstream::http1::{UpstreamProxyEndpoint, parse_upstream_proxy_endpoint};
use crate::upstream::origin::discover_origin_endpoints;
use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use qpx_core::config::{ResilienceConfig, UpstreamConfig};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::time::Duration;
use tracing::warn;

#[derive(Debug, Clone)]
pub(super) struct PassiveHealthPolicy {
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
    base_upstream: Arc<str>,
    config: qpx_core::config::UpstreamDiscoveryConfig,
}

#[derive(Debug)]
pub(super) struct ManagedUpstreamEndpoint {
    pub(super) endpoint: UpstreamProxyEndpoint,
    unhealthy_until_ms: AtomicU64,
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
            unhealthy_until_ms: AtomicU64::new(0),
            passive: PassiveFailureCounters::new(),
            adaptive: AdaptiveEjection::new(),
            success_window: SuccessRateWindow::new(),
            latency_window: LatencyWindow::new(),
            inflight: AtomicUsize::new(0),
        }
    }

    pub(super) fn is_healthy(&self, now_ms: u64) -> bool {
        self.unhealthy_until_ms.load(Ordering::Relaxed) <= now_ms
    }

    fn is_half_open(&self, now_ms: u64) -> bool {
        let unhealthy_until = self.unhealthy_until_ms.load(Ordering::Relaxed);
        unhealthy_until != 0 && unhealthy_until <= now_ms
    }

    /// Atomically admit one selection, including the single-probe half-open
    /// window. The counter is always tracked because half-open recovery needs
    /// to know whether its probe is still in flight even without a configured
    /// concurrency cap.
    fn try_reserve(&self, now_ms: u64, max_concurrency: Option<usize>) -> bool {
        let mut inflight = self.inflight.load(Ordering::Relaxed);
        loop {
            if !self.is_healthy(now_ms)
                || (self.is_half_open(now_ms) && inflight != 0)
                || max_concurrency.is_some_and(|max| inflight >= max)
            {
                return false;
            }
            match self.inflight.compare_exchange_weak(
                inflight,
                inflight + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => inflight = actual,
            }
        }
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
        self.mark_passive_success_at_with_cohort(policy, None, None, now_ms);
    }

    /// Data-plane success: records interval evidence, follows the existing
    /// recovery path, then evaluates a newly completed peer cohort once.
    pub(super) fn mark_passive_success_with_cohort(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        peers: Option<&[Arc<ManagedUpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
    ) {
        self.mark_passive_success_at_with_cohort(policy, peers, cohort, monotonic_now_ms());
    }

    pub(super) fn mark_passive_success_at_with_cohort(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        peers: Option<&[Arc<ManagedUpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) {
        // Recover before closing any cohort: the close-time scan checks
        // `is_healthy` and must see this recovery. Recording and scanning
        // happen atomically below, so the order between recovery and the
        // record itself does not affect bucket contents.
        let recovered = self.unhealthy_until_ms.swap(0, Ordering::Relaxed) != 0;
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
        let Some(peers) = peers else {
            let _: (bool, Option<()>) = cohort.record_success_and_compare(
                &self.success_window,
                now_ms,
                success_rate.interval_ms,
                None::<fn(u64)>,
            );
            return;
        };
        if !peers
            .iter()
            .any(|peer| std::ptr::eq(Arc::as_ptr(peer), self))
        {
            let _: (bool, Option<()>) = cohort.record_success_and_compare(
                &self.success_window,
                now_ms,
                success_rate.interval_ms,
                None::<fn(u64)>,
            );
            return;
        }
        // Atomically close the interval and run its exact-once peer scan:
        // a later rollover cannot replace the retained prior bucket between
        // the record and the comparison. Same-interval outcomes without a
        // pending cohort stay on the shared fast path inside the cohort.
        let _: (bool, Option<()>) = cohort.record_success_and_compare(
            &self.success_window,
            now_ms,
            success_rate.interval_ms,
            Some(|start_ms| {
                let counters: Vec<(u32, u32)> = peers
                    .iter()
                    .map(|peer| peer.completed_success_snapshot(policy, start_ms))
                    .collect();
                for index in success_rate.outliers(&counters) {
                    let endpoint = &peers[index];
                    if endpoint.is_healthy(now_millis()) {
                        endpoint.eject(policy.max_ejection, EjectionReason::SuccessRate);
                    }
                }
            }),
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

    fn completed_success_snapshot(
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
        peers: Option<&[Arc<ManagedUpstreamEndpoint>]>,
    ) {
        self.mark_passive_failure_at(policy, kind, peers, monotonic_now_ms());
    }

    #[cfg(test)]
    pub(super) fn mark_passive_failure_at(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<ManagedUpstreamEndpoint>]>,
        now_ms: u64,
    ) {
        self.mark_passive_failure_at_with_cohort(policy, kind, peers, None, now_ms);
    }

    pub(super) fn mark_passive_failure_with_cohort(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<ManagedUpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
    ) {
        self.mark_passive_failure_at_with_cohort(policy, kind, peers, cohort, monotonic_now_ms());
    }

    pub(super) fn mark_passive_failure_at_with_cohort(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        peers: Option<&[Arc<ManagedUpstreamEndpoint>]>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) {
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
        let Some(peers) = peers else {
            let _: (bool, Option<()>) = cohort.record_failure_and_compare(
                &self.success_window,
                kind,
                now_ms,
                success_rate.interval_ms,
                None::<fn(u64)>,
            );
            return;
        };
        if !peers
            .iter()
            .any(|peer| std::ptr::eq(Arc::as_ptr(peer), self))
        {
            let _: (bool, Option<()>) = cohort.record_failure_and_compare(
                &self.success_window,
                kind,
                now_ms,
                success_rate.interval_ms,
                None::<fn(u64)>,
            );
            return;
        }
        // Atomically close the interval and run its exact-once peer scan.
        let _: (bool, Option<()>) = cohort.record_failure_and_compare(
            &self.success_window,
            kind,
            now_ms,
            success_rate.interval_ms,
            Some(|start_ms| {
                let counters: Vec<(u32, u32)> = peers
                    .iter()
                    .map(|peer| peer.completed_success_snapshot(policy, start_ms))
                    .collect();
                for index in success_rate.outliers(&counters) {
                    let endpoint = &peers[index];
                    if endpoint.is_healthy(now_millis()) {
                        endpoint.eject(policy.max_ejection, EjectionReason::SuccessRate);
                    }
                }
            }),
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
        self.unhealthy_until_ms.fetch_max(until, Ordering::Relaxed);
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
    pub(super) fn from_config(cfg: &UpstreamConfig) -> Result<Arc<Self>> {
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
            if endpoint.try_reserve(now_ms, self.max_concurrency) {
                return Ok(ResolvedUpstreamProxy {
                    key: self.key.clone(),
                    endpoint: endpoint.clone(),
                    trust: self.trust.clone(),
                    passive_health: self.passive_health.clone(),
                    success_rate_cohort: self.success_rate_cohort.clone(),
                    cluster: Some(Arc::downgrade(self)),
                    // Selection-time membership snapshot, kept only as a
                    // fallback for an endpoint that later leaves the
                    // cluster. Recording resolves the current membership
                    // (see ResolvedUpstreamProxy::record_peers) so a
                    // discovery update during an in-flight attempt cannot
                    // consume the completed-cohort comparison with a stale
                    // peer set.
                    peers: Some(endpoints.clone()),
                    _permit: Some(EndpointConcurrencyPermit { endpoint }),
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
        tokio::spawn(async move {
            let mut delay = Duration::ZERO;
            let mut last_valid_ms: Option<u64> = None;
            let mut stale_deadline_ms: Option<u64> = None;
            let mut stale_withdrawn = false;
            loop {
                tokio::time::sleep(delay).await;
                let Some(cluster) = weak.upgrade() else {
                    break;
                };
                if !stale_withdrawn && discovery_hold_expired(stale_deadline_ms, monotonic_now_ms())
                {
                    cluster.withdraw_dynamic_endpoints(discovery.config.stale_hold_ms);
                    stale_withdrawn = true;
                    stale_deadline_ms = None;
                }
                let mut refresh = Box::pin(refresh_dynamic_endpoints(&discovery));
                let outcome = loop {
                    if !stale_withdrawn && stale_deadline_ms.is_some() {
                        if let Some(remaining) =
                            stale_hold_remaining_ms(stale_deadline_ms, monotonic_now_ms())
                        {
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep(Duration::from_millis(remaining)) => {
                                    cluster
                                        .withdraw_dynamic_endpoints(discovery.config.stale_hold_ms);
                                    stale_withdrawn = true;
                                    stale_deadline_ms = None;
                                    continue;
                                }
                                result = refresh.as_mut() => break result,
                            }
                        } else {
                            break refresh.as_mut().await;
                        }
                    } else {
                        break refresh.as_mut().await;
                    }
                };
                match outcome {
                    Ok((resolved, next_delay)) => {
                        if !resolved.is_empty() {
                            // One clock reading for the valid instant and the
                            // delay computation, so a deschedule between them
                            // cannot silently expire a positive hold.
                            let now_ms = monotonic_now_ms();
                            last_valid_ms = Some(now_ms);
                            stale_deadline_ms = None;
                            stale_withdrawn = false;
                            let combined = cluster.reconcile_dynamic_endpoints(resolved);
                            cluster.endpoints.store(Arc::new(combined));
                            delay = discovery_refresh_delay(
                                next_delay,
                                stale_deadline_ms,
                                now_ms,
                                discovery.config.stale_hold_ms,
                                stale_withdrawn,
                            );
                        } else {
                            let now_ms = monotonic_now_ms();
                            if !stale_withdrawn {
                                stale_deadline_ms = discovery_stale_deadline_ms(
                                    last_valid_ms,
                                    discovery.config.stale_hold_ms,
                                );
                            }
                            if !stale_withdrawn && discovery_hold_expired(stale_deadline_ms, now_ms)
                            {
                                cluster.withdraw_dynamic_endpoints(discovery.config.stale_hold_ms);
                                stale_withdrawn = true;
                                stale_deadline_ms = None;
                            }
                            delay = discovery_refresh_delay(
                                next_delay,
                                stale_deadline_ms,
                                now_ms,
                                discovery.config.stale_hold_ms,
                                stale_withdrawn,
                            );
                        }
                    }
                    Err(err) => {
                        warn!(
                            error = ?err,
                            upstream = %cluster.key,
                            "forward dynamic upstream proxy discovery failed"
                        );
                        let now_ms = monotonic_now_ms();
                        if !stale_withdrawn {
                            stale_deadline_ms = discovery_stale_deadline_ms(
                                last_valid_ms,
                                discovery.config.stale_hold_ms,
                            );
                        }
                        if !stale_withdrawn && discovery_hold_expired(stale_deadline_ms, now_ms) {
                            cluster.withdraw_dynamic_endpoints(discovery.config.stale_hold_ms);
                            stale_withdrawn = true;
                            stale_deadline_ms = None;
                        }
                        delay = discovery_refresh_delay(
                            Duration::from_millis(discovery.config.interval_ms.max(1)),
                            stale_deadline_ms,
                            now_ms,
                            discovery.config.stale_hold_ms,
                            stale_withdrawn,
                        );
                    }
                }
            }
        });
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

/// Absolute stale-hold deadline derived from the last valid answer: the hold
/// arms only after a failed or empty refresh, so `None` before the first valid
/// answer (seed endpoints are then retained indefinitely).
pub(super) fn discovery_stale_deadline_ms(
    last_valid_ms: Option<u64>,
    stale_hold_ms: u64,
) -> Option<u64> {
    last_valid_ms.map(|last| last.saturating_add(stale_hold_ms))
}

/// Whether the armed stale-hold deadline has expired: only an armed deadline
/// (`Some`) can expire; an unarmed (`None`) deadline never expires, so waiting
/// for the next scheduled refresh or a refresh still in flight does not by
/// itself withdraw endpoints.
pub(super) fn discovery_hold_expired(stale_deadline_ms: Option<u64>, now_ms: u64) -> bool {
    stale_deadline_ms
        .map(|deadline| now_ms >= deadline)
        .unwrap_or(false)
}

pub(super) fn stale_hold_remaining_ms(stale_deadline_ms: Option<u64>, now_ms: u64) -> Option<u64> {
    stale_deadline_ms.map(|deadline| deadline.saturating_sub(now_ms))
}

pub(super) fn discovery_refresh_delay(
    normal: Duration,
    stale_deadline_ms: Option<u64>,
    now_ms: u64,
    stale_hold_ms: u64,
    stale_withdrawn: bool,
) -> Duration {
    if stale_withdrawn {
        return normal;
    }
    match stale_hold_remaining_ms(stale_deadline_ms, now_ms) {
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

async fn refresh_dynamic_endpoints(
    discovery: &DynamicDiscovery,
) -> Result<(Vec<UpstreamProxyEndpoint>, Duration)> {
    let (origins, delay) =
        discover_origin_endpoints(discovery.base_upstream.as_ref(), &discovery.config).await?;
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
    fn half_open_allows_one_probe_without_concurrency_cap() {
        let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ));
        endpoint
            .unhealthy_until_ms
            .store(now_millis().saturating_sub(1).max(1), Ordering::Relaxed);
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

        let first = cluster.select().expect("first half-open probe");
        assert!(
            cluster.select().is_err(),
            "a second half-open probe must wait for the first to finish"
        );
        drop(first);
        assert!(
            cluster.select().is_ok(),
            "a new probe is allowed after the first finishes"
        );
    }
}
