mod discovery_hold;
mod endpoint;
mod passive_health;

use discovery_hold::*;
pub(crate) use discovery_hold::{DiscoveryStaleHold, DynamicDiscovery};
pub(super) use endpoint::ManagedUpstreamEndpoint;
use endpoint::*;
pub(super) use passive_health::PassiveHealthPolicy;

use super::ConnectionPool;
use super::resolved::{EndpointConcurrencyPermit, ResolvedUpstreamProxy};
use crate::runtime::now_millis;
use crate::upstream::health::{
    CohortRecord, EjectionReason, EndpointHealthCore, HalfOpenPolicy,
    LATENCY_P95_DEFAULT_MIN_SAMPLES, PassiveFailureKind, PassivePolicyView, Probe,
    SuccessRateCohort, SuccessRatePolicy, monotonic_now_ms,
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
        let seed_endpoints = if cfg
            .discovery
            .as_ref()
            .is_some_and(|d| d.nameservers.is_some())
        {
            Vec::new()
        } else {
            vec![seed_endpoint]
        };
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

    pub(crate) fn spawn_discovery(self: &Arc<Self>) {
        let Some(discovery) = self.discovery.as_ref() else {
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
            let mut refresh_future = std::pin::pin!(refresh());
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
        endpoint.health.recovery().eject(100);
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
        endpoint.health.recovery().release(first);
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
        healthy.endpoint.health.recovery().eject(1);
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
        assert_eq!(next.endpoint.health.recovery().until(), 0);
        assert!(cluster.select().is_ok());
    }
}
