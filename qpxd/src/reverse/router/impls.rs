#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use super::TlsPassthroughRoute;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use super::compile::compile_upstream_pool;
use super::compile::{DiscoveryOutcome, ReverseDiscoveryEntry, discovery_origins};
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use super::selection::select_upstream_inner;
use super::selection::{
    cookie_affinity_seed, feed, feed_ip, fnv_offset, header_affinity_seed, query_affinity_seed,
};
use super::{
    CompiledPathRewrite, CompiledRegexPathRewrite, DynamicDiscovery, LoadBalanceStrategy,
    RetryBudgetRuntime, ReverseAffinityKey, ReverseAffinityRuntime, RoutePolicy,
    UpstreamEndpointSet,
};
use crate::reverse::health::{
    EndpointLifecycleRuntime, HealthCheckRuntime, PassiveHealthRuntime, UpstreamEndpoint,
    now_millis,
};
use crate::upstream::health::{SuccessRateCohort, SuccessRatePolicy, monotonic_now_ms};
use crate::upstream::origin::{OriginEndpoint, discover_origin_endpoints};
use anyhow::Result;
use arc_swap::ArcSwap;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use qpx_core::config::ReverseTlsPassthroughRouteConfig;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use qpx_core::config::UpstreamConfig;
use qpx_core::config::{PathRewriteConfig, RetryBudgetConfig, ReverseRouteConfig};
use qpx_core::http_message::Request as OwnerRequest;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use qpx_core::prefilter::StringInterner;
use qpx_http::body::Body;
use regex::Regex;
use std::collections::{HashMap, HashSet};
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use std::net::IpAddr;
use std::sync::Arc;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::watch;
use tokio::time::Duration;

mod http_route;

impl RetryBudgetRuntime {
    pub(in crate::reverse) fn new(retry_attempts: usize) -> Arc<Self> {
        let seed = retry_attempts.saturating_sub(1).max(1) as u64;
        Arc::new(Self {
            balance: AtomicU64::new(seed),
            cap: seed.saturating_mul(8),
            retry_cost: 1,
            credit_per_success: 1,
            explicit: false,
        })
    }

    pub(in crate::reverse) fn from_config(
        retry_attempts: usize,
        config: Option<&RetryBudgetConfig>,
    ) -> Arc<Self> {
        let Some(config) = config else {
            return Self::new(retry_attempts);
        };
        Arc::new(Self {
            balance: AtomicU64::new(0),
            cap: u64::from(config.burst_tokens) * 100,
            retry_cost: 100,
            credit_per_success: u64::from(config.retry_percent),
            explicit: true,
        })
    }

    pub(in crate::reverse) fn try_consume_retry(&self) -> bool {
        self.balance
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_sub(self.retry_cost)
            })
            .is_ok()
    }

    fn credit(&self, units: u64) {
        if self.balance.load(Ordering::Relaxed) >= self.cap {
            return;
        }
        let _ = self
            .balance
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(units).min(self.cap))
            });
    }

    // Legacy credit path: one token per qualifying response when no explicit
    // budget was configured. Explicit budgets are credited only from the
    // common first-attempt success tail.
    pub(in crate::reverse) fn record_success(&self) {
        if !self.explicit {
            self.credit(1);
        }
    }

    pub(in crate::reverse) fn record_budget_success(&self) {
        if self.explicit {
            self.credit(self.credit_per_success);
        }
    }
}

impl CompiledPathRewrite {
    pub(in crate::reverse) fn compile(raw: &PathRewriteConfig) -> Result<Self> {
        let regex = raw
            .regex
            .as_ref()
            .map(|r| -> Result<CompiledRegexPathRewrite> {
                Ok(CompiledRegexPathRewrite {
                    pattern: Regex::new(r.pattern.as_str())?,
                    replace: r.replace.clone(),
                })
            })
            .transpose()?;
        Ok(Self {
            strip_prefix: raw.strip_prefix.clone(),
            add_prefix: raw.add_prefix.clone(),
            regex,
        })
    }
}

impl ReverseAffinityRuntime {
    pub(in crate::reverse) fn from_config(
        config: Option<&qpx_core::config::ReverseAffinityConfig>,
    ) -> Result<Self> {
        let Some(config) = config else {
            return Ok(Self {
                key: ReverseAffinityKey::SrcIp,
            });
        };
        let Some(canonical) = config.canonical_key() else {
            return Err(anyhow::anyhow!(
                "unknown reverse affinity key: {}",
                config.key.trim()
            ));
        };
        let key = match canonical {
            "src_ip" => ReverseAffinityKey::SrcIp,
            "host" => ReverseAffinityKey::Host,
            "header" => ReverseAffinityKey::Header(Arc::<str>::from(
                config.header.as_deref().unwrap_or_default().trim(),
            )),
            "cookie" => ReverseAffinityKey::Cookie(Arc::<str>::from(
                config.cookie.as_deref().unwrap_or_default().trim(),
            )),
            "user" => ReverseAffinityKey::User,
            "tenant" => ReverseAffinityKey::Tenant,
            "query" => ReverseAffinityKey::Query(Arc::<str>::from(
                config.query.as_deref().unwrap_or_default().trim(),
            )),
            other => {
                return Err(anyhow::anyhow!("unknown reverse affinity key: {other}"));
            }
        };
        Ok(Self { key })
    }

    pub(in crate::reverse) fn seed_http(
        &self,
        conn: &crate::reverse::transport::ReverseConnInfo,
        host: &str,
        req: &OwnerRequest<Body>,
        identity: &crate::policy_context::ResolvedIdentity,
    ) -> u64 {
        let mut hash = fnv_offset();
        match &self.key {
            ReverseAffinityKey::SrcIp => {
                hash = feed_ip(hash, conn.remote_addr.ip());
                feed(hash, host.as_bytes())
            }
            ReverseAffinityKey::Host => feed(hash, host.as_bytes()),
            ReverseAffinityKey::Header(name) => {
                header_affinity_seed(hash, req, name.as_ref(), host)
            }
            ReverseAffinityKey::Cookie(name) => {
                cookie_affinity_seed(hash, req, name.as_ref(), host)
            }
            ReverseAffinityKey::User => {
                feed(hash, identity.user.as_deref().unwrap_or(host).as_bytes())
            }
            ReverseAffinityKey::Tenant => {
                feed(hash, identity.tenant.as_deref().unwrap_or(host).as_bytes())
            }
            ReverseAffinityKey::Query(name) => query_affinity_seed(hash, req, name.as_ref(), host),
        }
    }

    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
    pub(in crate::reverse) fn seed_tls_passthrough(
        &self,
        remote_ip: IpAddr,
        sni: Option<&str>,
    ) -> u64 {
        let host = sni.unwrap_or("");
        let mut hash = fnv_offset();
        match &self.key {
            ReverseAffinityKey::Host => feed(hash, host.as_bytes()),
            _ => {
                hash = feed_ip(hash, remote_ip);
                feed(hash, host.as_bytes())
            }
        }
    }
}

impl UpstreamEndpointSet {
    pub(in crate::reverse) fn new(
        static_endpoints: Vec<Arc<UpstreamEndpoint>>,
        seed_endpoints: Vec<Arc<UpstreamEndpoint>>,
        discovery: Vec<DynamicDiscovery>,
        lifecycle: EndpointLifecycleRuntime,
    ) -> Arc<Self> {
        let fixed = discovery.is_empty()
            && static_endpoints.len() == seed_endpoints.len()
            && static_endpoints.iter().zip(seed_endpoints.iter()).all(
                |(static_endpoint, seed_endpoint)| Arc::ptr_eq(static_endpoint, seed_endpoint),
            );
        let (draining, drain_deadline_min_ms) = Self::drain_tracking(&seed_endpoints);
        Arc::new(Self {
            static_endpoints: Arc::new(static_endpoints),
            endpoints: ArcSwap::from_pointee(seed_endpoints),
            success_rate_cohort: Arc::new(SuccessRateCohort::new()),
            discovery,
            fixed,
            lifecycle,
            discovery_started: AtomicBool::new(false),
            draining: ArcSwap::from_pointee(draining),
            drain_deadline_min_ms: AtomicU64::new(drain_deadline_min_ms),
            #[cfg(test)]
            publications: AtomicU64::new(0),
        })
    }

    pub(in crate::reverse) fn endpoints(&self) -> Arc<Vec<Arc<UpstreamEndpoint>>> {
        self.endpoints.load_full()
    }

    fn fixed_endpoints(&self) -> Option<&[Arc<UpstreamEndpoint>]> {
        self.fixed.then_some(self.static_endpoints.as_slice())
    }

    fn is_single_static_endpoint(&self) -> bool {
        self.fixed && self.static_endpoints.len() == 1
    }

    fn single_static_endpoint(&self) -> Option<&Arc<UpstreamEndpoint>> {
        if !self.fixed {
            return None;
        }
        let [endpoint] = self.static_endpoints.as_slice() else {
            return None;
        };
        Some(endpoint)
    }

    pub(in crate::reverse) fn spawn_discovery(
        self: &Arc<Self>,
        shutdown: watch::Receiver<()>,
        nameserver_ttl: Duration,
        query_timeout: Duration,
        ttl_fallback: Duration,
    ) {
        if self.discovery.is_empty() || self.discovery_started.swap(true, Ordering::Relaxed) {
            return;
        }
        let pool = self.clone();
        tokio::spawn(async move {
            // Production time base: the monotonic clock forward discovery
            // uses, so wall-clock steps cannot stretch or re-arm holds. Only
            // hold/deadline scheduling reads this clock; endpoint lifecycle
            // timestamps at reconcile keep their existing (wall) clock.
            let refresher = {
                let pool = pool.clone();
                move |index: usize| {
                    let discovery = pool.discovery[index].clone();
                    async move {
                        discover_origin_endpoints(
                            &discovery.base_upstream,
                            &discovery.config,
                            nameserver_ttl,
                            query_timeout,
                            ttl_fallback,
                        )
                        .await
                    }
                }
            };
            run_reverse_discovery_loop(pool, shutdown, monotonic_now_ms, refresher).await;
        });
    }

    pub(in crate::reverse) fn reconcile_dynamic_endpoints(
        &self,
        resolved: Vec<OriginEndpoint>,
    ) -> Vec<Arc<UpstreamEndpoint>> {
        self.reconcile_dynamic_endpoints_at(resolved, now_millis())
    }

    pub(in crate::reverse) fn reconcile_dynamic_endpoints_at(
        &self,
        resolved: Vec<OriginEndpoint>,
        now_ms: u64,
    ) -> Vec<Arc<UpstreamEndpoint>> {
        let static_labels = self
            .static_endpoints
            .iter()
            .map(|endpoint| endpoint.target.clone())
            .collect::<HashSet<_>>();
        let mut reusable = self
            .endpoints()
            .iter()
            .filter(|endpoint| !static_labels.contains(endpoint.target.as_str()))
            .map(|endpoint| (endpoint.target.clone(), endpoint.clone()))
            .collect::<HashMap<_, _>>();
        let mut combined = self.static_endpoints.as_ref().clone();
        for origin in resolved {
            let label = origin.label();
            if let Some(endpoint) = reusable.remove(label) {
                endpoint.reactivate_at(&self.lifecycle, now_ms);
                combined.push(endpoint);
            } else {
                let endpoint = Arc::new(UpstreamEndpoint::from_origin(origin));
                endpoint.begin_recovery_window_at(&self.lifecycle, now_ms);
                combined.push(endpoint);
            }
        }
        for endpoint in reusable.into_values() {
            // Mark only the transition into draining: mark_draining renews
            // the deadline, so re-marking every refresh would keep removed
            // endpoints past their drain timeout whenever refreshes outpace
            // it. Later refreshes only evaluate the existing deadline.
            let draining = if endpoint.is_draining() {
                true
            } else {
                endpoint.mark_draining_at(&self.lifecycle, now_ms)
            };
            if draining && endpoint.should_retain_draining(now_ms) {
                combined.push(endpoint);
            }
        }
        combined
    }

    /// Reports whether any currently published draining endpoint has reached
    /// its drain deadline at `now_ms`. Unchanged discovery outcomes still
    /// need a rebuild when this is true, otherwise skipping the rebuild
    /// would keep expired draining endpoints visible past their deadline.
    /// O(1) on the unchanged path: reads only the cached earliest drain
    /// deadline plus the small draining snapshot refreshed at publish time,
    /// never the full published pool. Returns false immediately when no
    /// drain timeout is configured or no draining endpoint is published, in
    /// which case removed endpoints are never retained.
    pub(super) fn has_expired_draining_at(&self, now_ms: u64) -> bool {
        if self.lifecycle.drain_timeout.is_none() {
            return false;
        }
        let earliest = self.drain_deadline_min_ms.load(Ordering::Relaxed);
        if earliest == 0 || now_ms < earliest {
            return false;
        }
        self.draining
            .load()
            .iter()
            .any(|endpoint| !endpoint.should_retain_draining(now_ms))
    }

    fn drain_tracking(published: &[Arc<UpstreamEndpoint>]) -> (Vec<Arc<UpstreamEndpoint>>, u64) {
        let mut draining = Vec::new();
        let mut earliest = 0u64;
        for endpoint in published {
            let deadline = endpoint.drain_deadline();
            if deadline != 0 {
                if earliest == 0 || deadline < earliest {
                    earliest = deadline;
                }
                draining.push(endpoint.clone());
            }
        }
        (draining, earliest)
    }

    fn refresh_drain_tracking(&self, published: &[Arc<UpstreamEndpoint>]) {
        if self.lifecycle.drain_timeout.is_none() {
            self.draining.store(Arc::new(Vec::new()));
            self.drain_deadline_min_ms.store(0, Ordering::Relaxed);
            return;
        }
        let (draining, earliest) = Self::drain_tracking(published);
        self.draining.store(Arc::new(draining));
        self.drain_deadline_min_ms
            .store(earliest, Ordering::Relaxed);
    }

    /// Publishes a reconciled pool snapshot and refreshes the cached drain
    /// deadline/snapshot from the same `combined` vector. All pool writers
    /// must go through here so the unchanged-outcome check observes the
    /// published draining set without scanning the pool.
    pub(super) fn publish_endpoints(&self, combined: Vec<Arc<UpstreamEndpoint>>) {
        self.refresh_drain_tracking(&combined);
        self.endpoints.store(Arc::new(combined));
        #[cfg(test)]
        self.publications.fetch_add(1, Ordering::Relaxed);
    }
}

/// Reverse discovery scheduler: one timer/attempt per entry, one writer for
/// the combined pool. A slow lookup cannot block another entry's withdrawal
/// or retry, and one entry's expiry clears only its own last-good set.
///
/// `now` is the monotonic clock for all hold/deadline math (timestamps passed
/// to `apply`, `remaining_ms` captures, sleep durations and expiry checks),
/// mirroring forward `run_discovery_loop`. `refresh_for` builds one attempt's
/// lookup future; attempt bounding (`min(refresh_timeout_ms, remaining hold)`)
/// is unchanged. `shutdown` stops the loop; never-valid entries keep their
/// seed endpoints and static endpoints are always preserved by reconcile.
///
/// Per-entry outcome handling costs only the changed entry: outcomes that do
/// not change published membership (identical refresh, failure/empty within
/// an unexpired hold, failure while already withdrawn) skip the flatten,
/// reuse-map rebuild and publish entirely. Membership changes and hold
/// expiries still publish promptly, as does an expired draining endpoint
/// (checked without allocation), so one entry's withdrawal lands at its own
/// deadline regardless of the others.
pub(super) async fn run_reverse_discovery_loop<F, Fut, N>(
    pool: Arc<UpstreamEndpointSet>,
    mut shutdown: watch::Receiver<()>,
    now: N,
    mut refresh_for: F,
) where
    F: FnMut(usize) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = DiscoveryOutcome> + Send,
    N: Fn() -> u64 + Send + Sync + 'static,
{
    // Per-entry stale-hold state plus last-good endpoints: one entry's
    // failure or expiry never clears another entry's endpoints.
    let mut entries: Vec<ReverseDiscoveryEntry> = pool
        .discovery
        .iter()
        .map(|entry| ReverseDiscoveryEntry::new(entry.base_upstream.clone(), &entry.config))
        .collect();
    let clock = Arc::new(now);
    // One timer/attempt per entry, one writer for the combined pool. A
    // slow lookup cannot block another entry's withdrawal or retry.
    use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
    let mut pending = FuturesUnordered::new();
    for (i, entry) in entries.iter().enumerate() {
        pending.push(entry.schedule(
            i,
            &pool.discovery[i],
            refresh_for(i),
            clock(),
            clock.clone(),
        ));
    }
    loop {
        tokio::select! {
            Some(first) = pending.next() => {
                // Poll only ready siblings (now_or_never uses a noop waker).
                // Bound the burst to one round even for zero-delay retries.
                let mut membership_changed = false;
                let mut next = first;
                let mut remaining = pending.len();
                loop {
                    let (i, outcome) = next;
                    let now_ms = clock();
                    membership_changed |= entries[i].apply(&outcome, now_ms);
                    pending.push(
                        entries[i].schedule(i, &pool.discovery[i], refresh_for(i), now_ms, clock.clone()),
                    );
                    if remaining == 0 {
                        break;
                    }
                    remaining -= 1;
                    let Some(Some(ready)) = pending.next().now_or_never() else {
                        break;
                    };
                    next = ready;
                }
                // Unchanged outcomes only moved scheduling state, so skip the
                // O(pool) flatten, reuse-map rebuild and publish. A changed
                // outcome or an expired draining endpoint still rebuilds and
                // publishes promptly; one entry's expiry/withdrawal lands at
                // its own deadline regardless of the other entries.
                if !membership_changed && !pool.has_expired_draining_at(now_millis()) {
                    continue;
                }
                let combined = pool.reconcile_dynamic_endpoints(discovery_origins(&entries));
                pool.publish_endpoints(combined);
            }
            res = shutdown.changed() => {
                if res.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
impl TlsPassthroughRoute {
    pub(in crate::reverse) fn from_config(
        config: ReverseTlsPassthroughRouteConfig,
        upstreams: &HashMap<&str, &UpstreamConfig>,
        interner: &mut StringInterner,
        compiled_route: &crate::runtime::CompiledTlsPassthroughRoute,
    ) -> Result<(Self, qpx_core::prefilter::MatchPrefilterHint)> {
        let _ = interner;
        let matcher = compiled_route.matcher.clone();
        let hint = compiled_route.hint.clone();
        let policy = RoutePolicy::from_tls_config(&config)?;
        let affinity = ReverseAffinityRuntime::from_config(config.affinity.as_ref())?;
        let upstreams =
            compile_upstream_pool(config.upstreams, upstreams, true, &policy.lifecycle)?;
        Ok((
            Self {
                matcher,
                upstreams,
                affinity,
                policy,
                rr_counter: AtomicUsize::new(0),
            },
            hint,
        ))
    }

    pub(in crate::reverse) fn select_upstream(
        &self,
        request_seed: u64,
        sticky_seed: u64,
    ) -> Option<Arc<UpstreamEndpoint>> {
        let endpoints = self.upstreams.endpoints();
        select_upstream_inner(
            endpoints.as_slice(),
            &self.policy,
            &self.rr_counter,
            request_seed,
            sticky_seed,
        )
    }

    pub(super) fn health_upstream_pools(&self) -> Vec<Arc<UpstreamEndpointSet>> {
        vec![self.upstreams.clone()]
    }
}

impl RoutePolicy {
    pub(in crate::reverse) fn from_http_config(config: &ReverseRouteConfig) -> Result<Self> {
        let (retry_attempts, retry_backoff_ms, retry_body_replay, retry_body_threshold_bytes) =
            config
                .resilience
                .as_ref()
                .map(resilience_retry_runtime)
                .unwrap_or((1, 0, false, 64 * 1024));
        let retry_budget = config
            .resilience
            .as_ref()
            .and_then(|resilience| resilience.retry.as_ref())
            .and_then(|retry| retry.budget.as_ref());
        let passive_health = config.resilience.as_ref().map(resilience_to_passive_health);
        let max_upstream_concurrency = config
            .resilience
            .as_ref()
            .and_then(|resilience| resilience.max_upstream_concurrency);
        Self::from_parts(RoutePolicyParts {
            lb: config.target.lb().unwrap_or("round_robin"),
            retry_attempts,
            retry_backoff_ms,
            retry_body_replay,
            retry_body_threshold_bytes,
            retry_budget,
            timeout_ms: config.timeout_ms,
            health_check: config.health_check.as_ref(),
            passive_health,
            lifecycle: config.lifecycle.as_ref(),
            half_open: config
                .resilience
                .as_ref()
                .and_then(|r| r.half_open.as_ref()),
            max_upstream_concurrency,
        })
    }

    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
    pub(in crate::reverse) fn from_tls_config(
        config: &ReverseTlsPassthroughRouteConfig,
    ) -> Result<Self> {
        let (retry_attempts, retry_backoff_ms, retry_body_replay, retry_body_threshold_bytes) =
            config
                .resilience
                .as_ref()
                .map(resilience_retry_runtime)
                .unwrap_or((1, 0, false, 64 * 1024));
        let retry_budget = config
            .resilience
            .as_ref()
            .and_then(|resilience| resilience.retry.as_ref())
            .and_then(|retry| retry.budget.as_ref());
        let passive_health = config.resilience.as_ref().map(resilience_to_passive_health);
        let max_upstream_concurrency = config
            .resilience
            .as_ref()
            .and_then(|resilience| resilience.max_upstream_concurrency);
        Self::from_parts(RoutePolicyParts {
            lb: config.lb.as_str(),
            retry_attempts,
            retry_backoff_ms,
            retry_body_replay,
            retry_body_threshold_bytes,
            retry_budget,
            timeout_ms: config.timeout_ms,
            health_check: config.health_check.as_ref(),
            passive_health,
            lifecycle: config.lifecycle.as_ref(),
            half_open: config
                .resilience
                .as_ref()
                .and_then(|r| r.half_open.as_ref()),
            max_upstream_concurrency,
        })
    }

    fn from_parts(parts: RoutePolicyParts<'_>) -> Result<Self> {
        let lb_lower = parts.lb.trim().to_ascii_lowercase();
        let lb = match lb_lower.as_str() {
            "round_robin" | "roundrobin" => LoadBalanceStrategy::RoundRobin,
            "random" => LoadBalanceStrategy::Random,
            "least_conn" | "least_connections" => LoadBalanceStrategy::LeastConnections,
            "power_of_two" => LoadBalanceStrategy::PowerOfTwo,
            "consistent_hash" | "consistent-hash" => LoadBalanceStrategy::ConsistentHash,
            "sticky" | "sticky_ip" | "sticky-src-ip" => LoadBalanceStrategy::Sticky,
            other => return Err(anyhow::anyhow!("unknown lb strategy: {}", other)),
        };
        if parts.retry_attempts == 0 {
            return Err(anyhow::anyhow!("retry.attempts must be >= 1"));
        }
        let health = HealthCheckRuntime::from_config(parts.health_check);
        Ok(Self {
            lb,
            retry_attempts: parts.retry_attempts,
            retry_backoff: Duration::from_millis(parts.retry_backoff_ms),
            retry_body_replay: parts.retry_body_replay,
            retry_body_threshold_bytes: parts.retry_body_threshold_bytes,
            retry_budget: RetryBudgetRuntime::from_config(parts.retry_attempts, parts.retry_budget),
            timeout: Duration::from_millis(parts.timeout_ms.unwrap_or(30_000)),
            passive_health: parts.passive_health,
            lifecycle: EndpointLifecycleRuntime::from_config(parts.lifecycle, parts.half_open),
            max_upstream_concurrency: parts.max_upstream_concurrency,
            health,
        })
    }
}

struct RoutePolicyParts<'a> {
    lb: &'a str,
    retry_attempts: usize,
    retry_backoff_ms: u64,
    retry_body_replay: bool,
    retry_body_threshold_bytes: usize,
    retry_budget: Option<&'a RetryBudgetConfig>,
    timeout_ms: Option<u64>,
    health_check: Option<&'a qpx_core::config::HealthCheckConfig>,
    passive_health: Option<PassiveHealthRuntime>,
    half_open: Option<&'a qpx_core::config::HalfOpenConfig>,
    lifecycle: Option<&'a qpx_core::config::EndpointLifecycleConfig>,
    max_upstream_concurrency: Option<usize>,
}

fn resilience_to_passive_health(
    resilience: &qpx_core::config::ResilienceConfig,
) -> PassiveHealthRuntime {
    let consecutive = resilience
        .outlier_detection
        .as_ref()
        .and_then(|cfg| cfg.consecutive_failures.as_ref());
    let latency = resilience
        .outlier_detection
        .as_ref()
        .and_then(|cfg| cfg.latency.as_ref());
    let success_rate = resilience
        .outlier_detection
        .as_ref()
        .and_then(|cfg| cfg.success_rate.as_ref());
    let ejection = resilience.ejection.as_ref();
    PassiveHealthRuntime {
        consecutive_5xx: consecutive.and_then(|cfg| cfg.http_5xx).unwrap_or_default(),
        consecutive_timeouts: consecutive.and_then(|cfg| cfg.timeouts).unwrap_or_default(),
        consecutive_connect_errors: consecutive
            .and_then(|cfg| cfg.connect_errors)
            .unwrap_or_default(),
        consecutive_resets: consecutive.and_then(|cfg| cfg.resets).unwrap_or_default(),
        ejection_base: Duration::from_millis(
            ejection
                .and_then(|cfg| cfg.base_ms.or(cfg.max_ms))
                .unwrap_or(30_000)
                .max(1),
        ),
        ejection_max: Duration::from_millis(
            ejection
                .and_then(|cfg| cfg.max_ms.or(cfg.base_ms))
                .unwrap_or(30_000)
                .max(1),
        ),
        latency_threshold: latency
            .and_then(|cfg| cfg.p95_ms)
            .map(|threshold| Duration::from_millis(threshold.max(1))),
        latency_min_samples: latency
            .and_then(|cfg| cfg.min_requests)
            .map(u64::from)
            .unwrap_or(crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES)
            .max(1),
        success_rate: SuccessRatePolicy::from_config(success_rate),
    }
}

fn resilience_retry_runtime(
    resilience: &qpx_core::config::ResilienceConfig,
) -> (usize, u64, bool, usize) {
    resilience
        .retry
        .as_ref()
        .map(|retry| {
            (
                retry.attempts,
                retry.backoff_ms,
                retry.retry_body_replay,
                retry.retry_body_threshold_bytes,
            )
        })
        .unwrap_or((1, 0, false, 64 * 1024))
}

pub(in crate::reverse) fn normalize_host_for_match(raw: &str) -> String {
    if let Ok(authority) = raw.parse::<http::uri::Authority>() {
        return authority.host().to_ascii_lowercase();
    }
    raw.to_ascii_lowercase()
}

#[cfg(test)]
mod affinity_key_tests {
    use super::*;
    use qpx_core::config::ReverseAffinityConfig;

    fn affinity(key: &str) -> ReverseAffinityConfig {
        ReverseAffinityConfig {
            key: key.to_string(),
            header: Some("x-key".to_string()),
            cookie: Some("sess".to_string()),
            query: Some("k".to_string()),
        }
    }

    #[test]
    fn every_validated_affinity_key_constructs() {
        for key in [
            "src_ip", "host", "header", "cookie", "user", "tenant", "query",
        ] {
            let config = affinity(key);
            let runtime = ReverseAffinityRuntime::from_config(Some(&config)).expect("constructs");
            assert!(matches!(
                (key, &runtime.key),
                ("src_ip", ReverseAffinityKey::SrcIp)
                    | ("host", ReverseAffinityKey::Host)
                    | ("user", ReverseAffinityKey::User)
                    | ("tenant", ReverseAffinityKey::Tenant)
                    | ("header" | "cookie" | "query", _)
            ));
        }
    }

    #[test]
    fn ejection_compiler_keeps_base_and_max_distinct() {
        use qpx_core::config::{EjectionConfig, ResilienceConfig};

        let both = ResilienceConfig {
            ejection: Some(EjectionConfig {
                base_ms: Some(1_000),
                max_ms: Some(5_000),
            }),
            ..Default::default()
        };
        let runtime = resilience_to_passive_health(&both);
        assert_eq!(runtime.ejection_base, Duration::from_millis(1_000));
        assert_eq!(runtime.ejection_max, Duration::from_millis(5_000));

        let max_only = ResilienceConfig {
            ejection: Some(EjectionConfig {
                base_ms: None,
                max_ms: Some(5_000),
            }),
            ..Default::default()
        };
        let runtime = resilience_to_passive_health(&max_only);
        assert_eq!(runtime.ejection_base, Duration::from_millis(5_000));
        assert_eq!(runtime.ejection_max, Duration::from_millis(5_000));
    }

    #[test]
    fn unknown_affinity_key_fails_construction() {
        let config = affinity("dc");
        assert!(ReverseAffinityRuntime::from_config(Some(&config)).is_err());
    }
}
