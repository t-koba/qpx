use super::health::{
    EndpointLifecycleRuntime, HealthCheckRuntime, PassiveHealthRuntime, UpstreamEndpoint,
    now_millis, probe_upstream,
};
use crate::http::modules::HttpModuleRegistry;
use crate::http::policy::response_policy::HttpResponseRuleEngine;
use crate::runtime::{CompiledReverseEdge, CompiledReverseRouteTarget, ExecutionPlan};
use crate::upstream::health::SuccessRateCohort;
use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use qpx_core::config::{
    ReverseEdgeConfig, ReverseRouteTargetConfig, UpstreamConfig, UpstreamDiscoveryConfig,
    WebDavOriginConfig,
};
use qpx_core::matchers::CompiledMatch;
use qpx_core::prefilter::{MatchPrefilterContext, MatchPrefilterIndex, StringInterner};
use qpx_core::rules::CompiledHeaderControl;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use qpx_core::rules::RuleMatchContext;
use regex::Regex;
use std::collections::HashMap;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use tokio::sync::watch;
use tokio::time::{Duration, timeout};

use crate::ipc_client::IpcUpstream;
use qpx_core::tls::CompiledUpstreamTlsTrust;

mod compile;
mod impls;
mod selection;

pub(in crate::reverse) use self::impls::normalize_host_for_match;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use self::selection::{feed, feed_ip, fnv_offset};

pub(crate) struct ReverseRouter {
    http_routes: Vec<HttpRoute>,
    http_prefilter: MatchPrefilterIndex,
    has_single_plain_http_route: bool,
    has_single_direct_local_response_route: bool,
    has_single_direct_webdav_route: bool,
    has_single_cache_hit_route: bool,
    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
    tls_routes: Vec<TlsPassthroughRoute>,
    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
    tls_prefilter: MatchPrefilterIndex,
    health_shutdown: watch::Sender<()>,
}

#[derive(Debug, Clone, Copy)]
enum LoadBalanceStrategy {
    RoundRobin,
    Random,
    LeastConnections,
    PowerOfTwo,
    ConsistentHash,
    Sticky,
}

#[derive(Debug, Clone)]
pub(super) struct RoutePolicy {
    pub(super) retry_attempts: usize,
    pub(super) retry_backoff: Duration,
    pub(super) retry_body_replay: bool,
    pub(super) retry_body_threshold_bytes: usize,
    pub(super) retry_budget: Arc<RetryBudgetRuntime>,
    pub(super) timeout: Duration,
    pub(super) health: HealthCheckRuntime,
    pub(super) passive_health: Option<PassiveHealthRuntime>,
    pub(super) lifecycle: EndpointLifecycleRuntime,
    pub(super) max_upstream_concurrency: Option<usize>,
    lb: LoadBalanceStrategy,
}

#[derive(Debug)]
struct WeightedBackend {
    weight: u32,
    upstreams: Arc<UpstreamEndpointSet>,
    rr_counter: AtomicUsize,
}

#[derive(Debug)]
struct MirrorTarget {
    percent: u32,
    max_mirror_body_bytes: Option<usize>,
    upstreams: Arc<UpstreamEndpointSet>,
    rr_counter: AtomicUsize,
}

#[derive(Debug, Clone)]
pub(super) struct SelectedMirrorTarget {
    pub(super) upstream: Arc<UpstreamEndpoint>,
    pub(super) max_mirror_body_bytes: Option<usize>,
}

#[derive(Debug)]
pub(super) struct RetryBudgetRuntime {
    balance: AtomicU64,
    cap: u64,
    retry_cost: u64,
    credit_per_success: u64,
    explicit: bool,
}

#[derive(Debug)]
struct UpstreamEndpointSet {
    static_endpoints: Arc<Vec<Arc<UpstreamEndpoint>>>,
    endpoints: ArcSwap<Vec<Arc<UpstreamEndpoint>>>,
    success_rate_cohort: Arc<SuccessRateCohort>,
    discovery: Vec<DynamicDiscovery>,
    fixed: bool,
    lifecycle: EndpointLifecycleRuntime,
    discovery_started: AtomicBool,
    /// Published draining endpoints plus their earliest deadline. Refreshed
    /// only when the pool publishes, so the unchanged-outcome drain check is
    /// O(1)/O(draining) and never scans the full pool.
    draining: ArcSwap<Vec<Arc<UpstreamEndpoint>>>,
    drain_deadline_min_ms: AtomicU64,
    #[cfg(test)]
    publications: AtomicU64,
}

#[derive(Debug, Clone)]
struct DynamicDiscovery {
    base_upstream: Arc<str>,
    config: UpstreamDiscoveryConfig,
}

#[derive(Debug, Clone)]
enum ReverseAffinityKey {
    SrcIp,
    Host,
    Header(Arc<str>),
    Cookie(Arc<str>),
    User,
    Tenant,
    Query(Arc<str>),
}

#[derive(Debug, Clone)]
pub(super) struct ReverseAffinityRuntime {
    key: ReverseAffinityKey,
}

#[derive(Debug, Clone)]
pub(super) struct CompiledPathRewrite {
    pub(super) strip_prefix: Option<String>,
    pub(super) add_prefix: Option<String>,
    pub(super) regex: Option<CompiledRegexPathRewrite>,
}

#[derive(Debug, Clone)]
pub(super) struct CompiledRegexPathRewrite {
    pub(super) pattern: Regex,
    pub(super) replace: String,
}

pub(super) struct HttpRoute {
    matcher: CompiledMatch,
    pub(super) name: Option<Arc<str>>,
    pub(super) target: CompiledReverseRouteTarget,
    pub(super) plan: ExecutionPlan,
    pub(super) local_response: Option<crate::http::local_response::CompiledLocalResponse>,
    pub(super) headers: Option<Arc<CompiledHeaderControl>>,
    pub(super) ipc: Option<IpcUpstream>,
    pub(super) webdav: Option<Arc<WebDavOriginService>>,
    backends: Vec<WeightedBackend>,
    mirrors: Vec<MirrorTarget>,
    pub(super) response_rules: Option<Arc<HttpResponseRuleEngine>>,
    pub(super) path_rewrite: Option<CompiledPathRewrite>,
    pub(super) upstream_trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    pub(super) affinity: ReverseAffinityRuntime,
    pub(super) policy: RoutePolicy,
}

pub(super) type WebDavOriginService = qpx_webdav::WebDavService<
    qpx_webdav::PersistentWebDavStore<
        qpx_webdav::FileSystemDataStore,
        qpx_webdav::RedbMetadataStore,
    >,
>;

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
pub(super) struct TlsPassthroughRoute {
    matcher: CompiledMatch,
    upstreams: Arc<UpstreamEndpointSet>,
    affinity: ReverseAffinityRuntime,
    pub(super) policy: RoutePolicy,
    rr_counter: AtomicUsize,
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
pub(super) struct TlsPassthroughUpstream<'a> {
    endpoint: Arc<UpstreamEndpoint>,
    policy: &'a RoutePolicy,
    guard: Option<super::health::InflightAttemptGuard>,
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
impl TlsPassthroughUpstream<'_> {
    pub(super) async fn connect(self, limit: Duration) -> Result<tokio::net::TcpStream> {
        let Self {
            endpoint,
            policy,
            guard,
        } = self;
        let addr = endpoint.origin.connect_authority(443)?;
        let dial = timeout(limit, tokio::net::TcpStream::connect(addr)).await;
        // Passthrough has no HTTP response boundary. Count the dial, not relay lifetime.
        if let Some(probe) = guard.as_ref().and_then(|guard| guard.probe) {
            if matches!(dial, Ok(Ok(_))) {
                endpoint.mark_response_success(Some(probe), &policy.lifecycle);
            } else {
                endpoint.mark_failure(&policy.health);
            }
        }
        // Release the probe slot at the dial boundary. `InflightAttemptGuard`
        // drops here and decrements the half-open inflight count, so a held
        // tunnel does not pin `max_probes` for its whole lifetime; the relay
        // below continues untracked.
        drop(guard);
        Ok(dial??)
    }
}

impl ReverseRouter {
    #[cfg(test)]
    pub(super) fn new(
        config: ReverseEdgeConfig,
        upstream_configs: &[UpstreamConfig],
        http_module_registry: &HttpModuleRegistry,
    ) -> Result<Self> {
        let runtime_config = qpx_core::config::Config {
            state_dir: None,
            identity: Default::default(),
            messages: Default::default(),
            runtime: qpx_core::config::RuntimeConfig {
                unknown_length_exact_size: qpx_core::config::UnknownLengthExactSizePolicy::Buffer,
                ..Default::default()
            },
            telemetry: Default::default(),
            security: Default::default(),
            http: Default::default(),
            traffic: Default::default(),
            acme: None,
            edges: vec![qpx_core::config::EdgeConfig::Reverse(config.clone())],
            upstreams: upstream_configs.to_vec(),
            caches: Vec::new(),
        };
        let state = crate::runtime::RuntimeState::build_with_http_module_registry(
            runtime_config,
            Arc::new(http_module_registry.clone()),
        )?;
        let compiled_edge = state
            .plan
            .reverse_edge(config.name.as_str())
            .ok_or_else(|| anyhow::anyhow!("compiled reverse edge missing for {}", config.name))?;
        Self::new_with_plan(
            config,
            upstream_configs,
            &[],
            http_module_registry,
            compiled_edge,
        )
    }

    pub(super) fn new_with_plan(
        config: ReverseEdgeConfig,
        upstream_configs: &[UpstreamConfig],
        webdav_origins: &[WebDavOriginConfig],
        http_module_registry: &HttpModuleRegistry,
        compiled_edge: &CompiledReverseEdge,
    ) -> Result<Self> {
        if config.routes.len() != compiled_edge.routes.len() {
            anyhow::bail!(
                "reverse {} compiled route count mismatch: config={}, plan={}",
                config.name,
                config.routes.len(),
                compiled_edge.routes.len()
            );
        }
        #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
        if config.tls_passthrough_routes.len() != compiled_edge.tls_passthrough_routes.len() {
            anyhow::bail!(
                "reverse {} compiled TLS passthrough route count mismatch: config={}, plan={}",
                config.name,
                config.tls_passthrough_routes.len(),
                compiled_edge.tls_passthrough_routes.len()
            );
        }
        let upstreams = upstream_configs
            .iter()
            .map(|cfg| (cfg.name.as_str(), cfg))
            .collect::<HashMap<_, _>>();
        let webdav_origins = webdav_origins
            .iter()
            .map(|origin| (origin.name.as_str(), origin))
            .collect::<HashMap<_, _>>();
        let mut interner = StringInterner::default();
        let mut http_routes = Vec::with_capacity(config.routes.len());
        let mut http_hints = Vec::with_capacity(config.routes.len());

        for (idx, route) in config.routes.into_iter().enumerate() {
            let compiled_route = compiled_edge
                .routes
                .get(idx)
                .ok_or_else(|| anyhow!("compiled reverse route missing at index {}", idx))?;
            let expected_id = route
                .name
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| format!("route[{idx}]"));
            if compiled_route.id.as_ref() != expected_id {
                anyhow::bail!(
                    "reverse {} route id mismatch at index {}: config={}, plan={}",
                    config.name,
                    idx,
                    expected_id,
                    compiled_route.id
                );
            }
            if route.name.as_deref().unwrap_or(expected_id.as_str()) != compiled_route.name.as_ref()
            {
                anyhow::bail!(
                    "reverse {} route name mismatch at index {}: config={:?}, plan={}",
                    config.name,
                    idx,
                    route.name,
                    compiled_route.name
                );
            }
            if reverse_target_kind(&route.target) != compiled_route.target.kind() {
                anyhow::bail!(
                    "reverse {} route target kind mismatch at index {}: config={}, plan={}",
                    config.name,
                    idx,
                    reverse_target_kind(&route.target),
                    compiled_route.target.kind()
                );
            }
            let (route, hint) = HttpRoute::from_config(
                route,
                &upstreams,
                &webdav_origins,
                &mut interner,
                http_module_registry,
                compiled_route,
            )?;
            http_routes.push(route);
            http_hints.push(hint);
        }

        let mut http_prefilter = MatchPrefilterIndex::new(http_routes.len());
        for (idx, hint) in http_hints.iter().enumerate() {
            http_prefilter.insert_hint(idx, hint, &mut interner);
        }

        #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
        let (tls_routes, tls_prefilter) = {
            let mut tls_routes = Vec::with_capacity(config.tls_passthrough_routes.len());
            let mut tls_hints = Vec::with_capacity(config.tls_passthrough_routes.len());
            for (idx, route) in config.tls_passthrough_routes.into_iter().enumerate() {
                let compiled_route =
                    compiled_edge
                        .tls_passthrough_routes
                        .get(idx)
                        .ok_or_else(|| {
                            anyhow!("compiled TLS passthrough route missing at index {}", idx)
                        })?;
                if compiled_route.target.kind() != "tls_passthrough" {
                    anyhow::bail!(
                        "reverse {} TLS passthrough target kind mismatch at index {}: plan={}",
                        config.name,
                        idx,
                        compiled_route.target.kind()
                    );
                }
                let (route, hint) = TlsPassthroughRoute::from_config(
                    route,
                    &upstreams,
                    &mut interner,
                    compiled_route,
                )?;
                tls_routes.push(route);
                tls_hints.push(hint);
            }
            let mut tls_prefilter = MatchPrefilterIndex::new(tls_routes.len());
            for (idx, hint) in tls_hints.iter().enumerate() {
                tls_prefilter.insert_hint(idx, hint, &mut interner);
            }
            (tls_routes, tls_prefilter)
        };

        let has_single_plain_http_route =
            matches!(http_routes.as_slice(), [route] if route.supports_plain_http_dispatch());
        let has_single_direct_local_response_route = matches!(
            http_routes.as_slice(),
            [route] if route.supports_direct_local_response_dispatch()
        );
        let has_single_direct_webdav_route =
            matches!(http_routes.as_slice(), [route] if route.supports_direct_webdav_dispatch());
        let has_single_cache_hit_route =
            matches!(http_routes.as_slice(), [route] if route.supports_raw_cache_hit_dispatch());
        let (health_shutdown, _) = watch::channel(());
        Ok(Self {
            http_routes,
            http_prefilter,
            has_single_plain_http_route,
            has_single_direct_local_response_route,
            has_single_direct_webdav_route,
            has_single_cache_hit_route,
            #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
            tls_routes,
            #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
            tls_prefilter,
            health_shutdown,
        })
    }

    pub(super) fn spawn_health_tasks(
        self: &Arc<Self>,
        reverse_name: Arc<str>,
        unhealthy_metric: Arc<str>,
        nameserver_ttl: Duration,
        query_timeout: Duration,
        ttl_fallback: Duration,
    ) {
        self.spawn_discovery_tasks(nameserver_ttl, query_timeout, ttl_fallback);
        let spawn_one = |route_kind: &'static str,
                         route_idx: usize,
                         pools: Vec<Arc<UpstreamEndpointSet>>,
                         trust: Option<Arc<CompiledUpstreamTlsTrust>>,
                         policy: HealthCheckRuntime,
                         lifecycle: EndpointLifecycleRuntime,
                         passive: Option<crate::reverse::health::PassiveHealthRuntime>,
                         reverse_name: Arc<str>,
                         unhealthy_metric: Arc<str>,
                         mut shutdown: watch::Receiver<()>| {
            tokio::spawn(async move {
                let route_idx_label = route_idx.to_string();
                let unhealthy_gauge = super::metrics::unhealthy_upstreams_gauge(
                    unhealthy_metric.as_ref(),
                    reverse_name.as_ref(),
                    route_kind,
                    route_idx_label.as_str(),
                );
                let draining_gauge = super::metrics::draining_upstreams_gauge(
                    reverse_name.as_ref(),
                    route_kind,
                    route_idx_label.as_str(),
                );
                let mut ticker = tokio::time::interval(policy.interval);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {}
                        res = shutdown.changed() => {
                            if res.is_err() {
                                break;
                            }
                            continue;
                        }
                    }
                    let mut upstreams = Vec::new();
                    for pool in &pools {
                        let endpoints = pool.endpoints();
                        upstreams.extend(endpoints.iter().cloned());
                    }
                    for upstream in &upstreams {
                        let probe = upstream.active_probe(&lifecycle, passive.as_ref());
                        let healthy = matches!(
                            timeout(
                                policy.timeout,
                                probe_upstream(
                                    &upstream.origin,
                                    policy.http.as_deref(),
                                    trust.as_deref(),
                                )
                            )
                            .await,
                            Ok(Ok(_))
                        );
                        if healthy {
                            upstream.mark_success(probe, &lifecycle, passive.as_ref());
                        } else {
                            upstream.mark_failure(&policy);
                        }
                    }
                    let unhealthy = upstreams
                        .iter()
                        .filter(|u| !u.is_healthy(now_millis()))
                        .count();
                    let draining = upstreams.iter().filter(|u| u.is_draining()).count();
                    unhealthy_gauge.set(unhealthy as f64);
                    draining_gauge.set(draining as f64);
                }
            });
        };

        for (idx, route) in self.http_routes.iter().enumerate() {
            let pools = route.health_upstream_pools();
            if pools.is_empty() {
                continue;
            }
            spawn_one(
                "http",
                idx,
                pools,
                route.upstream_trust.clone(),
                route.policy.health.clone(),
                route.policy.lifecycle.clone(),
                route.policy.passive_health.clone(),
                reverse_name.clone(),
                unhealthy_metric.clone(),
                self.health_shutdown.subscribe(),
            );
        }
        #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
        {
            for (idx, route) in self.tls_routes.iter().enumerate() {
                let pools = route.health_upstream_pools();
                if pools.is_empty() {
                    continue;
                }
                spawn_one(
                    "tls_passthrough",
                    idx,
                    pools,
                    None,
                    route.policy.health.clone(),
                    route.policy.lifecycle.clone(),
                    route.policy.passive_health.clone(),
                    reverse_name.clone(),
                    unhealthy_metric.clone(),
                    self.health_shutdown.subscribe(),
                );
            }
        }
    }

    fn spawn_discovery_tasks(
        self: &Arc<Self>,
        nameserver_ttl: Duration,
        query_timeout: Duration,
        ttl_fallback: Duration,
    ) {
        let pools = self
            .all_upstream_pools()
            .into_iter()
            .filter(|pool| !pool.discovery.is_empty())
            .collect::<Vec<_>>();
        for pool in pools {
            pool.spawn_discovery(
                self.health_shutdown.subscribe(),
                nameserver_ttl,
                query_timeout,
                ttl_fallback,
            );
        }
    }

    pub(super) fn try_for_each_candidate_route<E>(
        &self,
        ctx: MatchPrefilterContext<'_>,
        mut visitor: impl FnMut(usize, &HttpRoute) -> std::result::Result<bool, E>,
    ) -> std::result::Result<(), E> {
        let mut result = Ok(());
        self.http_prefilter.for_each_candidate(&ctx, |idx| {
            let Some(route) = self.http_routes.get(idx) else {
                return false;
            };
            match visitor(idx, route) {
                Ok(stop) => stop,
                Err(err) => {
                    result = Err(err);
                    true
                }
            }
        });
        result
    }

    pub(super) fn route_at(&self, idx: usize) -> Option<&HttpRoute> {
        self.http_routes.get(idx)
    }

    pub(super) fn single_plain_http_route(&self) -> Option<&HttpRoute> {
        self.has_single_plain_http_route
            .then(|| &self.http_routes[0])
    }

    pub(super) fn single_direct_webdav_route(&self) -> Option<&HttpRoute> {
        self.has_single_direct_webdav_route
            .then(|| &self.http_routes[0])
    }

    pub(super) fn single_cache_hit_route(&self) -> Option<&HttpRoute> {
        self.has_single_cache_hit_route
            .then(|| &self.http_routes[0])
    }

    pub(super) fn single_direct_local_response_route(&self) -> Option<&HttpRoute> {
        self.has_single_direct_local_response_route
            .then(|| &self.http_routes[0])
    }

    pub(super) fn single_http_route(&self) -> Option<&HttpRoute> {
        match self.http_routes.as_slice() {
            [route] => Some(route),
            _ => None,
        }
    }

    pub(super) fn mirror_targets(&self) -> Vec<String> {
        let mut targets = Vec::new();
        for route in &self.http_routes {
            for mirror in &route.mirrors {
                for endpoint in mirror.upstreams.endpoints().iter() {
                    targets.push(endpoint.target.clone());
                }
            }
        }
        targets
    }

    #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
    pub(super) fn select_tls_passthrough_upstream(
        &self,
        remote_ip: IpAddr,
        dst_port: u16,
        sni: Option<&str>,
    ) -> Option<TlsPassthroughUpstream<'_>> {
        // Deterministic hashing for stable selection across connections.
        let mut tls_seed = feed_ip(fnv_offset(), remote_ip);
        tls_seed = feed(tls_seed, &dst_port.to_be_bytes());
        if let Some(sni) = sni {
            tls_seed = feed(tls_seed, sni.as_bytes());
        }

        let ctx = RuleMatchContext {
            src_ip: Some(remote_ip),
            dst_port: Some(dst_port),
            host: None,
            sni,
            method: None,
            path: None,
            headers: None,
            user: None,
            user_groups: &[],
            device_id: None,
            posture: &[],
            tenant: None,
            auth_strength: None,
            idp: None,
            ..Default::default()
        };
        let prefilter_ctx = MatchPrefilterContext {
            method: None,
            dst_port: Some(dst_port),
            src_ip: Some(remote_ip),
            host: None,
            sni,
            path: None,
        };
        self.tls_prefilter.find_first(&prefilter_ctx, |idx| {
            let route = &self.tls_routes[idx];
            if route.matcher.matches(&ctx) {
                let sticky_seed = route.affinity.seed_tls_passthrough(remote_ip, sni);
                let endpoint = route.select_upstream(tls_seed, sticky_seed)?;
                let guard = endpoint
                    .reserve_if_recovering(route.policy.lifecycle.half_open)
                    .ok()?;
                return Some(TlsPassthroughUpstream {
                    endpoint,
                    policy: &route.policy,
                    guard,
                });
            }
            None
        })
    }

    fn all_upstream_pools(&self) -> Vec<Arc<UpstreamEndpointSet>> {
        let mut pools = Vec::new();
        for route in &self.http_routes {
            pools.extend(route.health_upstream_pools());
        }
        #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
        for route in &self.tls_routes {
            pools.extend(route.health_upstream_pools());
        }
        pools
    }
}

fn reverse_target_kind(target: &ReverseRouteTargetConfig) -> &'static str {
    match target {
        ReverseRouteTargetConfig::Upstream { .. } => "upstream",
        ReverseRouteTargetConfig::Weighted { .. } => "weighted",
        ReverseRouteTargetConfig::Ipc { .. } => "ipc",
        ReverseRouteTargetConfig::LocalResponse { .. } => "local_response",
        ReverseRouteTargetConfig::Webdav { .. } => "webdav",
    }
}

#[cfg(test)]
mod tests;
