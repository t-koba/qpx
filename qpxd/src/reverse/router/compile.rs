use super::{DynamicDiscovery, MirrorTarget, UpstreamEndpointSet, WeightedBackend};
use crate::http::policy::response_policy::HttpResponseRuleEngine;
use anyhow::Result;
use qpx_core::config::{
    HttpResponseRuleConfig, ReverseRouteBackendConfig, UpstreamConfig, UpstreamDiscoveryConfig,
};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tokio::time::Duration;

use crate::reverse::health::{EndpointLifecycleRuntime, UpstreamEndpoint};
use crate::upstream::origin::OriginEndpoint;
use crate::upstream::pool::DiscoveryStaleHold;
use tracing::warn;

#[derive(Debug)]
struct ResolvedRouteUpstream {
    target: String,
    discovery: Option<UpstreamDiscoveryConfig>,
}

pub(super) fn compile_backends(
    upstreams: Vec<String>,
    backends: Vec<ReverseRouteBackendConfig>,
    upstream_configs: &HashMap<&str, &UpstreamConfig>,
    lifecycle: &EndpointLifecycleRuntime,
) -> Result<Vec<WeightedBackend>> {
    if !backends.is_empty() {
        return backends
            .into_iter()
            .map(|b| {
                Ok(WeightedBackend {
                    weight: b.weight,
                    upstreams: compile_upstream_pool(
                        b.upstreams,
                        upstream_configs,
                        false,
                        lifecycle,
                    )?,
                    rr_counter: AtomicUsize::new(0),
                })
            })
            .collect();
    }
    if upstreams.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![WeightedBackend {
        weight: 1,
        upstreams: compile_upstream_pool(upstreams, upstream_configs, false, lifecycle)?,
        rr_counter: AtomicUsize::new(0),
    }])
}

pub(super) fn compile_mirrors(
    mirrors: Vec<qpx_core::config::ReverseRouteMirrorConfig>,
    upstream_configs: &HashMap<&str, &UpstreamConfig>,
    lifecycle: &EndpointLifecycleRuntime,
) -> Result<Vec<MirrorTarget>> {
    mirrors
        .into_iter()
        .map(|m| {
            Ok(MirrorTarget {
                percent: m.percent,
                max_mirror_body_bytes: m.max_mirror_body_bytes,
                upstreams: compile_upstream_pool(m.upstreams, upstream_configs, false, lifecycle)?,
                rr_counter: AtomicUsize::new(0),
            })
        })
        .collect()
}

pub(super) fn compile_response_rules(
    rules: &[HttpResponseRuleConfig],
) -> Result<Option<Arc<HttpResponseRuleEngine>>> {
    Ok(HttpResponseRuleEngine::new(rules)?.map(Arc::new))
}

pub(super) fn compile_upstream_pool(
    upstream_refs: Vec<String>,
    upstream_configs: &HashMap<&str, &UpstreamConfig>,
    allow_authority: bool,
    lifecycle: &EndpointLifecycleRuntime,
) -> Result<Arc<UpstreamEndpointSet>> {
    let mut static_endpoints = Vec::new();
    let mut seed_endpoints = Vec::new();
    let mut discovery = Vec::new();

    for upstream_ref in upstream_refs {
        let resolved =
            resolve_route_upstream(upstream_ref.as_str(), upstream_configs, allow_authority)?;
        if let Some(config) = resolved.discovery {
            if let Some(origin) = discovery_seed(&resolved.target, &config) {
                seed_endpoints.push(Arc::new(UpstreamEndpoint::from_origin(origin)));
            }
            discovery.push(DynamicDiscovery {
                base_upstream: Arc::<str>::from(resolved.target.as_str()),
                config,
            });
        } else {
            let endpoint = Arc::new(UpstreamEndpoint::new(resolved.target));
            static_endpoints.push(endpoint.clone());
            seed_endpoints.push(endpoint);
        }
    }

    Ok(UpstreamEndpointSet::new(
        static_endpoints,
        seed_endpoints,
        discovery,
        lifecycle.clone(),
    ))
}

pub(crate) fn passthrough_targets(
    refs: &[String],
    configs: &[UpstreamConfig],
) -> Result<Vec<String>> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let upstreams = configs.iter().map(|cfg| (cfg.name.as_str(), cfg)).collect();
    refs.iter()
        .map(|name| {
            let resolved = resolve_route_upstream(name, &upstreams, true)?;
            if resolved.discovery.is_some() {
                anyhow::bail!(
                    "http3.passthrough_upstreams requires static upstreams; {name} uses discovery"
                );
            }
            Ok(resolved.target)
        })
        .collect()
}

fn resolve_route_upstream(
    upstream_ref: &str,
    upstream_configs: &HashMap<&str, &UpstreamConfig>,
    allow_authority: bool,
) -> Result<ResolvedRouteUpstream> {
    if upstream_ref.contains("://") {
        return Ok(ResolvedRouteUpstream {
            target: upstream_ref.to_string(),
            discovery: None,
        });
    }
    if allow_authority
        && (upstream_ref.contains(':') || upstream_ref.starts_with('['))
        && qpx_http::protocol::address::parse_authority_host_port(upstream_ref, 443).is_some()
    {
        return Ok(ResolvedRouteUpstream {
            target: upstream_ref.to_string(),
            discovery: None,
        });
    }
    let upstream = upstream_configs
        .get(upstream_ref)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("unknown upstream reference: {}", upstream_ref))?;
    Ok(ResolvedRouteUpstream {
        target: upstream.url.clone(),
        discovery: upstream.discovery.clone(),
    })
}

pub(super) type DiscoveryOutcome = Result<(Vec<OriginEndpoint>, Duration)>;

pub(super) async fn bounded_refresh(
    refresh: impl Future<Output = DiscoveryOutcome>,
    budget: Duration,
    remaining: Option<Duration>,
) -> DiscoveryOutcome {
    let limit = remaining.map_or(budget, |hold| hold.min(budget));
    // An already due hold must withdraw even if the lookup is immediately ready.
    if !limit.is_zero() {
        tokio::select! {
            biased;
            _ = tokio::time::sleep(limit) => {},
            outcome = refresh => return outcome,
        }
    }
    anyhow::bail!("upstream discovery refresh timed out after {limit:?}")
}

/// Per-entry reverse discovery state: the shared stale hold plus the last
/// good resolved endpoints for one named entry. Entries are independent: one
/// entry's expiry clears only its own last-good set.
pub(super) struct ReverseDiscoveryEntry {
    base_upstream: Arc<str>,
    stale_hold_ms: u64,
    interval_fallback: Duration,
    hold: DiscoveryStaleHold,
    published: Vec<OriginEndpoint>,
    normal_delay: Duration,
}

fn discovery_seed(target: &str, config: &UpstreamDiscoveryConfig) -> Option<OriginEndpoint> {
    config
        .nameservers
        .is_none()
        .then(|| OriginEndpoint::direct(target))
}

impl ReverseDiscoveryEntry {
    pub(super) fn new(base_upstream: Arc<str>, config: &UpstreamDiscoveryConfig) -> Self {
        let interval_fallback = Duration::from_millis(config.interval_ms.max(1));
        Self {
            published: discovery_seed(&base_upstream, config).into_iter().collect(),
            base_upstream,
            stale_hold_ms: config.stale_hold_ms,
            interval_fallback,
            hold: DiscoveryStaleHold::new(),
            normal_delay: Duration::ZERO,
        }
    }

    /// Schedules one attempt for entry `index`: sleep the hold-capped delay,
    /// then bound the refresh by `min(refresh_timeout_ms, remaining hold)`.
    ///
    /// All hold/deadline math runs on the caller's monotonic `clock` (the same
    /// base forward discovery uses): the deadline is captured from `now_ms`
    /// and re-measured with `clock()` after the wake, so a wall-clock step
    /// can neither stretch the hold past its deadline nor arm it in the
    /// future. Lifecycle timestamps applied at reconcile keep their own
    /// (wall) clock; only this scheduling math is monotonic.
    pub(super) fn schedule<'a, N, R>(
        &self,
        index: usize,
        discovery: &'a DynamicDiscovery,
        refresh: R,
        now_ms: u64,
        clock: Arc<N>,
    ) -> impl Future<Output = (usize, DiscoveryOutcome)> + Send + use<'a, N, R>
    where
        N: Fn() -> u64 + Send + Sync + 'static,
        R: Future<Output = DiscoveryOutcome> + Send + 'a,
    {
        let deadline = self
            .hold
            .remaining_ms(now_ms)
            .map(|ms| now_ms.saturating_add(ms));
        let wake = tokio::time::sleep(self.delay(now_ms));
        let budget = Duration::from_millis(discovery.config.refresh_timeout_ms.max(1));
        async move {
            wake.await;
            let remaining = deadline.map(|ms| Duration::from_millis(ms.saturating_sub(clock())));
            let outcome = bounded_refresh(refresh, budget, remaining).await;
            (index, outcome)
        }
    }

    pub(super) fn delay(&self, now_ms: u64) -> Duration {
        self.hold
            .delay(self.normal_delay, now_ms, self.stale_hold_ms)
    }

    /// Applies one entry outcome, returning whether the entry's published
    /// membership contribution changed (and the pool must be reflattened).
    /// Successful refreshes with an identical endpoint set, failures/empties
    /// within an unexpired hold, and failures while already withdrawn only
    /// move scheduling state, so they return false and the caller skips
    /// `discovery_origins`/reconcile/publish for them. Membership changes
    /// (first valid answer, changed endpoint set, hold expiry) and recoveries
    /// return true.
    pub(super) fn apply(&mut self, outcome: &DiscoveryOutcome, now_ms: u64) -> bool {
        match outcome {
            Ok((resolved, next_delay)) if !resolved.is_empty() => {
                let changed = !self.hold.has_valid()
                    || self.hold.is_withdrawn()
                    || self.published != *resolved;
                self.hold.on_valid(now_ms);
                self.published = resolved.clone();
                self.normal_delay = *next_delay;
                return changed;
            }
            Ok(_) => warn!(base_upstream = %self.base_upstream,
                "reverse dynamic upstream discovery returned no endpoints"),
            Err(err) => warn!(error = ?err, base_upstream = %self.base_upstream,
                "reverse dynamic upstream discovery failed"),
        }
        self.normal_delay = self.interval_fallback;
        if self.hold.on_failure(now_ms, self.stale_hold_ms) {
            self.published.clear();
            warn!(base_upstream = %self.base_upstream, stale_hold_ms = self.stale_hold_ms,
                "reverse dynamic upstream discovery stale hold expired; withdrawing entry endpoints");
            return true;
        }
        false
    }
}

pub(super) fn discovery_origins(entries: &[ReverseDiscoveryEntry]) -> Vec<OriginEndpoint> {
    entries
        .iter()
        .flat_map(|entry| entry.published.iter().cloned())
        .collect()
}

pub(super) fn select_weighted_backend_idx(
    backends: &[WeightedBackend],
    seed: u64,
) -> Option<usize> {
    if backends.is_empty() {
        return None;
    }
    if backends.len() == 1 {
        return (backends[0].weight != 0).then_some(0);
    }
    let total = backends.iter().map(|b| b.weight as u64).sum::<u64>();
    if total == 0 {
        return None;
    }
    let pick = seed % total;
    let mut acc = 0u64;
    for (idx, backend) in backends.iter().enumerate() {
        acc = acc.saturating_add(backend.weight as u64);
        if pick < acc {
            return Some(idx);
        }
    }
    Some(backends.len().saturating_sub(1))
}
