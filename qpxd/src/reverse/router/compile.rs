use super::{DynamicDiscovery, MirrorTarget, UpstreamEndpointSet, WeightedBackend};
use crate::http::policy::response_policy::HttpResponseRuleEngine;
use anyhow::Result;
use qpx_core::config::{
    HttpResponseRuleConfig, ReverseRouteBackendConfig, UpstreamConfig, UpstreamDiscoveryConfig,
};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tokio::time::Duration;

use crate::reverse::health::{EndpointLifecycleRuntime, UpstreamEndpoint};
use crate::upstream::origin::{OriginEndpoint, discover_origin_endpoints};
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
            discovery.push(DynamicDiscovery {
                base_upstream: Arc::<str>::from(resolved.target.as_str()),
                config,
            });
            seed_endpoints.push(Arc::new(UpstreamEndpoint::new(resolved.target)));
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

/// Refresh every entry sequentially under its own `refresh_timeout_ms`
/// attempt budget, collecting one outcome per entry: a stalled or failing
/// entry records its own `Err` (or empty `Ok`, classified as a failure by the
/// caller) instead of discarding later entries' successes.
pub(super) async fn refresh_dynamic_upstreams(
    discovery: &[DynamicDiscovery],
) -> Vec<Result<(Vec<OriginEndpoint>, Duration)>> {
    refresh_dynamic_upstreams_with(discovery, |base, config| {
        Box::pin(discover_origin_endpoints(base, config))
    })
    .await
}

/// Per-entry refresh outcomes in discovery order, matching the forward
/// discovery scheduler's per-attempt budget: a stalled entry times out under
/// its own budget while later entries are still refreshed.
pub(super) async fn refresh_dynamic_upstreams_with<'a, F>(
    discovery: &'a [DynamicDiscovery],
    refresh_one: F,
) -> Vec<Result<(Vec<OriginEndpoint>, Duration)>>
where
    F: Fn(
        &'a str,
        &'a UpstreamDiscoveryConfig,
    )
        -> Pin<Box<dyn Future<Output = Result<(Vec<OriginEndpoint>, Duration)>> + Send + 'a>>,
{
    let mut outcomes = Vec::with_capacity(discovery.len());
    for entry in discovery {
        let budget = Duration::from_millis(entry.config.refresh_timeout_ms.max(1));
        let outcome = tokio::time::timeout(
            budget,
            refresh_one(entry.base_upstream.as_ref(), &entry.config),
        )
        .await
        .map_err(|_| anyhow::anyhow!("upstream discovery refresh timed out after {budget:?}"))
        .and_then(|inner| inner);
        outcomes.push(outcome);
    }
    outcomes
}

/// Per-entry reverse discovery state: the shared stale hold plus the last
/// good resolved endpoints for one named entry. Entries are independent: one
/// entry's expiry clears only its own last-good set.
pub(super) struct ReverseDiscoveryEntry {
    base_upstream: Arc<str>,
    stale_hold_ms: u64,
    interval_fallback: Duration,
    hold: DiscoveryStaleHold,
    last_good: Vec<OriginEndpoint>,
    normal_delay: Duration,
}

impl ReverseDiscoveryEntry {
    pub(super) fn new(base_upstream: Arc<str>, config: &UpstreamDiscoveryConfig) -> Self {
        let interval_fallback = Duration::from_millis(config.interval_ms.max(1));
        Self {
            base_upstream,
            stale_hold_ms: config.stale_hold_ms,
            interval_fallback,
            hold: DiscoveryStaleHold::new(),
            last_good: Vec::new(),
            normal_delay: interval_fallback,
        }
    }
}

/// Apply one refresh cycle's per-entry outcomes to the entry states and
/// return the flattened last-good sets of non-withdrawn entries for the
/// caller to feed through the existing reconcile path, so static endpoints
/// and healthy entries' endpoints survive one entry's expiry. Takes a synthetic
/// `now_ms` (the caller passes the same clock the reconcile path uses) so
/// tests need no sleeping.
///
/// Returns the endpoints to reconcile and store, or `None` when no entry has
/// ever had a valid answer and nothing was withdrawn: the pool keeps its seeds
/// instead of storing an empty combined set (unarmed-hold semantics, mirroring
/// forward discovery). The second element is the next wake delay: the minimum
/// over entries of the shared hold delay, so an armed deadline wakes on time
/// regardless of cadence or attempt budget.
pub(super) fn apply_reverse_discovery_outcomes(
    entries: &mut [ReverseDiscoveryEntry],
    outcomes: &[Result<(Vec<OriginEndpoint>, Duration)>],
    now_ms: u64,
) -> (Option<Vec<OriginEndpoint>>, Duration) {
    for (entry, outcome) in entries.iter_mut().zip(outcomes.iter()) {
        // Cycle start/wake check: an armed deadline that passed while waiting
        // withdraws this entry only, even if its refresh is still in flight.
        if entry.hold.withdraw_if_expired(now_ms) {
            entry.last_good.clear();
            warn!(
                base_upstream = %entry.base_upstream,
                stale_hold_ms = entry.stale_hold_ms,
                "reverse dynamic upstream discovery stale hold expired; withdrawing entry endpoints"
            );
        }
        match outcome {
            Ok((resolved, next_delay)) if !resolved.is_empty() => {
                entry.hold.on_valid(now_ms);
                entry.last_good = resolved.clone();
                entry.normal_delay = *next_delay;
            }
            Ok(_) => {
                // Empty answers carry no replacement: mirror forward and count
                // them as this entry's failed refresh.
                warn!(
                    base_upstream = %entry.base_upstream,
                    "reverse dynamic upstream discovery returned no endpoints"
                );
                if entry.hold.on_failure(now_ms, entry.stale_hold_ms) {
                    entry.last_good.clear();
                    warn!(
                        base_upstream = %entry.base_upstream,
                        stale_hold_ms = entry.stale_hold_ms,
                        "reverse dynamic upstream discovery stale hold expired; withdrawing entry endpoints"
                    );
                }
                entry.normal_delay = entry.interval_fallback;
            }
            Err(err) => {
                warn!(
                    error = ?err,
                    base_upstream = %entry.base_upstream,
                    "reverse dynamic upstream discovery failed"
                );
                if entry.hold.on_failure(now_ms, entry.stale_hold_ms) {
                    entry.last_good.clear();
                    warn!(
                        base_upstream = %entry.base_upstream,
                        stale_hold_ms = entry.stale_hold_ms,
                        "reverse dynamic upstream discovery stale hold expired; withdrawing entry endpoints"
                    );
                }
                entry.normal_delay = entry.interval_fallback;
            }
        }
    }
    let mut delay: Option<Duration> = None;
    for entry in entries.iter() {
        let candidate = entry
            .hold
            .delay(entry.normal_delay, now_ms, entry.stale_hold_ms);
        delay = Some(match delay {
            Some(current) => current.min(candidate),
            None => candidate,
        });
    }
    let delay = delay.unwrap_or_else(|| Duration::from_secs(30));
    let ever_valid = entries.iter().any(|entry| entry.hold.has_valid());
    let flattened: Vec<OriginEndpoint> = entries
        .iter()
        .filter(|entry| !entry.hold.is_withdrawn())
        .flat_map(|entry| entry.last_good.iter().cloned())
        .collect();
    if flattened.is_empty() && !ever_valid {
        return (None, delay);
    }
    (Some(flattened), delay)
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
