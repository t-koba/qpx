use super::{ReverseCacheInput, ReverseCacheOutcome, ReverseCacheState};
use crate::http::capture::cache_flow::{
    CacheLookupDecision, CacheWritebackContext, clone_request_head_for_revalidation,
    lookup_with_deferred_snapshot, lookup_with_revalidation,
    prepare_background_revalidation_request, process_upstream_response_for_cache,
};
use crate::http::dispatch::{
    DispatchAuditContext, DispatchCacheCollapseOutcome, DispatchCacheDecisionInput,
    DispatchCollapsedCacheDecisionInput, DispatchOutcome, QueryCacheKeyPrepareError,
    cache_decision_is_hit, dispatch_cache_collapse_continue, dispatch_cache_collapse_response,
    finalize_dispatch_cache_decision, finalize_dispatch_collapsed_cache_decision,
    incremental_refused_response, prepare_query_aware_cache_key_pair, record_cache_lookup_duration,
    record_cache_lookup_result,
};
use crate::reverse::router::HttpRoute;
use crate::runtime;
use crate::runtime::Runtime;
use crate::upstream::origin::{OriginEndpoint, proxy_http_with_receipt};
use anyhow::{Result, anyhow};
use hyper::Method;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::http_message::Response;
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::body::Body;
use qpxd_cache::CacheRequestKey;
use std::sync::Arc;
use std::time::Instant;
use tokio::time::{Duration, timeout};

fn incremental_refused_outcome(
    request_method: &Method,
    request_version: http::Version,
    proxy_name: &str,
    audit_ctx: &DispatchAuditContext,
) -> Result<ReverseCacheOutcome> {
    Ok(ReverseCacheOutcome::Response(Box::new(
        incremental_refused_response(request_method, request_version, proxy_name, Some(audit_ctx))?,
    )))
}

pub(super) async fn prepare_reverse_cache(
    input: ReverseCacheInput<'_>,
) -> Result<ReverseCacheOutcome> {
    let ReverseCacheInput {
        mut req,
        runtime,
        state,
        route,
        conn,
        request_method,
        request_version,
        proxy_name,
        route_headers,
        request_cache_policy,
        override_upstream,
        seed,
        sticky_seed,
        route_timeout,
        http_modules,
        audit_ctx,
    } = input;
    if request_cache_policy.is_none() {
        return Ok(ReverseCacheOutcome::Continue(ReverseCacheState {
            req,
            request_headers_snapshot: None,
            cache_lookup_key: None,
            cache_target_key: None,
            revalidation_state: None,
            cache_collapse_guard: None,
        }));
    }
    let cache_default_scheme = if conn.tls_terminated { "https" } else { "http" };
    let max_body_bytes = route.plan.streaming.max_request_body_bytes;
    let body_read_timeout = Duration::from_millis(route.plan.streaming.body_read_timeout_ms);
    let (buffered, cache_lookup_key, cache_target_key) = match prepare_query_aware_cache_key_pair(
        req,
        request_cache_policy,
        cache_default_scheme,
        max_body_bytes,
        body_read_timeout,
    )
    .await
    {
        Ok(keys) => keys,
        Err(QueryCacheKeyPrepareError::IncrementalRefused) => {
            return incremental_refused_outcome(
                request_method,
                request_version,
                proxy_name,
                audit_ctx,
            );
        }
        Err(error) => return Err(error.into()),
    };
    req = buffered;
    let mut request_headers_snapshot = None;
    let mut revalidation_state = None;
    if let (Some(_), Some(policy)) = (cache_lookup_key.as_ref(), request_cache_policy) {
        let outcome = reverse_cache_lookup(
            &mut req,
            ReverseCacheLookupInput {
                runtime,
                state,
                route,
                request_method,
                request_version,
                proxy_name,
                route_headers,
                plan: &route.plan,
                policy,
                cache_lookup_key: cache_lookup_key.as_ref(),
                cache_target_key: cache_target_key.as_ref(),
                override_upstream,
                seed,
                sticky_seed,
                route_timeout,
                http_modules,
                audit_ctx,
            },
        )
        .await?;
        match outcome {
            ReverseCacheLookupOutcome::Response(response) => {
                return Ok(ReverseCacheOutcome::Response(response));
            }
            ReverseCacheLookupOutcome::Continue(continuation) => {
                revalidation_state = continuation.revalidation_state;
                request_headers_snapshot = Some(continuation.request_headers_snapshot);
            }
        }
    }
    let collapse = reverse_cache_collapse(
        &mut req,
        ReverseCacheCollapseInput {
            state,
            request_method,
            request_version,
            proxy_name,
            route_headers,
            plan: &route.plan,
            request_cache_policy,
            request_headers_snapshot: request_headers_snapshot.as_ref(),
            cache_lookup_key: cache_lookup_key.as_ref(),
            route_timeout,
            http_modules,
            audit_ctx,
            revalidation_state,
        },
    )
    .await?;
    let (revalidation_state, guard) = match collapse {
        DispatchCacheCollapseOutcome::Response(response) => {
            return Ok(ReverseCacheOutcome::Response(response));
        }
        DispatchCacheCollapseOutcome::Continue {
            revalidation_state,
            guard,
        } => (revalidation_state.map(|state| *state), guard),
    };
    Ok(ReverseCacheOutcome::Continue(ReverseCacheState {
        req,
        request_headers_snapshot,
        cache_lookup_key,
        cache_target_key,
        revalidation_state,
        cache_collapse_guard: guard,
    }))
}

struct ReverseCacheLookupInput<'a> {
    runtime: &'a Runtime,
    state: &'a Arc<runtime::RuntimeState>,
    route: &'a HttpRoute,
    request_method: &'a Method,
    request_version: http::Version,
    proxy_name: &'a str,
    route_headers: Option<&'a CompiledHeaderControl>,
    plan: &'a crate::runtime::ExecutionPlan,
    policy: &'a qpx_core::config::CachePolicyConfig,
    cache_lookup_key: Option<&'a CacheRequestKey>,
    cache_target_key: Option<&'a CacheRequestKey>,
    override_upstream: Option<&'a str>,
    seed: u64,
    sticky_seed: u64,
    route_timeout: Duration,
    http_modules: &'a mut crate::http::modules::HttpModuleExecution,
    audit_ctx: &'a DispatchAuditContext,
}

enum ReverseCacheLookupOutcome {
    Response(Box<Response<Body>>),
    Continue(Box<ReverseCacheContinuation>),
}

struct ReverseCacheContinuation {
    revalidation_state: Option<qpxd_cache::RevalidationState>,
    request_headers_snapshot: OwnerRequest<()>,
}

async fn reverse_cache_lookup(
    req: &mut OwnerRequest<Body>,
    input: ReverseCacheLookupInput<'_>,
) -> Result<ReverseCacheLookupOutcome> {
    let ReverseCacheLookupInput {
        runtime,
        state,
        route,
        request_method,
        request_version,
        proxy_name,
        route_headers,
        plan,
        policy,
        cache_lookup_key,
        cache_target_key,
        override_upstream,
        seed,
        sticky_seed,
        route_timeout,
        http_modules,
        audit_ctx,
    } = input;
    let lookup_started = qpx_observability::metrics_enabled().then(Instant::now);
    let lookup_result = lookup_with_deferred_snapshot(
        req,
        cache_lookup_key,
        Some(policy),
        &state.cache.backends,
        &state.cache.background_revalidations,
        state.messages.cache_miss.as_str(),
    )
    .await;
    if let Some(started) = lookup_started {
        record_cache_lookup_duration(audit_ctx.kind, started.elapsed());
    }
    let lookup_result = lookup_result?;
    let lookup_decision = lookup_result.decision;
    let revalidation_state = lookup_result.revalidation_state;
    let request_headers_snapshot = lookup_result.request_head_snapshot;
    if !http_modules.is_empty() {
        http_modules
            .on_cache_lookup(cache_decision_is_hit(&lookup_decision))
            .await?;
    }
    let response_version = Some(request_version);
    match &lookup_decision {
        CacheLookupDecision::Hit(_) | CacheLookupDecision::OnlyIfCachedMiss(_) => {}
        CacheLookupDecision::StaleWhileRevalidate(_, state) => {
            let snapshot = request_headers_snapshot
                .as_ref()
                .ok_or_else(|| anyhow!("stale cache response is missing request headers"))?;
            maybe_spawn_reverse_revalidation(
                req,
                ReverseRevalidationInput {
                    runtime,
                    route,
                    request_method,
                    policy,
                    snapshot,
                    lookup_key: cache_lookup_key,
                    target_key: cache_target_key,
                    override_upstream,
                    seed,
                    sticky_seed,
                    route_timeout,
                    proxy_name,
                    state: state.as_ref().clone(),
                },
            );
        }
        CacheLookupDecision::Miss => {
            record_cache_lookup_result(audit_ctx.kind, "miss");
            let request_headers_snapshot = request_headers_snapshot
                .ok_or_else(|| anyhow!("cache miss is missing request headers"))?;
            return Ok(ReverseCacheLookupOutcome::Continue(Box::new(
                ReverseCacheContinuation {
                    revalidation_state,
                    request_headers_snapshot,
                },
            )));
        }
    }
    let response = finalize_dispatch_cache_decision(DispatchCacheDecisionInput {
        decision: lookup_decision,
        hit_outcome: DispatchOutcome::CacheHit,
        stale_outcome: DispatchOutcome::CacheStale,
        plan,
        request_method,
        response_version,
        proxy_name,
        headers: route_headers,
        http_modules,
        audit: audit_ctx,
    })
    .await?;
    Ok(match response {
        Some(response) => ReverseCacheLookupOutcome::Response(Box::new(response)),
        None => ReverseCacheLookupOutcome::Continue(Box::new(ReverseCacheContinuation {
            revalidation_state,
            request_headers_snapshot: request_headers_snapshot
                .ok_or_else(|| anyhow!("cache continuation is missing request headers"))?,
        })),
    })
}

struct ReverseRevalidationInput<'a> {
    runtime: &'a Runtime,
    route: &'a HttpRoute,
    request_method: &'a Method,
    policy: &'a qpx_core::config::CachePolicyConfig,
    snapshot: &'a OwnerRequest<()>,
    lookup_key: Option<&'a CacheRequestKey>,
    target_key: Option<&'a CacheRequestKey>,
    override_upstream: Option<&'a str>,
    seed: u64,
    sticky_seed: u64,
    route_timeout: Duration,
    proxy_name: &'a str,
    state: qpxd_cache::RevalidationState,
}

fn maybe_spawn_reverse_revalidation(req: &OwnerRequest<Body>, input: ReverseRevalidationInput<'_>) {
    let ReverseRevalidationInput {
        runtime,
        route,
        request_method,
        policy,
        snapshot,
        lookup_key,
        target_key,
        override_upstream,
        seed,
        sticky_seed,
        route_timeout,
        proxy_name,
        state,
    } = input;
    if *request_method != Method::GET || route.ipc.is_some() {
        return;
    }
    let Some(lookup_key) = lookup_key else {
        return;
    };
    let Some(target_key) = target_key else {
        return;
    };
    let (target, probe) = if let Some(target) = override_upstream {
        (OriginEndpoint::direct(target), None)
    } else {
        let Some(endpoint) = route.select_upstream(seed, sticky_seed) else {
            return;
        };
        let Ok(probe) = endpoint.reserve_if_recovering(route.policy.lifecycle.half_open) else {
            return;
        };
        (endpoint.origin.clone(), probe)
    };
    if target.upstream.starts_with("ipc://") || target.upstream.starts_with("ipc+unix://") {
        return;
    }
    let Some(guard) = state.begin_background_revalidation() else {
        return;
    };
    let runtime_state = runtime.state();
    let proxy_name = proxy_name.to_string();
    let policy = policy.clone();
    let snapshot = clone_request_head_for_revalidation(snapshot);
    let lookup_key = lookup_key.clone();
    let target_key = target_key.clone();
    let upstream_trust = route.upstream_trust.clone();
    let mut bg_req = clone_request_head_for_revalidation(req);
    prepare_background_revalidation_request(&mut bg_req, &state);
    let bg_req = bg_req.map_body(|()| Body::empty());
    let pools = runtime_state.pools.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let _probe = probe;
        let started = tokio::time::Instant::now();
        let resp = timeout(
            route_timeout,
            proxy_http_with_receipt(
                &pools,
                bg_req,
                &target,
                proxy_name.as_str(),
                upstream_trust.as_deref(),
                Some(started),
            ),
        )
        .await;
        let Ok(Ok((resp, response_receipt))) = resp else {
            return;
        };
        let refreshed = process_upstream_response_for_cache(
            resp,
            CacheWritebackContext {
                request_snapshot: &snapshot,
                response_receipt,
                cache_target_key: Some(&target_key),
                cache_lookup_key: Some(&lookup_key),
                cache_policy: Some(&policy),
                revalidation_state: Some(state),
                request_collapse_guard: None,
                body_read_timeout: runtime_state
                    .plan
                    .limits
                    .timeouts
                    .upstream_body_read_timeout(),
                writeback_admission: &runtime_state.cache.writeback_admission,
                backends: &runtime_state.cache.backends,
            },
        )
        .await;
        // Dropping the primary response body aborts the cache writeback
        // mirror; drain it so the refreshed representation is published.
        if let Ok(response) = refreshed {
            let _ = qpx_http::body::to_bytes(response.into_head_and_body().1).await;
        }
    });
}

struct ReverseCacheCollapseInput<'a> {
    state: &'a Arc<runtime::RuntimeState>,
    request_method: &'a Method,
    request_version: http::Version,
    proxy_name: &'a str,
    route_headers: Option<&'a CompiledHeaderControl>,
    plan: &'a crate::runtime::ExecutionPlan,
    request_cache_policy: Option<&'a qpx_core::config::CachePolicyConfig>,
    request_headers_snapshot: Option<&'a OwnerRequest<()>>,
    cache_lookup_key: Option<&'a CacheRequestKey>,
    route_timeout: Duration,
    http_modules: &'a mut crate::http::modules::HttpModuleExecution,
    audit_ctx: &'a DispatchAuditContext,
    revalidation_state: Option<qpxd_cache::RevalidationState>,
}

async fn reverse_cache_collapse(
    req: &mut OwnerRequest<Body>,
    input: ReverseCacheCollapseInput<'_>,
) -> Result<DispatchCacheCollapseOutcome> {
    let ReverseCacheCollapseInput {
        state,
        request_method,
        request_version,
        proxy_name,
        route_headers,
        plan,
        request_cache_policy,
        request_headers_snapshot,
        cache_lookup_key,
        route_timeout,
        http_modules,
        audit_ctx,
        mut revalidation_state,
    } = input;
    if *request_method != Method::GET {
        return Ok(dispatch_cache_collapse_continue(revalidation_state, None));
    }
    let (Some(snapshot), Some(policy), Some(lookup_key)) = (
        request_headers_snapshot,
        request_cache_policy,
        cache_lookup_key,
    ) else {
        return Ok(dispatch_cache_collapse_continue(revalidation_state, None));
    };
    match state.cache.begin_request_collapse(lookup_key) {
        qpxd_cache::RequestCollapseJoin::Leader(guard) => Ok(dispatch_cache_collapse_continue(
            revalidation_state,
            Some(guard),
        )),
        qpxd_cache::RequestCollapseJoin::Follower(mut waiter) => {
            if !waiter.wait(route_timeout).await {
                return Ok(dispatch_cache_collapse_continue(revalidation_state, None));
            }
            let (decision, state_update) = lookup_with_revalidation(
                req,
                snapshot,
                Some(lookup_key),
                Some(policy),
                &state.cache.backends,
                &state.cache.background_revalidations,
                state.messages.cache_miss.as_str(),
            )
            .await?;
            revalidation_state = state_update;
            if !http_modules.is_empty() {
                http_modules
                    .on_cache_lookup(cache_decision_is_hit(&decision))
                    .await?;
            }
            match reverse_cache_collapse_response(ReverseCacheCollapseResponseInput {
                decision,
                request_method,
                request_version,
                proxy_name,
                route_headers,
                plan,
                http_modules,
                audit_ctx,
            })
            .await?
            {
                Some(response) => Ok(dispatch_cache_collapse_response(response)),
                None => Ok(dispatch_cache_collapse_continue(revalidation_state, None)),
            }
        }
    }
}

struct ReverseCacheCollapseResponseInput<'a> {
    decision: CacheLookupDecision,
    request_method: &'a Method,
    request_version: http::Version,
    proxy_name: &'a str,
    route_headers: Option<&'a CompiledHeaderControl>,
    plan: &'a crate::runtime::ExecutionPlan,
    http_modules: &'a mut crate::http::modules::HttpModuleExecution,
    audit_ctx: &'a DispatchAuditContext,
}

async fn reverse_cache_collapse_response(
    input: ReverseCacheCollapseResponseInput<'_>,
) -> Result<Option<Response<Body>>> {
    finalize_dispatch_collapsed_cache_decision(DispatchCollapsedCacheDecisionInput {
        decision: input.decision,
        plan: input.plan,
        request_method: input.request_method,
        response_version: Some(input.request_version),
        proxy_name: input.proxy_name,
        headers: input.route_headers,
        http_modules: input.http_modules,
        audit: input.audit_ctx,
    })
    .await
}

#[cfg(test)]
mod query_cache_tests {
    use super::*;
    use crate::http::dispatch::cache::buffer_query_for_cache_key;
    use http::header::{CONTENT_LOCATION, CONTENT_TYPE};
    use hyper::Request;
    use qpx_core::http_message::Request as OwnerRequest;

    async fn digest(content_type: &str, body: &'static str) -> String {
        digest_with_location(content_type, body, None).await
    }

    async fn digest_with_location(
        content_type: &str,
        body: &'static str,
        content_location: Option<&str>,
    ) -> String {
        let mut builder = Request::builder()
            .method(Method::QUERY)
            .uri("https://example.com/search")
            .header(CONTENT_TYPE, content_type);
        if let Some(content_location) = content_location {
            builder = builder.header(CONTENT_LOCATION, content_location);
        }
        let request = OwnerRequest::from_http(builder.body(Body::from(body)).unwrap());
        buffer_query_for_cache_key(request, 1024, std::time::Duration::from_secs(1))
            .await
            .unwrap()
            .1
    }

    #[test]
    fn reverse_incremental_refusal_is_not_implemented_with_proxy_status_error() {
        let audit = DispatchAuditContext::new(
            None,
            crate::http::dispatch::ProxyKind::Reverse,
            None,
            "127.0.0.1:0".parse().unwrap(),
            Method::QUERY,
            None,
            Default::default(),
        );
        let outcome = incremental_refused_outcome(
            &Method::QUERY,
            http::Version::HTTP_11,
            "edge.test",
            &audit,
        )
        .expect("refusal response");
        let ReverseCacheOutcome::Response(response) = outcome else {
            panic!("incremental refusal must produce a response, not continue");
        };
        assert_eq!(response.status(), http::StatusCode::NOT_IMPLEMENTED);
        let name = qpx_core::http_message::OrdinaryHeaderName::try_from("proxy-status")
            .expect("ordinary field name");
        let value =
            qpx_core::http_message::OrdinaryHeaderMut::ordinary_values(response.headers(), &name)
                .next()
                .expect("proxy-status field");
        assert_eq!(
            value.to_str().expect("field text"),
            "edge.test;error=incremental_refused"
        );
    }

    #[tokio::test]
    async fn query_cache_key_buffering_preserves_trailers() {
        // A QUERY body carrying trailers (e.g. Content-Digest as a trailer)
        // must reach upstream intact after cache-key buffering.
        let mut trailer_map = http::HeaderMap::new();
        trailer_map.insert(
            "content-digest",
            "sha-512=:probe:".parse().expect("trailer value"),
        );
        let request = OwnerRequest::from_http(
            Request::builder()
                .method(Method::QUERY)
                .uri("https://example.com/search")
                .header(CONTENT_TYPE, "application/sql")
                .header("trailer", "content-digest")
                .body(Body::replay(
                    bytes::Bytes::from_static(b"select 1"),
                    Some(trailer_map),
                ))
                .unwrap(),
        );
        let (replayed, _) =
            buffer_query_for_cache_key(request, 1024, std::time::Duration::from_secs(1))
                .await
                .unwrap();
        let (_, mut replayed) = replayed.into_head_and_body();
        let mut content = Vec::new();
        while let Some(chunk) = replayed.data().await {
            content.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(content, b"select 1");
        let trailers = replayed.trailers().await.unwrap().expect("trailers");
        assert_eq!(
            trailers
                .get("content-digest")
                .expect("content-digest trailer"),
            "sha-512=:probe:"
        );
    }

    #[tokio::test]
    async fn query_cache_key_buffering_applies_body_read_timeout() {
        // A stalled QUERY body must fail closed on the selected read timeout
        // instead of waiting for the ingress-layer bound.
        let (_sender, body) = Body::channel();
        let request = OwnerRequest::from_http(
            Request::builder()
                .method(Method::QUERY)
                .uri("https://example.com/search")
                .header(CONTENT_TYPE, "application/sql")
                .body(body)
                .unwrap(),
        );
        let err = buffer_query_for_cache_key(request, 1024, std::time::Duration::from_millis(50))
            .await
            .expect_err("stalled body must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn query_cache_digest_includes_content_and_representation_metadata() {
        let first = digest("application/sql", "select 1").await;
        assert_ne!(first, digest("application/sql", "select 2").await);
        assert_ne!(first, digest("text/plain", "select 1").await);
        assert_eq!(first, digest("application/sql", "select 1").await);
    }

    #[tokio::test]
    async fn query_cache_digest_includes_content_location() {
        let first = digest_with_location("application/sql", "select 1", Some("/queries/a")).await;
        let other_location =
            digest_with_location("application/sql", "select 1", Some("/queries/b")).await;
        let same_location =
            digest_with_location("application/sql", "select 1", Some("/queries/a")).await;
        let absent_location = digest("application/sql", "select 1").await;
        assert_ne!(first, other_location);
        assert_eq!(first, same_location);
        assert_ne!(first, absent_location);
    }
}
