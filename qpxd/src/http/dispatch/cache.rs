use super::super::body::size::io::{read_body_data, read_body_trailers};
use super::{DispatchAuditContext, DispatchOutcome, annotate_dispatch_response};
use crate::http::capture::cache_flow::{
    CacheWritebackContext, process_upstream_response_for_cache,
};
use crate::http::protocol::l7::finalize_response_with_headers_in_place;
use crate::http::response_carrier::ResponseCarrier;
use anyhow::{Result, anyhow};
use http::header::{CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_TYPE};
use http_body::Body as HttpBody;
use hyper::Method;
use qpx_core::http_message::{
    OrdinaryHeaderMut, OrdinaryHeaderName, Request as OwnerRequest, Response as OwnerResponse,
};
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::body::Body;
use qpxd_cache::CacheRequestKey;
use sha2::{Digest, Sha256};
use std::time::Duration;
use thiserror::Error;

/// Outcome of preparing cache keys when a request asks for incremental
/// forwarding. Refusal is distinct from an ordinary buffering failure so the
/// two dispatch call sites can return RFC 10036 Sec 4.1's 501 error instead of
/// a generic 500.
#[derive(Debug, Error)]
pub(crate) enum QueryCacheKeyPrepareError {
    #[error("incremental forwarding refused")]
    IncrementalRefused,
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

/// RFC 10036 Sec 3: only a Boolean true Structured Field Item requests
/// incremental forwarding. Absent, false, non-Boolean, malformed or repeated
/// fields are ignored.
pub(crate) fn requests_incremental(req: &OwnerRequest<Body>) -> bool {
    let Ok(name) = OrdinaryHeaderName::try_from("incremental") else {
        return false;
    };
    let mut values = req.headers().ordinary_values(&name);
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(item) = qpx_http::structured_fields::parse_item(value.as_bytes()) else {
        return false;
    };
    matches!(
        item.bare_item,
        qpx_http::structured_fields::BareItem::Boolean(true)
    )
}

pub(crate) enum DispatchCacheLookupOutcome {
    // Both payloads are large (`OwnerResponse<Body>` and a `RevalidationState` embedding a
    // `CachedResponseEnvelope`); box them so the variants stay balanced, matching
    // `DispatchCacheCollapseOutcome` below.
    Response(Box<OwnerResponse<Body>>),
    Continue(Option<Box<qpxd_cache::RevalidationState>>),
}

pub(crate) enum DispatchCacheCollapseOutcome<R = OwnerResponse<Body>> {
    Response(Box<R>),
    Continue {
        revalidation_state: Option<Box<qpxd_cache::RevalidationState>>,
        guard: Option<qpxd_cache::RequestCollapseGuard>,
    },
}

pub(crate) fn dispatch_cache_collapse_continue<R>(
    revalidation_state: Option<qpxd_cache::RevalidationState>,
    guard: Option<qpxd_cache::RequestCollapseGuard>,
) -> DispatchCacheCollapseOutcome<R> {
    DispatchCacheCollapseOutcome::Continue {
        revalidation_state: revalidation_state.map(Box::new),
        guard,
    }
}

pub(crate) fn dispatch_cache_collapse_response<R>(response: R) -> DispatchCacheCollapseOutcome<R> {
    DispatchCacheCollapseOutcome::Response(Box::new(response))
}

/// Buffers a QUERY request body and derives its RFC 10008 Sec 2.7 cache key
/// content digest over the body plus representation metadata. Shared by the
/// forward and reverse dispatch paths so both bind QUERY cache entries to
/// request content instead of the URI alone. Each body and trailer read is
/// bounded by the selected route streaming `body_read_timeout`, matching the
/// observation pipeline; an over-limit body or a stalled read fails closed.
pub(crate) async fn buffer_query_for_cache_key(
    req: OwnerRequest<Body>,
    max_body_bytes: usize,
    body_read_timeout: Duration,
) -> Result<(OwnerRequest<Body>, String)> {
    let (head, mut body) = req.into_head_and_body();
    let mut content = Vec::new();
    while let Some(chunk) = read_body_data(&mut body, body_read_timeout).await? {
        let chunk = chunk?;
        let next = content
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| anyhow!("QUERY request body length overflow"))?;
        if next > max_body_bytes {
            return Err(anyhow!(
                "QUERY request body exceeds route limit of {} bytes",
                max_body_bytes
            ));
        }
        content.extend_from_slice(&chunk);
    }
    // Draining `data()` stashes a trailer frame inside the body; replay it so
    // upstream still receives trailers (e.g. Content-Digest) alongside the
    // buffered content.
    let trailers = read_body_trailers(&mut body, body_read_timeout).await?;
    let mut hasher = Sha256::new();
    hasher.update(b"qpx-query-cache-key-v1\0");
    for name in [CONTENT_TYPE, CONTENT_ENCODING, CONTENT_LANGUAGE] {
        hasher.update(name.as_str().as_bytes());
        hasher.update([0]);
        let ordinary = OrdinaryHeaderName::try_from(name.as_str())
            .expect("cache-key representation header is ordinary");
        for value in head.headers().get_all(&ordinary) {
            hasher.update((value.as_bytes().len() as u64).to_be_bytes());
            hasher.update(value.as_bytes());
        }
        hasher.update([0xff]);
    }
    hasher.update((content.len() as u64).to_be_bytes());
    hasher.update(&content);
    let digest = format!("sha-256:{:x}", hasher.finalize());
    Ok((
        head.map_body(|()| Body::replay(content.into(), trailers)),
        digest,
    ))
}

/// Derives cache keys for GET-like and QUERY requests. QUERY bodies are
/// buffered and bound to the RFC 10008 Sec 2.7 content digest; an over-limit
/// body fails closed via the helper error. A QUERY carrying `Incremental: ?1`
/// with a live body is refused before any body read (RFC 10036 Sec 4.1); an
/// already-ended body has no content or trailers left to buffer. Shared by
/// forward and reverse dispatch so both bind QUERY entries to request content,
/// not the URI alone.
pub(crate) async fn prepare_query_aware_cache_key_pair(
    req: OwnerRequest<Body>,
    cache_policy: Option<&qpx_core::config::CachePolicyConfig>,
    cache_default_scheme: &str,
    max_body_bytes: usize,
    body_read_timeout: Duration,
) -> std::result::Result<
    (
        OwnerRequest<Body>,
        Option<CacheRequestKey>,
        Option<CacheRequestKey>,
    ),
    QueryCacheKeyPrepareError,
> {
    if cache_policy.is_none() {
        return Ok((req, None, None));
    }
    if *req.method() == Method::QUERY {
        if requests_incremental(&req) && !HttpBody::is_end_stream(req.body()) {
            return Err(QueryCacheKeyPrepareError::IncrementalRefused);
        }
        let (req, digest) =
            buffer_query_for_cache_key(req, max_body_bytes, body_read_timeout).await?;
        let (lookup, target) =
            prepare_dispatch_cache_key_pair(&req, cache_policy, cache_default_scheme)?;
        let lookup = lookup.map(|key| key.with_content_digest(digest.clone()));
        let target = target.map(|key| key.with_content_digest(digest));
        return Ok((req, lookup, target));
    }
    let (lookup, target) =
        prepare_dispatch_cache_key_pair(&req, cache_policy, cache_default_scheme)?;
    Ok((req, lookup, target))
}

fn prepare_dispatch_cache_key_pair(
    req: &OwnerRequest<Body>,
    cache_policy: Option<&qpx_core::config::CachePolicyConfig>,
    cache_default_scheme: &str,
) -> Result<(Option<CacheRequestKey>, Option<CacheRequestKey>)> {
    if cache_policy.is_none() {
        return Ok((None, None));
    }
    // Owner snapshot for the Send-safe cache key; body stays with the live request.
    let mut snapshot = OwnerRequest::new(());
    *snapshot.method_mut() = req.method().clone();
    *snapshot.uri_mut() = req.uri().clone();
    *snapshot.version_mut() = req.version();
    *snapshot.headers_mut() = req.headers().clone();
    let key = CacheRequestKey::for_lookup(&snapshot, cache_default_scheme)?;
    Ok((key.clone(), key))
}

pub(crate) struct DispatchCacheWriteInput<'a> {
    pub(crate) response: OwnerResponse<Body>,
    pub(crate) cache_policy: Option<&'a qpx_core::config::CachePolicyConfig>,
    pub(crate) response_cache_bypass: bool,
    pub(crate) request_headers_snapshot: Option<&'a OwnerRequest<()>>,
    pub(crate) cache_target_key: Option<&'a CacheRequestKey>,
    pub(crate) cache_lookup_key: Option<&'a CacheRequestKey>,
    pub(crate) revalidation_state: Option<qpxd_cache::RevalidationState>,
    pub(crate) request_collapse_guard: Option<qpxd_cache::RequestCollapseGuard>,
    pub(crate) request_method: &'a Method,
    pub(crate) response_delay_secs: u64,
    pub(crate) state: &'a crate::runtime::RuntimeState,
}

pub(crate) struct DispatchCachedResponseInput<'a> {
    pub(crate) response: OwnerResponse<Body>,
    pub(crate) outcome: DispatchOutcome,
    pub(crate) plan: &'a crate::runtime::ExecutionPlan,
    pub(crate) request_method: &'a Method,
    pub(crate) response_version: Option<http::Version>,
    pub(crate) proxy_name: &'a str,
    pub(crate) headers: Option<&'a CompiledHeaderControl>,
    pub(crate) http_modules: &'a mut crate::http::modules::HttpModuleExecution,
    pub(crate) audit: &'a DispatchAuditContext,
}

/// Cache responses remain owner-backed through modules and finalization.
pub(crate) async fn finalize_dispatch_cached_response(
    input: DispatchCachedResponseInput<'_>,
) -> Result<OwnerResponse<Body>> {
    let DispatchCachedResponseInput {
        response,
        outcome,
        plan,
        request_method,
        response_version,
        proxy_name,
        headers,
        http_modules,
        audit,
    } = input;
    let modules_empty = http_modules.is_empty();
    let mut response = if modules_empty {
        response
    } else {
        http_modules.prepare_downstream_response(response).await?
    };
    let route_response_fields = headers.map_or(0, |control| control.response_reserve_hint());
    let route_metadata_fields = plan
        .api_metadata
        .as_deref()
        .map_or(
            0,
            qpx_http::api_metadata::PreparedApiMetadata::field_line_count,
        )
        .saturating_add(usize::from(plan.hsts.is_some()));
    if route_response_fields != 0 || route_metadata_fields != 0 {
        qpx_core::http_message::OrdinaryHeaderMut::ordinary_reserve(
            response.headers_mut(),
            route_response_fields
                .saturating_add(route_metadata_fields)
                .saturating_add(3),
        );
    }
    let version = response_version.unwrap_or_else(|| ResponseCarrier::version(&response));
    finalize_response_with_headers_in_place(
        request_method,
        version,
        proxy_name,
        &mut response,
        headers,
        false,
    );
    if !modules_empty {
        http_modules
            .on_logging(Some(ResponseCarrier::status(&response)), None)
            .await;
    }
    annotate_dispatch_response(&mut response, audit, outcome, &[]);
    Ok(crate::http::capture::stream::limit_response_body_for_plan(
        response, plan,
    ))
}

pub(crate) async fn finalize_dispatch_stale_if_error_response(
    revalidation_state: Option<&qpxd_cache::RevalidationState>,
    plan: &crate::runtime::ExecutionPlan,
    request_method: &Method,
    proxy_name: &str,
    headers: Option<&CompiledHeaderControl>,
    http_modules: &mut crate::http::modules::HttpModuleExecution,
    audit: &DispatchAuditContext,
) -> Result<Option<OwnerResponse<Body>>> {
    let Some(state) = revalidation_state else {
        return Ok(None);
    };
    let Some(stale) = qpxd_cache::maybe_build_stale_if_error_response(state).await else {
        return Ok(None);
    };
    Ok(Some(
        finalize_dispatch_cached_response(DispatchCachedResponseInput {
            response: stale,
            outcome: crate::http::dispatch::DispatchOutcome::StaleIfError,
            plan,
            request_method,
            response_version: None,
            proxy_name,
            headers,
            http_modules,
            audit,
        })
        .await?,
    ))
}

pub(crate) async fn write_dispatch_cache_result(
    input: DispatchCacheWriteInput<'_>,
) -> Result<OwnerResponse<Body>> {
    let Some(policy) = input.cache_policy.filter(|_| !input.response_cache_bypass) else {
        return Ok(input.response);
    };

    if let Some(snapshot) = input.request_headers_snapshot {
        return process_upstream_response_for_cache(
            input.response,
            CacheWritebackContext {
                request_snapshot: snapshot,
                response_delay_secs: input.response_delay_secs,
                cache_target_key: input.cache_target_key,
                cache_lookup_key: input.cache_lookup_key,
                cache_policy: Some(policy),
                revalidation_state: input.revalidation_state,
                request_collapse_guard: input.request_collapse_guard,
                body_read_timeout: input
                    .state
                    .plan
                    .limits
                    .timeouts
                    .upstream_body_read_timeout(),
                writeback_admission: &input.state.cache.writeback_admission,
                backends: &input.state.cache.backends,
            },
        )
        .await;
    }

    qpxd_cache::maybe_invalidate(
        input.request_method,
        input.response.status(),
        input.response.headers(),
        input.cache_target_key,
        policy,
        &input.state.cache.backends,
    )
    .await?;
    Ok(input.response)
}

#[cfg(test)]
mod incremental_tests {
    use super::*;
    use hyper::Request;

    fn policy() -> qpx_core::config::CachePolicyConfig {
        qpx_core::config::CachePolicyConfig {
            enabled: true,
            backend: "test".to_string(),
            namespace: None,
            default_ttl_secs: None,
            max_object_bytes: 1024 * 1024,
            allow_set_cookie_store: false,
            allow_authorization_without_vary_store: false,
            enable_cache_groups: false,
        }
    }

    fn request(method: Method, incremental: Option<&str>, body: Body) -> OwnerRequest<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri("http://example.com/search");
        if let Some(value) = incremental {
            builder = builder.header("incremental", value);
        }
        OwnerRequest::from_http(builder.body(body).unwrap())
    }

    #[tokio::test]
    async fn incremental_true_query_refuses_before_reading_body() {
        // An unread channel body with a live sender would time out if any
        // whole-body buffering were attempted.
        let (_sender, body) = Body::channel();
        let result = prepare_query_aware_cache_key_pair(
            request(Method::QUERY, Some("?1"), body),
            Some(&policy()),
            "http",
            1024,
            Duration::from_millis(20),
        )
        .await;
        assert!(matches!(
            result,
            Err(QueryCacheKeyPrepareError::IncrementalRefused)
        ));
    }

    #[tokio::test]
    async fn incremental_true_query_allows_an_already_ended_body() {
        let (req, lookup, target) = prepare_query_aware_cache_key_pair(
            request(Method::QUERY, Some("?1"), Body::empty()),
            Some(&policy()),
            "http",
            1024,
            Duration::from_millis(20),
        )
        .await
        .expect("an ended body requires no incremental buffering");
        let lookup_digest = lookup.expect("lookup key").content_digest;
        assert_eq!(lookup_digest, target.expect("target key").content_digest);
        assert!(
            lookup_digest
                .expect("empty-query digest")
                .starts_with("sha-256:")
        );
        let (_, mut body) = req.into_head_and_body();
        assert!(body.data().await.is_none());
    }

    #[tokio::test]
    async fn other_incremental_values_and_absence_keep_query_buffering() {
        for value in [
            None,
            Some("?0"),
            Some("not-boolean"),
            Some("1"),
            Some("?1, ?0"),
        ] {
            let (req, lookup, target) = prepare_query_aware_cache_key_pair(
                request(Method::QUERY, value, Body::from("select 1")),
                Some(&policy()),
                "http",
                1024,
                Duration::from_millis(20),
            )
            .await
            .expect("query body must still be buffered");
            let digest = lookup.expect("lookup key").content_digest;
            assert_eq!(digest, target.expect("target key").content_digest);
            assert!(digest.expect("digest").starts_with("sha-256:"));
            let (_, mut body) = req.into_head_and_body();
            let mut replayed = Vec::new();
            while let Some(chunk) = body.data().await {
                replayed.extend_from_slice(&chunk.expect("body chunk"));
            }
            assert_eq!(replayed, b"select 1");
        }
    }

    #[tokio::test]
    async fn incremental_true_is_ignored_off_the_query_cache_buffering_path() {
        let (_sender, body) = Body::channel();
        let (_, lookup, target) = prepare_query_aware_cache_key_pair(
            request(Method::GET, Some("?1"), body),
            Some(&policy()),
            "http",
            1024,
            Duration::from_millis(20),
        )
        .await
        .expect("non-QUERY must not be refused");
        assert!(lookup.expect("lookup key").content_digest.is_none());
        assert!(target.expect("target key").content_digest.is_none());

        let (_sender, body) = Body::channel();
        let (_, lookup, target) = prepare_query_aware_cache_key_pair(
            request(Method::QUERY, Some("?1"), body),
            None,
            "http",
            1024,
            Duration::from_millis(20),
        )
        .await
        .expect("cache-disabled route must not be refused");
        assert!(lookup.is_none() && target.is_none());
    }
}
