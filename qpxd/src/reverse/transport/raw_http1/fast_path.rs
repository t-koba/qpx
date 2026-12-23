//! Hot response-cache fast path: eligibility, preparation and serving.

use super::*;

/// Everything needed to serve an unconditional GET straight from the hot
/// response cache. Built only for routes whose plan carries exactly a
/// lookup+store cache policy (`supports_raw_cache_hit_dispatch`), so no other
/// request or response feature can be bypassed by taking this path.
pub(super) struct CacheHitFastPath {
    pub(super) namespace: Arc<str>,
    pub(super) target_cdn_cache_control: bool,
    pub(super) backend: Arc<dyn qpxd_cache::CacheBackend>,
    pub(super) key: qpxd_cache::CacheRequestKey,
}
/// Conditional, negotiated, or directive-bearing requests must go through the
/// full lookup chain; the fast path only serves plain unconditional GETs.
/// Credential-bearing requests must also use the full lookup chain so the
/// Authorization/Vary gate applies.
pub(super) fn raw_cache_hit_headers_eligible(headers: &[httparse::Header<'_>]) -> bool {
    const GENERIC_CHAIN_HEADERS: [&str; 9] = [
        "Authorization",
        "If-Match",
        "If-None-Match",
        "If-Modified-Since",
        "If-Unmodified-Since",
        "If-Range",
        "Range",
        "Cache-Control",
        "Pragma",
    ];

    headers.iter().all(|header| {
        !GENERIC_CHAIN_HEADERS
            .iter()
            .any(|name| header.name.eq_ignore_ascii_case(name))
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_raw_cache_hit_fast_path(
    compiled: &CompiledReverse,
    state: &crate::runtime::RuntimeState,
    route_match_context: &RuleMatchContext<'_>,
    method: &str,
    target: &str,
    headers: &[httparse::Header<'_>],
    authority: &Option<CachedAuthority>,
    conn: &ReverseConnInfo,
) -> Option<CacheHitFastPath> {
    if method != "GET" || !target.starts_with('/') {
        return None;
    }
    if !raw_cache_hit_headers_eligible(headers) {
        return None;
    }
    let route = compiled.router.single_cache_hit_route()?;
    if !route.matches(route_match_context) {
        return None;
    }
    let policy = route.plan.cache.as_ref()?;
    if !policy.enabled {
        return None;
    }
    let backend = state.cache.backends.get(policy.backend.as_str())?.clone();
    let scheme = if conn.tls_terminated { "https" } else { "http" };
    let host_header = authority.as_ref()?.raw.as_str();
    let normalized_authority = qpxd_cache::normalize_authority(host_header, scheme)?;
    let namespace = Arc::from(qpxd_cache::cache_namespace(policy, "default"));
    Some(CacheHitFastPath {
        namespace,
        target_cdn_cache_control: policy.target_cdn_cache_control,
        backend,
        key: qpxd_cache::CacheRequestKey::from_normalized_parts(
            "GET",
            scheme,
            normalized_authority,
            target.to_string(),
        ),
    })
}

/// Serves an unconditional GET from the hot response cache. Returns `None`
/// for every request the fast path cannot serve exactly as the generic chain
/// would (cold entry, stale beyond policy, vary negotiation, lookup errors),
/// which is indistinguishable from the fast path not existing.
pub(super) fn try_raw_cache_hit_response(fast: &CacheHitFastPath) -> Option<OwnerResponse<Body>> {
    let now = qpx_http::now_millis();
    let index_key = fast.key.primary_index_storage_key();
    match fast
        .backend
        .get_response_candidate(&fast.namespace, index_key.as_ref(), now)
    {
        Ok(Some(candidate)) => {
            let outcome =
                qpxd_cache::build_hot_hit_response(candidate, now, fast.target_cdn_cache_control);
            match outcome {
                Ok(response) => response,
                Err(error) => {
                    tracing::warn!(
                        error = ?error,
                        "raw cache-hit fast path failed to build the response; falling back"
                    );
                    None
                }
            }
        }
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(
                error = ?error,
                "raw cache-hit fast path lookup failed; falling back to generic dispatch"
            );
            None
        }
    }
}

pub(in crate::reverse) async fn dispatch_prepared_raw_http1_request(
    prepared: &PreparedRawHttp1Request,
    reverse: &ReloadableReverse,
    conn: &ReverseConnInfo,
    session: &mut PreparedPlainHttp1Session,
    pending_timeout: &mut ReusablePendingTimeout<'_>,
    interim_sender: Option<
        tokio::sync::mpsc::Sender<crate::upstream::raw_http1::InterimResponseHead>,
    >,
) -> Result<PreparedRawHttp1Response> {
    if let Some(request) = prepared.generic_request() {
        session.release();
        let (interim, response) =
            super::super::handle_request_with_interim_ref::<OwnerResponse<Body>>(
                qpx_core::http_message::Request::from_http(request),
                reverse,
                conn,
            )
            .await?;
        let mut response = response;
        if let Some(body) = take_in_memory_body(&interim, &mut response) {
            return Ok(PreparedRawHttp1Response::InMemory(
                response.map_body(|_| body),
            ));
        }
        return Ok(PreparedRawHttp1Response::Generic(interim, response));
    }
    if matches!(&prepared.target, PreparedRawHttp1Target::LocalResponse) {
        session.release();
        let route = prepared
            .compiled
            .router
            .single_direct_local_response_route()
            .ok_or_else(|| anyhow!("raw HTTP/1 local-response route is no longer available"))?;
        let local = route
            .local_response
            .as_ref()
            .ok_or_else(|| anyhow!("raw HTTP/1 local-response route has no response"))?;
        let mut response = crate::http::local_response::finalized_compiled_local_response(
            &prepared.method,
            Version::HTTP_11,
            prepared.state.plan.identity.proxy_name.as_ref(),
            local,
            None,
        )?;
        super::super::dispatch::apply_reverse_route_metadata(route, false, &mut response)?;
        if let Some(body) = take_in_memory_body(&[], &mut response) {
            return Ok(PreparedRawHttp1Response::InMemory(
                response.map_body(|_| body),
            ));
        }
        return Ok(PreparedRawHttp1Response::Generic(Vec::new(), response));
    }
    let route = prepared
        .compiled
        .router
        .single_plain_http_route()
        .ok_or_else(|| anyhow!("raw HTTP/1 route is no longer available"))?;
    let PreparedRawHttp1Target::Origin {
        request_head,
        origin,
        endpoint: selected_upstream,
    } = &prepared.target
    else {
        unreachable!();
    };
    if selected_upstream.has_time_dependent_admission_state() {
        return Err(anyhow!(
            "raw HTTP/1 route upstream is not currently available"
        ));
    }
    let started = route
        .policy
        .passive_health
        .as_ref()
        .is_some_and(|policy| policy.latency_threshold.is_some())
        .then(tokio::time::Instant::now);
    let response = pending_timeout
        .timeout_after_pending(
            route.policy.timeout,
            proxy_prepared_plain_http1_head_raw_response_with_interim(
                origin,
                session,
                &prepared.method,
                request_head.as_ref(),
                Version::HTTP_11,
                prepared.state.plan.identity.proxy_name.as_ref(),
                interim_sender,
            ),
        )
        .await;
    let mut proxied = match response {
        Ok(Ok(proxied)) => proxied,
        Ok(Err(error)) => {
            record_reverse_upstream_error(selected_upstream, route, &error);
            return Err(error);
        }
        Err(_) => {
            record_reverse_upstream_timeout(selected_upstream, route);
            return Err(anyhow!("upstream timeout"));
        }
    };
    record_reverse_upstream_status(None, selected_upstream, route, proxied.status(), started);
    proxied.response_body_read_timeout =
        tokio::time::Duration::from_millis(route.plan.streaming.body_read_timeout_ms);
    if proxied.supports_direct_relay(route.plan.streaming.max_response_body_bytes) {
        proxied.finalize(prepared.state.plan.identity.proxy_name.as_ref());
        return Ok(PreparedRawHttp1Response::Direct(proxied));
    }
    session.recycle_response_globally(&mut proxied);
    let proxied = proxied.into_http_response()?;
    let interim = proxied.interim;
    // The adapter has imported the parsed upstream response. Keep the fallback
    // owner-backed through capture limits and finalization;
    // only the specialized in-memory serializer path needs standard parts.
    let mut response = proxied.response;
    crate::http::capture::stream::limit_response_body_for_plan_in_place(&mut response, &route.plan);
    // RFC 9110 §7.6.3: Via received-protocol is the parsed upstream version,
    // not the downstream request version.
    let upstream_version = response.version();
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        &prepared.method,
        upstream_version,
        prepared.state.plan.identity.proxy_name.as_ref(),
        &mut response,
        None,
        false,
    );
    if let Some(body) = take_in_memory_body(&interim, &mut response) {
        return Ok(PreparedRawHttp1Response::InMemory(
            response.map_body(|_| body),
        ));
    }
    Ok(PreparedRawHttp1Response::Generic(interim, response))
}
