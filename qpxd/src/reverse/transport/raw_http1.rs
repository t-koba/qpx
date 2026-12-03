use super::mirrors::{
    record_reverse_upstream_error, record_reverse_upstream_status, record_reverse_upstream_timeout,
};
use super::{InterimList, ReverseConnInfo};
use crate::http::codec::h1_common::{
    append_header_line, is_sanitized_hop_header, raw_has_connection_token,
};
use crate::http::codec::lazy_timeout::ReusablePendingTimeout;
use crate::reverse::{CompiledReverse, ReloadableReverse};
use crate::upstream::origin::{
    PreparedPlainHttp1Origin, PreparedPlainHttp1Session, prepare_plain_http1_origin,
    proxy_prepared_plain_http1_head_raw_response_with_interim,
};
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
#[cfg(test)]
use http::Response;
#[cfg(test)]
use http::StatusCode;
use http::uri::{Authority, Uri};
use http::{Method, Request, Version};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_core::rules::RuleMatchContext;
use qpx_http::body::Body;
use std::sync::Arc;

pub(in crate::reverse) struct RawHttp1RequestView<'a> {
    pub(in crate::reverse) raw_head: &'a [u8],
    pub(in crate::reverse) method: &'a str,
    pub(in crate::reverse) target: &'a str,
    pub(in crate::reverse) version: u8,
    pub(in crate::reverse) headers: &'a [httparse::Header<'a>],
}

pub(in crate::reverse) struct PreparedRawHttp1Request {
    state: Arc<crate::runtime::RuntimeState>,
    compiled: Arc<CompiledReverse>,
    target: PreparedRawHttp1Target,
    raw_access_log_request: Option<Request<()>>,
    method: Method,
    keep_alive: bool,
    cache_hit: Option<CacheHitFastPath>,
}

/// Everything needed to serve an unconditional GET straight from the hot
/// response cache. Built only for routes whose plan carries exactly a
/// lookup+store cache policy (`supports_raw_cache_hit_dispatch`), so no other
/// request or response feature can be bypassed by taking this path.
struct CacheHitFastPath {
    namespace: Arc<str>,
    target_cdn_cache_control: bool,
    backend: Arc<dyn qpxd_cache::CacheBackend>,
    key: qpxd_cache::CacheRequestKey,
}

enum PreparedRawHttp1Target {
    Origin {
        request_head: Bytes,
        origin: PreparedPlainHttp1Origin,
        endpoint: Arc<crate::reverse::health::UpstreamEndpoint>,
    },
    LocalResponse,
    Generic(Request<()>),
}

pub(in crate::reverse) enum PreparedRawHttp1Response {
    Direct(crate::upstream::raw_http1::RawHttp1ResponseRelay<tokio::net::TcpStream>),
    InMemory(OwnerResponse<Bytes>),
    Generic(InterimList, OwnerResponse<Body>),
}

impl PreparedRawHttp1Request {
    pub(in crate::reverse) fn method(&self) -> &Method {
        &self.method
    }

    pub(in crate::reverse) fn keep_alive(&self) -> bool {
        self.keep_alive
    }

    pub(in crate::reverse) fn generic_request(&self) -> Option<Request<Body>> {
        let PreparedRawHttp1Target::Generic(request) = &self.target else {
            return None;
        };
        Some(request.clone().map(|()| Body::empty()))
    }

    pub(in crate::reverse) fn raw_access_log_request(&self) -> Option<&Request<()>> {
        if matches!(&self.target, PreparedRawHttp1Target::Generic(..)) {
            return None;
        }
        self.raw_access_log_request.as_ref()
    }

    /// Direct combined access log built at prepare time, for fast-path
    /// responses whose target is generic (cache-hit routes).
    pub(in crate::reverse) fn direct_combined_log_request(&self) -> Option<&Request<()>> {
        self.raw_access_log_request.as_ref()
    }

    /// Serves the request from the cache-hit fast path when it can. Returns
    /// `None` for every request the fast path cannot serve exactly as the
    /// generic chain would, so the caller falls through without behavior
    /// change.
    pub(in crate::reverse) fn try_serving_cache_hit(&self) -> Option<PreparedRawHttp1Response> {
        let mut response = try_raw_cache_hit_response(self.cache_hit.as_ref()?)?;
        let body = take_in_memory_body(&[], &mut response)?;
        Some(PreparedRawHttp1Response::InMemory(
            response.map_body(|_| body),
        ))
    }
}

#[derive(Default)]
pub(in crate::reverse) struct RawHttp1ConnectionCache {
    authority: Option<CachedAuthority>,
    target: Option<CachedOriginTarget>,
    serialized: Option<CachedSerializedRequest>,
}

struct CachedAuthority {
    raw: String,
    authority: Authority,
    normalized_host: String,
}

struct CachedOriginTarget {
    raw: String,
    query_offset: Option<usize>,
}

struct CachedSerializedRequest {
    downstream_head: Box<[u8]>,
    prepared: Box<PreparedRawHttp1Request>,
}

impl RawHttp1ConnectionCache {
    pub(in crate::reverse) fn cached_prefix_len(
        &self,
        reverse: &ReloadableReverse,
        bytes: &[u8],
    ) -> Option<usize> {
        let cached = self.serialized.as_ref()?;
        let consumed = cached.downstream_head.len();
        // Only heads whose Host passed shared validation are stored. Exact head
        // equality therefore also proves Host validity on this parser-free path.
        if bytes.len() < consumed || &bytes[..consumed] != cached.downstream_head.as_ref() {
            return None;
        }
        self.has_current_prepared(reverse).then_some(consumed)
    }

    fn has_current_prepared(&self, reverse: &ReloadableReverse) -> bool {
        let Some(cached) = self.serialized.as_ref() else {
            return false;
        };
        if qpx_observability::metrics_enabled() || qpx_observability::request_spans_enabled() {
            return false;
        }
        // Routing, tracing, and identity eligibility was validated before this
        // immutable state was cached. A reload changes the Arc identity below.
        reverse.runtime.is_current_state(&cached.prepared.state)
    }

    /// Return the cached request after the caller has validated its state.
    pub(in crate::reverse) fn prepared_request_ref_unchecked(
        &self,
    ) -> Option<&PreparedRawHttp1Request> {
        let cached = self.serialized.as_ref()?;
        Some(cached.prepared.as_ref())
    }

    fn routing_snapshot(
        &self,
        reverse: &ReloadableReverse,
    ) -> Option<(Arc<crate::runtime::RuntimeState>, Arc<CompiledReverse>)> {
        if let Some(cached) = self.serialized.as_ref()
            && reverse.runtime.is_current_state(&cached.prepared.state)
        {
            return Some((
                cached.prepared.state.clone(),
                cached.prepared.compiled.clone(),
            ));
        }
        let state = reverse.runtime.state();
        let compiled = reverse.compiled_if_current(&state)?;
        Some((state, compiled))
    }

    fn update_target(&mut self, raw: &str) -> Option<()> {
        if self.target.as_ref().is_some_and(|target| target.raw == raw) {
            return Some(());
        }
        let uri = raw.parse::<Uri>().ok()?;
        if !raw.starts_with('/') || uri.scheme().is_some() || uri.authority().is_some() {
            return None;
        }
        self.target = Some(CachedOriginTarget {
            raw: raw.to_owned(),
            query_offset: raw.find('?'),
        });
        Some(())
    }

    fn update_authority(&mut self, headers: &[httparse::Header<'_>]) -> Option<()> {
        let raw = request_authority_value(headers)?;
        if self
            .authority
            .as_ref()
            .is_some_and(|authority| authority.raw == raw)
        {
            return Some(());
        }
        let authority = qpx_http::protocol::semantics::parse_host_authority(raw)?;
        let normalized_host = authority.host().to_ascii_lowercase();
        self.authority = Some(CachedAuthority {
            raw: raw.to_owned(),
            authority,
            normalized_host,
        });
        Some(())
    }

    fn store_prepared_request(
        &mut self,
        downstream_head: &[u8],
        prepared: PreparedRawHttp1Request,
    ) -> Option<&PreparedRawHttp1Request> {
        let prepared = Box::new(prepared);
        self.serialized = Some(CachedSerializedRequest {
            downstream_head: downstream_head.into(),
            prepared,
        });
        self.serialized
            .as_ref()
            .map(|serialized| serialized.prepared.as_ref())
    }
}

impl CachedOriginTarget {
    fn path_and_query(&self) -> (&str, Option<&str>) {
        match self.query_offset {
            Some(offset) => (&self.raw[..offset], Some(&self.raw[offset + 1..])),
            None => (self.raw.as_str(), None),
        }
    }
}

pub(in crate::reverse) fn prepare_raw_http1_request<'a>(
    reverse: &ReloadableReverse,
    conn: &ReverseConnInfo,
    request: RawHttp1RequestView<'_>,
    cache: &'a mut RawHttp1ConnectionCache,
) -> Option<&'a PreparedRawHttp1Request> {
    if request.version != 1 || !matches!(request.method, "GET" | "HEAD") {
        return None;
    }
    if qpx_observability::metrics_enabled() || qpx_observability::request_spans_enabled() {
        return None;
    }
    // Reuse only an identical head: its Host was validated before storage below.
    if cache
        .serialized
        .as_ref()
        .is_some_and(|cached| cached.downstream_head.as_ref() == request.raw_head)
        && cache.has_current_prepared(reverse)
    {
        let prepared = cache.prepared_request_ref_unchecked()?;
        return Some(prepared);
    }
    let (state, compiled) = cache.routing_snapshot(reverse)?;
    if state.destination_trace_enabled() || !state.security.identity_sources.sources.is_empty() {
        return None;
    }
    if request_has_body_or_expect(request.headers) || request_has_upgrade(request.headers) {
        return None;
    }
    cache.update_target(request.target)?;
    cache.update_authority(request.headers)?;
    let method = if request.method == "GET" {
        Method::GET
    } else {
        Method::HEAD
    };
    let route_match_context = {
        let target = cache.target.as_ref()?;
        let authority = cache.authority.as_ref()?;
        let (path, query) = target.path_and_query();
        RuleMatchContext {
            src_ip: Some(conn.remote_addr.ip()),
            dst_port: Some(conn.dst_port),
            host: Some(authority.normalized_host.as_str()),
            method: Some(request.method),
            path: Some(path),
            query,
            authority: Some(authority.authority.as_str()),
            scheme: Some("http"),
            http_version: Some("HTTP/1.1"),
            client_cert_present: Some(false),
            ..Default::default()
        }
    };

    let keep_alive = !raw_has_connection_token(request.headers, b"close");
    let direct_combined_access_log =
        qpx_observability::access_log::direct_combined_access_log_enabled(
            &state.resources.access_log,
        );
    let direct_dispatch_allowed =
        !qpx_observability::access_log::access_log_service_required(&state.resources.access_log)
            || direct_combined_access_log;
    let raw_access_log_request = if direct_combined_access_log {
        let uri = request.target.parse::<Uri>().ok()?;
        let headers = crate::http::codec::h1_common::parse_header_map(request.headers).ok()?;
        let mut request = Request::new(());
        *request.method_mut() = method.clone();
        *request.uri_mut() = uri;
        *request.version_mut() = Version::HTTP_11;
        *request.headers_mut() = headers;
        Some(request)
    } else {
        None
    };
    let target = if let Some(route) = direct_dispatch_allowed
        .then(|| compiled.router.single_plain_http_route())
        .flatten()
        .filter(|route| route.supports_raw_http1_dispatch() && route.matches(&route_match_context))
    {
        let selected_upstream = route.single_plain_http_upstream_arc()?;
        if selected_upstream.has_time_dependent_admission_state() {
            return None;
        }
        let (connect_authority, host_authority) =
            selected_upstream.origin.direct_plain_http1_authorities()?;
        let origin = prepare_plain_http1_origin(&state.pools, connect_authority, host_authority);
        let request_head = serialize_upstream_request_head(
            request.method,
            request.target,
            request.headers,
            host_authority,
            state.plan.identity.proxy_name.as_ref(),
        )?;
        PreparedRawHttp1Target::Origin {
            request_head,
            origin,
            endpoint: selected_upstream,
        }
    } else if direct_dispatch_allowed
        && compiled
            .router
            .single_direct_local_response_route()
            .is_some_and(|route| {
                route.supports_raw_local_response_dispatch() && route.matches(&route_match_context)
            })
    {
        PreparedRawHttp1Target::LocalResponse
    } else {
        let uri = request.target.parse::<Uri>().ok()?;
        let headers = crate::http::codec::h1_common::parse_header_map(request.headers).ok()?;
        let mut generic = Request::new(());
        *generic.method_mut() = method.clone();
        *generic.uri_mut() = uri;
        *generic.version_mut() = Version::HTTP_11;
        *generic.headers_mut() = headers;
        PreparedRawHttp1Target::Generic(generic)
    };
    // The cache-hit fast path only applies to routes that fell through to the
    // generic target (cache routes never qualify for raw upstream dispatch)
    // and only when the request shape is one the fast path can serve exactly
    // like the generic chain would.
    let cache_hit = if matches!(target, PreparedRawHttp1Target::Generic(..)) {
        build_raw_cache_hit_fast_path(
            &compiled,
            &state,
            &route_match_context,
            request.method,
            request.target,
            request.headers,
            &cache.authority,
            conn,
        )
    } else {
        None
    };
    cache.store_prepared_request(
        request.raw_head,
        PreparedRawHttp1Request {
            state,
            compiled,
            target,
            raw_access_log_request,
            method,
            keep_alive,
            cache_hit,
        },
    )
}

/// Conditional, negotiated, or directive-bearing requests must go through the
/// full lookup chain; the fast path only serves plain unconditional GETs.
/// Credential-bearing requests must also use the full lookup chain so the
/// Authorization/Vary gate applies.
fn raw_cache_hit_headers_eligible(headers: &[httparse::Header<'_>]) -> bool {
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
fn build_raw_cache_hit_fast_path(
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
fn try_raw_cache_hit_response(fast: &CacheHitFastPath) -> Option<OwnerResponse<Body>> {
    let now = qpx_http::now_millis();
    let index_key = fast.key.primary_index_storage_key();
    let default_variant_key = fast.key.primary_default_variant_storage_key();
    match fast.backend.get_response_candidate(
        &fast.namespace,
        index_key.as_ref(),
        default_variant_key.as_ref(),
        now,
    ) {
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
        let (interim, response) = super::handle_request_with_interim_ref::<OwnerResponse<Body>>(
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
        super::dispatch::apply_reverse_route_metadata(route, false, &mut response)?;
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
            record_reverse_upstream_error(selected_upstream, &route.policy, &error);
            return Err(error);
        }
        Err(_) => {
            record_reverse_upstream_timeout(selected_upstream, &route.policy);
            return Err(anyhow!("upstream timeout"));
        }
    };
    record_reverse_upstream_status(selected_upstream, &route.policy, proxied.status(), started);
    if proxied.supports_direct_relay(route.plan.streaming.max_response_body_bytes) {
        proxied.finalize(prepared.state.plan.identity.proxy_name.as_ref());
        proxied.response_body_read_timeout =
            tokio::time::Duration::from_millis(route.plan.streaming.body_read_timeout_ms);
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

fn take_in_memory_body(
    interim: &[crate::upstream::raw_http1::InterimResponseHead],
    response: &mut impl crate::http::response_carrier::ResponseCarrier,
) -> Option<Bytes> {
    if !interim.is_empty() {
        return None;
    }
    if response.body().has_file_region() {
        return None;
    }
    response.body_mut().take_single_frame_without_trailers()
}

fn serialize_upstream_request_head(
    method: &str,
    target: &str,
    headers: &[httparse::Header<'_>],
    host_authority: &str,
    proxy_name: &str,
) -> Option<Bytes> {
    let capacity = headers
        .iter()
        .map(|header| header.name.len() + header.value.len() + 4)
        .sum::<usize>()
        .saturating_add(method.len() + target.len() + host_authority.len() + proxy_name.len() + 64);
    let mut out = BytesMut::with_capacity(capacity);
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(b" ");
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    // RFC 9110 section 8.6: the value a sender writes is one decimal, so
    // the declaration leaves in the field's canonical form - one field
    // line whose value is the resolved decimal - at the position of the
    // first line that carried it, and every further line that carried it
    // is dropped. A declaration the owner refuses names no length, so
    // the field leaves as it was received: this path does not refuse a
    // declaration the owner refuses, it only writes the resolved length
    // when there is one.
    let canonical_content_length = match raw_declared_content_length(headers) {
        Ok(Some(length)) => {
            Some(qpx_core::http_content_length::canonical_content_length_value(length))
        }
        Ok(None) | Err(_) => None,
    };
    let mut content_length_written = false;
    for header in headers {
        let name = header.name.as_bytes();
        if name.eq_ignore_ascii_case(b"host")
            || is_sanitized_hop_header(name, false)
            || raw_has_connection_token(headers, name)
        {
            continue;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            match canonical_content_length.as_ref() {
                Some(value) => {
                    if !content_length_written {
                        content_length_written = true;
                        append_header_line(&mut out, name, value.as_bytes());
                    }
                }
                None => append_header_line(&mut out, name, header.value),
            }
            continue;
        }
        append_header_line(&mut out, name, header.value);
    }
    append_header_line(&mut out, b"Host", host_authority.as_bytes());
    let via = qpx_http::protocol::semantics::via_header_value(Version::HTTP_11, proxy_name)?;
    append_header_line(&mut out, b"Via", via.as_bytes());
    out.extend_from_slice(b"\r\n");
    Some(out.freeze())
}

fn request_authority_value<'a>(headers: &'a [httparse::Header<'a>]) -> Option<&'a str> {
    let mut hosts = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("host"));
    let raw = std::str::from_utf8(hosts.next()?.value).ok()?.trim();
    if raw.is_empty() || hosts.next().is_some() {
        return None;
    }
    Some(raw)
}

fn request_has_body_or_expect(headers: &[httparse::Header<'_>]) -> bool {
    if headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("expect")
    }) {
        return true;
    }
    match raw_declared_content_length(headers) {
        Ok(Some(length)) => length > 0,
        Ok(None) => false,
        // A declaration the grammar does not have names no length, so the
        // request is treated as one that may carry a body.
        Err(_) => true,
    }
}

/// The Content-Length that the raw header lines declare.
///
/// The raw request has no header map to hand the owner, so it hands the
/// raw header lines to the owner's named-value entry point, which finds
/// the field's own values: the member grammar and the conflict rule stay
/// with the owner, and a member that is not a digit sequence is refused
/// here as it is everywhere else.
fn raw_declared_content_length(
    headers: &[httparse::Header<'_>],
) -> Result<Option<u64>, qpx_core::http_content_length::ContentLengthError> {
    qpx_core::http_content_length::declared_content_length_in_named_values(
        headers.iter().map(|header| (header.name, header.value)),
    )
}

fn request_has_upgrade(headers: &[httparse::Header<'_>]) -> bool {
    headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("upgrade"))
        || raw_has_connection_token(headers, b"upgrade")
}

#[cfg(test)]
mod tests {
    use super::*;
    use qpx_core::http_message::OrdinaryHeaderMut;

    /// Wait for a background cache writeback to publish the hot entry.
    ///
    /// The writeback runs in a detached task that streams the mirrored body
    /// into the disk backend and commits a redb index (the fixture's commit
    /// lock has a 1.5s timeout per attempt). Under the all-features parallel
    /// test load the whole pipeline can take longer than a short fixed poll,
    /// so bound the wait by wall-clock time instead of a tight iteration count.
    /// Returning `None` after the deadline keeps the fail-closed expectation.
    async fn wait_for_published_raw_cache_hit(
        fast: &CacheHitFastPath,
    ) -> Option<OwnerResponse<Body>> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(response) = try_raw_cache_hit_response(fast) {
                return Some(response);
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn raw_cache_hit_headers_reject_authorization_case_insensitively() {
        let host = httparse::Header {
            name: "Host",
            value: b"bench.local",
        };
        assert!(raw_cache_hit_headers_eligible(&[host]));
        for name in ["Authorization", "authorization"] {
            let headers = [
                host,
                httparse::Header {
                    name,
                    value: b"Bearer x",
                },
            ];
            assert!(
                !raw_cache_hit_headers_eligible(&headers),
                "{name} must use the generic lookup chain"
            );
        }
    }

    #[test]
    fn raw_request_reads_the_declared_content_length_through_the_owner() {
        // A comma list of equal members is one length, so a request that
        // declares a body length is one that may carry a body.
        let declared_body = [httparse::Header {
            name: "Content-Length",
            value: b"16, 16",
        }];
        assert!(request_has_body_or_expect(&declared_body));

        // A declared length of zero is no body.
        let declared_no_body = [httparse::Header {
            name: "Content-Length",
            value: b"0, 0",
        }];
        assert!(!request_has_body_or_expect(&declared_no_body));

        // No declaration at all is no body.
        assert!(!request_has_body_or_expect(&[]));
    }

    #[test]
    fn raw_request_finds_the_declared_length_whatever_the_field_name_says() {
        // The owner matches the field's name case-insensitively, so a
        // request that spells it in lower case declares the same length.
        let declared_body = [httparse::Header {
            name: "content-length",
            value: b"16",
        }];
        assert!(request_has_body_or_expect(&declared_body));
    }

    #[test]
    fn raw_request_treats_a_signed_content_length_as_may_carry_a_body() {
        // The owner's grammar has no signed member, so the declaration names
        // no length and the request is treated as one that may carry a body.
        let signed = [httparse::Header {
            name: "Content-Length",
            value: b"+0",
        }];
        assert!(request_has_body_or_expect(&signed));
    }

    #[test]
    fn raw_request_treats_conflicting_content_lengths_as_may_carry_a_body() {
        let conflicting = [httparse::Header {
            name: "Content-Length",
            value: b"0, 5",
        }];
        assert!(request_has_body_or_expect(&conflicting));
    }

    #[test]
    fn raw_response_via_uses_upstream_version_and_matches_full_dispatch() {
        // Raw downstream is always HTTP/1.1; the received-protocol must still
        // reflect the parsed upstream version (H1.1 vs H1.0 fixtures).
        for (upstream_version, expected_via) in
            [(Version::HTTP_11, "1.1 qpx"), (Version::HTTP_10, "1.0 qpx")]
        {
            let parsed = [
                httparse::Header {
                    name: "Content-Length",
                    value: b"0",
                },
                httparse::Header {
                    name: "Via",
                    value: b"1.0 first",
                },
                httparse::Header {
                    name: "Via",
                    value: b"1.1 second",
                },
            ];
            let mut raw = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
                &parsed,
                &Method::GET,
                StatusCode::OK,
                upstream_version,
            )
            .expect("upstream raw head");
            raw.finalize("qpx");
            let materialized = raw.materialized_headers().expect("materialized head");
            let fast_via: Vec<_> = materialized
                .get_all("via")
                .iter()
                .map(|value| value.to_str().expect("Via value").to_owned())
                .collect();
            assert_eq!(
                fast_via,
                [
                    "1.0 first".to_owned(),
                    "1.1 second".to_owned(),
                    expected_via.to_owned()
                ],
                "raw fast path must use upstream {upstream_version:?}"
            );

            // Full dispatch reference finalizes with the parsed upstream
            // version, matching the fixed raw fast-path fallback.
            let mut full = Response::builder()
                .version(upstream_version)
                .header(http::header::VIA, "1.0 first")
                .header(http::header::VIA, "1.1 second")
                .body(Body::from("ok"))
                .expect("upstream response");
            let full_version = full.version();
            crate::http::protocol::l7::finalize_response_in_place(
                &Method::GET,
                full_version,
                "qpx",
                &mut full,
                false,
            );
            let full_via: Vec<_> = full
                .headers()
                .get_all(http::header::VIA)
                .iter()
                .map(|value| value.to_str().expect("Via value").to_owned())
                .collect();
            assert_eq!(
                fast_via, full_via,
                "raw fast and full dispatch must agree for upstream {upstream_version:?}"
            );
        }
    }

    #[test]
    fn serialized_raw_request_rewrites_host_and_strips_connection_fields() {
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"public.example",
            },
            httparse::Header {
                name: "Connection",
                value: b"x-private",
            },
            httparse::Header {
                name: "X-Private",
                value: b"secret",
            },
            httparse::Header {
                name: "Proxy-Authenticate",
                value: b"Basic realm=upstream",
            },
            httparse::Header {
                name: "Proxy-Authentication-Info",
                value: b"nextnonce=nonce",
            },
            httparse::Header {
                name: "Proxy-Authorization",
                value: b"Basic dXNlcjpwYXNz",
            },
            httparse::Header {
                name: "X-End-To-End",
                value: b"kept",
            },
        ];
        let serialized =
            serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

        assert!(text.starts_with("GET /path HTTP/1.1\r\n"));
        assert!(text.contains("X-End-To-End: kept\r\n"));
        assert!(text.contains("Host: 127.0.0.1:80\r\n"));
        assert!(text.contains("Via: 1.1 qpx\r\n"));
        assert!(!text.contains("X-Private"));
        assert!(!text.contains("Connection"));
        assert!(!text.contains("Proxy-Authenticate"));
        assert!(!text.contains("Proxy-Authentication-Info"));
        assert!(!text.contains("Proxy-Authorization"));
    }

    /// The content-length field lines of a serialized request head.
    ///
    /// The field's name is matched case-insensitively, as HTTP requires,
    /// and the carriage return of the line ending is not part of the
    /// value.
    fn content_length_lines(head: &str) -> Vec<String> {
        head.lines()
            .map(|line| line.trim_end_matches('\r'))
            .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn serialized_raw_request_writes_one_canonical_content_length_line_for_a_comma_list() {
        // RFC 9110 section 8.6: the value a sender writes is one decimal,
        // so a comma list of equal members leaves as one field line whose
        // value is the resolved decimal, at the place of the first line
        // that carried the field.
        let headers = [
            httparse::Header {
                name: "Content-Length",
                value: b"42, 42",
            },
            httparse::Header {
                name: "X-After",
                value: b"kept",
            },
        ];
        let serialized =
            serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

        assert_eq!(content_length_lines(text), vec!["Content-Length: 42"]);
        assert!(text.contains("Content-Length: 42\r\nX-After: kept\r\n"));
    }

    #[test]
    fn serialized_raw_request_writes_one_canonical_content_length_line_for_two_values() {
        // RFC 9110 section 8.6: the field is one field, so two lines that
        // carried it leave as one line whose value is the resolved
        // decimal.
        let headers = [
            httparse::Header {
                name: "Content-Length",
                value: b"42",
            },
            httparse::Header {
                name: "Content-Length",
                value: b"42",
            },
        ];
        let serialized =
            serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

        assert_eq!(content_length_lines(text), vec!["Content-Length: 42"]);
    }

    #[test]
    fn serialized_raw_request_keeps_a_single_content_length_value() {
        // A value that already is the canonical one reaches the wire as
        // it was received.
        let headers = [httparse::Header {
            name: "Content-Length",
            value: b"42",
        }];
        let serialized =
            serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

        assert_eq!(content_length_lines(text), vec!["Content-Length: 42"]);
    }

    #[test]
    fn serialized_raw_request_does_not_invent_a_content_length() {
        // A request that carried no field carries none on the wire.
        let headers = [httparse::Header {
            name: "X-After",
            value: b"kept",
        }];
        let serialized =
            serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

        assert!(content_length_lines(text).is_empty());
    }

    fn prepare_test_head<'a>(
        reverse: &ReloadableReverse,
        conn: &ReverseConnInfo,
        raw_head: &[u8],
        cache: &'a mut RawHttp1ConnectionCache,
    ) -> Option<&'a PreparedRawHttp1Request> {
        let mut headers = [httparse::EMPTY_HEADER; 4];
        let mut parsed = httparse::Request::new(&mut headers);
        assert!(parsed.parse(raw_head).expect("parse head").is_complete());
        prepare_raw_http1_request(
            reverse,
            conn,
            RawHttp1RequestView {
                raw_head,
                method: parsed.method.expect("method"),
                target: parsed.path.expect("target"),
                version: parsed.version.expect("version"),
                headers: parsed.headers,
            },
            cache,
        )
    }

    #[tokio::test]
    async fn raw_routes_validate_host_before_selection_and_cache_reuse() {
        for target in [
            "{type: upstream, upstreams: [origin]}",
            "{type: local_response, response: {status: 200, body: ok}}",
        ] {
            let config: qpx_core::config::Config = serde_yaml::from_str(&format!(
                "upstreams:\n- name: origin\n  url: http://127.0.0.1:1\nedges:\n- kind: reverse\n  name: test\n  listen: 127.0.0.1:0\n  routes:\n  - match: {{}}\n    target: {target}\n"
            ))
            .expect("config");
            let edge = config.reverse_edges().next().expect("edge").clone();
            let runtime = crate::runtime::Runtime::new(config).expect("runtime");
            let reverse =
                ReloadableReverse::new(edge, runtime, Arc::from("test")).expect("reverse");
            let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 4242).into(), 18080);
            for method in ["GET", "HEAD"] {
                let mut cache = RawHttp1ConnectionCache::default();
                let head =
                    |host| format!("{method} /bench HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
                let invalid = [
                    "example.test:65536",
                    "example.test:",
                    "example.test:abc",
                    "user@example.test",
                ];
                // Rejected heads never populate either authority or prepared state.
                for host in invalid {
                    let raw = head(host);
                    for _ in 0..2 {
                        assert!(prepare_test_head(&reverse, &conn, &raw, &mut cache).is_none());
                        assert!(cache.cached_prefix_len(&reverse, &raw).is_none());
                        assert!(cache.authority.is_none());
                        assert!(cache.serialized.is_none());
                    }
                }
                for host in ["example.test", "example.test:80", "[::1]", "[::1]:80"] {
                    let raw = head(host);
                    let prepared = prepare_test_head(&reverse, &conn, &raw, &mut cache)
                        .expect("valid Host must prepare");
                    if target.contains("local_response") {
                        assert!(matches!(
                            prepared.target,
                            PreparedRawHttp1Target::LocalResponse
                        ));
                    } else {
                        assert!(matches!(
                            prepared.target,
                            PreparedRawHttp1Target::Origin { .. }
                        ));
                    }
                    let first = std::ptr::from_ref(prepared);
                    assert_eq!(cache.cached_prefix_len(&reverse, &raw), Some(raw.len()));
                    let reused = prepare_test_head(&reverse, &conn, &raw, &mut cache)
                        .expect("reuse validated head");
                    assert_eq!(first, std::ptr::from_ref(reused));
                    // A changed Host cannot inherit the validated prefix or replace it.
                    for invalid_host in invalid {
                        let bad = head(invalid_host);
                        for _ in 0..2 {
                            assert!(cache.cached_prefix_len(&reverse, &bad).is_none());
                            assert!(prepare_test_head(&reverse, &conn, &bad, &mut cache).is_none());
                        }
                        assert_eq!(cache.authority.as_ref().expect("valid authority").raw, host);
                        assert_eq!(cache.cached_prefix_len(&reverse, &raw), Some(raw.len()));
                        assert_eq!(
                            first,
                            std::ptr::from_ref(
                                prepare_test_head(&reverse, &conn, &raw, &mut cache)
                                    .expect("valid cache survives rejected Host")
                            )
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn connection_cache_reuses_validated_target_and_authority() {
        let mut cache = RawHttp1ConnectionCache::default();
        let headers = [httparse::Header {
            name: "Host",
            value: b"Bench.Local:8080",
        }];

        cache.update_target("/bench?q=1").expect("target");
        cache.update_authority(&headers).expect("authority");
        cache.update_target("/bench?q=1").expect("cached target");
        cache.update_authority(&headers).expect("cached authority");

        let (path, query) = cache
            .target
            .as_ref()
            .expect("target cache")
            .path_and_query();
        assert_eq!(path, "/bench");
        assert_eq!(query, Some("q=1"));
        let authority = cache.authority.as_ref().expect("authority cache");
        assert_eq!(authority.authority.as_str(), "Bench.Local:8080");
        assert_eq!(authority.normalized_host, "bench.local");
    }

    #[test]
    fn connection_cache_rejects_non_origin_target_and_duplicate_host() {
        let mut cache = RawHttp1ConnectionCache::default();
        assert!(cache.update_target("http://example.test/path").is_none());
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"one.example",
            },
            httparse::Header {
                name: "Host",
                value: b"two.example",
            },
        ];
        assert!(cache.update_authority(&headers).is_none());
    }

    #[test]
    fn in_memory_response_fast_path_takes_only_a_trailerless_frame() {
        let mut response =
            OwnerResponse::from_http(Response::new(Body::from(Bytes::from_static(b"body"))));
        let body = take_in_memory_body(&[], &mut response).expect("single body frame");
        assert_eq!(body, Bytes::from_static(b"body"));
        assert!(take_in_memory_body(&[], &mut response).is_none());
    }

    #[tokio::test]
    async fn parsed_fallback_owner_finalization_matches_standard_response() {
        let make = || {
            Response::builder()
                .version(Version::HTTP_10)
                .status(StatusCode::OK)
                .header("date", "Thu, 01 Jan 1970 00:00:00 GMT")
                .header("connection", "x-private")
                .header("x-private", "remove")
                .header("via", "1.0 upstream")
                .header("x-duplicate", "first")
                .header("x-duplicate", "second")
                .body(Body::from("fallback body"))
                .expect("response")
        };
        let mut standard = make();
        let mut owned = OwnerResponse::from_http(make());
        let upstream_version = owned.version();
        crate::http::protocol::l7::finalize_response_in_place(
            &Method::GET,
            upstream_version,
            "qpx",
            &mut standard,
            false,
        );
        crate::http::protocol::l7::finalize_response_with_headers_in_place(
            &Method::GET,
            upstream_version,
            "qpx",
            &mut owned,
            None,
            false,
        );

        let standard = standard;
        let owned = owned.into_http_for_library();
        assert_eq!(standard.status(), owned.status());
        assert_eq!(standard.version(), owned.version());
        let standard_fields: Vec<_> = standard
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
            .collect();
        let owned_fields: Vec<_> = owned
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
            .collect();
        assert_eq!(standard_fields, owned_fields);
        assert_eq!(
            owned
                .headers()
                .get_all("via")
                .iter()
                .map(|value| value.to_str().expect("Via"))
                .collect::<Vec<_>>(),
            ["1.0 upstream", "1.0 qpx"]
        );
        assert!(!owned.headers().contains_key("x-private"));
        let (_, standard_body) = standard.into_parts();
        let (_, owned_body) = owned.into_parts();
        assert_eq!(
            qpx_http::body::to_bytes(standard_body)
                .await
                .expect("standard body"),
            qpx_http::body::to_bytes(owned_body)
                .await
                .expect("owned body")
        );
    }

    #[test]
    fn raw_cache_hit_headers_eligibility_rejects_directives_and_ranges() {
        let eligible = [httparse::Header {
            name: "Host",
            value: b"bench.local",
        }];
        assert!(raw_cache_hit_headers_eligible(&eligible));
        for name in [
            "If-None-Match",
            "if-match",
            "IF-MATCH",
            "iF-nOnE-mAtCh",
            "IF-MODIFIED-SINCE",
            "iF-uNmOdIfIeD-sInCe",
            "If-Range",
            "iF-rAnGe",
            "Range",
            "rAnGe",
            "Cache-Control",
            "cAcHe-CoNtRoL",
            "pragma",
            "PRAGMA",
        ] {
            let headers = [
                httparse::Header {
                    name: "Host",
                    value: b"bench.local",
                },
                httparse::Header { name, value: b"1" },
            ];
            assert!(
                !raw_cache_hit_headers_eligible(&headers),
                "{name} must disqualify the fast path"
            );
        }
    }

    fn build_cache_hit_reverse_fixture(
        upstream_addr: std::net::SocketAddr,
        cache_dir: &std::path::Path,
    ) -> crate::reverse::ReloadableReverse {
        use qpx_core::config::{
            AccessLogConfig, AuditLogConfig, CacheBackendConfig, CachePolicyConfig, Config,
            IdentityConfig, MessagesConfig, ReverseEdgeConfig, ReverseRouteConfig,
            ReverseRouteTargetConfig, RuntimeConfig, SystemLogConfig, UpstreamConfig,
        };

        let route = ReverseRouteConfig {
            name: Some("route".to_string()),
            r#match: Default::default(),
            target: ReverseRouteTargetConfig::Upstream {
                upstreams: vec!["upstream".to_string()],
                lb: "round_robin".to_string(),
            },
            mirrors: Vec::new(),
            headers: None,
            timeout_ms: None,
            health_check: None,
            cache: Some(CachePolicyConfig {
                enabled: true,
                backend: "disk".to_string(),
                namespace: Some("ns".to_string()),
                default_ttl_secs: Some(600),
                max_object_bytes: 1024 * 1024,
                allow_set_cookie_store: false,
                allow_authorization_without_vary_store: false,
                target_cdn_cache_control: false,
                enable_cache_groups: false,
                enable_partial_responses: false,
            }),
            capture: None,
            rate_limit: None,
            path_rewrite: None,
            upstream_trust_profile: None,
            upstream_trust: None,
            lifecycle: None,
            affinity: None,
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            resilience: None,
            http_modules: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: None,
        };
        let reverse_cfg = ReverseEdgeConfig {
            name: "test".to_string(),
            listen: "127.0.0.1:0".to_string(),
            tls: None,
            http3: None,
            xdp: None,
            enforce_sni_host_match: false,
            sni_host_exceptions: Vec::new(),
            policy_context: None,
            connection_filter: Vec::new(),
            destination_resolution: None,
            streaming: None,
            grpc: None,
            sse: None,
            routes: vec![route],
            tls_passthrough_routes: Vec::new(),
        };
        let upstream_cfg = UpstreamConfig {
            name: "upstream".to_string(),
            url: format!("http://{upstream_addr}"),
            tls_trust_profile: None,
            tls_trust: None,
            discovery: None,
            resilience: None,
        };
        let config = Config {
            state_dir: None,
            identity: IdentityConfig::default(),
            messages: MessagesConfig::default(),
            runtime: RuntimeConfig::default(),
            telemetry: qpx_core::config::TelemetryConfig {
                system_log: SystemLogConfig::default(),
                access_log: AccessLogConfig::default(),
                audit_log: AuditLogConfig::default(),
                metrics: None,
                otel: None,
                exporter: None,
            },
            security: Default::default(),
            http: qpx_core::config::HttpGlobalConfig::default(),
            traffic: qpx_core::config::TrafficConfig::default(),
            acme: None,
            edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
            upstreams: vec![upstream_cfg],
            caches: vec![CacheBackendConfig {
                writer_mode: Default::default(),
                commit_lock_stripes: 64,
                name: "disk".to_string(),
                kind: "disk".to_string(),
                endpoint: String::new(),
                path: Some(cache_dir.to_string_lossy().to_string()),
                max_bytes: Some(64 * 1024 * 1024),
                sweep_interval_secs: 60,
                timeout_ms: 1500,
                writer_lease_ttl_ms: 5_000,
                allow_local_only_remote_coordination: false,
                max_object_bytes: 1024 * 1024,
                auth_header_env: None,
            }],
        };
        let runtime = crate::runtime::Runtime::new(config).expect("runtime");
        crate::reverse::ReloadableReverse::new(
            reverse_cfg,
            runtime,
            Arc::<str>::from("reverse_upstreams_unhealthy"),
        )
        .expect("reloadable reverse")
    }

    fn prepared_raw_request<'a>(
        reverse: &'a crate::reverse::ReloadableReverse,
        conn: &'a ReverseConnInfo,
        connection_cache: &'a mut RawHttp1ConnectionCache,
    ) -> &'a PreparedRawHttp1Request {
        let headers = [httparse::Header {
            name: "Host",
            value: b"bench.local",
        }];
        let raw_head: &[u8] = b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\n\r\n";
        let view = RawHttp1RequestView {
            raw_head,
            method: "GET",
            target: "/bench-1",
            version: 1,
            headers: &headers,
        };
        prepare_raw_http1_request(reverse, conn, view, connection_cache)
            .expect("prepared raw request")
    }

    async fn dispatch_prepared(
        prepared: &PreparedRawHttp1Request,
        reverse: &crate::reverse::ReloadableReverse,
        conn: &ReverseConnInfo,
        session: &mut crate::upstream::origin::PreparedPlainHttp1Session,
        pending_timeout: &mut ReusablePendingTimeout<'_>,
    ) -> PreparedRawHttp1Response {
        dispatch_prepared_raw_http1_request(prepared, reverse, conn, session, pending_timeout, None)
            .await
            .expect("dispatch")
    }

    /// Differential test: the fast path must serve exactly what the generic
    /// chain would serve for the same cached entry.
    #[tokio::test]
    async fn raw_cache_hit_fast_path_matches_generic_lookup_responses() {
        const BODY: &str = "fast-path-payload";
        let upstream_addr = crate::test_util::spawn_static_http_server(
            "200 OK",
            vec![
                ("ETag", "\"v1\"".to_string()),
                ("X-Duplicate", "one".to_string()),
                ("X-Duplicate", "two".to_string()),
                ("Cache-Control", "max-age=600".to_string()),
                ("CDN-Cache-Control", "no-store".to_string()),
            ],
            BODY.to_string(),
            4,
        )
        .await;
        let cache_dir = tempfile::tempdir().expect("cache dir");
        // On macOS /var is a symlink to /private/var and the disk backend
        // refuses symlinked path components, so resolve the real path first.
        let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
        let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);

        let conn =
            ReverseConnInfo::plain(std::net::SocketAddr::from(([127, 0, 0, 1], 4242)), 18080);
        let mut connection_cache = RawHttp1ConnectionCache::default();
        let prepared = prepared_raw_request(&reverse, &conn, &mut connection_cache);
        assert!(
            prepared.cache_hit.is_some(),
            "a pure cache route with an unconditional GET must qualify for the fast path"
        );

        let pending_timer = tokio::time::sleep(std::time::Duration::ZERO);
        tokio::pin!(pending_timer);
        let mut pending_timeout = ReusablePendingTimeout::new(pending_timer.as_mut());
        let mut session = crate::upstream::origin::PreparedPlainHttp1Session::default();

        // First dispatch is a MISS served by the generic chain; it also stores
        // the response in the background. The miss response body streams
        // through the relay, so it arrives as a generic response.
        let miss = dispatch_prepared(
            prepared,
            &reverse,
            &conn,
            &mut session,
            &mut pending_timeout,
        )
        .await;
        let (miss_status, miss_body) = match miss {
            PreparedRawHttp1Response::InMemory(response) => (
                response.status(),
                Bytes::copy_from_slice(response.body().as_ref()),
            ),
            PreparedRawHttp1Response::Generic(_, response) => {
                let status = response.status();
                let (_, body) = response.into_head_and_body();
                let body = qpx_http::body::to_bytes(body).await.expect("miss body");
                (status, body)
            }
            PreparedRawHttp1Response::Direct(_) => {
                panic!("cache MISS must not take the direct relay path")
            }
        };
        assert_eq!(miss_status, StatusCode::OK);
        assert_eq!(miss_body.as_ref(), BODY.as_bytes());

        // Wait for the background writeback to publish the hot entry.
        let fast = prepared.cache_hit.as_ref().expect("fast path data");
        let hit_response = wait_for_published_raw_cache_hit(fast)
            .await
            .expect("background writeback never published the hot entry");
        let (hit_status, hit_headers, hit_body) = {
            let (parts, body) = hit_response.into_http_for_library().into_parts();
            let body = qpx_http::body::to_bytes(body).await.expect("hit body");
            (parts.status, parts.headers, body)
        };

        // Reference: the generic lookup on the same key.
        let snapshot_request = qpx_core::http_message::Request::from_http(
            http::Request::builder()
                .method(http::Method::GET)
                .uri("/bench-1")
                .header(
                    http::header::HOST,
                    http::HeaderValue::from_static("bench.local"),
                )
                .body(())
                .expect("snapshot request"),
        );
        let reference_policy = qpx_core::config::CachePolicyConfig {
            enabled: true,
            backend: "disk".to_string(),
            namespace: Some("ns".to_string()),
            default_ttl_secs: Some(600),
            max_object_bytes: 1024 * 1024,
            allow_set_cookie_store: false,
            allow_authorization_without_vary_store: false,
            target_cdn_cache_control: false,
            enable_cache_groups: false,
            enable_partial_responses: false,
        };
        let reference = qpxd_cache::lookup(
            &snapshot_request,
            &fast.key,
            &reference_policy,
            &prepared.state.cache.backends,
            &prepared.state.cache.background_revalidations,
        )
        .await
        .expect("reference lookup");

        let (ref_status, ref_headers, ref_body) = match reference {
            qpxd_cache::LookupOutcome::Hit(response) => {
                let (parts, body) = response.into_http_for_library().into_parts();
                let body = qpx_http::body::to_bytes(body)
                    .await
                    .expect("reference body");
                (parts.status, parts.headers, body)
            }
            outcome => panic!("generic lookup did not HIT: {outcome:?}"),
        };

        let in_memory = prepared
            .try_serving_cache_hit()
            .expect("hot InMemory response");
        let PreparedRawHttp1Response::InMemory(response) = in_memory else {
            panic!("hot single-frame response should serialize InMemory");
        };
        assert_eq!(response.status(), hit_status);
        assert_eq!(response.body(), &hit_body);
        let headers = response.headers();
        assert_eq!(
            headers.declared_content_length().expect("declaration"),
            Some(BODY.len() as u64)
        );
        assert_eq!(
            headers
                .ordinary_values(&"x-duplicate".try_into().expect("ordinary name"))
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["one", "two"]
        );
        assert_eq!(hit_status, ref_status);
        assert_eq!(hit_body.as_ref(), ref_body.as_ref());
        assert_eq!(
            hit_headers.get(http::header::ETAG),
            ref_headers.get(http::header::ETAG),
            "etag must match between fast path and generic lookup"
        );
        assert_eq!(
            hit_headers.get(http::header::CONTENT_LENGTH),
            ref_headers.get(http::header::CONTENT_LENGTH)
        );
        assert!(
            hit_headers
                .get(http::header::CACHE_STATUS)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("qpx; hit"))
        );
        assert_eq!(hit_headers["cdn-cache-control"], "no-store");
        assert_eq!(ref_headers["cdn-cache-control"], "no-store");
        assert!(hit_headers.contains_key(http::header::AGE));
        assert_eq!(hit_body.as_ref(), BODY.as_bytes());

        // A warm cache entry still has to apply the generic chain's request
        // preconditions and cache directives regardless of field-name casing.
        for (header_name, header_value, expected_status, expected_body) in [
            (
                "IF-NONE-MATCH",
                "\"v1\"",
                StatusCode::NOT_MODIFIED,
                Some(&b""[..]),
            ),
            (
                "iF-mAtCh",
                "\"missing\"",
                StatusCode::PRECONDITION_FAILED,
                None,
            ),
            (
                "cAcHe-CoNtRoL",
                "no-cache",
                StatusCode::OK,
                Some(BODY.as_bytes()),
            ),
        ] {
            let raw_head = format!(
                "GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\n{header_name}: {header_value}\r\n\r\n"
            );
            let headers = [
                httparse::Header {
                    name: "Host",
                    value: b"bench.local",
                },
                httparse::Header {
                    name: header_name,
                    value: header_value.as_bytes(),
                },
            ];
            let view = RawHttp1RequestView {
                raw_head: raw_head.as_bytes(),
                method: "GET",
                target: "/bench-1",
                version: 1,
                headers: &headers,
            };
            let mut connection_cache = RawHttp1ConnectionCache::default();
            let prepared = prepare_raw_http1_request(&reverse, &conn, view, &mut connection_cache)
                .expect("prepared warm-cache request");
            assert!(
                prepared.cache_hit.is_none(),
                "{header_name} must use the generic lookup chain"
            );
            let mut conditional_session =
                crate::upstream::origin::PreparedPlainHttp1Session::default();
            let response = dispatch_prepared(
                prepared,
                &reverse,
                &conn,
                &mut conditional_session,
                &mut pending_timeout,
            )
            .await;
            let (status, body) = match response {
                PreparedRawHttp1Response::Generic(_, response) => {
                    let status = response.status();
                    let (_, body) = response.into_head_and_body();
                    (
                        status,
                        qpx_http::body::to_bytes(body)
                            .await
                            .expect("generic response body"),
                    )
                }
                PreparedRawHttp1Response::InMemory { .. } => {
                    panic!("{header_name} must not use the raw cache-hit fast path")
                }
                PreparedRawHttp1Response::Direct(_) => {
                    panic!("cache request must not use the direct relay path")
                }
            };
            assert_eq!(status, expected_status, "{header_name}: {header_value}");
            if let Some(expected_body) = expected_body {
                assert_eq!(
                    body.as_ref(),
                    expected_body,
                    "{header_name}: {header_value}"
                );
            }
        }

        // Credentials must use the full lookup chain even for a warm Vary-less entry.
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"bench.local",
            },
            httparse::Header {
                name: "Authorization",
                value: b"Bearer x",
            },
        ];
        let view = RawHttp1RequestView {
            raw_head:
                b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\nAuthorization: Bearer x\r\n\r\n",
            method: "GET",
            target: "/bench-1",
            version: 1,
            headers: &headers,
        };
        let prepared = prepare_raw_http1_request(&reverse, &conn, view, &mut connection_cache)
            .expect("prepared authenticated request");
        assert!(
            prepared.cache_hit.is_none(),
            "Authorization must use the generic lookup chain"
        );
    }

    /// The cache-hit promotion must carry the owner head into the static
    /// writer: a declared Content-Length has to reach the wire through the
    /// owner, not be dropped when the body is moved into the fast path.
    #[tokio::test]
    async fn cache_hit_in_memory_response_writes_declared_content_length() {
        use tokio::io::AsyncReadExt;

        const BODY: &str = "fast-path-payload";
        let upstream_addr = crate::test_util::spawn_static_http_server(
            "200 OK",
            vec![("Cache-Control", "max-age=600".to_string())],
            BODY.to_string(),
            2,
        )
        .await;
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
        let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);
        let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 4242).into(), 18080);
        let mut connection_cache = RawHttp1ConnectionCache::default();
        let prepared = prepared_raw_request(&reverse, &conn, &mut connection_cache);

        // Populate the cache through the generic miss path.
        let pending_timer = tokio::time::sleep(std::time::Duration::ZERO);
        tokio::pin!(pending_timer);
        let mut pending_timeout = ReusablePendingTimeout::new(pending_timer.as_mut());
        let mut session = crate::upstream::origin::PreparedPlainHttp1Session::default();
        let miss = dispatch_prepared(
            prepared,
            &reverse,
            &conn,
            &mut session,
            &mut pending_timeout,
        )
        .await;
        // The miss body is the primary side of the cache writeback tee. Drain
        // it so the mirrored writeback is fully fed before we wait for the hot
        // entry; dropping the primary closes its sender and can abort the
        // mirror under load, leaving the entry unpublished.
        match miss {
            PreparedRawHttp1Response::InMemory(_) => {}
            PreparedRawHttp1Response::Generic(_, response) => {
                let (_, body) = response.into_head_and_body();
                let _ = qpx_http::body::to_bytes(body).await.expect("miss body");
            }
            PreparedRawHttp1Response::Direct(_) => {
                panic!("cache MISS must not take the direct relay path")
            }
        }
        let fast = prepared.cache_hit.as_ref().expect("fast path data");
        assert!(
            wait_for_published_raw_cache_hit(fast).await.is_some(),
            "background writeback never published the hot entry"
        );

        let PreparedRawHttp1Response::InMemory(response) =
            prepared.try_serving_cache_hit().expect("hot in-memory hit")
        else {
            panic!("hot cache hit must take the in-memory fast path");
        };
        assert_eq!(
            response
                .headers()
                .declared_content_length()
                .expect("declaration"),
            Some(BODY.len() as u64)
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("listener address");
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        let mut client = client.expect("connect");
        let (mut server, _) = accepted.expect("accept");
        let mut head_buf = bytes::BytesMut::new();
        let keep_alive = crate::http::codec::h1::send_static_http1_response(
            &mut server,
            &http::Method::GET,
            response,
            true,
            &mut head_buf,
        )
        .await
        .expect("serialize in-memory response");
        assert!(keep_alive);

        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.expect("read wire");
        let wire = String::from_utf8(wire).expect("ASCII wire");
        assert_eq!(
            content_length_lines(&wire),
            vec![format!("content-length: {}", BODY.len())]
        );
        assert!(wire.ends_with(BODY));
    }

    /// Conditional and HEAD requests must keep using the generic chain.
    #[tokio::test]
    async fn raw_cache_hit_fast_path_skips_conditional_and_head_requests() {
        let upstream_addr = crate::test_util::spawn_static_http_server(
            "200 OK",
            vec![("Cache-Control", "max-age=600".to_string())],
            "payload".to_string(),
            1,
        )
        .await;
        let cache_dir = tempfile::tempdir().expect("cache dir");
        let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
        let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);
        let conn =
            ReverseConnInfo::plain(std::net::SocketAddr::from(([127, 0, 0, 1], 4242)), 18080);

        // A conditional GET disqualifies the fast path at prepare time.
        let conditional_head = [
            httparse::Header {
                name: "Host",
                value: b"bench.local",
            },
            httparse::Header {
                name: "If-None-Match",
                value: b"\"x\"",
            },
        ];
        let conditional_raw: &[u8] =
            b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\nIf-None-Match: \"x\"\r\n\r\n";
        let conditional_view = RawHttp1RequestView {
            raw_head: conditional_raw,
            method: "GET",
            target: "/bench-1",
            version: 1,
            headers: &conditional_head,
        };
        let mut conditional_cache = RawHttp1ConnectionCache::default();
        let prepared =
            prepare_raw_http1_request(&reverse, &conn, conditional_view, &mut conditional_cache)
                .expect("prepared conditional request");
        assert!(
            prepared.cache_hit.is_none(),
            "conditional requests must not take the fast path"
        );

        // HEAD requests are also out of scope for the fast path.
        let head_view_headers = [httparse::Header {
            name: "Host",
            value: b"bench.local",
        }];
        let head_raw: &[u8] = b"HEAD /bench-1 HTTP/1.1\r\nHost: bench.local\r\n\r\n";
        let head_view = RawHttp1RequestView {
            raw_head: head_raw,
            method: "HEAD",
            target: "/bench-1",
            version: 1,
            headers: &head_view_headers,
        };
        let mut head_cache = RawHttp1ConnectionCache::default();
        let prepared = prepare_raw_http1_request(&reverse, &conn, head_view, &mut head_cache)
            .expect("prepared head request");
        assert!(
            prepared.cache_hit.is_none(),
            "HEAD requests must not take the fast path"
        );
    }
}
