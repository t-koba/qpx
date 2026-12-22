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
    if state.destination_trace_enabled() {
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
mod tests;
