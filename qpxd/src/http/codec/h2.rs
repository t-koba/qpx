use ::http::Request as Http1Request;
use anyhow::{Result, anyhow};

use h2::RecvStream;

use hyper::Request;
#[cfg(test)]
use hyper::Response;
use hyper::header::COOKIE;
use qpx_core::http_message::{OrdinaryHeaderName, Response as OwnerResponse};
use qpx_http::body::Body;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::time::Duration;

/// HTTP/2 body idle fallback for paths without a plan timeout; deployment
/// policy is passed in by callers (see `runtime::DEFAULT_IDLE_TIMEOUT`).
pub(crate) const H2_BODY_IDLE_TIMEOUT: Duration = crate::runtime::DEFAULT_IDLE_TIMEOUT;
const H2_ABANDONED_REQUEST_DRAIN_LIMIT: usize = 1024 * 1024;
const H2_INITIAL_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;
const H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
// Budget 128 KiB of pending send data per live stream (12.5 MiB at 100
// streams). `send_h2_data` only hands off window-backed slices.
const H2_MAX_SEND_BUFFER_SIZE: usize = 128 * 1024;
const H2_UPSTREAM_RESPONSE_FRAME_SIZE: usize = H2_MAX_FRAME_SIZE as usize;
// Fixed upstream client header-list cap; downstream server policy is independent.
pub(crate) const H2_MAX_HEADER_LIST_SIZE: u32 = 128 * 1024;
// Bound decoded header field count at the transport, aligned with the HTTP/1
// edge cap (MAX_HTTP1_REQUEST_HEADERS = 128, mapped to 431). Byte caps alone
// still admit thousands of tiny fields within budget (HTTP/2 Bomb pattern),
// so the count ceiling is the fail-closed default; per-route guard
// `header_count` remains the policy knob for stricter limits.
pub(crate) const H2_MAX_HEADER_COUNT: usize = 128;
// Pin the h2 reset-flood count ceilings explicitly instead of inheriting them
// silently. The h2 docs mark the pending-accept (20) and local-error (1024)
// defaults as "could change"; concurrent-reset stays at 50 as qpx's memory
// policy. h2 0.4.21 deliberately raises reset_stream_duration to 5s to avoid
// spurious connection resets on ordinary client cancellation (h2#1010), so
// qpx adopts that default instead of re-pinning the old 1s heuristic. Any
// further change is a deliberate review point, not silent drift.
pub(crate) const H2_MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;
pub(crate) const H2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 1024;
pub(crate) const H2_MAX_CONCURRENT_RESET_STREAMS: usize = 50;
const H2_DIRECT_SEND_BODY_MAX_BYTES: u64 = 16 * 1024;
// Fair-share cap for one window-backed send slice: 16 MiB shared across the
// active streams, clamped to 64 KiB-1 MiB per stream. This bounds each
// `reserve_capacity` request so concurrent streams share the connection
// window; it never authorizes sending beyond the peer window.
const H2_SEND_PIPELINE_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const H2_SEND_PIPELINE_MIN_BYTES: usize = 64 * 1024;
const H2_SEND_PIPELINE_MAX_BYTES: usize = 1024 * 1024;

pub(crate) fn h2_upstream_response_frame_size() -> usize {
    H2_UPSTREAM_RESPONSE_FRAME_SIZE
}

#[derive(Clone, Copy)]
pub(crate) struct H2TransportTuning {
    pub(crate) initial_stream_window_size: u32,
    pub(crate) initial_connection_window_size: u32,
}

impl Default for H2TransportTuning {
    fn default() -> Self {
        Self {
            initial_stream_window_size: H2_INITIAL_STREAM_WINDOW_SIZE,
            initial_connection_window_size: H2_INITIAL_CONNECTION_WINDOW_SIZE,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct H2ServerTuning {
    pub(crate) transport: H2TransportTuning,
    pub(crate) max_header_list_size: u32,
    pub(crate) max_concurrent_streams: u32,
}

#[cfg(test)]
impl Default for H2ServerTuning {
    fn default() -> Self {
        let runtime = qpx_core::config::RuntimeConfig::default();
        Self {
            transport: H2TransportTuning::default(),
            max_header_list_size: runtime.h2_server_max_header_list_size_bytes,
            max_concurrent_streams: runtime.h2_server_max_concurrent_streams,
        }
    }
}

pub(crate) fn http_uri_to_http1_uri(uri: &::http::Uri, error_context: &str) -> Result<::http::Uri> {
    uri.to_string()
        .parse::<::http::Uri>()
        .or_else(|_| {
            let mut builder = ::http::Uri::builder();
            if let Some(scheme) = uri.scheme_str() {
                builder = builder.scheme(scheme);
            }
            if let Some(authority) = uri.authority() {
                builder = builder.authority(authority.as_str());
            }
            builder
                .path_and_query(uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/"))
                .build()
        })
        .map_err(|err| anyhow!("{error_context}: {err}"))
}

pub(crate) fn tuned_h2_client_builder() -> h2::client::Builder {
    tuned_h2_client_builder_with(H2TransportTuning::default())
}

pub(crate) fn tuned_h2_client_builder_with(tuning: H2TransportTuning) -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(tuning.initial_stream_window_size);
    builder.initial_connection_window_size(tuning.initial_connection_window_size);
    builder.max_frame_size(H2_MAX_FRAME_SIZE);
    builder.max_send_buffer_size(H2_MAX_SEND_BUFFER_SIZE);
    builder.max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
    builder
}

pub(crate) fn tune_h2_server_builder_with(
    builder: &mut h2::server::Builder,
    tuning: H2ServerTuning,
) {
    builder.initial_window_size(tuning.transport.initial_stream_window_size);
    builder.initial_connection_window_size(tuning.transport.initial_connection_window_size);
    builder.max_frame_size(H2_MAX_FRAME_SIZE);
    builder.max_send_buffer_size(H2_MAX_SEND_BUFFER_SIZE);
    builder.max_header_list_size(tuning.max_header_list_size);
    builder.max_concurrent_streams(tuning.max_concurrent_streams);
    builder.max_pending_accept_reset_streams(H2_MAX_PENDING_ACCEPT_RESET_STREAMS);
    builder.max_local_error_reset_streams(Some(H2_MAX_LOCAL_ERROR_RESET_STREAMS));
    builder.max_concurrent_reset_streams(H2_MAX_CONCURRENT_RESET_STREAMS);
}

pub(crate) fn h2_request_to_hyper(
    req: Http1Request<RecvStream>,
    idle_timeout: Duration,
) -> Result<Request<Body>> {
    let (mut parts, body) = req.into_parts();
    // Count decoded fields before policy, including every Cookie occurrence.
    if parts.headers.len() > H2_MAX_HEADER_COUNT {
        return Err(H2HeaderCountTooLarge.into());
    }
    // h2 0.4.20 applies Content-Length to all DATA on a CONNECT stream,
    // including tunnel DATA after a successful classic or extended handshake.
    // qpx cannot clear that transport counter at the handoff, so reject a
    // declared length before passing either tunnel request to the handler.
    let declared_length = parse_declared_content_length(&parts.headers)?;
    let connect = parts.method == http::Method::CONNECT;
    let extended_connect = connect && parts.extensions.get::<h2::ext::Protocol>().is_some();
    // Both CONNECT forms carry tunnel data after handoff, not ordinary HTTP bodies.
    let tunnel = connect;
    if connect && declared_length.is_some() {
        let form = if extended_connect {
            "extended"
        } else {
            "classic"
        };
        return Err(anyhow!(
            "Content-Length is unsupported on {form} HTTP/2 CONNECT"
        ));
    }
    let body = if body.is_end_stream() {
        Body::empty()
    } else {
        Body::wrap(H2RecvBody::request(body, tunnel, idle_timeout))
    };
    parts.version = http::Version::HTTP_2;
    Ok(Request::from_parts(parts, body))
}

/// Established classic CONNECT: DATA is tunnel traffic, not an HTTP body.
#[derive(Clone, Copy)]
pub(crate) struct ClassicConnectTunnel;

mod send;

#[cfg(test)]
pub(crate) use send::prepare_h2_response_content_length;
pub(crate) use send::send_h2_response_with_interim;
pub(crate) use send::{h2_send_pipeline_budget, handle_h2_send_result, send_h2_data};

pub(crate) fn h1_headers_to_http(src: &::http::HeaderMap) -> Result<http::HeaderMap> {
    if src.get_all(COOKIE).iter().count() <= 1 {
        return Ok(src.clone());
    }
    let merged_cookie = join_duplicate_cookie_values(src.get_all(COOKIE).iter())?;
    let mut headers = http::HeaderMap::with_capacity(src.len());
    for (name, value) in src {
        if name == COOKIE {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    if let Some(merged_cookie) = merged_cookie {
        headers.insert(COOKIE, merged_cookie);
    }
    Ok(headers)
}

/// Join duplicate H2 Cookie fields; `None` means their combined bytes are empty.
pub(crate) fn join_duplicate_cookie_values<'a>(
    values: impl IntoIterator<Item = &'a http::HeaderValue>,
) -> Result<Option<http::HeaderValue>> {
    let mut merged_cookie = Vec::new();
    let mut merged_cookie_sensitive = false;
    for value in values {
        if !merged_cookie.is_empty() {
            merged_cookie.extend_from_slice(b"; ");
        }
        merged_cookie.extend_from_slice(value.as_bytes());
        merged_cookie_sensitive |= value.is_sensitive();
    }
    if merged_cookie.is_empty() {
        return Ok(None);
    }
    let mut merged = http::HeaderValue::from_bytes(&merged_cookie)?;
    merged.set_sensitive(merged_cookie_sensitive);
    Ok(Some(merged))
}

pub(crate) use qpx_core::http_content_length::declared_content_length as parse_declared_content_length;

#[derive(Debug, thiserror::Error)]
#[error("HTTP/2 request header fields exceeded configured limits")]
struct H2HeaderCountTooLarge;

pub(crate) struct InflightCounterGuard(Option<Arc<AtomicUsize>>);

impl InflightCounterGuard {
    pub(crate) fn reserve(counter: Option<Arc<AtomicUsize>>) -> Self {
        if let Some(counter) = &counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        Self(counter)
    }
}

impl Drop for InflightCounterGuard {
    fn drop(&mut self) {
        if let Some(counter) = self.0.take() {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

fn h2_response_body(
    body: RecvStream,
    inflight: InflightCounterGuard,
    idle_timeout: Duration,
) -> Body {
    if body.is_end_stream() {
        drop(inflight);
        return Body::empty();
    }
    Body::wrap(H2RecvBody::response(body, inflight, idle_timeout))
}

pub(crate) fn own_h2_response<B>(
    response: ::http::Response<B>,
    status_context: &str,
) -> Result<OwnerResponse<B>> {
    let mut response = OwnerResponse::from_http(response);
    *response.status_mut() = qpx_http::protocol::semantics::validate_http_status_class(
        response.status(),
        status_context,
    )?;
    *response.version_mut() = http::Version::HTTP_2;

    // H2 permits Cookie fields to be split; join only duplicates and preserve
    // the field's combined sensitivity and the bytes of every other field.
    let cookie = OrdinaryHeaderName::try_from(COOKIE)?;
    if response.headers().get_all(&cookie).count() > 1 {
        let merged_cookie = join_duplicate_cookie_values(response.headers().get_all(&cookie))?;
        response.headers_mut().remove(&cookie);
        if let Some(value) = merged_cookie {
            response.headers_mut().insert(cookie, value);
        }
    }
    Ok(response)
}

/// Import a decoded HTTP/2 response directly into the in-domain owner.
pub(crate) fn h2_response_to_owner(
    idle_timeout: Duration,
    response: ::http::Response<RecvStream>,
) -> Result<OwnerResponse<Body>> {
    Ok(own_h2_response(response, "HTTP/2 response")?
        .map_body(|body| h2_response_body(body, InflightCounterGuard::reserve(None), idle_timeout)))
}

/// Export the decoded response to a standard HTTP carrier for codec tests.
#[cfg(test)]
pub(crate) fn h2_response_to_hyper(
    response: ::http::Response<RecvStream>,
) -> Result<Response<Body>> {
    Ok(h2_response_to_owner(H2_BODY_IDLE_TIMEOUT, response)?.into_http_for_library())
}

pub(crate) fn h2_response_to_owner_with_inflight_and_timeout(
    response: ::http::Response<RecvStream>,
    inflight: InflightCounterGuard,
    idle_timeout: Duration,
) -> Result<OwnerResponse<Body>> {
    Ok(own_h2_response(response, "HTTP/2 response")?
        .map_body(|body| h2_response_body(body, inflight, idle_timeout)))
}

mod recv;

use recv::H2RecvBody;
pub(crate) use recv::recv_h2_response_with_interim;

#[cfg(test)]
mod tests;
