use crate::http::codec::lazy_timeout::timeout_after_pending;
use crate::upstream::raw_http1::{InterimResponseHead, RawHttp1ResponseHead};
use ::http::{Request as Http1Request, Response as Http1Response};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::Reason;
use h2::RecvStream;
use h2::server::SendResponse;
use http_body::Frame;
use hyper::Request;
#[cfg(test)]
use hyper::Response;
use hyper::header::COOKIE;
use qpx_core::http_message::{Headers, OrdinaryHeaderName, Response as OwnerResponse};
use qpx_http::body::{Body, BodyError};
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
};
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::time::{Duration, Sleep, timeout};
use tracing::{debug, warn};

pub(crate) const H2_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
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

pub(crate) async fn send_h2_response_with_interim(
    mut respond: SendResponse<Bytes>,
    response: OwnerResponse<Body>,
    interim: &[InterimResponseHead],
    request_method: &http::Method,
    allow_successful_connect_body: bool,
    body_read_timeout: Duration,
    active_streams: usize,
) -> Result<()> {
    for head in interim {
        let status = qpx_http::protocol::semantics::validate_http_status_class(
            head.status,
            "HTTP/2 interim response",
        )?;
        if !status.is_informational() {
            return Err(anyhow!(
                "non-informational interim status for HTTP/2: {}",
                status
            ));
        }
        if status == ::http::StatusCode::SWITCHING_PROTOCOLS {
            return Err(anyhow!("HTTP/2 interim responses must not use 101"));
        }
        let headers = head.headers_for_egress();
        let mut informational = Http1Response::new(());
        *informational.status_mut() = status;
        *informational.headers_mut() = headers;
        respond.send_informational(informational)?;
    }

    let (mut head, mut body) = response.into_head_and_body();
    let status = qpx_http::protocol::semantics::validate_http_status_class(
        head.status(),
        "HTTP/2 response",
    )?;
    let classic_tunnel = request_method == hyper::Method::CONNECT
        && status.is_success()
        && head
            .extensions_mut()
            .remove::<ClassicConnectTunnel>()
            .is_some();
    let no_body = !classic_tunnel
        && (request_method == hyper::Method::HEAD
            || response_status_has_no_body(head.status(), false)
            || (request_method == hyper::Method::CONNECT
                && head.status().is_success()
                && !allow_successful_connect_body));
    if let Some(raw) = head.extensions_mut().remove::<Arc<RawHttp1ResponseHead>>() {
        let mut raw_response = Http1Response::new(());
        *raw_response.headers_mut() = raw.materialized_headers()?;
        // The raw head supplies the egress headers; the ordinary head is only
        // a placeholder and must not be validated.
        head = OwnerResponse::from_http(raw_response);
    }
    let declared_length = if classic_tunnel {
        qpx_http::protocol::semantics::strip_message_body_headers(head.headers_mut());
        None
    } else {
        prepare_h2_response_content_length(head.headers_mut(), no_body, request_method, status)?
    };
    let headers = head.into_http_for_codec()?.into_parts().0.headers;
    let flow_control_body =
        declared_length.is_none_or(|length| length > H2_DIRECT_SEND_BODY_MAX_BYTES);
    let send_slice_cap = if flow_control_body {
        h2_send_pipeline_budget(active_streams)
    } else {
        0
    };
    let yield_after_initial = active_streams > 1;
    let mut head = Http1Response::new(());
    *head.status_mut() = status;
    *head.headers_mut() = headers;

    let body_ends_immediately = http_body::Body::is_end_stream(&body);
    let end_stream_on_headers =
        no_body || (body_ends_immediately && declared_length.is_none_or(|length| length == 0));
    let single_frame = (!no_body)
        .then(|| body.take_single_frame_without_trailers())
        .flatten();
    let mut send_stream = match respond.send_response(head, end_stream_on_headers) {
        Ok(stream) => stream,
        Err(error) => {
            return match poll_send_response_reset_now(&mut respond).await {
                Some(Ok(reason)) => {
                    debug!(
                        ?reason,
                        "HTTP/2 request cancelled before response headers were sent"
                    );
                    Ok(())
                }
                Some(Err(reset_error)) => Err(reset_error.into()),
                None => Err(error.into()),
            };
        }
    };

    if end_stream_on_headers {
        return Ok(());
    }

    if let Some(chunk) = single_frame {
        if let Some(expected) = declared_length
            && chunk.len() as u64 != expected
        {
            send_stream.send_reset(Reason::PROTOCOL_ERROR);
            return if chunk.len() as u64 > expected {
                Err(anyhow!(
                    "HTTP/2 response body exceeded declared content-length"
                ))
            } else {
                Err(anyhow!(
                    "HTTP/2 response body ended before declared content-length was satisfied"
                ))
            };
        }
        if !send_h2_data(
            &mut send_stream,
            chunk,
            true,
            flow_control_body,
            send_slice_cap,
            yield_after_initial,
        )
        .await?
        {
            return Ok(());
        }
        return Ok(());
    }

    let body_read_timeout_enforced = body.read_timeout_is_enforced();
    let mut sent_len = 0u64;
    let mut final_chunk = None;
    while let Some(chunk) = match read_h2_response_body_chunk(
        &mut body,
        &mut send_stream,
        body_read_timeout,
        body_read_timeout_enforced,
    )
    .await
    {
        Ok(H2BodyRead::Value(chunk)) => chunk,
        Ok(H2BodyRead::PeerReset(reason)) => {
            debug!(?reason, "HTTP/2 response body cancelled by peer");
            return Ok(());
        }
        Err(err) => {
            send_stream.send_reset(Reason::CANCEL);
            return Err(err);
        }
    } {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(err) if err.is_connect_protocol_error() => {
                send_stream.send_reset(Reason::CONNECT_ERROR);
                return Err(err.into());
            }
            Err(err) => return Err(err.into()),
        };
        sent_len = sent_len
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow!("HTTP/2 response body length overflow"))?;
        if let Some(expected) = declared_length
            && sent_len > expected
        {
            send_stream.send_reset(Reason::PROTOCOL_ERROR);
            return Err(anyhow!(
                "HTTP/2 response body exceeded declared content-length"
            ));
        }
        if !chunk.is_empty() {
            if declared_length == Some(sent_len) {
                final_chunk = Some(chunk);
                break;
            }
            if !send_h2_data(
                &mut send_stream,
                chunk,
                false,
                flow_control_body,
                send_slice_cap,
                yield_after_initial,
            )
            .await?
            {
                return Ok(());
            }
        }
    }

    if final_chunk.is_some() {
        while let Some(chunk) = match read_h2_response_body_chunk(
            &mut body,
            &mut send_stream,
            body_read_timeout,
            body_read_timeout_enforced,
        )
        .await
        {
            Ok(H2BodyRead::Value(chunk)) => chunk,
            Ok(H2BodyRead::PeerReset(reason)) => {
                debug!(?reason, "HTTP/2 response body cancelled by peer");
                return Ok(());
            }
            Err(err) => {
                send_stream.send_reset(Reason::CANCEL);
                return Err(err);
            }
        } {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(err) if err.is_connect_protocol_error() => {
                    send_stream.send_reset(Reason::CONNECT_ERROR);
                    return Err(err.into());
                }
                Err(err) => return Err(err.into()),
            };
            if !chunk.is_empty() {
                send_stream.send_reset(Reason::PROTOCOL_ERROR);
                return Err(anyhow!(
                    "HTTP/2 response body exceeded declared content-length"
                ));
            }
        }
    }

    let trailers = match read_h2_response_trailers(
        &mut body,
        &mut send_stream,
        body_read_timeout,
        body_read_timeout_enforced,
    )
    .await
    {
        Ok(H2BodyRead::Value(trailers)) => trailers,
        Ok(H2BodyRead::PeerReset(reason)) => {
            debug!(?reason, "HTTP/2 response trailers cancelled by peer");
            return Ok(());
        }
        Err(err) => {
            send_stream.send_reset(Reason::CANCEL);
            return Err(err);
        }
    };
    if let Some(expected) = declared_length
        && sent_len != expected
    {
        send_stream.send_reset(Reason::PROTOCOL_ERROR);
        return Err(anyhow!(
            "HTTP/2 response body ended before declared content-length was satisfied"
        ));
    }
    if let Some(mut trailers) = trailers {
        let removed = qpx_http::protocol::semantics::sanitize_response_trailers(&mut trailers);
        if removed > 0 {
            warn!(removed, "dropping forbidden HTTP/2 response trailers");
        }
        if trailers.is_empty() {
            if !send_h2_data(
                &mut send_stream,
                final_chunk.unwrap_or_default(),
                true,
                flow_control_body,
                send_slice_cap,
                yield_after_initial,
            )
            .await?
            {
                return Ok(());
            }
        } else {
            if let Some(chunk) = final_chunk
                && !send_h2_data(
                    &mut send_stream,
                    chunk,
                    false,
                    flow_control_body,
                    send_slice_cap,
                    yield_after_initial,
                )
                .await?
            {
                return Ok(());
            }
            let result = send_stream.send_trailers(trailers);
            if !handle_h2_send_result(&mut send_stream, result).await? {
                return Ok(());
            }
        }
    } else {
        if !send_h2_data(
            &mut send_stream,
            final_chunk.unwrap_or_default(),
            true,
            flow_control_body,
            send_slice_cap,
            yield_after_initial,
        )
        .await?
        {
            return Ok(());
        }
    }

    Ok(())
}

/// The declared Content-Length of the response the HTTP/2 writer sends.
///
/// RFC 9110 section 8.6 gives the field the grammar `1*DIGIT`, so the
/// value a sender writes is one decimal, and the declaration the
/// response carried is replaced with a single instance of the resolved
/// decimal: the field leaves as one field whose value is that decimal,
/// never as two fields and never as a value the grammar does not have.
///
/// A response that carries no body keeps no field, except for the
/// response to a HEAD request, which carries the length the matching
/// GET response would have. A declaration the owner refuses names no
/// length, so the field is dropped rather than sent as it was received.
fn prepare_h2_response_content_length(
    headers: &mut Headers,
    no_body: bool,
    request_method: &hyper::Method,
    response_status: http::StatusCode,
) -> Result<Option<u64>> {
    if no_body {
        for name in [http::header::TRANSFER_ENCODING, http::header::TRAILER] {
            headers.remove(&OrdinaryHeaderName::try_from(name)?);
        }
        if response_status_forbids_content_length(response_status)
            || (request_method != hyper::Method::HEAD
                && response_status != http::StatusCode::NOT_MODIFIED)
        {
            headers.remove_content_length();
        } else {
            match headers.declared_content_length() {
                Ok(Some(length)) => headers.set_content_length(length),
                Ok(None) => {}
                Err(_) => headers.remove_content_length(),
            }
        }
        return Ok(None);
    }
    let declared_length = headers.declared_content_length()?;
    if let Some(length) = declared_length {
        headers.set_content_length(length);
    }
    Ok(declared_length)
}

fn h2_send_pipeline_budget(active_streams: usize) -> usize {
    (H2_SEND_PIPELINE_TOTAL_BYTES / active_streams.max(1))
        .clamp(H2_SEND_PIPELINE_MIN_BYTES, H2_SEND_PIPELINE_MAX_BYTES)
}

async fn send_h2_data(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
    flow_control: bool,
    send_slice_cap: usize,
    yield_after_initial: bool,
) -> Result<bool> {
    if data.is_empty() || !flow_control {
        let result = send_stream.send_data(data, end_stream);
        if let Err(error) = result {
            return handle_h2_send_result(send_stream, Err(error)).await;
        }
        return Ok(true);
    }
    // Window-backed sends only: never hand off more than the peer window
    // (`SendStream::capacity`) reports, so `send_data` cannot buffer
    // unboundedly into h2 `pending_send` regardless of stream count. h2 0.4.21
    // documents `send_data` without prior capacity as implicitly requesting
    // capacity with unbounded buffering (`share.rs`), while `capacity()` is
    // `min(available, max_send_buffer_size) - buffered_send_data`
    // (`streams/stream.rs`) and `poll_capacity` only resolves with nonzero
    // assigned window (`streams/send.rs`). Reserving up to the fair-share
    // slice cap keeps single-stream bodies in few park/send cycles (up to the
    // `H2_MAX_SEND_BUFFER_SIZE`) while concurrent streams each wait for
    // their own window share and progress at WINDOW_UPDATE rate.
    let mut first_slice = true;
    while !data.is_empty() {
        let want = data.len().min(send_slice_cap).max(1);
        send_stream.reserve_capacity(want);
        let mut capacity = send_stream.capacity();
        if capacity == 0 {
            capacity = poll_fn(|cx| send_stream.poll_capacity(cx))
                .await
                .ok_or_else(|| {
                    anyhow!("HTTP/2 response stream closed while awaiting capacity")
                })??;
            if capacity == 0 {
                continue;
            }
        }
        let slice_len = data.len().min(capacity).min(send_slice_cap);
        if slice_len == 0 {
            continue;
        }
        let chunk = data.split_to(slice_len);
        let final_chunk = end_stream && data.is_empty();
        let result = send_stream.send_data(chunk, final_chunk);
        if !handle_h2_send_result(send_stream, result).await? {
            return Ok(false);
        }
        if first_slice && yield_after_initial && !final_chunk {
            tokio::task::yield_now().await;
        }
        first_slice = false;
    }
    Ok(true)
}

async fn handle_h2_send_result(
    send_stream: &mut h2::SendStream<Bytes>,
    result: std::result::Result<(), h2::Error>,
) -> Result<bool> {
    let Err(error) = result else {
        return Ok(true);
    };
    match poll_send_stream_reset_now(send_stream).await {
        Some(Ok(reason)) => {
            debug!(?reason, "HTTP/2 response stream cancelled by peer");
            Ok(false)
        }
        Some(Err(reset_error)) => Err(reset_error.into()),
        None => Err(error.into()),
    }
}

async fn poll_send_response_reset_now(
    respond: &mut SendResponse<Bytes>,
) -> Option<std::result::Result<Reason, h2::Error>> {
    poll_fn(|cx| {
        Poll::Ready(match respond.poll_reset(cx) {
            Poll::Ready(reset) => Some(reset),
            Poll::Pending => None,
        })
    })
    .await
}

async fn poll_send_stream_reset_now(
    send_stream: &mut h2::SendStream<Bytes>,
) -> Option<std::result::Result<Reason, h2::Error>> {
    poll_fn(|cx| {
        Poll::Ready(match send_stream.poll_reset(cx) {
            Poll::Ready(reset) => Some(reset),
            Poll::Pending => None,
        })
    })
    .await
}

async fn read_h2_response_body_chunk(
    body: &mut Body,
    send_stream: &mut h2::SendStream<Bytes>,
    body_read_timeout: Duration,
    body_read_timeout_enforced: bool,
) -> Result<H2BodyRead<Option<Result<Bytes, qpx_http::body::BodyError>>>> {
    let read = async {
        if body_read_timeout_enforced {
            return Ok(body.data().await);
        }
        timeout_after_pending(body_read_timeout, body.data())
            .await
            .map_err(|_| anyhow!("HTTP/2 response body read timed out"))
    };
    tokio::pin!(read);
    tokio::select! {
        biased;
        value = &mut read => value.map(H2BodyRead::Value),
        reset = poll_fn(|cx| send_stream.poll_reset(cx)) => match reset {
            Ok(reason) => Ok(H2BodyRead::PeerReset(reason)),
            Err(error) => Err(error.into()),
        }
    }
}

async fn read_h2_response_trailers(
    body: &mut Body,
    send_stream: &mut h2::SendStream<Bytes>,
    body_read_timeout: Duration,
    body_read_timeout_enforced: bool,
) -> Result<H2BodyRead<Option<http::HeaderMap>>> {
    let read = async {
        if body_read_timeout_enforced {
            return body.trailers().await.map_err(Into::into);
        }
        timeout_after_pending(body_read_timeout, body.trailers())
            .await
            .map_err(|_| anyhow!("HTTP/2 response trailer read timed out"))?
            .map_err(Into::into)
    };
    tokio::pin!(read);
    tokio::select! {
        biased;
        value = &mut read => value.map(H2BodyRead::Value),
        reset = poll_fn(|cx| send_stream.poll_reset(cx)) => match reset {
            Ok(reason) => Ok(H2BodyRead::PeerReset(reason)),
            Err(error) => Err(error.into()),
        }
    }
}

enum H2BodyRead<T> {
    Value(T),
    PeerReset(Reason),
}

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

enum H2RecvBodyKind {
    Request { seen: u64, tunnel: bool },
    Response { _inflight: InflightCounterGuard },
}

enum H2RecvBodyState {
    Data,
    Trailers,
    Done,
}

struct H2RecvBody {
    body: Option<RecvStream>,
    kind: H2RecvBodyKind,
    state: H2RecvBodyState,
    idle_timeout: Duration,
    read_timer: Option<Pin<Box<Sleep>>>,
}

impl H2RecvBody {
    fn request(body: RecvStream, tunnel: bool, idle_timeout: Duration) -> Self {
        Self {
            body: Some(body),
            kind: H2RecvBodyKind::Request { seen: 0, tunnel },
            state: H2RecvBodyState::Data,
            idle_timeout,
            read_timer: None,
        }
    }

    fn response(body: RecvStream, inflight: InflightCounterGuard, idle_timeout: Duration) -> Self {
        Self {
            idle_timeout,
            body: Some(body),
            kind: H2RecvBodyKind::Response {
                _inflight: inflight,
            },
            state: H2RecvBodyState::Data,
            read_timer: None,
        }
    }

    fn error(message: impl Into<String>) -> BodyError {
        BodyError::new(message)
    }

    fn clear_timer(&mut self) {
        self.read_timer = None;
    }

    fn body_mut(&mut self) -> Result<&mut RecvStream, BodyError> {
        self.body
            .as_mut()
            .ok_or_else(|| Self::error("HTTP/2 body stream is unavailable"))
    }
}

impl Drop for H2RecvBody {
    fn drop(&mut self) {
        if matches!(self.state, H2RecvBodyState::Done) {
            return;
        }
        let idle_timeout = match &self.kind {
            H2RecvBodyKind::Request { tunnel: true, .. } => H2_BODY_IDLE_TIMEOUT,
            H2RecvBodyKind::Request { .. } => self.idle_timeout,
            H2RecvBodyKind::Response { .. } => return,
        };
        let Some(body) = self.body.take() else {
            return;
        };
        if body.is_end_stream() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            warn!("cannot drain abandoned HTTP/2 request body outside a Tokio runtime");
            return;
        };
        runtime.spawn(drain_abandoned_h2_request(body, idle_timeout));
    }
}

impl http_body::Body for H2RecvBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        loop {
            match this.state {
                H2RecvBodyState::Data => match poll_h2_data(this, cx) {
                    Poll::Ready(Ok(Some(chunk))) => {
                        if let H2RecvBodyKind::Request {
                            seen,
                            tunnel: false,
                        } = &mut this.kind
                        {
                            *seen = match seen.checked_add(chunk.len() as u64) {
                                Some(seen) => seen,
                                None => {
                                    this.state = H2RecvBodyState::Done;
                                    return Poll::Ready(Some(Err(Self::error(
                                        "HTTP/2 request body length overflow",
                                    ))));
                                }
                            };
                        }
                        let len = chunk.len();
                        let release = this.body_mut().and_then(|body| {
                            body.flow_control()
                                .release_capacity(len)
                                .map_err(|err| Self::error(err.to_string()))
                        });
                        if let Err(err) = release {
                            this.state = H2RecvBodyState::Done;
                            return Poll::Ready(Some(Err(Self::error(format!(
                                "HTTP/2 body flow control release failed: {err}"
                            )))));
                        }
                        if chunk.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    Poll::Ready(Ok(None)) => {
                        this.state = H2RecvBodyState::Trailers;
                        continue;
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = H2RecvBodyState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                H2RecvBodyState::Trailers => match poll_h2_trailers(this, cx) {
                    Poll::Ready(Ok(Some(trailers))) => {
                        this.state = H2RecvBodyState::Done;
                        let trailers = match h1_headers_to_http(&trailers) {
                            Ok(trailers) => trailers,
                            Err(err) => {
                                return Poll::Ready(Some(Err(Self::error(err.to_string()))));
                            }
                        };
                        if matches!(this.kind, H2RecvBodyKind::Request { .. })
                            && let Err(err) =
                                qpx_http::protocol::semantics::validate_request_trailers(&trailers)
                        {
                            return Poll::Ready(Some(Err(Self::error(format!(
                                "invalid HTTP/2 request trailers: {err:?}"
                            )))));
                        }
                        return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                    }
                    Poll::Ready(Ok(None)) => {
                        this.state = H2RecvBodyState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = H2RecvBodyState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                H2RecvBodyState::Done => return Poll::Ready(None),
            }
        }
    }
}

fn poll_h2_data(
    body: &mut H2RecvBody,
    cx: &mut Context<'_>,
) -> Poll<Result<Option<Bytes>, BodyError>> {
    ensure_h2_read_timer(body);
    let poll = match body.body_mut() {
        Ok(stream) => stream.poll_data(cx),
        Err(err) => return Poll::Ready(Err(err)),
    };
    match poll {
        Poll::Ready(Some(Ok(chunk))) => {
            body.clear_timer();
            Poll::Ready(Ok(Some(chunk)))
        }
        Poll::Ready(Some(Err(err))) => {
            body.clear_timer();
            Poll::Ready(Err(BodyError::new(err.to_string())))
        }
        Poll::Ready(None) => {
            body.clear_timer();
            Poll::Ready(Ok(None))
        }
        Poll::Pending => poll_h2_idle_timeout(body, cx, "HTTP/2 body stream timed out while idle"),
    }
}

fn poll_h2_trailers(
    body: &mut H2RecvBody,
    cx: &mut Context<'_>,
) -> Poll<Result<Option<::http::HeaderMap>, BodyError>> {
    ensure_h2_read_timer(body);
    let poll = match body.body_mut() {
        Ok(stream) => stream.poll_trailers(cx),
        Err(err) => return Poll::Ready(Err(err)),
    };
    match poll {
        Poll::Ready(Ok(trailers)) => {
            body.clear_timer();
            Poll::Ready(Ok(trailers))
        }
        Poll::Ready(Err(err)) => {
            body.clear_timer();
            Poll::Ready(Err(BodyError::new(err.to_string())))
        }
        Poll::Pending => poll_h2_idle_timeout(body, cx, "HTTP/2 trailers timed out while idle"),
    }
}

async fn drain_abandoned_h2_request(mut body: RecvStream, idle_timeout: Duration) {
    let drain = async {
        let mut drained = 0usize;
        while let Some(chunk) = body.data().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(err) => {
                    debug!(error = ?err, "abandoned HTTP/2 request body drain failed");
                    return;
                }
            };
            drained = match drained.checked_add(chunk.len()) {
                Some(drained) => drained,
                None => {
                    debug!("abandoned HTTP/2 request body drain size overflow");
                    return;
                }
            };
            if drained > H2_ABANDONED_REQUEST_DRAIN_LIMIT {
                debug!(
                    limit = H2_ABANDONED_REQUEST_DRAIN_LIMIT,
                    "abandoned HTTP/2 request body drain reached its limit"
                );
                return;
            }
            if let Err(err) = body.flow_control().release_capacity(chunk.len()) {
                warn!(error = ?err, "abandoned HTTP/2 request body flow control release failed");
                return;
            }
        }
        if let Err(err) = body.trailers().await {
            debug!(error = ?err, "abandoned HTTP/2 request trailer drain failed");
        }
    };

    if timeout(idle_timeout, drain).await.is_err() {
        debug!("abandoned HTTP/2 request body drain timed out");
    }
}

fn ensure_h2_read_timer(body: &mut H2RecvBody) {
    // CONNECT tunnels use their shared bidirectional idle policy, not a separate
    // HTTP-body deadline that could close an active tunnel.
    if !matches!(body.kind, H2RecvBodyKind::Request { tunnel: true, .. })
        && body.read_timer.is_none()
    {
        body.read_timer = Some(Box::pin(tokio::time::sleep(body.idle_timeout)));
    }
}

fn poll_h2_idle_timeout<T>(
    body: &mut H2RecvBody,
    cx: &mut Context<'_>,
    message: &'static str,
) -> Poll<Result<Option<T>, BodyError>> {
    if let Some(timer) = body.read_timer.as_mut()
        && timer.as_mut().poll(cx).is_ready()
    {
        body.clear_timer();
        return Poll::Ready(Err(BodyError::new(message)));
    }
    Poll::Pending
}

#[cfg(test)]
mod tests;
