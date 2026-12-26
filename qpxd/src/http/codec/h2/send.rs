use crate::http::codec::lazy_timeout::timeout_after_pending;
use crate::upstream::raw_http1::{InterimResponseHead, RawHttp1ResponseHead};
use ::http::Response as Http1Response;
use anyhow::{Result, anyhow};
use bytes::Bytes;
use h2::Reason;

use h2::server::SendResponse;

use qpx_core::http_message::{Headers, OrdinaryHeaderName, Response as OwnerResponse};
use qpx_http::body::Body;
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
};
use std::future::poll_fn;
use std::sync::Arc;

use super::{
    ClassicConnectTunnel, H2_DIRECT_SEND_BODY_MAX_BYTES, H2_SEND_PIPELINE_MAX_BYTES,
    H2_SEND_PIPELINE_MIN_BYTES, H2_SEND_PIPELINE_TOTAL_BYTES,
};
use std::task::Poll;
use tokio::time::Duration;
use tracing::{debug, warn};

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
            Err(err) if err.is_http2_stream_protocol_error() => {
                send_stream.send_reset(Reason::PROTOCOL_ERROR);
                return Err(err.into());
            }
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
                Err(err) if err.is_http2_stream_protocol_error() => {
                    send_stream.send_reset(Reason::PROTOCOL_ERROR);
                    return Err(err.into());
                }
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
pub(crate) fn prepare_h2_response_content_length(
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

pub(crate) fn h2_send_pipeline_budget(active_streams: usize) -> usize {
    (H2_SEND_PIPELINE_TOTAL_BYTES / active_streams.max(1))
        .clamp(H2_SEND_PIPELINE_MIN_BYTES, H2_SEND_PIPELINE_MAX_BYTES)
}

pub(crate) async fn send_h2_data(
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
            // A closed stream is the peer cancelling or going away, the
            // same terminal state `handle_h2_send_result` reports as
            // `Ok(false)`; there is nothing left to deliver to.
            capacity = match poll_fn(|cx| send_stream.poll_capacity(cx)).await {
                Some(capacity) => capacity?,
                None => return Ok(false),
            };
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

pub(crate) async fn handle_h2_send_result(
    send_stream: &mut h2::SendStream<Bytes>,
    result: std::result::Result<(), h2::Error>,
) -> Result<bool> {
    let Err(error) = result else {
        return Ok(true);
    };
    match poll_send_stream_reset_now(send_stream).await {
        Some(Ok(reason)) => {
            debug!(?reason, "HTTP/2 stream cancelled by peer");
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
