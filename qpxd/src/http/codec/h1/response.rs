use super::zero_copy::ZeroCopySocket;
use crate::http::body::{poll_body_data_now, poll_body_trailers_now};
use crate::http::codec::h1_common::has_only_chunked_transfer_encoding;
use crate::http::codec::h2::parse_declared_content_length;
use crate::http::codec::lazy_timeout::timeout_after_pending;
use crate::upstream::raw_http1::{InterimResponseHead, RawHttp1BodyFraming, RawHttp1ResponseHead};
use anyhow::{Result, anyhow};

use bytes::{Bytes, BytesMut};
use http::{Method, StatusCode, Version};
use hyper::header::{CONTENT_LENGTH, HeaderValue, TRAILER, TRANSFER_ENCODING};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
    strip_message_body_framing_headers,
};
use std::sync::Arc;
use std::task::Poll;

use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use tokio::time::Duration;

enum ResponseBodyKind {
    Empty,
    ContentLength(u64),
    Chunked(Option<u64>),
    CloseDelimited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnectionHeaderMode {
    Omit,
    Close,
    KeepAlive,
    Preserve,
}

#[cfg(not(target_os = "linux"))]
const DIRECT_RELAY_READ_SIZE: usize = 512 * 1024;

#[expect(
    clippy::too_many_arguments,
    reason = "response relay keeps protocol state and the reusable connection buffer explicit"
)]
pub(crate) async fn send_http1_response_with_interim<W>(
    writer: &mut W,
    request_version: Version,
    request_method: &Method,
    response: OwnerResponse<Body>,
    interim: &[InterimResponseHead],
    request_keep_alive: bool,
    body_read_timeout: Duration,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
) -> Result<bool>
where
    W: AsyncWrite + Unpin,
{
    send_http1_response_with_interim_zero_copy(
        writer,
        request_version,
        request_method,
        response,
        interim,
        request_keep_alive,
        body_read_timeout,
        write_timeout,
        head_buf,
        None,
    )
    .await
}

/// Send a finalized in-memory response without constructing a body polling state machine.
/// This path retains the general HTTP/1 framing rules for replayable responses.
pub(crate) async fn send_static_http1_response(
    writer: &mut TcpStream,
    request_method: &Method,
    mut response: OwnerResponse<Bytes>,
    request_keep_alive: bool,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
) -> Result<bool> {
    let response_status = response.status();
    let status_has_no_body = response_status_has_no_body(response_status, false)
        || (request_method == Method::CONNECT && response_status.is_success());
    let no_body = request_method == Method::HEAD || status_has_no_body;
    let body_len = response.body().len() as u64;
    let declared_length = match response.headers().declared_content_length() {
        Ok(length) => length,
        Err(_) if no_body => {
            response.headers_mut().remove_content_length();
            None
        }
        Err(error) => return Err(error.into()),
    };
    let headers = response.headers_mut();
    if status_has_no_body {
        if request_method == Method::CONNECT && response_status.is_success() {
            // Every 2xx CONNECT response establishes a tunnel, including 205.
            // CONNECT framing takes precedence over ordinary 205 empty framing.
            headers.remove_content_length();
        } else if response_status == StatusCode::RESET_CONTENT {
            // 205 responses cannot contain content, but unlike 1xx/204/304
            // they are not self-delimiting in HTTP/1. Keep persistent
            // connections usable by explicitly framing their empty content.
            headers.set_content_length(0);
        } else if response_status_forbids_content_length(response_status)
            || (request_method != Method::HEAD && response_status != StatusCode::NOT_MODIFIED)
        {
            headers.remove_content_length();
        } else if let Some(length) = declared_length {
            // RFC 9110 section 8.6: the value a sender writes is one
            // decimal, so the length a HEAD response carries leaves in
            // the field's canonical form.
            headers.set_content_length(length);
        }
        strip_message_body_framing_headers(headers);
    } else {
        if let Some(declared_length) = declared_length
            && declared_length != body_len
        {
            return Err(anyhow!(
                "static response body length {} does not match declared content-length {}",
                body_len,
                declared_length
            ));
        }
        if declared_length.is_none() {
            headers.set_content_length(body_len);
        }
        if let Some(length) = declared_length {
            // RFC 9110 section 8.6: the value a sender writes is one
            // decimal, so a declaration that reached this writer leaves
            // in the field's canonical form - one field whose value is
            // the resolved decimal - instead of the value it was
            // received with.
            headers.set_content_length(length);
        }
        strip_message_body_framing_headers(headers);
    }
    // The owner keeps the response head until this actual wire serializer.
    // Export resolves and canonicalizes its declaration; all framing policy
    // above has already been applied through the owned APIs.
    let (parts, body) = response.into_http_for_codec()?.into_parts();
    let response_status = parts.status;
    let keep_alive = request_keep_alive
        && request_method != Method::CONNECT
        && !response_status.is_informational()
        && response_status != StatusCode::SWITCHING_PROTOCOLS;
    let connection_mode = determine_connection_header_mode(
        Version::HTTP_11,
        request_method,
        response_status,
        &parts.headers,
        keep_alive,
    );
    serialize_status_and_headers(
        head_buf,
        Version::HTTP_11,
        response_status,
        &parts.headers,
        connection_mode,
    );
    qpx_http::header_pool::recycle(parts.headers);
    let body = if no_body { Bytes::new() } else { body };
    if body.is_empty() {
        write_all_with_timeout(writer, head_buf, write_timeout).await?;
    } else {
        write_vectored_all_with_timeout(writer, &[head_buf, &body], write_timeout).await?;
    }
    // TcpStream has no user-space write buffer. write_all above already pushed
    // the bytes to the kernel, so an extra flush poll only adds work to the
    // high-rate static response path.
    Ok(keep_alive)
}

#[expect(
    clippy::too_many_arguments,
    reason = "response relay keeps protocol state and zero-copy capability explicit"
)]
pub(super) async fn send_http1_response_with_interim_zero_copy<W>(
    writer: &mut W,
    request_version: Version,
    request_method: &Method,
    mut response: OwnerResponse<Body>,
    interim: &[InterimResponseHead],
    request_keep_alive: bool,
    body_read_timeout: Duration,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
    zero_copy: Option<&ZeroCopySocket>,
) -> Result<bool>
where
    W: AsyncWrite + Unpin,
{
    if request_version == Version::HTTP_11 {
        for head in interim {
            send_http1_interim_response(writer, head, write_timeout, head_buf).await?;
        }
    }

    let raw_head = response
        .extensions_mut()
        .remove::<Arc<RawHttp1ResponseHead>>();
    if let Some(raw) = raw_head.as_ref() {
        if !raw.is_finalized() {
            return Err(anyhow!("raw HTTP/1 response head was not finalized"));
        }
        // The finalized raw head owns egress framing; the placeholder's
        // Content-Length is unused and must neither be validated nor emitted.
        response.headers_mut().remove_content_length();
    } else {
        let status = response.status();
        let no_body = request_method == Method::HEAD
            || response_status_has_no_body(status, false)
            || (request_method == Method::CONNECT && status.is_success());
        if no_body && response.headers().declared_content_length().is_err() {
            // The method/status already determines that there is no body, so
            // an invalid declaration cannot affect framing. Remove it before
            // the owner-to-codec boundary validates Content-Length.
            response.headers_mut().remove_content_length();
        }
    }
    let response = response.into_http_for_codec()?;
    let (parts, mut body) = response.into_parts();
    let mut headers = parts.headers;
    let no_body = request_method == Method::HEAD
        || response_status_has_no_body(parts.status, false)
        || (request_method == Method::CONNECT && parts.status.is_success());
    let mut body_kind = if let Some(raw) = raw_head.as_ref() {
        match raw.framing() {
            RawHttp1BodyFraming::Empty => ResponseBodyKind::Empty,
            RawHttp1BodyFraming::ContentLength(length) => ResponseBodyKind::ContentLength(length),
            RawHttp1BodyFraming::Chunked => ResponseBodyKind::Chunked(None),
            RawHttp1BodyFraming::CloseDelimited if request_version == Version::HTTP_11 => {
                ResponseBodyKind::Chunked(None)
            }
            RawHttp1BodyFraming::CloseDelimited => ResponseBodyKind::CloseDelimited,
        }
    } else {
        let declared_length = parse_declared_content_length(&headers)?;
        let has_chunked = has_only_chunked_transfer_encoding(&headers)?;
        if no_body {
            if request_method == Method::CONNECT && parts.status.is_success() {
                // Every 2xx CONNECT response establishes a tunnel, including 205.
                // CONNECT framing takes precedence over ordinary 205 empty framing.
                headers.remove(CONTENT_LENGTH);
            } else if parts.status == StatusCode::RESET_CONTENT {
                headers.insert(
                    CONTENT_LENGTH,
                    qpx_core::http_content_length::canonical_content_length_value(0),
                );
            } else if response_status_forbids_content_length(parts.status)
                || (request_method != Method::HEAD && parts.status != StatusCode::NOT_MODIFIED)
            {
                headers.remove(CONTENT_LENGTH);
            } else if let Some(length) = declared_length {
                // RFC 9110 section 8.6: the value a sender writes is one
                // decimal, so the length a HEAD response carries leaves
                // in the field's canonical form.
                headers.insert(
                    CONTENT_LENGTH,
                    qpx_core::http_content_length::canonical_content_length_value(length),
                );
            }
            headers.remove(TRANSFER_ENCODING);
            headers.remove(TRAILER);
            ResponseBodyKind::Empty
        } else if has_chunked {
            // RFC 9112 section 6.3: Transfer-Encoding overrides Content-Length,
            // and a sender must remove the received Content-Length before
            // forwarding the message. Otherwise a downstream recipient that
            // frames by Content-Length disagrees with this chunked body.
            // The declaration was parsed above, so an invalid one is still
            // refused rather than silently dropped.
            headers.remove(CONTENT_LENGTH);
            ResponseBodyKind::Chunked(None)
        } else if let Some(length) = declared_length {
            // RFC 9110 section 8.6: the value a sender writes is one
            // decimal, so the declaration leaves in the field's canonical
            // form - one field whose value is the resolved decimal.
            headers.insert(
                CONTENT_LENGTH,
                qpx_core::http_content_length::canonical_content_length_value(length),
            );
            if length == 0 {
                if request_version == Version::HTTP_11 {
                    match body.take_single_frame_without_trailers() {
                        Some(chunk) if !chunk.is_empty() => {
                            return Err(anyhow!("response body exceeded declared content-length"));
                        }
                        Some(_) => ResponseBodyKind::Empty,
                        None if http_body::Body::is_end_stream(&body) => ResponseBodyKind::Empty,
                        None => {
                            // HTTP/2 and HTTP/3 can carry trailing fields after
                            // zero DATA bytes. HTTP/1.1 needs chunked framing to
                            // preserve those trailers; keep the declared zero
                            // length as a body limit so unexpected data is refused.
                            headers.remove(CONTENT_LENGTH);
                            headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
                            ResponseBodyKind::Chunked(Some(0))
                        }
                    }
                } else {
                    ResponseBodyKind::Empty
                }
            } else {
                ResponseBodyKind::ContentLength(length)
            }
        } else if request_version == Version::HTTP_11 {
            headers.remove(CONTENT_LENGTH);
            headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            ResponseBodyKind::Chunked(None)
        } else {
            ResponseBodyKind::CloseDelimited
        }
    };

    let file_region = if zero_copy.is_some()
        && let ResponseBodyKind::ContentLength(length) = body_kind
    {
        match body.take_file_region_without_trailers() {
            Some(region) if region.len() == length => Some(region),
            Some(region) => {
                return Err(anyhow!(
                    "zero-copy file region length {} does not match content-length {length}",
                    region.len()
                ));
            }
            None => None,
        }
    } else {
        None
    };

    // A materialized response with one trailer-free frame can be written as a
    // single vectored operation. This keeps the normal framing validation but
    // avoids a body poll and a second write-loop for the common cache/origin
    // response path. Streamed and trailer-bearing bodies continue through the
    // general state machine below.
    let single_frame =
        if file_region.is_none() && matches!(body_kind, ResponseBodyKind::ContentLength(_)) {
            body.take_single_frame_without_trailers()
        } else {
            None
        };

    let mut first_chunk = None;
    let mut first_trailers = None;
    let mut first_body_error = None;
    let mut body_data_finished = false;
    if !matches!(body_kind, ResponseBodyKind::Empty) && file_region.is_none() {
        match poll_body_data_now(&mut body).await {
            Ok(Poll::Ready(chunk)) => {
                body_data_finished = chunk.is_none();
                first_chunk = chunk;
            }
            Ok(Poll::Pending) => {}
            Err(err) => first_body_error = Some(err),
        }
        if first_body_error.is_none() && body_data_finished {
            match poll_body_trailers_now(&mut body).await {
                Ok(trailers) => first_trailers = trailers,
                Err(err) => first_body_error = Some(err),
            }
        }
    }

    if raw_head.is_none()
        && request_version == Version::HTTP_11
        && file_region.is_none()
        && single_frame.is_none()
        && let ResponseBodyKind::ContentLength(length) = &body_kind
        && (first_trailers.is_some() || !http_body::Body::is_end_stream(&body))
    {
        headers.remove(CONTENT_LENGTH);
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        body_kind = ResponseBodyKind::Chunked(Some(*length));
    }
    if let ResponseBodyKind::Chunked(Some(length)) = body_kind
        && first_chunk
            .as_ref()
            .is_some_and(|chunk| chunk.len() as u64 > length)
    {
        return Err(anyhow!("response body exceeded declared content-length"));
    }
    if matches!(body_kind, ResponseBodyKind::Chunked(_)) {
        prepare_http1_trailer_metadata(&mut headers, first_trailers.as_mut());
    }

    let keep_alive = request_keep_alive
        && request_version == Version::HTTP_11
        && !matches!(body_kind, ResponseBodyKind::CloseDelimited)
        && !raw_head
            .as_ref()
            .is_some_and(|raw| raw.requires_close_delimited_egress())
        && parts.status != StatusCode::SWITCHING_PROTOCOLS
        // RFC 9931 requires an HTTP/1.1 proxy server to close the connection
        // after every rejected CONNECT request. Successful CONNECT also takes
        // ownership of the connection as a tunnel, so no CONNECT response can
        // return to the HTTP/1.1 request loop.
        && request_method != Method::CONNECT;
    let connection_mode = determine_connection_header_mode(
        request_version,
        request_method,
        parts.status,
        &headers,
        keep_alive,
    );
    if let Some(raw) = raw_head.as_ref() {
        serialize_status_and_raw_headers(
            head_buf,
            request_version,
            parts.status,
            raw.header_lines(),
            &headers,
            connection_mode,
            matches!(body_kind, ResponseBodyKind::Chunked(_)),
        );
    } else {
        serialize_status_and_headers(
            head_buf,
            request_version,
            parts.status,
            &headers,
            connection_mode,
        );
    }
    qpx_http::header_pool::recycle(headers);
    let head = head_buf.as_ref();

    if let (ResponseBodyKind::ContentLength(length), Some(chunk)) = (&body_kind, single_frame) {
        if chunk.len() as u64 != *length {
            return Err(anyhow!(
                "response body length {} does not match declared content-length {length}",
                chunk.len()
            ));
        }
        if chunk.is_empty() {
            write_all_with_timeout(writer, head, write_timeout).await?;
        } else {
            write_vectored_all_with_timeout(writer, &[head, &chunk], write_timeout).await?;
        }
        return Ok(keep_alive);
    }

    match body_kind {
        ResponseBodyKind::Empty => write_all_with_timeout(writer, head, write_timeout).await?,
        ResponseBodyKind::ContentLength(length) => {
            if let Some(region) = file_region {
                write_all_with_timeout(writer, head, write_timeout).await?;
                let socket = zero_copy.ok_or_else(|| anyhow!("zero-copy socket is unavailable"))?;
                timeout_after_pending(write_timeout, socket.send_file(&region))
                    .await
                    .map_err(|_| anyhow!("HTTP/1 zero-copy response write timed out"))??;
                return Ok(keep_alive);
            }
            if let Some(err) = first_body_error.take() {
                write_all_with_timeout(writer, head, write_timeout).await?;
                return Err(err);
            }
            let remaining = write_head_and_first_content_length_chunk(
                writer,
                head,
                first_chunk,
                length,
                write_timeout,
            )
            .await?;
            if remaining != 0 || !http_body::Body::is_end_stream(&body) {
                write_content_length_response_body(
                    writer,
                    &mut body,
                    remaining,
                    body_read_timeout,
                    write_timeout,
                )
                .await?;
            }
        }
        ResponseBodyKind::Chunked(expected_length) => {
            if let Some(err) = first_body_error.take() {
                write_all_with_timeout(writer, head, write_timeout).await?;
                return Err(err);
            }
            let first_chunk_len = first_chunk.as_ref().map_or(0, |chunk| chunk.len() as u64);
            write_head_and_first_chunked_chunk(writer, head, first_chunk, write_timeout).await?;
            write_chunked_response_body(
                writer,
                &mut body,
                first_chunk_len,
                expected_length,
                first_trailers,
                body_read_timeout,
                write_timeout,
            )
            .await?;
        }
        ResponseBodyKind::CloseDelimited => {
            if let Some(err) = first_body_error.take() {
                write_all_with_timeout(writer, head, write_timeout).await?;
                return Err(err);
            }
            write_head_and_first_close_delimited_chunk(writer, head, first_chunk, write_timeout)
                .await?;
            write_close_delimited_response_body(
                writer,
                &mut body,
                None,
                body_read_timeout,
                write_timeout,
            )
            .await?;
        }
    }
    flush_with_timeout(writer, write_timeout).await?;
    Ok(keep_alive)
}

mod body;
mod head;
mod relay;

use self::body::*;
pub(crate) use self::head::send_http1_interim_response;
use self::head::*;
pub(in crate::http::codec::h1) use self::head::{
    http1_upgrade_accepted, send_continue_head, write_status_and_headers,
};
pub(crate) use self::relay::send_raw_http1_response_relay_with_interim;

#[cfg(test)]
mod tests;
