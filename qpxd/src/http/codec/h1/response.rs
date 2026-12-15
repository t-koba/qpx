use super::write::{chunk_size_header, write_vectored_all};
use super::zero_copy::ZeroCopySocket;
use crate::http::body::{poll_body_data_now, poll_body_trailers_now};
use crate::http::codec::h1_common::{
    has_only_chunked_transfer_encoding, serialize_headers, serialize_status_line,
};
use crate::http::codec::h2::parse_declared_content_length;
use crate::http::codec::lazy_timeout::timeout_after_pending;
use crate::upstream::raw_http1::{
    InterimResponseHead, RawHttp1BodyFraming, RawHttp1ResponseHead, RawHttp1ResponseRelay,
    ReusableRawHttp1Connection,
};
use anyhow::{Result, anyhow};
use bytes::BufMut;
use bytes::{Buf, Bytes, BytesMut};
use http::{Method, StatusCode, Version};
use hyper::header::{
    CONNECTION, CONTENT_LENGTH, HeaderMap, HeaderValue, TRAILER, TRANSFER_ENCODING,
};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
    strip_message_body_framing_headers,
};
#[cfg(not(target_os = "linux"))]
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::task::Poll;
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Duration;

enum ResponseBodyKind {
    Empty,
    ContentLength(u64),
    Chunked,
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
    let body_kind = if let Some(raw) = raw_head.as_ref() {
        match raw.framing() {
            RawHttp1BodyFraming::Empty => ResponseBodyKind::Empty,
            RawHttp1BodyFraming::ContentLength(length) => ResponseBodyKind::ContentLength(length),
            RawHttp1BodyFraming::Chunked => ResponseBodyKind::Chunked,
            RawHttp1BodyFraming::CloseDelimited if request_version == Version::HTTP_11 => {
                ResponseBodyKind::Chunked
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
            ResponseBodyKind::Chunked
        } else if let Some(length) = declared_length {
            // RFC 9110 section 8.6: the value a sender writes is one
            // decimal, so the declaration leaves in the field's canonical
            // form - one field whose value is the resolved decimal.
            headers.insert(
                CONTENT_LENGTH,
                qpx_core::http_content_length::canonical_content_length_value(length),
            );
            if length == 0 {
                ResponseBodyKind::Empty
            } else {
                ResponseBodyKind::ContentLength(length)
            }
        } else if request_version == Version::HTTP_11 {
            headers.remove(CONTENT_LENGTH);
            headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            ResponseBodyKind::Chunked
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

    let emit_trailers = if matches!(body_kind, ResponseBodyKind::Chunked) {
        prepare_http1_trailer_metadata(&mut headers, first_trailers.as_mut())
    } else {
        false
    };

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
            matches!(body_kind, ResponseBodyKind::Chunked),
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
        ResponseBodyKind::Chunked => {
            if let Some(err) = first_body_error.take() {
                write_all_with_timeout(writer, head, write_timeout).await?;
                return Err(err);
            }
            write_head_and_first_chunked_chunk(writer, head, first_chunk, write_timeout).await?;
            write_chunked_response_body(
                writer,
                &mut body,
                None,
                first_trailers,
                emit_trailers,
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

/// Serialize one informational head at the egress boundary. TcpStream writes
/// go directly to the kernel; no separate flush is needed for incremental relay.
pub(crate) async fn send_http1_interim_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    head: &InterimResponseHead,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
) -> Result<()> {
    if !head.status.is_informational() {
        return Err(anyhow!(
            "non-informational interim status for HTTP/1: {}",
            head.status
        ));
    }
    if head.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(anyhow!("HTTP/1 interim responses must not use 101"));
    }
    let headers = head.headers_for_egress();
    write_status_and_headers(
        writer,
        head_buf,
        Version::HTTP_11,
        head.status,
        &headers,
        ConnectionHeaderMode::Omit,
        write_timeout,
    )
    .await
}

pub(crate) async fn send_raw_http1_response_relay_with_interim(
    writer: &mut TcpStream,
    request_version: Version,
    request_method: &Method,
    mut response: RawHttp1ResponseRelay<TcpStream>,
    request_keep_alive: bool,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
) -> Result<(bool, Option<ReusableRawHttp1Connection<TcpStream>>)> {
    if request_version == Version::HTTP_11 {
        for head in &response.interim {
            send_http1_interim_response(writer, head, write_timeout, head_buf).await?;
        }
    }

    if !response.raw.is_finalized() {
        return Err(anyhow!("raw HTTP/1 response head was not finalized"));
    }
    let body_kind = match response.raw.framing() {
        RawHttp1BodyFraming::Empty => ResponseBodyKind::Empty,
        RawHttp1BodyFraming::ContentLength(length) => ResponseBodyKind::ContentLength(length),
        RawHttp1BodyFraming::Chunked | RawHttp1BodyFraming::CloseDelimited => {
            return Err(anyhow!("direct raw HTTP/1 relay requires bounded framing"));
        }
    };
    let keep_alive = request_keep_alive
        && request_version == Version::HTTP_11
        && !response.raw.requires_close_delimited_egress()
        && response.status() != StatusCode::SWITCHING_PROTOCOLS
        && request_method != Method::CONNECT;
    let connection_mode = if keep_alive {
        ConnectionHeaderMode::Omit
    } else {
        ConnectionHeaderMode::Close
    };
    let cached_head = (connection_mode == ConnectionHeaderMode::Omit
        && request_version == Version::HTTP_11)
        .then(|| response.raw.serialized_http11_head());
    let head = match cached_head.as_ref() {
        Some(head) => head.as_ref(),
        None => {
            serialize_status_and_raw_headers(
                head_buf,
                request_version,
                response.status(),
                response.raw.header_lines(),
                &HeaderMap::new(),
                connection_mode,
                false,
            );
            head_buf.as_ref()
        }
    };

    match body_kind {
        ResponseBodyKind::Empty => {
            write_all_with_timeout(writer, head, write_timeout).await?;
            recycle_direct_raw_upstream_if_clean(&mut response);
        }
        ResponseBodyKind::ContentLength(length) => {
            let body_read_timeout = response.response_body_read_timeout;
            relay_direct_content_length_response(
                writer,
                head,
                &mut response,
                length,
                body_read_timeout,
                write_timeout,
            )
            .await?;
        }
        ResponseBodyKind::Chunked | ResponseBodyKind::CloseDelimited => unreachable!(),
    }
    // TcpStream has no user-space write buffer, so a flush cannot make bytes
    // more visible on the wire. Avoid an extra poll in the direct relay hot
    // path; write_all above already completed the kernel write operation.
    let reusable = response.take_reusable_connection();
    Ok((keep_alive, reusable))
}

async fn relay_direct_content_length_response(
    writer: &mut TcpStream,
    head: &[u8],
    response: &mut RawHttp1ResponseRelay<TcpStream>,
    length: u64,
    body_read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()> {
    let first_len = response.read_buf.len().min(length as usize);
    if first_len == 0 {
        write_all_with_timeout(writer, head, write_timeout).await?;
    } else {
        write_vectored_all_with_timeout(
            writer,
            &[head, &response.read_buf[..first_len]],
            write_timeout,
        )
        .await?;
        response.read_buf.advance(first_len);
    }

    let remaining = length - first_len as u64;
    if remaining > 0 {
        #[cfg(target_os = "linux")]
        if remaining <= DIRECT_RELAY_SPLICE_THRESHOLD {
            relay_small_direct_content_length_response(
                writer,
                response,
                remaining,
                body_read_timeout,
                write_timeout,
            )
            .await?;
        } else {
            let stream = response
                .stream
                .as_ref()
                .ok_or_else(|| anyhow!("raw HTTP/1 relay stream is unavailable"))?;
            super::zero_copy::splice_tcp_exact(
                stream,
                writer,
                remaining,
                body_read_timeout,
                write_timeout,
            )
            .await?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut remaining = remaining;
            while remaining > 0 {
                if response.read_buf.is_empty() {
                    let read_size = remaining.min(DIRECT_RELAY_READ_SIZE as u64) as usize;
                    response.read_buf.reserve(read_size);
                    let mut limited = (&mut response.read_buf).limit(read_size);
                    let Some(stream) = response.stream.as_mut() else {
                        return Err(anyhow!("raw HTTP/1 relay stream is unavailable"));
                    };
                    let read =
                        timeout_after_pending(body_read_timeout, stream.read_buf(&mut limited))
                            .await
                            .map_err(|_| anyhow!("HTTP/1 response body read timed out"))??;
                    if read == 0 {
                        return Err(anyhow!(
                            "response body ended before declared content-length was satisfied"
                        ));
                    }
                    drain_ready_direct_relay_bytes(response, read_size - read).await?;
                }
                let take = response.read_buf.len().min(remaining as usize);
                write_all_with_timeout(writer, &response.read_buf[..take], write_timeout).await?;
                response.read_buf.advance(take);
                remaining -= take as u64;
            }
        }
    }
    recycle_direct_raw_upstream_if_clean(response);
    Ok(())
}

#[cfg(target_os = "linux")]
const DIRECT_RELAY_SPLICE_THRESHOLD: u64 = 64 * 1024;

#[cfg(target_os = "linux")]
async fn relay_small_direct_content_length_response(
    writer: &mut TcpStream,
    response: &mut RawHttp1ResponseRelay<TcpStream>,
    mut remaining: u64,
    body_read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()> {
    while remaining > 0 {
        if response.read_buf.is_empty() {
            let read_size = remaining.min(64 * 1024) as usize;
            response.read_buf.reserve(read_size);
            let mut limited = (&mut response.read_buf).limit(read_size);
            let Some(stream) = response.stream.as_mut() else {
                return Err(anyhow!("raw HTTP/1 relay stream is unavailable"));
            };
            let read = timeout_after_pending(body_read_timeout, stream.read_buf(&mut limited))
                .await
                .map_err(|_| anyhow!("HTTP/1 response body read timed out"))??;
            if read == 0 {
                return Err(anyhow!(
                    "response body ended before declared content-length was satisfied"
                ));
            }
        }
        let take = response.read_buf.len().min(remaining as usize);
        write_all_with_timeout(writer, &response.read_buf[..take], write_timeout).await?;
        response.read_buf.advance(take);
        remaining -= take as u64;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
async fn drain_ready_direct_relay_bytes(
    response: &mut RawHttp1ResponseRelay<TcpStream>,
    mut remaining_capacity: usize,
) -> Result<()> {
    let Some(stream) = response.stream.as_mut() else {
        return Err(anyhow!("raw HTTP/1 relay stream is unavailable"));
    };
    while remaining_capacity > 0 {
        response.read_buf.reserve(remaining_capacity);
        let mut limited = (&mut response.read_buf).limit(remaining_capacity);
        let read = poll_fn(|cx| {
            let future = stream.read_buf(&mut limited);
            let mut future = std::pin::pin!(future);
            match Future::poll(future.as_mut(), cx) {
                Poll::Ready(result) => Poll::Ready(result.map(Some)),
                Poll::Pending => Poll::Ready(Ok(None)),
            }
        })
        .await?;
        match read {
            Some(0) | None => break,
            Some(read) => remaining_capacity -= read,
        }
    }
    Ok(())
}

fn recycle_direct_raw_upstream_if_clean(response: &mut RawHttp1ResponseRelay<TcpStream>) {
    if !response.read_buf.is_empty() || !response.raw.upstream_keep_alive() {
        return;
    }
    let Some(recycler) = response.recycler.take() else {
        return;
    };
    let Some(stream) = response.stream.take() else {
        return;
    };
    recycler.recycle(
        stream,
        std::mem::take(&mut response.read_buf),
        std::mem::take(&mut response.write_buf),
    );
}

pub(super) async fn write_status_and_headers<W>(
    writer: &mut W,
    head_buf: &mut BytesMut,
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    serialize_status_and_headers(head_buf, version, status, headers, connection_mode);
    write_all_with_timeout(writer, head_buf, write_timeout).await?;
    Ok(())
}

fn serialize_status_and_headers(
    head: &mut BytesMut,
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
) {
    head.clear();
    head.reserve(512);
    serialize_status_line(head, version, status);

    for (name, value) in headers {
        if name == CONNECTION || name.as_str().eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    serialize_connection_headers(head, headers, connection_mode);
    head.extend_from_slice(b"\r\n");
}

fn serialize_status_and_raw_headers(
    head: &mut BytesMut,
    version: Version,
    status: StatusCode,
    raw_header_lines: &[u8],
    additional_headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
    chunked: bool,
) {
    head.clear();
    head.reserve(raw_header_lines.len().saturating_add(128));
    serialize_status_line(head, version, status);
    head.extend_from_slice(raw_header_lines);
    for (name, value) in additional_headers {
        if name == CONNECTION || name.as_str().eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if chunked {
        head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    serialize_connection_headers(head, additional_headers, connection_mode);
    head.extend_from_slice(b"\r\n");
}

fn serialize_connection_headers(
    head: &mut BytesMut,
    headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
) {
    match connection_mode {
        ConnectionHeaderMode::Omit => {}
        ConnectionHeaderMode::Close => head.extend_from_slice(b"Connection: close\r\n"),
        ConnectionHeaderMode::KeepAlive => {
            head.extend_from_slice(b"Connection: keep-alive\r\n");
        }
        ConnectionHeaderMode::Preserve => {
            for value in headers.get_all(CONNECTION) {
                head.extend_from_slice(b"Connection: ");
                head.extend_from_slice(value.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
        }
    }
}

async fn write_content_length_response_body<W>(
    writer: &mut W,
    body: &mut Body,
    mut remaining: u64,
    body_read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    while let Some(chunk) = read_response_body_chunk(body, body_read_timeout).await? {
        let chunk = chunk?;
        let chunk_len = chunk.len() as u64;
        if chunk_len > remaining {
            return Err(anyhow!("response body exceeded declared content-length"));
        }
        if !chunk.is_empty() {
            write_all_with_timeout(writer, &chunk, write_timeout).await?;
        }
        remaining -= chunk_len;
    }
    if remaining != 0 {
        return Err(anyhow!(
            "response body ended before declared content-length was satisfied"
        ));
    }
    if read_response_trailers(body, body_read_timeout)
        .await?
        .is_some()
    {
        return Err(anyhow!(
            "response trailers require chunked transfer-encoding"
        ));
    }
    Ok(())
}

async fn write_chunked_response_body<W>(
    writer: &mut W,
    body: &mut Body,
    first_chunk: Option<Bytes>,
    first_trailers: Option<HeaderMap>,
    emit_trailers: bool,
    body_read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if let Some(chunk) = first_chunk {
        write_chunk(writer, &chunk, write_timeout).await?;
    }
    while let Some(chunk) = read_response_body_chunk(body, body_read_timeout).await? {
        write_chunk(writer, &chunk?, write_timeout).await?;
    }
    let mut trailers = match first_trailers {
        Some(trailers) => Some(trailers),
        None => read_response_trailers(body, body_read_timeout).await?,
    };
    write_all_with_timeout(writer, b"0\r\n", write_timeout).await?;
    if let Some(trailers) = trailers.as_mut() {
        let _ = qpx_http::protocol::semantics::sanitize_response_trailers(trailers);
        if emit_trailers && !trailers.is_empty() {
            let mut out = Vec::with_capacity(256);
            serialize_headers(trailers, &mut out)?;
            write_all_with_timeout(writer, &out, write_timeout).await?;
        }
    }
    write_all_with_timeout(writer, b"\r\n", write_timeout).await?;
    Ok(())
}

async fn write_close_delimited_response_body<W>(
    writer: &mut W,
    body: &mut Body,
    first_chunk: Option<Bytes>,
    body_read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if let Some(chunk) = first_chunk
        && !chunk.is_empty()
    {
        write_all_with_timeout(writer, &chunk, write_timeout).await?;
    }
    while let Some(chunk) = read_response_body_chunk(body, body_read_timeout).await? {
        let chunk = chunk?;
        if !chunk.is_empty() {
            write_all_with_timeout(writer, &chunk, write_timeout).await?;
        }
    }
    Ok(())
}

async fn read_response_body_chunk(
    body: &mut Body,
    body_read_timeout: Duration,
) -> Result<Option<Result<Bytes, qpx_http::body::BodyError>>> {
    timeout_after_pending(body_read_timeout, body.data())
        .await
        .map_err(|_| anyhow!("HTTP/1 response body read timed out"))
}

async fn read_response_trailers(
    body: &mut Body,
    body_read_timeout: Duration,
) -> Result<Option<HeaderMap>> {
    timeout_after_pending(body_read_timeout, body.trailers())
        .await
        .map_err(|_| anyhow!("HTTP/1 response trailer read timed out"))?
        .map_err(Into::into)
}

async fn write_chunk<W>(writer: &mut W, chunk: &Bytes, write_timeout: Duration) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if chunk.is_empty() {
        return Ok(());
    }
    let mut header = [0_u8; 18];
    let header = chunk_size_header(chunk.len(), &mut header);
    write_vectored_all_with_timeout(writer, &[header, chunk, b"\r\n"], write_timeout).await?;
    Ok(())
}

async fn write_head_and_first_content_length_chunk<W>(
    writer: &mut W,
    head: &[u8],
    first_chunk: Option<Bytes>,
    length: u64,
    write_timeout: Duration,
) -> Result<u64>
where
    W: AsyncWrite + Unpin,
{
    let Some(chunk) = first_chunk else {
        write_all_with_timeout(writer, head, write_timeout).await?;
        return Ok(length);
    };
    let chunk_len = chunk.len() as u64;
    if chunk_len > length {
        return Err(anyhow!("response body exceeded declared content-length"));
    }
    if chunk.is_empty() {
        write_all_with_timeout(writer, head, write_timeout).await?;
    } else {
        write_vectored_all_with_timeout(writer, &[head, &chunk], write_timeout).await?;
    }
    Ok(length - chunk_len)
}

async fn write_head_and_first_chunked_chunk<W>(
    writer: &mut W,
    head: &[u8],
    first_chunk: Option<Bytes>,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let Some(chunk) = first_chunk.filter(|chunk| !chunk.is_empty()) else {
        write_all_with_timeout(writer, head, write_timeout).await?;
        return Ok(());
    };
    let mut chunk_header = [0_u8; 18];
    let chunk_header = chunk_size_header(chunk.len(), &mut chunk_header);
    write_vectored_all_with_timeout(
        writer,
        &[head, chunk_header, &chunk, b"\r\n"],
        write_timeout,
    )
    .await
}

async fn write_head_and_first_close_delimited_chunk<W>(
    writer: &mut W,
    head: &[u8],
    first_chunk: Option<Bytes>,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let Some(chunk) = first_chunk.filter(|chunk| !chunk.is_empty()) else {
        write_all_with_timeout(writer, head, write_timeout).await?;
        return Ok(());
    };
    write_vectored_all_with_timeout(writer, &[head, &chunk], write_timeout).await
}

pub(super) async fn send_continue_head<W>(writer: &mut W, write_timeout: Duration) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_all_with_timeout(writer, b"HTTP/1.1 100 Continue\r\n\r\n", write_timeout).await?;
    flush_with_timeout(writer, write_timeout).await
}

async fn write_all_with_timeout<W>(
    writer: &mut W,
    bytes: &[u8],
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    timeout_after_pending(write_timeout, writer.write_all(bytes))
        .await
        .map_err(|_| anyhow!("HTTP/1 response write timed out"))?
        .map_err(Into::into)
}

async fn write_vectored_all_with_timeout<W>(
    writer: &mut W,
    slices: &[&[u8]],
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    timeout_after_pending(
        write_timeout,
        write_vectored_all(writer, slices, "failed to write HTTP/1 response"),
    )
    .await
    .map_err(|_| anyhow!("HTTP/1 response write timed out"))?
    .map_err(Into::into)
}

async fn flush_with_timeout<W>(writer: &mut W, write_timeout: Duration) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    timeout_after_pending(write_timeout, writer.flush())
        .await
        .map_err(|_| anyhow!("HTTP/1 response flush timed out"))?
        .map_err(Into::into)
}

fn determine_connection_header_mode(
    request_version: Version,
    request_method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
    keep_alive: bool,
) -> ConnectionHeaderMode {
    if status.is_informational() {
        if headers.contains_key(CONNECTION) {
            return ConnectionHeaderMode::Preserve;
        }
        return ConnectionHeaderMode::Omit;
    }
    if status == StatusCode::SWITCHING_PROTOCOLS && headers.contains_key(CONNECTION) {
        return ConnectionHeaderMode::Preserve;
    }
    if request_method == Method::CONNECT && status.is_success() {
        if headers.contains_key(CONNECTION) {
            return ConnectionHeaderMode::Preserve;
        }
        return ConnectionHeaderMode::Omit;
    }
    if !keep_alive {
        return ConnectionHeaderMode::Close;
    }
    if request_version == Version::HTTP_10 {
        return ConnectionHeaderMode::KeepAlive;
    }
    ConnectionHeaderMode::Omit
}

pub(super) fn http1_upgrade_accepted(
    request_upgrade: bool,
    request_method: &Method,
    status: StatusCode,
) -> bool {
    (request_upgrade && status == StatusCode::SWITCHING_PROTOCOLS)
        || (request_method == Method::CONNECT && status.is_success())
}

fn prepare_http1_trailer_metadata(
    headers: &mut HeaderMap,
    first_trailers: Option<&mut HeaderMap>,
) -> bool {
    if headers.contains_key(TRAILER) {
        return true;
    }
    let Some(trailers) = first_trailers else {
        return false;
    };
    let _ = qpx_http::protocol::semantics::sanitize_response_trailers(trailers);
    let Some(value) = serialize_trailer_field_names(trailers) else {
        return false;
    };
    headers.insert(TRAILER, value);
    true
}

fn serialize_trailer_field_names(trailers: &HeaderMap) -> Option<HeaderValue> {
    let mut names = Vec::<String>::new();
    for name in trailers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if !names.iter().any(|existing| existing == &lower) {
            names.push(lower);
        }
    }
    if names.is_empty() {
        return None;
    }
    HeaderValue::from_str(names.join(", ").as_str()).ok()
}

#[cfg(test)]
mod tests {
    use super::{ConnectionHeaderMode, serialize_connection_headers, serialize_status_and_headers};
    use crate::http::codec::h1_common::serialize_status_line;
    use bytes::BytesMut;
    use http::header::{CONNECTION, HeaderMap, HeaderValue};

    #[test]
    fn connection_header_modes_preserve_their_exact_serialization() {
        let mut headers = HeaderMap::new();
        headers.append(CONNECTION, HeaderValue::from_static("keep-alive"));
        headers.append(CONNECTION, HeaderValue::from_static("upgrade"));

        for (mode, expected) in [
            (ConnectionHeaderMode::Omit, b"".as_slice()),
            (
                ConnectionHeaderMode::Close,
                b"Connection: close\r\n".as_slice(),
            ),
            (
                ConnectionHeaderMode::KeepAlive,
                b"Connection: keep-alive\r\n".as_slice(),
            ),
            (
                ConnectionHeaderMode::Preserve,
                b"Connection: keep-alive\r\nConnection: upgrade\r\n".as_slice(),
            ),
        ] {
            let mut head = BytesMut::new();
            serialize_connection_headers(&mut head, &headers, mode);
            assert_eq!(head.as_ref(), expected, "{mode:?}");
        }
    }

    #[test]
    fn status_line_keeps_separator_for_empty_reason() {
        use crate::upstream::raw_http1::RawHttp1ResponseHead;
        use http::{Method, StatusCode, Version};

        let unknown = StatusCode::from_u16(299).expect("valid status");
        let mut head = BytesMut::new();
        serialize_status_and_headers(
            &mut head,
            Version::HTTP_11,
            unknown,
            &HeaderMap::new(),
            ConnectionHeaderMode::Omit,
        );
        assert!(
            head.as_ref().starts_with(b"HTTP/1.1 299 \r\n"),
            "live response head: {:?}",
            head.as_ref().split(|byte| *byte == b'\r').next()
        );

        let mut raw =
            RawHttp1ResponseHead::from_parsed(&[], &Method::GET, unknown, Version::HTTP_11)
                .expect("raw head");
        raw.finalize("qpx");
        let encoded = raw.serialized_http11_head();
        assert!(
            encoded.starts_with(b"HTTP/1.1 299 \r\n"),
            "raw head status line: {:?}",
            encoded.split(|byte| *byte == b'\r').next()
        );
    }

    #[test]
    fn status_line_preserves_version_reason_and_missing_reason_behavior() {
        let mut head = BytesMut::new();
        serialize_status_line(&mut head, http::Version::HTTP_10, http::StatusCode::OK);
        assert_eq!(head.as_ref(), b"HTTP/1.0 200 OK\r\n");

        head.clear();
        let unknown_status = http::StatusCode::from_u16(299).expect("valid status");
        serialize_status_line(&mut head, http::Version::HTTP_11, unknown_status);
        assert_eq!(head.as_ref(), b"HTTP/1.1 299 \r\n");
    }
}
