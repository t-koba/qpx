#[cfg(not(target_os = "linux"))]
use super::DIRECT_RELAY_READ_SIZE;
use super::body::{write_all_with_timeout, write_vectored_all_with_timeout};
use super::head::{send_http1_interim_response, serialize_status_and_raw_headers};
use super::{ConnectionHeaderMode, ResponseBodyKind};

use crate::http::codec::lazy_timeout::timeout_after_pending;
use crate::upstream::raw_http1::{
    RawHttp1BodyFraming, RawHttp1ResponseRelay, ReusableRawHttp1Connection,
};
use anyhow::{Result, anyhow};
use bytes::BufMut;
use bytes::{Buf, BytesMut};
use http::{Method, StatusCode, Version};
use hyper::header::HeaderMap;

#[cfg(not(target_os = "linux"))]
use std::future::{Future, poll_fn};

#[cfg(not(target_os = "linux"))]
use std::task::Poll;
use tokio::io::AsyncReadExt;

use tokio::net::TcpStream;
use tokio::time::Duration;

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
        ResponseBodyKind::Chunked(_) | ResponseBodyKind::CloseDelimited => unreachable!(),
    }
    // TcpStream has no user-space write buffer, so a flush cannot make bytes
    // more visible on the wire. Avoid an extra poll in the direct relay hot
    // path; write_all above already completed the kernel write operation.
    let reusable = response.take_reusable_connection();
    Ok((keep_alive, reusable))
}

pub(super) async fn relay_direct_content_length_response(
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
            super::super::zero_copy::splice_tcp_exact(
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
pub(super) async fn relay_small_direct_content_length_response(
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
pub(super) async fn drain_ready_direct_relay_bytes(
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

pub(super) fn recycle_direct_raw_upstream_if_clean(
    response: &mut RawHttp1ResponseRelay<TcpStream>,
) {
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
