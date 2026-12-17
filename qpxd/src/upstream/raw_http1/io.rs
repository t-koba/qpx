use super::{UpstreamConnectionClosed, parse_declared_content_length, response::ResponseBodyKind};
use crate::http::codec::h1_common::has_only_chunked_transfer_encoding;
use crate::http::codec::lazy_timeout::timeout_after_pending;
use anyhow::{Result, anyhow};
use bytes::BytesMut;
use hyper::header::HeaderMap;
use hyper::{Method, StatusCode};
use qpx_http::protocol::semantics::response_status_has_no_body;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Duration;

pub(super) async fn fill_buffer_capped<S>(
    stream: &mut S,
    buf: &mut BytesMut,
    min_len: usize,
    max_len: usize,
    read_timeout: Duration,
    request_write_complete: &mut Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<()>
where
    S: AsyncRead + Unpin + ?Sized,
{
    while buf.len() < min_len {
        if buf.len() >= max_len {
            return Err(anyhow!("HTTP/1 header block exceeded configured limit"));
        }
        let mut limited = (&mut *stream).take((max_len - buf.len()) as u64);
        // While the upload is active, wait for response bytes or writer completion
        // without charging upload time against the response-head idle timeout.
        let n = if request_write_complete.is_some() {
            let read = {
                let completion = request_write_complete
                    .as_mut()
                    .expect("request-write completion receiver exists");
                tokio::select! {
                    result = limited.read_buf(buf) => Some(result?),
                    result = completion => {
                        result.map_err(|_| anyhow!("HTTP/1 request writer completion signal closed"))?;
                        None
                    }
                }
            };
            let Some(n) = read else {
                *request_write_complete = None;
                continue;
            };
            n
        } else {
            read_buf_with_timeout(&mut limited, buf, read_timeout).await?
        };
        if n == 0 {
            return Err(UpstreamConnectionClosed.into());
        }
    }
    Ok(())
}

pub(super) async fn read_buf_with_timeout<S>(
    stream: &mut S,
    buf: &mut BytesMut,
    read_timeout: Duration,
) -> Result<usize>
where
    S: AsyncRead + Unpin + ?Sized,
{
    timeout_after_pending(read_timeout, stream.read_buf(buf))
        .await
        .map_err(|_| anyhow!("raw HTTP/1 upstream response head read timed out"))?
        .map_err(Into::into)
}

pub(super) fn determine_response_body_kind(
    request_method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
) -> Result<ResponseBodyKind> {
    let status_has_no_body = response_status_has_no_body(status, false);
    if *request_method == Method::HEAD
        || (status_has_no_body && status != StatusCode::RESET_CONTENT)
    {
        // Validate the field without using its value to frame a response that
        // is bodyless by method or status. HEAD and 304 can carry representation
        // length metadata; 204 is stripped by response normalization.
        let _ = parse_declared_content_length(headers)?;
        return Ok(ResponseBodyKind::Empty);
    }

    let chunked = has_only_chunked_transfer_encoding(headers)?;
    if status_has_no_body {
        // 205 forbids content but is not self-delimiting in HTTP/1. Validate
        // its declared framing before discarding it; build_response will only
        // reuse an upstream connection when an explicit zero length proves
        // that no body can be misattributed to the next response.
        if !chunked {
            let _ = parse_declared_content_length(headers)?;
        }
        return Ok(ResponseBodyKind::Empty);
    }
    if chunked {
        return Ok(ResponseBodyKind::Chunked);
    }
    if let Some(length) = parse_declared_content_length(headers)? {
        return Ok(if length == 0 {
            ResponseBodyKind::Empty
        } else {
            ResponseBodyKind::ContentLength(length)
        });
    }
    Ok(ResponseBodyKind::CloseDelimited)
}

pub(super) fn response_body_allows_reuse(kind: ResponseBodyKind) -> bool {
    !matches!(kind, ResponseBodyKind::CloseDelimited)
}
