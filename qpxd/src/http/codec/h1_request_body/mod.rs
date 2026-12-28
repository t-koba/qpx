use crate::http::codec::h1_common::{
    Http1ReadLimits, MAX_CHUNK_LINE_BYTES, parse_header_map, take_crlf_line,
};
use crate::http::codec::lazy_timeout::timeout_after_pending;
use anyhow::{Result, anyhow};
use bytes::{Buf, BytesMut};
use hyper::HeaderMap;
use qpx_http::body::Sender;
use qpx_http::protocol::semantics::validate_request_trailers;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Duration;

const READ_BUF_SIZE: usize = 16 * 1024;

pub(crate) async fn forward_content_length_request_body<R>(
    read_half: R,
    read_buf: BytesMut,
    remaining: u64,
    mut sender: Sender,
    read_timeout: Duration,
) -> Result<(R, BytesMut)>
where
    R: AsyncRead + Unpin,
{
    let result = forward_content_length_request_body_inner(
        read_half,
        read_buf,
        remaining,
        &mut sender,
        read_timeout,
    )
    .await;
    if result.is_err() {
        sender.abort();
    }
    result
}

async fn forward_content_length_request_body_inner<R>(
    mut read_half: R,
    mut read_buf: BytesMut,
    mut remaining: u64,
    sender: &mut Sender,
    read_timeout: Duration,
) -> Result<(R, BytesMut)>
where
    R: AsyncRead + Unpin,
{
    let mut deliver = true;
    if !read_buf.is_empty() {
        let take = std::cmp::min(read_buf.len() as u64, remaining) as usize;
        if take > 0 {
            let chunk = read_buf.split_to(take).freeze();
            if deliver && sender.send_data(chunk).await.is_err() {
                deliver = false;
            }
            remaining -= take as u64;
        }
    }
    let mut chunk = BytesMut::with_capacity(READ_BUF_SIZE);
    while remaining > 0 {
        let cap = std::cmp::min(READ_BUF_SIZE as u64, remaining) as usize;
        chunk.clear();
        chunk.reserve(cap);
        let n =
            read_buf_limited_with_timeout(&mut read_half, &mut chunk, cap, read_timeout).await?;
        if n == 0 {
            return Err(anyhow!(
                "client request body closed before content-length completed"
            ));
        }
        if deliver && sender.send_data(chunk.split().freeze()).await.is_err() {
            deliver = false;
        }
        remaining -= n as u64;
    }
    Ok((read_half, read_buf))
}

/// Re-frames a client chunked body into freshly encoded chunks.
///
/// The chunk-size line and trailer block must have unambiguous CRLF framing:
/// bare LF bytes and unterminated quoted chunk extensions are rejected rather
/// than forwarded with a different framing boundary.
pub(crate) async fn forward_chunked_request_body<R>(
    read_half: R,
    read_buf: BytesMut,
    mut sender: Sender,
    limits: Http1ReadLimits,
    nominated: &[http::HeaderName],
) -> Result<(R, BytesMut)>
where
    R: AsyncRead + Unpin,
{
    let result =
        forward_chunked_request_body_inner(read_half, read_buf, &mut sender, limits, nominated)
            .await;
    if result.is_err() {
        sender.abort();
    }
    result
}

async fn forward_chunked_request_body_inner<R>(
    mut read_half: R,
    mut read_buf: BytesMut,
    sender: &mut Sender,
    limits: Http1ReadLimits,
    nominated: &[http::HeaderName],
) -> Result<(R, BytesMut)>
where
    R: AsyncRead + Unpin,
{
    let read_timeout = limits.timeout;
    let mut deliver = true;
    loop {
        let line = read_crlf_line(&mut read_half, &mut read_buf, read_timeout).await?;
        validate_chunk_size_line(&line)?;
        let (size_part, has_extension) = match line.iter().position(|b| *b == b';') {
            Some(index) => (&line[..index], true),
            None => (&line[..], false),
        };
        let size_len = size_part
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        let size_token = &size_part[..size_len];
        if size_token.is_empty() {
            return Err(anyhow!("invalid chunk-size: expected 1*HEXDIG"));
        }
        // RFC 9112 BWS (SP/HTAB) may precede an extension delimiter, but any
        // other byte after the HEXDIG run is an ambiguous framing boundary.
        if size_part[size_len..]
            .iter()
            .any(|b| *b != b' ' && *b != b'\t' || !has_extension)
        {
            return Err(anyhow!("invalid chunk-size: expected 1*HEXDIG"));
        }
        let size_str = std::str::from_utf8(size_token)?;
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| anyhow!("invalid chunk-size: {}", size_str))?;
        if size == 0 {
            let trailers = read_trailer_headers(&mut read_half, &mut read_buf, limits).await?;
            if let Some(mut trailers) = trailers {
                validate_request_trailers(&trailers)
                    .map_err(|err| anyhow!("invalid HTTP/1 request trailers: {err:?}"))?;
                for name in nominated {
                    trailers.remove(name);
                }
                if deliver && !trailers.is_empty() {
                    let _ = sender.send_trailers(trailers).await;
                }
            }
            return Ok((read_half, read_buf));
        }

        deliver = forward_chunk_payload_segmented(
            &mut read_half,
            &mut read_buf,
            size,
            &mut *sender,
            deliver,
            read_timeout,
        )
        .await?;
    }
}

/// Validate a chunk-size line before its hex prefix is parsed.
///
/// `read_crlf_line` stops at the first CRLF, so an embedded CR or LF would let
/// an extension hide a second framing boundary. A quoted extension must also
/// close; otherwise a parser that tolerates the line could disagree with one
/// that treats the quote as continuing into the next line.
fn validate_chunk_size_line(line: &[u8]) -> Result<()> {
    if line.contains(&b'\r') || line.contains(&b'\n') {
        return Err(anyhow!("invalid chunk-size line: embedded CR or LF"));
    }
    let Some(extension) = line
        .iter()
        .position(|byte| *byte == b';')
        .map(|index| &line[index + 1..])
    else {
        return Ok(());
    };

    let mut quoted = false;
    let mut escaped = false;
    for byte in extension {
        if quoted && escaped {
            escaped = false;
        } else if quoted && *byte == b'\\' {
            escaped = true;
        } else if *byte == b'"' {
            quoted = !quoted;
        }
    }
    if quoted {
        return Err(anyhow!(
            "invalid chunk-size line: unterminated quoted string"
        ));
    }
    Ok(())
}

/// Whether the slice has an LF that is not part of a CRLF.
pub(super) fn has_bare_lf(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte == b'\n' && (index == 0 || bytes[index - 1] != b'\r'))
}

fn reject_bare_lf_trailers(bytes: &[u8]) -> Result<()> {
    if has_bare_lf(bytes) {
        return Err(anyhow!("invalid HTTP/1 request trailers: bare LF"));
    }
    Ok(())
}

async fn forward_chunk_payload_segmented<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    mut remaining: usize,
    sender: &mut Sender,
    mut deliver: bool,
    read_timeout: Duration,
) -> Result<bool>
where
    R: AsyncRead + Unpin,
{
    let mut chunk = BytesMut::with_capacity(READ_BUF_SIZE);
    while remaining > 0 {
        if !buf.is_empty() {
            let take = buf.len().min(remaining).min(READ_BUF_SIZE);
            let chunk = buf.split_to(take).freeze();
            if deliver && sender.send_data(chunk).await.is_err() {
                deliver = false;
            }
            remaining -= take;
            continue;
        }

        let cap = remaining.min(READ_BUF_SIZE);
        chunk.clear();
        chunk.reserve(cap);
        let n = read_buf_limited_with_timeout(reader, &mut chunk, cap, read_timeout).await?;
        if n == 0 {
            return Err(anyhow!(
                "peer connection closed before chunk payload completed"
            ));
        }
        if deliver && sender.send_data(chunk.split().freeze()).await.is_err() {
            deliver = false;
        }
        remaining -= n;
    }

    fill_buffer(reader, buf, 2, read_timeout).await?;
    if &buf[..2] != b"\r\n" {
        return Err(anyhow!("chunk payload missing trailing CRLF"));
    }
    buf.advance(2);
    Ok(deliver)
}

async fn read_crlf_line<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    read_timeout: Duration,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    loop {
        if let Some(line) = take_crlf_line(buf) {
            return Ok(line.to_vec());
        }
        // Require one more byte than already buffered so an incomplete line
        // cannot return without polling the transport (and its timeout).
        let need = buf.len().saturating_add(1);
        fill_buffer_capped(reader, buf, need, MAX_CHUNK_LINE_BYTES, read_timeout).await?;
    }
}

async fn read_trailer_headers<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    limits: Http1ReadLimits,
) -> Result<Option<HeaderMap>>
where
    R: AsyncRead + Unpin,
{
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        match httparse::parse_headers(&buf[..buf.len().min(limits.max_header_bytes)], &mut headers)?
        {
            httparse::Status::Complete((consumed, parsed)) => {
                // Only the consumed block is trailers; later bytes may belong
                // to the next pipelined request.
                reject_bare_lf_trailers(&buf[..consumed])?;
                if parsed.is_empty() {
                    buf.advance(consumed);
                    return Ok(None);
                }
                let trailers = parse_header_map(parsed)?;
                buf.advance(consumed);
                return Ok(Some(trailers));
            }
            httparse::Status::Partial => {
                // No complete trailer block yet, so the whole buffer is still
                // part of it and must use CRLF line endings.
                reject_bare_lf_trailers(buf.as_ref())?;
                let need = buf.len().saturating_add(1);
                fill_buffer_capped(reader, buf, need, limits.max_header_bytes, limits.timeout)
                    .await?
            }
        }
    }
}

async fn fill_buffer<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    min_len: usize,
    read_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    while buf.len() < min_len {
        let n = read_buf_with_timeout(reader, buf, read_timeout).await?;
        if n == 0 {
            return Err(anyhow!("peer connection closed unexpectedly"));
        }
    }
    Ok(())
}

async fn fill_buffer_capped<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    min_len: usize,
    max_len: usize,
    read_timeout: Duration,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    while buf.len() < min_len {
        if buf.len() >= max_len {
            return Err(anyhow!("HTTP/1 header block exceeded configured limit"));
        }
        // Bound each read so one segment cannot push past the cap.
        let remaining = max_len.saturating_sub(buf.len());
        let n = read_buf_limited_with_timeout(reader, buf, remaining, read_timeout).await?;
        if n == 0 {
            return Err(anyhow!("peer connection closed unexpectedly"));
        }
        if buf.len() > max_len {
            return Err(anyhow!("HTTP/1 header block exceeded configured limit"));
        }
    }
    Ok(())
}

async fn read_buf_with_timeout<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    read_timeout: Duration,
) -> Result<usize>
where
    R: AsyncRead + Unpin,
{
    timeout_after_pending(read_timeout, reader.read_buf(buf))
        .await
        .map_err(|_| anyhow!("HTTP/1 request body read timed out"))?
        .map_err(Into::into)
}

async fn read_buf_limited_with_timeout<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    limit: usize,
    read_timeout: Duration,
) -> Result<usize>
where
    R: AsyncRead + Unpin,
{
    let mut limited = reader.take(limit as u64);
    timeout_after_pending(read_timeout, limited.read_buf(buf))
        .await
        .map_err(|_| anyhow!("HTTP/1 request body read timed out"))?
        .map_err(Into::into)
}

#[cfg(test)]
mod tests;
