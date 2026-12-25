use super::super::write::{chunk_size_header, write_vectored_all};

use crate::http::codec::h1_common::serialize_headers;

use crate::http::codec::lazy_timeout::timeout_after_pending;
use anyhow::{Result, anyhow};

use bytes::Bytes;

use hyper::header::HeaderMap;

use qpx_http::body::Body;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use tokio::time::Duration;

pub(super) async fn write_content_length_response_body<W>(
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

pub(super) async fn write_chunked_response_body<W>(
    writer: &mut W,
    body: &mut Body,
    mut bytes_written: u64,
    expected_length: Option<u64>,
    first_trailers: Option<HeaderMap>,
    body_read_timeout: Duration,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    while let Some(chunk) = read_response_body_chunk(body, body_read_timeout).await? {
        let chunk = chunk?;
        let next_length = bytes_written
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow!("response body length overflow"))?;
        if expected_length.is_some_and(|expected| next_length > expected) {
            return Err(anyhow!("response body exceeded declared content-length"));
        }
        write_chunk(writer, &chunk, write_timeout).await?;
        bytes_written = next_length;
    }
    if expected_length.is_some_and(|expected| bytes_written != expected) {
        return Err(anyhow!(
            "response body ended before declared content-length was satisfied"
        ));
    }
    let mut trailers = match first_trailers {
        Some(trailers) => Some(trailers),
        None => read_response_trailers(body, body_read_timeout).await?,
    };
    write_all_with_timeout(writer, b"0\r\n", write_timeout).await?;
    if let Some(trailers) = trailers.as_mut() {
        let _ = qpx_http::protocol::semantics::sanitize_response_trailers(trailers);
        if !trailers.is_empty() {
            let mut out = Vec::with_capacity(256);
            serialize_headers(trailers, &mut out)?;
            write_all_with_timeout(writer, &out, write_timeout).await?;
        }
    }
    write_all_with_timeout(writer, b"\r\n", write_timeout).await?;
    Ok(())
}

pub(super) async fn write_close_delimited_response_body<W>(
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

pub(super) async fn read_response_body_chunk(
    body: &mut Body,
    body_read_timeout: Duration,
) -> Result<Option<Result<Bytes, qpx_http::body::BodyError>>> {
    timeout_after_pending(body_read_timeout, body.data())
        .await
        .map_err(|_| anyhow!("HTTP/1 response body read timed out"))
}

pub(super) async fn read_response_trailers(
    body: &mut Body,
    body_read_timeout: Duration,
) -> Result<Option<HeaderMap>> {
    timeout_after_pending(body_read_timeout, body.trailers())
        .await
        .map_err(|_| anyhow!("HTTP/1 response trailer read timed out"))?
        .map_err(Into::into)
}

pub(super) async fn write_chunk<W>(
    writer: &mut W,
    chunk: &Bytes,
    write_timeout: Duration,
) -> Result<()>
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

pub(super) async fn write_head_and_first_content_length_chunk<W>(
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

pub(super) async fn write_head_and_first_chunked_chunk<W>(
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

pub(super) async fn write_head_and_first_close_delimited_chunk<W>(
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

pub(super) async fn write_all_with_timeout<W>(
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

pub(super) async fn write_vectored_all_with_timeout<W>(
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

pub(super) async fn flush_with_timeout<W>(writer: &mut W, write_timeout: Duration) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    timeout_after_pending(write_timeout, writer.flush())
        .await
        .map_err(|_| anyhow!("HTTP/1 response flush timed out"))?
        .map_err(Into::into)
}
