use crate::H3Result as Result;
use crate::protocol::{FRAME_DATA, FRAME_HEADERS, H3_MESSAGE_ERROR, read_varint, write_frame};
use anyhow::anyhow;
use std::time::Duration;
use tokio::time::timeout;

mod datagram;
mod metrics;
mod request_stream;
mod split;

#[cfg(test)]
mod tests;

pub(crate) use datagram::DatagramDispatch;
pub use datagram::StreamDatagrams;
pub use request_stream::RequestStream;
pub(crate) use request_stream::ServerResponseParams;
pub use split::{RequestRecvStream, RequestSendStream};

const MESSAGE_DATA_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub(crate) struct RequestStreamConfig {
    pub(crate) read_timeout: Duration,
    pub(crate) max_frame_payload_bytes: usize,
    pub(crate) max_non_data_frame_payload_bytes: usize,
    pub(crate) max_field_section_bytes: usize,
    pub(crate) max_request_body_bytes: Option<usize>,
}

#[derive(Debug)]
pub(super) struct ResponseSendState {
    response_started: bool,
    final_sent: bool,
    body_allowed: bool,
    head_request: bool,
    declared_content_length: Option<u64>,
    sent_body_bytes: u64,
}

use crate::qpack::encode_response_head;
use crate::qpack::encode_trailers;
use bytes::Bytes;

/// Sends the response head of an HTTP/3 request stream.
///
/// The rules here are the ones every HTTP/3 response follows: the head
/// comes first, a body may follow only if the head allows one, and the
/// declared length must match what is sent.
pub(super) async fn send_response_head(
    send: &mut quinn::SendStream,
    response_state: &mut Option<ResponseSendState>,
    response: &http::Response<()>,
) -> Result<()> {
    let Some(state) = response_state.as_mut() else {
        return Err(
            anyhow!("HTTP/3 response HEADERS can only be sent by server response streams").into(),
        );
    };
    if state.final_sent {
        return Err(anyhow!("HTTP/3 final response HEADERS already sent").into());
    }
    // Sanitize only wire fields; response extensions belong to the caller.
    let mut head = http::Response::new(());
    *head.status_mut() = response.status();
    *head.headers_mut() = response.headers().clone();
    let body_allowed = crate::response::sanitize_streaming_response_head_for_h3(&mut head)?;
    state.response_started = true;
    if let Some(body_allowed) = body_allowed {
        state.final_sent = true;
        state.body_allowed = body_allowed && !state.head_request;
        state.declared_content_length = if state.body_allowed {
            crate::response::parse_content_length(head.headers())?
        } else {
            None
        };
    }
    let payload = encode_response_head(&head);
    send_headers(send, &payload).await
}

/// Sends one DATA frame of an HTTP/3 response.
pub(super) async fn send_response_data(
    send: &mut quinn::SendStream,
    response_state: &mut Option<ResponseSendState>,
    payload: Bytes,
) -> Result<()> {
    if let Some(state) = response_state.as_ref() {
        if !state.final_sent {
            return Err(anyhow!("HTTP/3 DATA cannot precede final response HEADERS").into());
        }
        if !state.body_allowed {
            return Err(anyhow!("HTTP/3 DATA is not allowed for this response").into());
        }
    }
    if let Some(state) = response_state.as_mut()
        && let Err(err) = enforce_response_content_length_send(state, payload.len())
    {
        reset_send_stream(send, H3_MESSAGE_ERROR);
        return Err(err);
    }
    write_frame(send, FRAME_DATA, payload.as_ref()).await
}

/// Sends the response trailers of an HTTP/3 request stream.
pub(super) async fn send_response_trailers(
    send: &mut quinn::SendStream,
    response_state: &mut Option<ResponseSendState>,
    trailers: &http::HeaderMap,
) -> Result<()> {
    let mut trailers = trailers.clone();
    if let Some(state) = response_state.as_ref() {
        if !state.final_sent {
            return Err(anyhow!("HTTP/3 trailers cannot precede final response HEADERS").into());
        }
        if !state.body_allowed {
            return Err(anyhow!("HTTP/3 trailers are not allowed for this response").into());
        }
        if let Err(err) = enforce_response_content_length_complete(state) {
            reset_send_stream(send, H3_MESSAGE_ERROR);
            return Err(err);
        }
        crate::response::sanitize_trailers_for_h3(&mut trailers)?;
    }
    let payload = encode_trailers(&trailers);
    send_headers(send, &payload).await
}

/// Finishes an HTTP/3 response stream.
pub(super) async fn finish_response(
    send: &mut quinn::SendStream,
    response_state: &Option<ResponseSendState>,
) -> Result<()> {
    if let Some(state) = response_state.as_ref()
        && state.response_started
        && !state.final_sent
    {
        return Err(anyhow!("HTTP/3 response ended without final response HEADERS").into());
    }
    if let Some(state) = response_state.as_ref()
        && let Err(err) = enforce_response_content_length_complete(state)
    {
        reset_send_stream(send, H3_MESSAGE_ERROR);
        return Err(err);
    }
    send.finish()?;
    Ok(())
}

/// The limits that decide how large a frame's payload may be.
#[derive(Debug, Clone, Copy)]
pub(super) struct FramePayloadLimits {
    pub(super) max_frame_payload_bytes: usize,
    pub(super) max_non_data_frame_payload_bytes: usize,
    pub(super) max_field_section_bytes: usize,
}

/// Reads the header of the next frame on an HTTP/3 stream.
///
/// The header is the frame's type and its payload length, and a frame whose
/// payload is larger than its limit is refused before any of it is read.
pub(super) async fn read_next_frame_header(
    recv: &mut quinn::RecvStream,
    limits: FramePayloadLimits,
) -> Result<Option<(u64, usize)>> {
    let Some(ty) = read_varint(recv).await? else {
        return Ok(None);
    };
    let len = read_varint(recv)
        .await?
        .ok_or_else(|| anyhow!("truncated frame length"))?;
    let max_payload_bytes = max_message_frame_payload_bytes(
        ty,
        limits.max_frame_payload_bytes,
        limits.max_non_data_frame_payload_bytes,
        limits.max_field_section_bytes,
    );
    if len > max_payload_bytes as u64 {
        return Err(anyhow!(
            "HTTP/3 frame 0x{ty:x} payload length {len} exceeds limit {max_payload_bytes}"
        )
        .into());
    }
    Ok(Some((ty, len as usize)))
}

/// A frame payload ended before its declared length, or its read otherwise failed.
#[derive(Debug)]
pub(super) enum FramePayloadReadError {
    Truncated,
    Other(anyhow::Error),
}

/// Discards a frame's payload in bounded chunks.
pub(super) async fn discard_frame_payload(
    recv: &mut quinn::RecvStream,
    read_timeout: Duration,
    len: usize,
) -> std::result::Result<(), FramePayloadReadError> {
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(8192);
        let chunk = match timeout(read_timeout, recv.read_chunk(want, true)).await {
            Err(_) => {
                return Err(FramePayloadReadError::Other(anyhow!(
                    "timed out discarding frame payload"
                )));
            }
            Ok(Err(err)) => return Err(FramePayloadReadError::Other(err.into())),
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => return Err(FramePayloadReadError::Truncated),
        };
        if chunk.bytes.is_empty() {
            return Err(FramePayloadReadError::Truncated);
        }
        remaining -= chunk.bytes.len();
    }
    Ok(())
}

pub(super) async fn read_pending_data_chunk(
    recv: &mut quinn::RecvStream,
    read_timeout: Duration,
    pending_data_frame_bytes: &mut usize,
) -> std::result::Result<Option<Bytes>, FramePayloadReadError> {
    if *pending_data_frame_bytes == 0 {
        return Ok(None);
    }
    let want = (*pending_data_frame_bytes).min(MESSAGE_DATA_CHUNK_BYTES);
    let chunk = match timeout(read_timeout, recv.read_chunk(want, true)).await {
        Err(_) => {
            return Err(FramePayloadReadError::Other(anyhow!(
                "timed out reading DATA frame payload"
            )));
        }
        Ok(Err(err)) => return Err(FramePayloadReadError::Other(err.into())),
        Ok(Ok(Some(chunk))) => chunk,
        Ok(Ok(None)) => return Err(FramePayloadReadError::Truncated),
    };
    if chunk.bytes.is_empty() {
        return Err(FramePayloadReadError::Truncated);
    }
    *pending_data_frame_bytes = (*pending_data_frame_bytes).saturating_sub(chunk.bytes.len());
    Ok(Some(chunk.bytes))
}

/// Writes one HEADERS frame.
pub(super) async fn send_headers(send: &mut quinn::SendStream, payload: &[u8]) -> Result<()> {
    write_frame(send, FRAME_HEADERS, payload).await
}

fn enforce_body_frame(
    max_request_body_bytes: Option<usize>,
    declared_content_length: Option<u64>,
    received_body_bytes: &mut usize,
    next_len: usize,
    message_name: &'static str,
) -> Result<()> {
    *received_body_bytes = received_body_bytes
        .checked_add(next_len)
        .ok_or_else(|| anyhow!("HTTP/3 {message_name} body size overflow"))?;
    if let Some(max_request_body_bytes) = max_request_body_bytes
        && *received_body_bytes > max_request_body_bytes
    {
        return Err(anyhow!(
            "HTTP/3 request body exceeds max_request_body_bytes ({max_request_body_bytes})"
        )
        .into());
    }
    if let Some(declared_content_length) = declared_content_length
        && *received_body_bytes as u64 > declared_content_length
    {
        return Err(anyhow!(
            "HTTP/3 {message_name} body exceeds Content-Length: Content-Length={declared_content_length}, received={}",
            *received_body_bytes
        ).into());
    }
    Ok(())
}

fn enforce_body_content_length_complete(
    declared_content_length: Option<u64>,
    received_body_bytes: usize,
    message_name: &'static str,
) -> Result<()> {
    let Some(declared_content_length) = declared_content_length else {
        return Ok(());
    };
    if received_body_bytes as u64 != declared_content_length {
        return Err(anyhow!(
            "HTTP/3 {message_name} body length mismatch: Content-Length={declared_content_length}, received={received_body_bytes}"
        ).into());
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(super) fn enforce_received_data_frame_len(
    receives_response_body: bool,
    response_head_received: bool,
    max_request_body_bytes: Option<usize>,
    declared_request_body_bytes: Option<u64>,
    received_request_body_bytes: &mut usize,
    declared_response_body_bytes: Option<u64>,
    received_response_body_bytes: &mut usize,
    len: usize,
) -> Result<()> {
    if receives_response_body {
        if !response_head_received {
            return Err(
                anyhow!("HTTP/3 response DATA cannot be received before response HEADERS").into(),
            );
        }
        enforce_body_frame(
            None,
            declared_response_body_bytes,
            received_response_body_bytes,
            len,
            "response",
        )
    } else {
        enforce_body_frame(
            max_request_body_bytes,
            declared_request_body_bytes,
            received_request_body_bytes,
            len,
            "request",
        )
    }
}

pub(super) fn enforce_received_content_length_complete(
    receives_response_body: bool,
    declared_request_body_bytes: Option<u64>,
    received_request_body_bytes: usize,
    declared_response_body_bytes: Option<u64>,
    received_response_body_bytes: usize,
) -> Result<()> {
    if receives_response_body {
        enforce_body_content_length_complete(
            declared_response_body_bytes,
            received_response_body_bytes,
            "response",
        )
    } else {
        enforce_body_content_length_complete(
            declared_request_body_bytes,
            received_request_body_bytes,
            "request",
        )
    }
}

fn declared_response_body_length(
    response: &http::Response<()>,
    head_request: bool,
) -> Result<Option<u64>> {
    let declared = crate::response::parse_content_length(response.headers())?;
    if head_request
        || response.status().is_informational()
        || response.status() == http::StatusCode::NO_CONTENT
        || response.status() == http::StatusCode::RESET_CONTENT
        || response.status() == http::StatusCode::NOT_MODIFIED
    {
        Ok(Some(0))
    } else {
        Ok(declared)
    }
}

fn enforce_response_content_length_send(
    state: &mut ResponseSendState,
    next_len: usize,
) -> Result<()> {
    state.sent_body_bytes = state
        .sent_body_bytes
        .checked_add(next_len as u64)
        .ok_or_else(|| anyhow!("HTTP/3 response body size overflow"))?;
    if let Some(declared) = state.declared_content_length
        && state.sent_body_bytes > declared
    {
        return Err(anyhow!(
            "HTTP/3 response body exceeds Content-Length: Content-Length={declared}, sent={}",
            state.sent_body_bytes
        )
        .into());
    }
    Ok(())
}

fn enforce_response_content_length_complete(state: &ResponseSendState) -> Result<()> {
    if let Some(declared) = state.declared_content_length
        && state.sent_body_bytes != declared
    {
        return Err(anyhow!(
            "HTTP/3 response body length mismatch: Content-Length={declared}, sent={}",
            state.sent_body_bytes
        )
        .into());
    }
    Ok(())
}

fn max_message_frame_payload_bytes(
    ty: u64,
    max_data_frame_payload_bytes: usize,
    max_non_data_frame_payload_bytes: usize,
    max_field_section_bytes: usize,
) -> usize {
    match ty {
        FRAME_DATA => max_data_frame_payload_bytes,
        FRAME_HEADERS => max_field_section_bytes,
        _ => max_non_data_frame_payload_bytes,
    }
}

fn stop_recv_stream(recv: &mut quinn::RecvStream, code: u64) {
    if let Ok(code) = quinn::VarInt::from_u64(code) {
        let _ = recv.stop(code);
    }
}

fn abort_bidi_stream(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream, code: u64) {
    stop_recv_stream(recv, code);
    reset_send_stream(send, code);
}

fn reset_send_stream(send: &mut quinn::SendStream, code: u64) {
    if let Ok(code) = quinn::VarInt::from_u64(code) {
        let _ = send.reset(code);
    }
}
