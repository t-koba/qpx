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

use crate::qpack::encode_response_head;
use crate::qpack::encode_trailers;
use crate::response::ResponseSendState;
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
    // Sanitize only wire fields; response extensions belong to the caller.
    let mut head = http::Response::new(());
    *head.status_mut() = response.status();
    *head.headers_mut() = response.headers().clone();
    state.prepare_head(&mut head)?;
    let payload = encode_response_head(&head);
    send_headers(send, &payload).await
}

/// Sends one DATA frame of an HTTP/3 response.
pub(super) async fn send_response_data(
    send: &mut quinn::SendStream,
    response_state: &mut Option<ResponseSendState>,
    payload: Bytes,
) -> Result<()> {
    match response_state {
        Some(ResponseSendState::AwaitingFinal(_)) => {
            return Err(anyhow!("HTTP/3 DATA cannot precede final response HEADERS").into());
        }
        Some(ResponseSendState::Complete) => {
            return Err(anyhow!("HTTP/3 DATA is not allowed for this response").into());
        }
        Some(ResponseSendState::Body {
            remaining: Some(remaining),
        }) => {
            let Some(next) = remaining.checked_sub(payload.len() as u64) else {
                reset_send_stream(send, H3_MESSAGE_ERROR);
                return Err(anyhow!("HTTP/3 response body exceeds Content-Length").into());
            };
            *remaining = next;
        }
        _ => {}
    }
    write_frame(send, FRAME_DATA, payload.as_ref()).await
}

/// Sends the response trailers of an HTTP/3 request stream.
pub(super) async fn send_response_trailers(
    send: &mut quinn::SendStream,
    response_state: &mut Option<ResponseSendState>,
    trailers: &http::HeaderMap,
) -> Result<()> {
    let payload = if let Some(state) = response_state {
        if !matches!(state, ResponseSendState::Body { .. }) {
            return Err(anyhow!("HTTP/3 trailers are not allowed for this response").into());
        }
        check_response_complete(send, state)?;
        let mut trailers = trailers.clone();
        crate::response::sanitize_trailers_for_h3(&mut trailers)?;
        *state = ResponseSendState::Complete;
        encode_trailers(&trailers)
    } else {
        encode_trailers(trailers)
    };
    send_headers(send, &payload).await
}

/// Finishes an HTTP/3 response stream.
pub(super) async fn finish_response(
    send: &mut quinn::SendStream,
    response_state: &Option<ResponseSendState>,
) -> Result<()> {
    if let Some(state) = response_state {
        check_response_complete(send, state)?;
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
fn declared_response_body_length(
    response: &mut http::Response<()>,
    request_method: &http::Method,
) -> Result<Option<u64>> {
    let status = response.status();
    if *request_method == http::Method::CONNECT && status.is_success() {
        // RFC 9110 §9.3.6: DATA carries tunnel traffic, not response content.
        response.headers_mut().remove(http::header::CONTENT_LENGTH);
        return Ok(None);
    }
    let declared = crate::response::parse_content_length(response.headers())?;
    if status == http::StatusCode::RESET_CONTENT && declared.is_some_and(|length| length != 0) {
        return Err(anyhow!("HTTP/3 upstream 205 response has nonzero Content-Length").into());
    }
    if *request_method == http::Method::HEAD
        || qpx_http::protocol::semantics::response_status_has_no_body(status, false)
    {
        Ok(Some(0))
    } else {
        Ok(declared)
    }
}

fn check_response_complete(send: &mut quinn::SendStream, state: &ResponseSendState) -> Result<()> {
    match state {
        ResponseSendState::AwaitingFinal(_) => {
            Err(anyhow!("HTTP/3 response ended without final response HEADERS").into())
        }
        ResponseSendState::Body { remaining: Some(n) } if *n != 0 => {
            reset_send_stream(send, H3_MESSAGE_ERROR);
            Err(anyhow!("HTTP/3 response body length mismatch: {n} bytes missing").into())
        }
        _ => Ok(()),
    }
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
