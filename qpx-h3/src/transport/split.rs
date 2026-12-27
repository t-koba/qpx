use crate::H3Result as Result;
use crate::protocol::{
    ActivePriorityGuard, FRAME_DATA, FRAME_HEADERS, H3_CONNECT_ERROR, H3_DATAGRAM_ERROR,
    H3_MESSAGE_ERROR, H3_NO_ERROR, H3_REQUEST_CANCELLED, MessagePhase, close_quic_connection,
    validate_message_stream_frame,
};
use crate::qpack::QpackConnection;
use anyhow::anyhow;
use bytes::Bytes;
use std::time::Duration;

use super::{
    DatagramStreamState, ResponseSendState, abort_bidi_stream, declared_response_body_length,
    stop_recv_stream,
};

// Only CONNECT needs to carry the response decision across split halves.
#[derive(Clone, Debug)]
pub(super) struct Tunnel(Option<std::sync::Arc<std::sync::atomic::AtomicBool>>);

impl Tunnel {
    pub(super) fn new(method: &http::Method) -> Self {
        Self((*method == http::Method::CONNECT).then(Default::default))
    }

    fn establish(&self) {
        if let Some(active) = &self.0 {
            active.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    fn active(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }
}

/// Send half of an HTTP/3 request stream.
/// Dropping an unfinished client upload cancels it instead of sending FIN.
pub struct RequestSendStream {
    pub(super) tunnel: Tunnel,
    pub(super) send: quinn::SendStream,
    pub(super) cancel_on_drop: bool,
    pub(super) stream_id: u64,
    pub(super) response_state: Option<ResponseSendState>,
    pub(super) _active_priority_guard: ActivePriorityGuard,
    pub(super) datagram_state: Option<std::sync::Arc<DatagramStreamState>>,
}

impl Drop for RequestSendStream {
    fn drop(&mut self) {
        // Quinn otherwise sends FIN on drop, making a partial upload without
        // Content-Length indistinguishable from a complete request.
        if self
            .datagram_state
            .as_ref()
            .is_some_and(|state| state.is_aborted())
        {
            super::reset_send_stream(&mut self.send, H3_DATAGRAM_ERROR);
        } else if self.cancel_on_drop {
            super::reset_send_stream(&mut self.send, H3_REQUEST_CANCELLED);
        }
    }
}

impl RequestSendStream {
    /// Returns the QUIC stream id.
    pub fn id(&self) -> u64 {
        self.stream_id
    }

    /// Sends response headers.
    pub async fn send_response_head(&mut self, response: &http::Response<()>) -> Result<()> {
        super::send_response_head(&mut self.send, &mut self.response_state, response).await?;
        if matches!(self.response_state, Some(ResponseSendState::Tunnel)) {
            self.tunnel.establish();
        }
        Ok(())
    }

    /// Sends one DATA frame.
    pub async fn send_data(&mut self, payload: Bytes) -> Result<()> {
        super::send_response_data(&mut self.send, &mut self.response_state, payload).await
    }

    /// Sends response trailers.
    pub async fn send_trailers(&mut self, trailers: &http::HeaderMap) -> Result<()> {
        if self.tunnel.active() {
            return Err(anyhow!("HTTP/3 trailers are not allowed in a tunnel").into());
        }
        super::send_response_trailers(&mut self.send, &mut self.response_state, trailers).await
    }

    /// Finishes the send side of this stream.
    pub async fn finish(&mut self) -> Result<()> {
        super::finish_response(&mut self.send, &self.response_state).await?;
        self.cancel_on_drop = false;
        Ok(())
    }

    /// Aborts the message stream.
    pub fn abort_message_stream(&mut self) {
        super::reset_send_stream(&mut self.send, H3_MESSAGE_ERROR);
        self.cancel_on_drop = false;
    }

    /// Aborts the stream with `H3_CONNECT_ERROR` (draft-ietf-httpbis-connect-tcp-18).
    ///
    /// Used for CONNECT-TCP capsule violations and abrupt TCP/HTTP-stream
    /// closure, which the draft maps to `H3_CONNECT_ERROR` rather than
    /// `H3_MESSAGE_ERROR`.
    pub fn abort_connect_stream(&mut self) {
        super::reset_send_stream(&mut self.send, H3_CONNECT_ERROR);
        self.cancel_on_drop = false;
    }
}

/// Aborts after a receive-side error: a combined stream resets its send half
/// too, a receive-only stream just stops reading.
fn abort_on_recv_error(
    send: Option<&mut quinn::SendStream>,
    recv: &mut quinn::RecvStream,
    code: u64,
) {
    match send {
        Some(send) => abort_bidi_stream(send, recv, code),
        None => stop_recv_stream(recv, code),
    }
}

/// Receive half of an HTTP/3 request stream.
#[derive(Debug)]
pub struct RequestRecvStream {
    pub(super) tunnel: Tunnel,
    pub(super) recv: quinn::RecvStream,
    pub(super) connection: quinn::Connection,
    pub(super) stream_id: u64,
    pub(super) qpack: QpackConnection,
    pub(super) read_timeout: Duration,
    pub(super) max_frame_payload_bytes: usize,
    pub(super) max_non_data_frame_payload_bytes: usize,
    pub(super) max_field_section_bytes: usize,
    pub(super) max_request_body_bytes: Option<usize>,
    pub(super) declared_body_bytes: Option<u64>,
    pub(super) received_body_bytes: usize,
    pub(super) client_method: Option<http::Method>,
    pub(super) response_head_received: bool,
    pub(super) pending_data_frame_bytes: usize,
    pub(super) pending_trailers: Option<http::HeaderMap>,
    pub(super) closed: bool,
    pub(super) _active_priority_guard: ActivePriorityGuard,
    pub(super) datagram_state: Option<std::sync::Arc<DatagramStreamState>>,
}

impl RequestRecvStream {
    /// Returns the QUIC stream id.
    pub fn id(&self) -> u64 {
        self.stream_id
    }

    pub(super) fn mark_closed(&mut self) {
        self.closed = true;
        if let Some(state) = &self.datagram_state {
            state.close_receive_side();
        }
    }

    /// Sets the timeout for subsequent reads inside frame payloads, including
    /// DATA and trailer fields. Callers bound the wait for the next frame.
    pub fn set_payload_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = timeout;
    }

    /// Receives the final response head, collecting interim (1xx) responses.
    ///
    /// The 101 status is refused: HTTP/3 has no protocol switch.
    pub async fn recv_response_with_interim(
        &mut self,
    ) -> Result<(Vec<http::Response<()>>, http::Response<()>)> {
        let mut interim = Vec::new();
        let mut budget =
            qpx_http::protocol::semantics::InterimHeadBudget(self.max_field_section_bytes);
        loop {
            let response = self
                .recv_response_head()
                .await?
                .ok_or_else(|| anyhow!("response stream closed before headers"))?;
            if response.status().is_informational() {
                if let Err(err) = budget.charge_fields(response.headers()) {
                    stop_recv_stream(&mut self.recv, crate::protocol::H3_EXCESSIVE_LOAD);
                    return Err(err.into());
                }
                interim.push(response);
                continue;
            }
            return Ok((interim, response));
        }
    }

    pub(super) async fn recv_response_head(&mut self) -> Result<Option<http::Response<()>>> {
        if self.response_head_received {
            return Err(anyhow!("not expecting HTTP/3 response headers").into());
        }
        loop {
            let Some((ty, len)) = self.read_next_frame_header().await? else {
                self.mark_closed();
                self.enforce_received_content_length_complete()?;
                return Ok(None);
            };
            if ty != FRAME_HEADERS {
                self.discard_frame_payload(len).await?;
                continue;
            }
            let mut decoded = match self
                .qpack
                .decode_response_head_from_reader(
                    self.stream_id,
                    &mut self.recv,
                    len,
                    self.read_timeout,
                )
                .await
            {
                Ok(decoded) => decoded,
                Err(err) if err.is_frame_truncated() => {
                    return Err(super::truncated_frame(&self.connection, "payload"));
                }
                Err(err) => {
                    stop_recv_stream(&mut self.recv, err.code());
                    return Err(anyhow!(err.to_string()).into());
                }
            };
            if decoded.response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
                stop_recv_stream(&mut self.recv, H3_MESSAGE_ERROR);
                return Err(anyhow!("HTTP/3 response must not use 101").into());
            }
            let method = self
                .client_method
                .as_ref()
                .ok_or_else(|| anyhow!("missing HTTP/3 request method"))?;
            self.declared_body_bytes =
                match declared_response_body_length(&mut decoded.response, method) {
                    Ok(length) => length,
                    Err(err) => {
                        stop_recv_stream(&mut self.recv, H3_MESSAGE_ERROR);
                        return Err(err);
                    }
                };
            if decoded.response.status().is_success() {
                self.tunnel.establish();
            }
            self.response_head_received = !decoded.response.status().is_informational();
            return Ok(Some(decoded.response));
        }
    }

    async fn read_next_frame_header(&mut self) -> Result<Option<(u64, usize)>> {
        let Some(ty) = super::read_frame_varint(&self.connection, &mut self.recv).await? else {
            return Ok(None);
        };
        let client = self.client_method.is_some();
        let phase = if client && !self.response_head_received {
            MessagePhase::Head
        } else if self.pending_trailers.is_some() {
            MessagePhase::AfterTrailers
        } else if self.tunnel.active() {
            MessagePhase::Tunnel
        } else {
            MessagePhase::Body
        };
        if let Err(close) = validate_message_stream_frame(ty, phase, client) {
            close_quic_connection(&self.connection, &close);
            return Err(anyhow!(close.message).into());
        }
        let limit = super::max_message_frame_payload_bytes(
            ty,
            self.max_frame_payload_bytes,
            self.max_non_data_frame_payload_bytes,
            self.max_field_section_bytes,
        );
        let len = super::read_frame_length(&self.connection, &mut self.recv, ty, limit).await?;
        Ok(Some((ty, len)))
    }

    async fn discard_frame_payload(&mut self, len: usize) -> Result<()> {
        super::discard_frame_payload(&self.connection, &mut self.recv, self.read_timeout, len).await
    }

    /// Receives one DATA frame payload.
    pub async fn recv_data(&mut self) -> Result<Option<Bytes>> {
        self.recv_data_inner(None).await
    }

    /// The DATA receive loop, shared with the combined [`super::RequestStream`].
    /// `send` is the send half when the stream is still combined, so an error
    /// resets both directions exactly as it did before the split.
    pub(super) async fn recv_data_inner(
        &mut self,
        mut send: Option<&mut quinn::SendStream>,
    ) -> Result<Option<Bytes>> {
        if self.closed {
            return Ok(None);
        }
        if self.client_method.is_some() && !self.response_head_received {
            return Err(anyhow!("read final HTTP/3 response HEADERS before DATA").into());
        }
        loop {
            if self.pending_data_frame_bytes > 0 {
                return super::read_payload_chunk(
                    &self.connection,
                    &mut self.recv,
                    self.read_timeout,
                    &mut self.pending_data_frame_bytes,
                )
                .await
                .map(Some);
            }
            let Some((ty, len)) = self.read_next_frame_header().await? else {
                if let Err(err) = self.enforce_received_content_length_complete() {
                    abort_on_recv_error(send.as_deref_mut(), &mut self.recv, H3_MESSAGE_ERROR);
                    self.mark_closed();
                    return Err(err);
                }
                self.mark_closed();
                return Ok(None);
            };
            match ty {
                FRAME_DATA => {
                    if let Err(err) = self.enforce_received_data_frame_len(len) {
                        abort_on_recv_error(send.as_deref_mut(), &mut self.recv, H3_MESSAGE_ERROR);
                        self.mark_closed();
                        return Err(err);
                    }
                    self.pending_data_frame_bytes = len;
                }
                FRAME_HEADERS => {
                    match self
                        .qpack
                        .decode_trailers_from_reader(
                            self.stream_id,
                            &mut self.recv,
                            len,
                            self.read_timeout,
                        )
                        .await
                    {
                        Ok(trailers) => self.pending_trailers = Some(trailers),
                        Err(err) if err.is_frame_truncated() => {
                            return Err(super::truncated_frame(&self.connection, "payload"));
                        }
                        Err(err) => {
                            abort_on_recv_error(send.as_deref_mut(), &mut self.recv, err.code());
                            self.mark_closed();
                            return Err(anyhow!(err.to_string()).into());
                        }
                    }
                    if let Err(err) = self.enforce_received_content_length_complete() {
                        abort_on_recv_error(send.as_deref_mut(), &mut self.recv, H3_MESSAGE_ERROR);
                        self.mark_closed();
                        return Err(err);
                    }
                    continue;
                }
                _ => {
                    self.discard_frame_payload(len).await?;
                }
            }
        }
    }

    fn enforce_received_data_frame_len(&mut self, len: usize) -> Result<()> {
        // Once a CONNECT tunnel is established, DATA frames carry tunnel
        // traffic rather than HTTP content, so neither the cumulative
        // request-body cap nor a declared Content-Length applies to them.
        // Frame-size bounds and tunnel frame sequencing still do.
        if self.tunnel.active() {
            return Ok(());
        }
        let direction = self.message_name();
        super::enforce_body_frame(
            self.max_request_body_bytes,
            self.declared_body_bytes,
            &mut self.received_body_bytes,
            len,
            direction,
        )
    }

    fn message_name(&self) -> &'static str {
        if self.client_method.is_some() {
            "response"
        } else {
            "request"
        }
    }

    fn enforce_received_content_length_complete(&self) -> Result<()> {
        // Established tunnel DATA was not charged above, so there is no
        // HTTP Content-Length left to complete at FIN.
        if self.tunnel.active() {
            return Ok(());
        }
        super::enforce_body_content_length_complete(
            self.declared_body_bytes,
            self.received_body_bytes,
            self.message_name(),
        )
    }

    /// Receives trailers, if present.
    pub async fn recv_trailers(&mut self) -> Result<Option<http::HeaderMap>> {
        self.recv_trailers_inner(None).await
    }

    pub(super) async fn recv_trailers_inner(
        &mut self,
        mut send: Option<&mut quinn::SendStream>,
    ) -> Result<Option<http::HeaderMap>> {
        while !self.closed {
            if self.recv_data_inner(send.as_deref_mut()).await?.is_some() {
                continue;
            }
        }
        Ok(self.pending_trailers.take())
    }

    /// Aborts the message stream.
    pub fn abort_message_stream(&mut self) {
        stop_recv_stream(&mut self.recv, H3_MESSAGE_ERROR);
        self.mark_closed();
    }

    /// Aborts the stream with `H3_CONNECT_ERROR` (draft-ietf-httpbis-connect-tcp-18).
    pub fn abort_connect_stream(&mut self) {
        stop_recv_stream(&mut self.recv, H3_CONNECT_ERROR);
        self.mark_closed();
    }

    /// Stops receiving request body bytes because the request was cancelled.
    pub fn stop_receiving_request_body(&mut self) {
        stop_recv_stream(&mut self.recv, H3_REQUEST_CANCELLED);
        self.mark_closed();
    }

    /// Stops receiving an unread request body after sending an early response.
    ///
    /// RFC 9114 §4.1 recommends H3_NO_ERROR for this case: the request body
    /// was not malformed, and clients must retain the complete response.
    pub fn stop_receiving_unneeded_request_body(&mut self) {
        stop_recv_stream(&mut self.recv, H3_NO_ERROR);
        self.mark_closed();
    }
}

impl Drop for RequestRecvStream {
    fn drop(&mut self) {
        if let Some(state) = &self.datagram_state {
            state.close_receive_side();
            if state.is_aborted() {
                stop_recv_stream(&mut self.recv, H3_DATAGRAM_ERROR);
            }
        }
    }
}
