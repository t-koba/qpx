use crate::H3Result as Result;
use crate::protocol::{
    ActivePriorityGuard, FRAME_DATA, FRAME_HEADERS, H3_CONNECT_ERROR, H3_FRAME_UNEXPECTED,
    H3_MESSAGE_ERROR, validate_message_stream_frame,
};
use crate::qpack::QpackConnection;
use anyhow::anyhow;
use bytes::Bytes;

use super::{
    RequestRecvStream, RequestSendStream, RequestStreamConfig, ResponseSendState,
    abort_bidi_stream, declared_response_body_length,
};

/// Server-only parameters for [`RequestStream::new_server_response`].
///
/// Bundled to keep the constructor argument count small.
#[derive(Debug, Clone)]
pub(crate) struct ServerResponseParams {
    pub(crate) request_method: http::Method,
    pub(crate) declared_request_body_bytes: Option<u64>,
    pub(crate) priority_guard: ActivePriorityGuard,
}

/// Combined HTTP/3 request stream.
pub struct RequestStream {
    send: quinn::SendStream,
    response_state: Option<ResponseSendState>,
    response_head_request: bool,
    recv: RequestRecvStream,
}

impl RequestStream {
    pub(crate) fn new_client_request(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        qpack: QpackConnection,
        config: RequestStreamConfig,
        request_method: http::Method,
    ) -> Self {
        let stream_id = send.id().into();
        Self {
            send,
            response_state: None,
            response_head_request: request_method == http::Method::HEAD,
            recv: RequestRecvStream {
                recv,
                stream_id,
                qpack,
                read_timeout: config.read_timeout,
                max_frame_payload_bytes: config.max_frame_payload_bytes,
                max_non_data_frame_payload_bytes: config.max_non_data_frame_payload_bytes,
                max_field_section_bytes: config.max_field_section_bytes,
                max_request_body_bytes: None,
                declared_request_body_bytes: None,
                received_request_body_bytes: 0,
                receives_response_body: true,
                response_head_received: false,
                declared_response_body_bytes: None,
                received_response_body_bytes: 0,
                pending_data_frame_bytes: 0,
                pending_trailers: None,
                closed: false,
                _active_priority_guard: ActivePriorityGuard::default(),
            },
        }
    }

    pub(crate) fn new_server_response(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        qpack: QpackConnection,
        config: RequestStreamConfig,
        params: ServerResponseParams,
    ) -> Self {
        let stream_id = send.id().into();
        Self {
            send,
            response_state: Some(ResponseSendState {
                response_started: false,
                final_sent: false,
                body_allowed: true,
                head_request: params.request_method == http::Method::HEAD,
                declared_content_length: None,
                sent_body_bytes: 0,
            }),
            response_head_request: false,
            recv: RequestRecvStream {
                recv,
                stream_id,
                qpack,
                read_timeout: config.read_timeout,
                max_frame_payload_bytes: config.max_frame_payload_bytes,
                max_non_data_frame_payload_bytes: config.max_non_data_frame_payload_bytes,
                max_field_section_bytes: config.max_field_section_bytes,
                max_request_body_bytes: config.max_request_body_bytes,
                declared_request_body_bytes: params.declared_request_body_bytes,
                received_request_body_bytes: 0,
                receives_response_body: false,
                response_head_received: false,
                declared_response_body_bytes: None,
                received_response_body_bytes: 0,
                pending_data_frame_bytes: 0,
                pending_trailers: None,
                closed: false,
                _active_priority_guard: params.priority_guard,
            },
        }
    }

    /// Returns the QUIC stream id.
    pub fn id(&self) -> u64 {
        self.recv.id()
    }

    pub(crate) async fn send_headers(&mut self, payload: &[u8]) -> Result<()> {
        super::send_headers(&mut self.send, payload).await
    }

    /// Sends response headers.
    pub async fn send_response_head(&mut self, response: &http::Response<()>) -> Result<()> {
        super::send_response_head(&mut self.send, &mut self.response_state, response).await
    }

    /// Sends a complete response.
    pub async fn send_full_response(
        &mut self,
        head: &http::Response<()>,
        body: &[u8],
        trailers: Option<&http::HeaderMap>,
    ) -> Result<()> {
        self.send_response_head(head).await?;
        if !body.is_empty() {
            self.send_data(Bytes::copy_from_slice(body)).await?;
        }
        if let Some(trailers) = trailers {
            self.send_trailers(trailers).await?;
        }
        self.finish().await
    }

    /// Sends response trailers.
    pub async fn send_trailers(&mut self, trailers: &http::HeaderMap) -> Result<()> {
        super::send_response_trailers(&mut self.send, &mut self.response_state, trailers).await
    }

    /// Sends one DATA frame.
    pub async fn send_data(&mut self, payload: Bytes) -> Result<()> {
        super::send_response_data(&mut self.send, &mut self.response_state, payload).await
    }

    /// Finishes the stream.
    pub async fn finish(&mut self) -> Result<()> {
        super::finish_response(&mut self.send, &self.response_state).await
    }

    /// Receives one DATA frame payload.
    pub async fn recv_data(&mut self) -> Result<Option<Bytes>> {
        let Self { send, recv, .. } = self;
        recv.recv_data_inner(Some(send)).await
    }

    /// Receives trailers, if present.
    pub async fn recv_trailers(&mut self) -> Result<Option<http::HeaderMap>> {
        let Self { send, recv, .. } = self;
        recv.recv_trailers_inner(Some(send)).await
    }

    /// Splits the stream into send and receive halves.
    pub fn split(self) -> (RequestSendStream, RequestRecvStream) {
        let Self {
            send,
            response_state,
            recv,
            ..
        } = self;
        (
            RequestSendStream {
                send,
                stream_id: recv.stream_id,
                response_state,
                _active_priority_guard: recv._active_priority_guard.clone(),
            },
            recv,
        )
    }

    pub(crate) async fn recv_response_head(&mut self) -> Result<Option<http::Response<()>>> {
        loop {
            let Some((ty, len)) = self.recv.read_next_frame_header().await? else {
                self.recv.closed = true;
                self.recv.enforce_received_content_length_complete()?;
                return Ok(None);
            };
            if ty == FRAME_DATA {
                self.abort_with_code(H3_FRAME_UNEXPECTED);
                return Err(
                    anyhow!("received DATA before response HEADERS on HTTP/3 stream").into(),
                );
            }
            if let Err(close) = validate_message_stream_frame(ty) {
                self.abort_with_code(close.code);
                return Err(anyhow!(close.message).into());
            }
            if ty != FRAME_HEADERS {
                self.recv.discard_frame_payload(len).await?;
                continue;
            }
            let decoded = match self
                .recv
                .qpack
                .decode_response_head_from_reader(
                    self.recv.stream_id,
                    &mut self.recv.recv,
                    len,
                    self.recv.read_timeout,
                )
                .await
            {
                Ok(decoded) => decoded,
                Err(err) => {
                    self.abort_with_code(err.code());
                    return Err(anyhow!(err.to_string()).into());
                }
            };
            self.recv.response_head_received = true;
            self.recv.declared_response_body_bytes =
                declared_response_body_length(&decoded.response, self.response_head_request)?;
            self.recv.received_response_body_bytes = 0;
            return Ok(Some(decoded.response));
        }
    }

    pub(crate) fn abort_with_code(&mut self, code: u64) {
        abort_bidi_stream(&mut self.send, &mut self.recv.recv, code);
    }

    /// Stops receiving request body bytes.
    pub fn stop_receiving_request_body(&mut self) {
        self.recv.stop_receiving_request_body();
    }

    /// Aborts the message stream.
    pub fn abort_message_stream(&mut self) {
        abort_bidi_stream(&mut self.send, &mut self.recv.recv, H3_MESSAGE_ERROR);
        self.recv.closed = true;
    }

    /// Aborts the stream with `H3_CONNECT_ERROR` (draft-ietf-httpbis-connect-tcp-18).
    pub fn abort_connect_stream(&mut self) {
        abort_bidi_stream(&mut self.send, &mut self.recv.recv, H3_CONNECT_ERROR);
        self.recv.closed = true;
    }

    pub(crate) fn send_mut(&mut self) -> &mut quinn::SendStream {
        &mut self.send
    }
}
