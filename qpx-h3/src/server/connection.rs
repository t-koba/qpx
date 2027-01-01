use super::helpers::{
    abort_stream_with_code, field_section_limit, parse_protocol, request_stream_config,
    send_simple_response,
};
use super::{ConnectionInfo, Protocol, Request, RequestHandler, Settings};
use crate::H3Result as Result;
use crate::protocol::{
    ActivePriorityGuard, FRAME_HEADERS, H3_FRAME_ERROR, H3_MESSAGE_ERROR, H3_REQUEST_INCOMPLETE,
    H3_SETTINGS_ERROR, PeerControlState, PeerSettings, PriorityUpdates,
    SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_H3_DATAGRAM, SETTING_MAX_FIELD_SECTION_SIZE,
    SETTING_QPACK_MAX_BLOCKED_STREAMS, SETTING_QPACK_MAX_TABLE_CAPACITY, StreamPriority,
    close_quic_connection, parse_priority_fields,
};
use crate::qpack::{DecodedRequestHead, QpackConnection};
use crate::transport::{
    DatagramDispatch, RequestStream, ServerResponseParams, discard_frame_payload,
    read_frame_length, read_frame_varint, truncated_frame,
};
use anyhow::anyhow;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::warn;

pub(super) async fn open_critical_streams(
    connection: &quinn::Connection,
    settings: &Settings,
) -> Result<(quinn::SendStream, quinn::SendStream, quinn::SendStream)> {
    let payload = encode_settings(settings);
    crate::protocol::open_critical_streams(connection, settings.read_timeout, &payload).await
}

pub(crate) fn encode_settings(settings: &Settings) -> Vec<u8> {
    let mut payload = Vec::new();
    crate::protocol::push_varint(&mut payload, SETTING_QPACK_MAX_TABLE_CAPACITY);
    crate::protocol::push_varint(&mut payload, settings.qpack_max_table_capacity as u64);
    crate::protocol::push_varint(&mut payload, SETTING_QPACK_MAX_BLOCKED_STREAMS);
    crate::protocol::push_varint(&mut payload, settings.qpack_max_blocked_streams);
    crate::protocol::push_varint(&mut payload, SETTING_MAX_FIELD_SECTION_SIZE);
    crate::protocol::push_varint(&mut payload, settings.max_field_section_size);
    crate::protocol::push_varint(&mut payload, SETTING_ENABLE_CONNECT_PROTOCOL);
    crate::protocol::push_varint(&mut payload, settings.enable_extended_connect as u64);
    crate::protocol::push_varint(&mut payload, SETTING_H3_DATAGRAM);
    crate::protocol::push_varint(&mut payload, settings.enable_datagram as u64);
    payload
}

#[derive(Clone)]
pub(super) struct RequestStreamContext {
    pub(super) connection: quinn::Connection,
    pub(super) conn_info: ConnectionInfo,
    pub(super) settings: Settings,
    pub(super) datagram_dispatch: Option<Arc<DatagramDispatch>>,
    pub(super) qpack: QpackConnection,
    pub(super) control: PeerControlState,
}

// Keep this select at each call site: an async wrapper over this handler
// overflows the Tokio worker stack on qpxd's forwarding path.
macro_rules! dispatch_with_datagram_abort {
    ($datagram_state:expr, $handler:expr $(,)?) => {{
        let datagram_state = $datagram_state;
        let handler = $handler;
        if let Some(state) = datagram_state {
            tokio::select! {
                result = handler => result,
                () = state.wait_for_abort() => Ok(()),
            }
        } else {
            handler.await
        }
    }};
}

/// Decoded request awaiting a processing slot.
///
/// Produced by [`decode_request_for_admission`] before admission and consumed
/// by [`dispatch_admitted_request`] once the admission scheduler grants a
/// slot. `seq` is the per-connection accept order used for FIFO within one
/// urgency level.
pub(super) struct AdmittedRequest {
    pub(super) send: quinn::SendStream,
    pub(super) recv: quinn::RecvStream,
    pub(super) decoded: DecodedRequestHead,
    pub(super) priority: StreamPriority,
    pub(super) priority_guard: ActivePriorityGuard,
    pub(super) peer_settings: Option<PeerSettings>,
    pub(super) stream_id: u64,
    pub(super) seq: u64,
}

/// Outcome of pre-admission decoding.
///
/// `Complete` means the stream was handled inline. Early error responses use
/// a processing slot. `Admit` carries a normal request waiting for an admission
/// decision and does not yet hold a processing slot.
pub(super) enum DecodeOutcome {
    Complete,
    Admit(Box<AdmittedRequest>),
}

/// Initial frame state read before a stream requests decode admission.
#[derive(Clone, Copy)]
pub(super) enum PrefetchedFrame {
    Type(u64),
    End,
    TimedOut,
}

async fn respond_to_request_timeout(
    send: &mut quinn::SendStream,
    via_received_by: &str,
) -> Result<()> {
    send_simple_response(
        send,
        http::StatusCode::REQUEST_TIMEOUT,
        b"",
        via_received_by,
    )
    .await
}

/// Decodes a request head far enough to learn its initial RFC 9218 urgency.
///
/// Valid request heads are decoded without a processing slot so the
/// scheduler can order already-accepted requests by urgency. Early error
/// responses acquire a slot before handling. Only the initial `Priority`
/// header urgency is observed here; `PRIORITY_UPDATE` never reorders queued
/// admissions and the `i` flag is ignored for scheduling.
pub(super) async fn decode_request_for_admission(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    seq: u64,
    prefetched_first_frame: PrefetchedFrame,
    ctx: &RequestStreamContext,
    via_received_by: &str,
    processing: &Semaphore,
) -> Result<DecodeOutcome> {
    macro_rules! ensure_processing_permit {
        () => {
            let _processing_permit = processing.acquire().await.map_err(anyhow::Error::from)?;
        };
    }

    let mut prefetched_first_frame = Some(prefetched_first_frame);
    let first_len = loop {
        let frame_type = match prefetched_first_frame.take() {
            Some(PrefetchedFrame::Type(frame_type)) => Some(frame_type),
            Some(PrefetchedFrame::End) => None,
            Some(PrefetchedFrame::TimedOut) => {
                ensure_processing_permit!();
                respond_to_request_timeout(&mut send, via_received_by).await?;
                return Ok(DecodeOutcome::Complete);
            }
            None => match timeout(
                ctx.settings.read_timeout,
                read_frame_varint(&ctx.connection, &mut recv),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => {
                    ensure_processing_permit!();
                    respond_to_request_timeout(&mut send, via_received_by).await?;
                    return Ok(DecodeOutcome::Complete);
                }
            },
        };
        let Some(frame_type) = frame_type else {
            ensure_processing_permit!();
            // The receive direction has already ended cleanly, so only reset
            // our response direction with the request-incomplete code.
            let code = quinn::VarInt::from_u64(H3_REQUEST_INCOMPLETE)
                .map_err(|_| anyhow!("invalid HTTP/3 application error"))?;
            send.reset(code)?;
            return Ok(DecodeOutcome::Complete);
        };
        if let Err(close) = crate::protocol::validate_message_stream_frame(
            frame_type,
            crate::protocol::MessagePhase::Head,
            false,
        ) {
            close_quic_connection(&ctx.connection, &close);
            return Ok(DecodeOutcome::Complete);
        }
        let limit = if frame_type == FRAME_HEADERS {
            field_section_limit(&ctx.settings)
        } else {
            ctx.settings.max_control_frame_payload_bytes
        };
        let budget = ctx.settings.read_timeout;
        let Ok(Ok(len)) = timeout(
            budget,
            read_frame_length(&ctx.connection, &mut recv, frame_type, limit),
        )
        .await
        else {
            ensure_processing_permit!();
            abort_stream_with_code(&mut send, &mut recv, H3_FRAME_ERROR).await?;
            return Ok(DecodeOutcome::Complete);
        };
        if frame_type == FRAME_HEADERS {
            break len;
        }
        if !matches!(
            timeout(
                budget,
                discard_frame_payload(&ctx.connection, &mut recv, budget, len)
            )
            .await,
            Ok(Ok(()))
        ) {
            ensure_processing_permit!();
            abort_stream_with_code(&mut send, &mut recv, H3_FRAME_ERROR).await?;
            return Ok(DecodeOutcome::Complete);
        }
    };
    let stream_id: u64 = send.id().into();

    let mut decoded = match ctx
        .qpack
        .decode_request_head_from_reader(stream_id, &mut recv, first_len, ctx.settings.read_timeout)
        .await
    {
        Ok(decoded) => decoded,
        Err(err) => {
            if err.is_frame_truncated() {
                return Err(truncated_frame(&ctx.connection, "payload"));
            }
            ensure_processing_permit!();
            warn!(error = ?err, "qpx-h3 failed to decode request head");
            abort_stream_with_code(&mut send, &mut recv, err.code()).await?;
            return Ok(DecodeOutcome::Complete);
        }
    };
    // Register priority and install its active pin atomically while holding the
    // short-held priority-state lock. The guard is owned locally until moved
    // into the server `RequestStream`, so every early exit below unpins and
    // trims overflow automatically.
    let (priority, priority_guard) = ctx
        .control
        .register_server_request(stream_id, parse_priority_fields(decoded.request.headers()));
    decoded.request.extensions_mut().insert(priority);

    // RFC 9114 §7.2.4.2 defines initial values so ordinary requests need not
    // wait for the peer's SETTINGS stream. Datagram CONNECT additionally
    // needs the peer's explicit H3_DATAGRAM capability before admission.
    let needs_peer_datagram = decoded.request.method() == http::Method::CONNECT
        && decoded.protocol.as_deref().is_some_and(|protocol| {
            matches!(
                parse_protocol(protocol),
                Protocol::ConnectUdp | Protocol::ConnectIp
            )
        });
    let peer_settings = match ctx.control.settings_snapshot().await {
        Some(settings) => Some(settings),
        None if needs_peer_datagram => Some(
            timeout(ctx.settings.read_timeout, ctx.control.wait_for_settings())
                .await
                .unwrap_or_default(),
        ),
        None => None,
    };

    Ok(DecodeOutcome::Admit(Box::new(AdmittedRequest {
        send,
        recv,
        decoded,
        priority,
        priority_guard,
        peer_settings,
        stream_id,
        seq,
    })))
}
/// Dispatches an admitted request to the configured handler.
///
/// Runs with a processing permit held by the caller. `CONNECT` (including
/// extended CONNECT) handling is unchanged from the pre-scheduling path; only
/// the wait for a processing slot is now ordered by initial urgency.
pub(super) async fn dispatch_admitted_request<H: RequestHandler>(
    handler: H,
    ctx: RequestStreamContext,
    admitted: AdmittedRequest,
) -> Result<()> {
    let AdmittedRequest {
        mut send,
        mut recv,
        decoded,
        priority,
        priority_guard,
        peer_settings,
        stream_id,
        seq: _,
    } = admitted;

    let protocol = decoded.protocol.as_deref().map(parse_protocol);
    let peer_settings = peer_settings.unwrap_or_default();
    if decoded.request.method() == http::Method::CONNECT
        && let Some(protocol) = protocol.as_ref()
    {
        if !ctx.settings.enable_extended_connect {
            abort_stream_with_code(&mut send, &mut recv, H3_SETTINGS_ERROR).await?;
            return Ok(());
        }
        if matches!(protocol, Protocol::ConnectUdp | Protocol::ConnectIp)
            && !ctx.settings.enable_datagram
        {
            abort_stream_with_code(&mut send, &mut recv, H3_SETTINGS_ERROR).await?;
            return Ok(());
        }
    }
    let declared_content_length = match decoded.request.headers().declared_content_length() {
        Ok(value) => value,
        Err(err) => {
            warn!(error = ?err, "qpx-h3 rejected malformed Content-Length");
            abort_stream_with_code(&mut send, &mut recv, H3_MESSAGE_ERROR).await?;
            return Ok(());
        }
    };
    if decoded.request.method() == http::Method::CONNECT
        && let Some(protocol) = protocol.clone()
    {
        if matches!(protocol, Protocol::ConnectUdp | Protocol::ConnectIp)
            && !peer_settings.enable_datagram
        {
            abort_stream_with_code(&mut send, &mut recv, H3_SETTINGS_ERROR).await?;
            return Ok(());
        }
        let datagrams = if ctx.settings.enable_datagram && peer_settings.enable_datagram {
            let dispatch = ctx
                .datagram_dispatch
                .as_ref()
                .ok_or_else(|| anyhow!("missing datagram dispatch"))?;
            Some(dispatch.register_stream(stream_id).await?)
        } else {
            None
        };
        let datagram_registration = if datagrams.is_none() {
            ctx.datagram_dispatch
                .as_ref()
                .map(|dispatch| dispatch.register_stream_without_datagrams(stream_id))
        } else {
            None
        };
        let datagram_state = datagrams
            .as_ref()
            .map(|datagrams| datagrams.route_state())
            .or_else(|| {
                datagram_registration
                    .as_ref()
                    .map(|registration| registration.state())
            });
        let request_method = decoded.request.method().clone();
        let stream_config = request_stream_config(&ctx.settings);
        let handler = handler.handle_connect_stream(
            decoded.request,
            RequestStream::new_server_response(
                send,
                recv,
                ctx.connection.clone(),
                ctx.qpack.clone(),
                stream_config,
                ServerResponseParams {
                    request_method,
                    declared_request_body_bytes: declared_content_length,
                    priority_guard,
                    datagram_state: datagram_state.clone(),
                },
            ),
            ctx.conn_info,
            protocol,
            datagrams,
        );
        return dispatch_with_datagram_abort!(datagram_state, handler);
    }

    let datagram_registration = ctx
        .datagram_dispatch
        .as_ref()
        .map(|dispatch| dispatch.register_stream_without_datagrams(stream_id));
    let datagram_state = datagram_registration
        .as_ref()
        .map(|registration| registration.state());

    // Set once before the handler can write or split the stream. Quinn sends
    // larger priorities first; leave control and tunnels at the default (0).
    if ctx.settings.response_priority_enabled && decoded.request.method() != http::Method::CONNECT {
        send.set_priority(-1 - i32::from(priority.urgency))?;
    }
    let request = Request {
        head: decoded.request,
        protocol,
        priority_updates: PriorityUpdates::new(ctx.control.clone(), stream_id),
    };
    let request_method = request.head.method().clone();
    let stream_config = request_stream_config(&ctx.settings);
    let stream = RequestStream::new_server_response(
        send,
        recv,
        ctx.connection.clone(),
        ctx.qpack.clone(),
        stream_config,
        ServerResponseParams {
            request_method,
            declared_request_body_bytes: declared_content_length,
            priority_guard,
            datagram_state: datagram_state.clone(),
        },
    );
    dispatch_with_datagram_abort!(
        datagram_state,
        handler.handle_request(request, ctx.conn_info, stream),
    )?;
    Ok(())
}
