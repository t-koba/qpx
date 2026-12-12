use super::helpers::{
    abort_stream_with_code, field_section_limit, is_client_initiated_bidi_stream_id,
    parse_protocol, read_known_frame_len, request_stream_config, send_simple_response,
};
use super::registry::{WebTransportSessionIngress, WebTransportSessionRegistry};
use super::{ConnectionInfo, Protocol, Request, RequestHandler, Settings, WebTransportSession};
use crate::H3Result as Result;
use crate::protocol::{
    ActivePriorityGuard, ConnectionClose, ControlFrameHeaderError, FRAME_HEADERS, FRAME_SETTINGS,
    H3_CLOSED_CRITICAL_STREAM, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_ID_ERROR, H3_MESSAGE_ERROR,
    H3_MISSING_SETTINGS, H3_SETTINGS_ERROR, H3_STREAM_CREATION_ERROR, PeerControlState,
    PeerSettings, PriorityUpdates, SETTING_ENABLE_CONNECT_PROTOCOL, SETTING_ENABLE_WEBTRANSPORT,
    SETTING_H3_DATAGRAM, SETTING_MAX_FIELD_SECTION_SIZE, SETTING_QPACK_MAX_BLOCKED_STREAMS,
    SETTING_QPACK_MAX_TABLE_CAPACITY, SETTING_WEBTRANSPORT_MAX_SESSIONS, STREAM_CONTROL,
    STREAM_PUSH, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER, STREAM_WEBTRANSPORT_BIDI,
    STREAM_WEBTRANSPORT_UNI, StreamPriority, decode_settings_frame_from_reader,
    discard_frame_payload, parse_priority_fields, read_frame_header, read_frame_header_after_idle,
    read_varint,
};
use crate::qpack::{DecodedRequestHead, QpackConnection};
use crate::transport::{
    BidiStream, DatagramDispatch, OpenStreams, RequestStream, ServerResponseParams, UniRecvStream,
};
use anyhow::anyhow;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};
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
    crate::protocol::push_varint(&mut payload, SETTING_ENABLE_WEBTRANSPORT);
    crate::protocol::push_varint(&mut payload, settings.enable_webtransport as u64);
    crate::protocol::push_varint(&mut payload, SETTING_H3_DATAGRAM);
    crate::protocol::push_varint(&mut payload, settings.enable_datagram as u64);
    crate::protocol::push_varint(&mut payload, SETTING_WEBTRANSPORT_MAX_SESSIONS);
    crate::protocol::push_varint(&mut payload, settings.max_webtransport_sessions);
    payload
}

pub(super) async fn consume_uni_stream(
    mut recv: quinn::RecvStream,
    registry: WebTransportSessionRegistry,
    qpack: QpackConnection,
    control_state: PeerControlState,
    max_control_frame_payload_bytes: usize,
    read_timeout: Duration,
) -> std::result::Result<(), ConnectionClose> {
    let Some(stream_type) = timeout(read_timeout, read_varint(&mut recv))
        .await
        .map_err(|_| {
            ConnectionClose::new(H3_MESSAGE_ERROR, "unidirectional stream type timed out")
        })?
        .map_err(|err| ConnectionClose::new(H3_MESSAGE_ERROR, err.to_string()))?
    else {
        return Ok(());
    };
    match stream_type {
        STREAM_CONTROL => {
            control_state.register_control_stream().await?;
            let mut saw_settings = false;
            loop {
                let frame_header = if saw_settings {
                    read_frame_header_after_idle(&mut recv, read_timeout)
                        .await
                        .map_err(ControlFrameHeaderError::into_connection_close)?
                } else {
                    timeout(read_timeout, read_frame_header(&mut recv))
                        .await
                        .map_err(|_| {
                            ConnectionClose::new(
                                H3_CLOSED_CRITICAL_STREAM,
                                "control stream timed out",
                            )
                        })??
                };
                let Some((frame_ty, frame_len)) = frame_header else {
                    return Err(ConnectionClose::new(
                        if saw_settings {
                            H3_CLOSED_CRITICAL_STREAM
                        } else {
                            H3_MISSING_SETTINGS
                        },
                        "HTTP/3 control stream closed before graceful shutdown",
                    ));
                };
                if !saw_settings {
                    if frame_ty != FRAME_SETTINGS {
                        return Err(ConnectionClose::new(
                            H3_MISSING_SETTINGS,
                            "HTTP/3 control stream did not begin with SETTINGS",
                        ));
                    }
                    let peer_settings = timeout(
                        read_timeout,
                        decode_settings_frame_from_reader(
                            &mut recv,
                            frame_len,
                            max_control_frame_payload_bytes,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, "control stream timed out")
                    })?
                    .map_err(|err| ConnectionClose::new(H3_SETTINGS_ERROR, err.to_string()))?;
                    control_state.register_settings(peer_settings).await?;
                    saw_settings = true;
                    continue;
                }
                if crate::protocol::control_frame_payload_is_known(frame_ty) {
                    timeout(
                        read_timeout,
                        control_state.handle_control_frame_from_reader(
                            &mut recv,
                            frame_ty,
                            frame_len,
                            max_control_frame_payload_bytes,
                            false,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, "control stream timed out")
                    })??;
                } else {
                    control_state
                        .handle_control_frame(frame_ty, &[], false)
                        .await?;
                    timeout(
                        read_timeout,
                        discard_frame_payload(
                            &mut recv,
                            frame_len,
                            max_control_frame_payload_bytes,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        ConnectionClose::new(H3_CLOSED_CRITICAL_STREAM, "control stream timed out")
                    })?
                    .map_err(|err| ConnectionClose::new(H3_MESSAGE_ERROR, err.to_string()))?;
                }
            }
        }
        STREAM_WEBTRANSPORT_UNI => {
            let session_id = timeout(read_timeout, read_varint(&mut recv))
                .await
                .map_err(|_| {
                    ConnectionClose::new(H3_MESSAGE_ERROR, "WebTransport session id timed out")
                })?
                .map_err(|err| ConnectionClose::new(H3_MESSAGE_ERROR, err.to_string()))?
                .ok_or_else(|| {
                    ConnectionClose::new(H3_MESSAGE_ERROR, "missing WebTransport session id")
                })?;
            if !is_client_initiated_bidi_stream_id(session_id) {
                return Err(ConnectionClose::new(
                    H3_ID_ERROR,
                    "WebTransport associated stream used invalid session id",
                ));
            }
            let tx = registry.uni_sender(session_id).await;
            if let Some(tx) = tx {
                match tx.try_send(UniRecvStream::new(recv)) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(stream))
                    | Err(mpsc::error::TrySendError::Closed(stream)) => {
                        stream.stop_with_code(crate::protocol::H3_STREAM_CREATION_ERROR);
                    }
                }
            } else {
                return Err(ConnectionClose::new(
                    H3_ID_ERROR,
                    "WebTransport associated stream referenced unknown session",
                ));
            }
        }
        STREAM_QPACK_ENCODER | STREAM_QPACK_DECODER => {
            qpack
                .consume_peer_uni_stream(stream_type, recv, &control_state)
                .await?;
        }
        STREAM_PUSH => {
            return Err(ConnectionClose::new(
                crate::protocol::H3_STREAM_CREATION_ERROR,
                "HTTP/3 push streams are not permitted from clients",
            ));
        }
        _ => {
            ignore_unknown_uni_stream(
                &mut recv,
                max_control_frame_payload_bytes,
                read_timeout,
                "unknown client-initiated unidirectional stream",
            )
            .await;
        }
    }
    Ok(())
}

async fn ignore_unknown_uni_stream(
    recv: &mut quinn::RecvStream,
    max_bytes: usize,
    read_timeout: Duration,
    label: &'static str,
) {
    if let Err(err) = crate::protocol::discard_uni_stream(
        recv,
        max_bytes,
        read_timeout,
        crate::protocol::H3_STREAM_CREATION_ERROR,
        label,
    )
    .await
    {
        tracing::debug!(error = %err.message, code = err.code, "{label} discarded with local stop");
        stop_recv_with_code(recv, crate::protocol::H3_STREAM_CREATION_ERROR);
    }
}

fn stop_recv_with_code(recv: &mut quinn::RecvStream, code: u64) {
    if let Ok(code) = quinn::VarInt::from_u64(code) {
        let _ = recv.stop(code);
    }
}

#[derive(Clone)]
pub(super) struct RequestStreamContext {
    pub(super) conn_info: ConnectionInfo,
    pub(super) settings: Settings,
    pub(super) connection: quinn::Connection,
    pub(super) session_registry: WebTransportSessionRegistry,
    pub(super) datagram_dispatch: Option<Arc<DatagramDispatch>>,
    pub(super) qpack: QpackConnection,
    pub(super) control: PeerControlState,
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
    pub(super) peer_settings: PeerSettings,
    pub(super) stream_id: u64,
    pub(super) seq: u64,
}

/// Outcome of pre-admission decoding.
///
/// `Complete` means the stream was handled inline. Early error responses use
/// a processing slot; associated WebTransport streams remain on their direct
/// session-ingress path so they can be delivered while that session holds a
/// request slot. `Admit` carries a normal request waiting for an admission
/// decision and does not yet hold a processing slot.
pub(super) enum DecodeOutcome {
    Complete,
    Admit(Box<AdmittedRequest>),
}

/// Initial frame state read while the bounded decode budget is saturated.
#[derive(Clone, Copy)]
pub(super) enum PrefetchedFrame {
    Type(u64),
    End,
    TimedOut,
}

/// Routes an already-identified WebTransport associated bidirectional stream.
///
/// This routing step acquires no request processing slot. The accept loop can
/// invoke it without a decode-budget permit when the bounded request budget is
/// full; normal decoder callers keep any permit they already hold.
pub(super) async fn route_webtransport_bidi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ctx: &RequestStreamContext,
) -> Result<()> {
    let peer_settings =
        match timeout(ctx.settings.read_timeout, ctx.control.wait_for_settings()).await {
            Ok(settings) => settings,
            Err(_) => {
                abort_stream_with_code(&mut send, &mut recv, H3_MISSING_SETTINGS).await?;
                return Ok(());
            }
        };
    if !peer_settings.enable_webtransport {
        abort_stream_with_code(&mut send, &mut recv, H3_SETTINGS_ERROR).await?;
        return Ok(());
    }
    let session_id = timeout(ctx.settings.read_timeout, read_varint(&mut recv))
        .await
        .map_err(|_| anyhow!("timed out reading WebTransport session id"))??
        .ok_or_else(|| anyhow!("missing WebTransport session id"))?;
    if !is_client_initiated_bidi_stream_id(session_id) {
        abort_stream_with_code(&mut send, &mut recv, H3_ID_ERROR).await?;
        return Ok(());
    }
    let tx = ctx.session_registry.bidi_sender(session_id).await;
    if let Some(tx) = tx {
        match tx.try_send(BidiStream::new(send, recv)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(stream))
            | Err(mpsc::error::TrySendError::Closed(stream)) => {
                stream.abort_with_code(H3_STREAM_CREATION_ERROR);
            }
        }
    } else {
        abort_stream_with_code(&mut send, &mut recv, H3_ID_ERROR).await?;
    }
    Ok(())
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
    .await?;
    send.finish()?;
    Ok(())
}

/// Decodes a request head far enough to learn its initial RFC 9218 urgency.
///
/// Valid request heads are decoded without a processing slot so the
/// scheduler can order already-accepted requests by urgency. Early error
/// responses acquire a slot before handling; associated WebTransport streams
/// use their direct session-ingress path to avoid blocking a session on the
/// permit it already holds. Only the initial `Priority` header urgency is
/// observed here; `PRIORITY_UPDATE` never reorders queued admissions and the
/// `i` flag is ignored for scheduling.
pub(super) async fn decode_request_for_admission(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    seq: u64,
    prefetched_first_frame: Option<PrefetchedFrame>,
    ctx: &RequestStreamContext,
    via_received_by: &str,
    processing: Arc<Semaphore>,
) -> Result<DecodeOutcome> {
    macro_rules! ensure_processing_permit {
        () => {
            let _processing_permit = processing
                .clone()
                .acquire_owned()
                .await
                .map_err(anyhow::Error::from)?;
        };
    }

    let mut at_stream_start = true;
    let mut prefetched_first_frame = prefetched_first_frame;
    let first_type = loop {
        let frame_type = match prefetched_first_frame.take() {
            Some(PrefetchedFrame::Type(frame_type)) => Some(frame_type),
            Some(PrefetchedFrame::End) => None,
            Some(PrefetchedFrame::TimedOut) => {
                ensure_processing_permit!();
                respond_to_request_timeout(&mut send, via_received_by).await?;
                return Ok(DecodeOutcome::Complete);
            }
            None => match timeout(ctx.settings.read_timeout, read_varint(&mut recv)).await {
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
            send.finish()?;
            return Ok(DecodeOutcome::Complete);
        };
        if frame_type == FRAME_HEADERS
            || (at_stream_start
                && frame_type == STREAM_WEBTRANSPORT_BIDI
                && ctx.settings.enable_webtransport)
        {
            break frame_type;
        }
        at_stream_start = false;
        if frame_type == crate::protocol::FRAME_DATA {
            ensure_processing_permit!();
            abort_stream_with_code(&mut send, &mut recv, H3_FRAME_UNEXPECTED).await?;
            return Ok(DecodeOutcome::Complete);
        }
        if let Err(close) = crate::protocol::validate_message_stream_frame(frame_type) {
            ensure_processing_permit!();
            if frame_type == STREAM_WEBTRANSPORT_BIDI {
                crate::protocol::close_quic_connection(&ctx.connection, &close);
                return Ok(DecodeOutcome::Complete);
            }
            abort_stream_with_code(&mut send, &mut recv, close.code).await?;
            return Ok(DecodeOutcome::Complete);
        }
        let frame_len = match read_known_frame_len(
            &mut recv,
            frame_type,
            ctx.settings.read_timeout,
            ctx.settings.max_control_frame_payload_bytes,
        )
        .await
        {
            Ok(len) => len,
            Err(err) => {
                ensure_processing_permit!();
                warn!(error = ?err, "qpx-h3 rejected malformed leading request frame");
                abort_stream_with_code(&mut send, &mut recv, H3_FRAME_ERROR).await?;
                return Ok(DecodeOutcome::Complete);
            }
        };
        if !matches!(
            timeout(
                ctx.settings.read_timeout,
                discard_frame_payload(
                    &mut recv,
                    frame_len as u64,
                    ctx.settings.max_control_frame_payload_bytes,
                ),
            )
            .await,
            Ok(Ok(()))
        ) {
            ensure_processing_permit!();
            abort_stream_with_code(&mut send, &mut recv, H3_FRAME_ERROR).await?;
            return Ok(DecodeOutcome::Complete);
        }
    };
    if first_type == STREAM_WEBTRANSPORT_BIDI && ctx.settings.enable_webtransport {
        route_webtransport_bidi_stream(send, recv, ctx).await?;
        return Ok(DecodeOutcome::Complete);
    }

    if first_type != FRAME_HEADERS {
        ensure_processing_permit!();
        abort_stream_with_code(&mut send, &mut recv, H3_FRAME_UNEXPECTED).await?;
        return Ok(DecodeOutcome::Complete);
    }
    let peer_settings =
        match timeout(ctx.settings.read_timeout, ctx.control.wait_for_settings()).await {
            Ok(settings) => settings,
            Err(_) => {
                ensure_processing_permit!();
                abort_stream_with_code(&mut send, &mut recv, H3_MISSING_SETTINGS).await?;
                return Ok(DecodeOutcome::Complete);
            }
        };
    let first_len = match read_known_frame_len(
        &mut recv,
        first_type,
        ctx.settings.read_timeout,
        field_section_limit(&ctx.settings),
    )
    .await
    {
        Ok(len) => len,
        Err(err) => {
            ensure_processing_permit!();
            warn!(error = ?err, "qpx-h3 rejected malformed first request frame");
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
/// extended CONNECT) and WebTransport session handling are unchanged from the
/// pre-scheduling path; only the wait for a processing slot is now ordered by
/// initial urgency.
pub(super) async fn dispatch_admitted_request<H: RequestHandler>(
    handler: H,
    ctx: RequestStreamContext,
    admitted: AdmittedRequest,
) -> Result<()> {
    let via_received_by = handler.via_received_by();
    let AdmittedRequest {
        mut send,
        mut recv,
        decoded,
        priority: _,
        priority_guard,
        peer_settings,
        stream_id,
        seq: _,
    } = admitted;

    let protocol = decoded.protocol.as_deref().map(parse_protocol);
    if decoded.request.method() == http::Method::CONNECT
        && let Some(protocol) = protocol.as_ref()
    {
        if !ctx.settings.enable_extended_connect {
            abort_stream_with_code(&mut send, &mut recv, H3_SETTINGS_ERROR).await?;
            return Ok(());
        }
        if *protocol == Protocol::WebTransport && !ctx.settings.enable_webtransport {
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
        && protocol == Some(Protocol::WebTransport)
        && ctx.settings.enable_webtransport
    {
        if !peer_settings.enable_webtransport {
            abort_stream_with_code(&mut send, &mut recv, H3_SETTINGS_ERROR).await?;
            return Ok(());
        }
        let stream_channel_capacity = ctx.settings.webtransport_stream_channel_capacity.max(1);
        let (bidi_tx, bidi_rx) = mpsc::channel(stream_channel_capacity);
        let (uni_tx, uni_rx) = mpsc::channel(stream_channel_capacity);
        if !ctx
            .session_registry
            .reserve(ctx.settings.max_webtransport_sessions)
        {
            send_simple_response(
                &mut send,
                http::StatusCode::TOO_MANY_REQUESTS,
                b"too many WebTransport sessions",
                via_received_by.as_ref(),
            )
            .await?;
            send.finish()?;
            return Ok(());
        }
        ctx.session_registry
            .insert(stream_id, WebTransportSessionIngress { bidi_tx, uni_tx })
            .await;
        let datagrams = if ctx.settings.enable_datagram && peer_settings.enable_datagram {
            let dispatch = ctx
                .datagram_dispatch
                .as_ref()
                .ok_or_else(|| anyhow!("missing datagram dispatch"))?;
            Some(
                dispatch
                    .register_stream_with_capacity(
                        stream_id,
                        ctx.settings.webtransport_datagram_channel_capacity,
                    )
                    .await?,
            )
        } else {
            None
        };
        let request_method = decoded.request.method().clone();
        let stream_config = request_stream_config(&ctx.settings);
        let result = handler
            .handle_webtransport_connect(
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
                    },
                ),
                ctx.conn_info.clone(),
                WebTransportSession {
                    session_id: stream_id,
                    opener: OpenStreams::new(ctx.connection, ctx.settings.read_timeout),
                    datagrams,
                    bidi_streams: bidi_rx,
                    uni_streams: uni_rx,
                },
            )
            .await;
        ctx.session_registry.remove(stream_id).await;
        return result;
    }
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
        let _datagram_registration = if datagrams.is_none() {
            if let Some(dispatch) = ctx.datagram_dispatch.as_ref() {
                Some(dispatch.register_stream_without_datagrams(stream_id).await)
            } else {
                None
            }
        } else {
            None
        };
        let request_method = decoded.request.method().clone();
        let stream_config = request_stream_config(&ctx.settings);
        return handler
            .handle_connect_stream(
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
                    },
                ),
                ctx.conn_info,
                protocol,
                datagrams,
            )
            .await;
    }

    let _datagram_registration = if let Some(dispatch) = ctx.datagram_dispatch.as_ref() {
        Some(dispatch.register_stream_without_datagrams(stream_id).await)
    } else {
        None
    };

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
        },
    );
    handler
        .handle_request(request, ctx.conn_info, stream)
        .await?;
    Ok(())
}
