mod connection;
mod helpers;
mod registry;
mod scheduler;

#[cfg(test)]
mod tests;

pub(crate) use connection::encode_settings;
use connection::{
    AdmittedRequest, DecodeOutcome, PrefetchedFrame, RequestStreamContext, consume_uni_stream,
    decode_request_for_admission, dispatch_admitted_request, open_critical_streams,
    route_webtransport_bidi_stream,
};
use registry::{ShardedWebTransportSessionRegistry, WebTransportSessionRegistry};
use scheduler::AdmissionQueue;

use crate::H3Result as Result;
use crate::protocol::{PeerControlState, PriorityUpdates, STREAM_WEBTRANSPORT_BIDI};
use crate::qpack::{
    DEFAULT_DYNAMIC_TABLE_CAPACITY, DEFAULT_ENCODER_STREAM_BUFFER_BYTES,
    DEFAULT_MAX_BLOCKED_STREAMS, QpackConnection,
};
use crate::transport::{
    BidiStream, DatagramDispatch, OpenStreams, RequestStream, StreamDatagrams, UniRecvStream,
};
use helpers::{close_connection, extract_peer_certificates, extract_tls_sni, send_simple_response};
use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};
use tracing::warn;

const DEFAULT_MAX_FIELD_SECTION_SIZE: u64 = 256 * 1024;

/// HTTP/3 backend capability level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportLevel {
    /// Streaming server support.
    StreamingServer,
}

/// Extended CONNECT protocol selected for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protocol {
    /// CONNECT-UDP.
    ConnectUdp,
    /// CONNECT-IP.
    ConnectIp,
    /// WebTransport over HTTP/3.
    WebTransport,
    /// Other extended CONNECT protocol token.
    Other(String),
}

impl Protocol {
    /// Returns the protocol token.
    pub fn as_str(&self) -> &str {
        match self {
            Self::ConnectUdp => "connect-udp",
            Self::ConnectIp => "connect-ip",
            Self::WebTransport => "webtransport",
            Self::Other(other) => other.as_str(),
        }
    }
}

/// Peer connection metadata.
#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    /// Remote peer socket address.
    pub remote_addr: SocketAddr,
    /// Destination listener port.
    pub dst_port: u16,
    /// TLS SNI value, if present.
    pub tls_sni: Option<Arc<str>>,
    /// TLS peer certificate chain, if present.
    pub peer_certificates: Option<Arc<Vec<Vec<u8>>>>,
}

/// Accepted WebTransport session.
pub struct WebTransportSession {
    /// Session stream identifier.
    pub session_id: u64,
    /// Stream opener for associated streams.
    pub opener: OpenStreams,
    /// Session datagrams.
    pub datagrams: Option<StreamDatagrams>,
    /// Incoming associated bidirectional streams.
    pub bidi_streams: mpsc::Receiver<BidiStream>,
    /// Incoming associated unidirectional streams.
    pub uni_streams: mpsc::Receiver<UniRecvStream>,
}

/// HTTP/3 server settings.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Strictly prefer initial `Priority` urgency for non-CONNECT responses.
    /// Off by default. Sustained higher urgency can starve other responses.
    pub response_priority_enabled: bool,
    /// Enables extended CONNECT.
    pub enable_extended_connect: bool,
    /// Enables HTTP datagrams.
    pub enable_datagram: bool,
    /// Enables WebTransport.
    pub enable_webtransport: bool,
    /// QPACK dynamic table capacity.
    pub qpack_max_table_capacity: usize,
    /// Maximum QPACK blocked streams.
    pub qpack_max_blocked_streams: u64,
    /// Maximum simultaneous WebTransport sessions.
    pub max_webtransport_sessions: u64,
    /// Maximum request body size.
    pub max_request_body_bytes: usize,
    /// Maximum concurrent request streams.
    pub max_concurrent_streams_per_connection: usize,
    /// Maximum concurrent unidirectional streams accepted from the peer.
    pub max_concurrent_uni_streams: usize,
    /// Read timeout.
    pub read_timeout: Duration,
    /// Maximum field section size.
    pub max_field_section_size: u64,
    /// Maximum frame payload size.
    pub max_frame_payload_bytes: usize,
    /// Maximum control frame payload size.
    pub max_control_frame_payload_bytes: usize,
    /// Maximum QPACK encoder stream buffer size.
    pub max_encoder_stream_buffer_bytes: usize,
    /// Datagram channel capacity.
    pub datagram_channel_capacity: usize,
    /// WebTransport datagram channel capacity.
    pub webtransport_datagram_channel_capacity: usize,
    /// WebTransport associated stream channel capacity.
    pub webtransport_stream_channel_capacity: usize,
    /// Opt-in total downstream connection lifetime. `None` (default) leaves
    /// behavior unchanged: no timers are armed.
    pub max_connection_duration: Option<Duration>,
}

fn uni_stream_capacity(settings: &Settings) -> usize {
    settings.max_concurrent_uni_streams.max(1)
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            response_priority_enabled: false,
            enable_extended_connect: false,
            enable_datagram: false,
            enable_webtransport: false,
            qpack_max_table_capacity: DEFAULT_DYNAMIC_TABLE_CAPACITY,
            qpack_max_blocked_streams: DEFAULT_MAX_BLOCKED_STREAMS,
            max_webtransport_sessions: 0,
            max_request_body_bytes: 16 * 1024 * 1024,
            max_concurrent_streams_per_connection: 64,
            max_concurrent_uni_streams: 64,
            read_timeout: Duration::from_secs(30),
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE,
            max_frame_payload_bytes: 16 * 1024 * 1024,
            max_control_frame_payload_bytes: 1024 * 1024,
            max_encoder_stream_buffer_bytes: DEFAULT_ENCODER_STREAM_BUFFER_BYTES,
            datagram_channel_capacity: 64,
            webtransport_datagram_channel_capacity: 64,
            webtransport_stream_channel_capacity: 64,
            max_connection_duration: None,
        }
    }
}

/// Incoming HTTP/3 request.
#[derive(Debug, Clone)]
pub struct Request {
    /// Request head without body.
    pub head: qpx_core::http_message::Request<()>,
    /// Extended CONNECT protocol, if any.
    pub protocol: Option<Protocol>,
    /// Priority update observer for this request.
    pub priority_updates: PriorityUpdates,
}

/// Request handler used by [`serve_connection`].
pub trait RequestHandler: Clone + Send + Sync + 'static {
    /// Returns per-connection settings.
    fn settings(&self) -> Settings;

    /// Returns the Via received-by value.
    fn via_received_by(&self) -> impl AsRef<str> + Send + 'static {
        "qpx-h3"
    }

    /// Handles a regular HTTP/3 request.
    fn handle_request(
        &self,
        request: Request,
        conn: ConnectionInfo,
        stream: RequestStream,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Handles an extended CONNECT stream.
    fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: RequestStream,
        _conn: ConnectionInfo,
        _protocol: Protocol,
        _datagrams: Option<StreamDatagrams>,
    ) -> impl Future<Output = Result<()>> + Send {
        let via_received_by = self.via_received_by();
        async move {
            send_simple_response(
                req_stream.send_mut(),
                http::StatusCode::NOT_IMPLEMENTED,
                b"extended CONNECT is not supported",
                via_received_by.as_ref(),
            )
            .await?;
            req_stream.finish().await
        }
    }

    /// Handles a WebTransport CONNECT stream.
    fn handle_webtransport_connect(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: RequestStream,
        _conn: ConnectionInfo,
        _session: WebTransportSession,
    ) -> impl Future<Output = Result<()>> + Send {
        let via_received_by = self.via_received_by();
        async move {
            send_simple_response(
                req_stream.send_mut(),
                http::StatusCode::NOT_IMPLEMENTED,
                b"WEBTRANSPORT over extended CONNECT is not supported",
                via_received_by.as_ref(),
            )
            .await?;
            req_stream.finish().await
        }
    }
}

/// Bounded flush wait before the age-cap hard close so in-flight responses
/// already handed to QUIC reach the peer before CONNECTION_CLOSE.
const CONNECTION_AGE_DRAIN_LINGER: std::time::Duration = std::time::Duration::from_secs(1);

/// Serves one incoming QUIC connection as HTTP/3.
pub async fn serve_connection<H: RequestHandler>(
    connecting: quinn::Incoming,
    dst_port: u16,
    handler: H,
) -> Result<()> {
    // Accept-side capture: start the age clock at entry, before the
    // handshake completes, so pre-handshake waits count toward the cap
    // (mirrors the TCP accept-clock pattern). The deadline pin is created up
    // front and reused for the post-handshake wait below, so a slow handshake
    // plus setup never grants a second full cap. Unset stays unchanged: no
    // timers are armed.
    let connection_started = std::time::Instant::now();
    let settings = handler.settings();
    let mut age_deadline = settings.max_connection_duration.map(|max| {
        Box::pin(tokio::time::sleep(
            max.saturating_sub(connection_started.elapsed()),
        )) as std::pin::Pin<Box<tokio::time::Sleep>>
    });
    // Race the handshake against the absolute deadline: a stalled handshake is
    // bounded, and a handshake that outlasts the cap drops the Incoming
    // (implicit refuse) and returns promptly without serving anything.
    let connection = match age_deadline.as_mut() {
        Some(deadline) => {
            tokio::select! {
                biased;
                () = deadline.as_mut() => return Ok(()),
                conn = connecting.into_future() => conn?,
            }
        }
        None => connecting.await?,
    };
    let conn_info = ConnectionInfo {
        remote_addr: connection.remote_address(),
        dst_port,
        tls_sni: extract_tls_sni(&connection),
        peer_certificates: extract_peer_certificates(&connection),
    };

    let (control, encoder, decoder) = open_critical_streams(&connection, &settings).await?;
    let qpack = QpackConnection::new(
        decoder,
        settings.qpack_max_table_capacity,
        settings.qpack_max_blocked_streams,
        settings.max_field_section_size,
        settings.max_encoder_stream_buffer_bytes,
    );
    let _critical_streams = (control, encoder);
    let control_state = PeerControlState::default();

    let session_registry: WebTransportSessionRegistry =
        Arc::new(ShardedWebTransportSessionRegistry::new());
    let datagram_dispatch = settings
        .enable_datagram
        .then(|| DatagramDispatch::new(connection.clone(), settings.datagram_channel_capacity));
    if let Some(dispatch) = datagram_dispatch.as_ref() {
        let dispatch = dispatch.clone();
        tokio::spawn(async move {
            dispatch.run().await;
        });
    }

    let uni_conn = connection.clone();
    let uni_registry = session_registry.clone();
    let uni_qpack = qpack.clone();
    let uni_control_state = control_state.clone();
    let max_control_frame_payload_bytes = settings.max_control_frame_payload_bytes;
    let uni_read_timeout = settings.read_timeout;
    let uni_stream_semaphore = Arc::new(Semaphore::new(uni_stream_capacity(&settings)));
    tokio::spawn(async move {
        loop {
            let recv = match uni_conn.accept_uni().await {
                Ok(recv) => recv,
                Err(_) => break,
            };
            let permit = match uni_stream_semaphore.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => break,
            };
            let registry = uni_registry.clone();
            let qpack = uni_qpack.clone();
            let conn = uni_conn.clone();
            let control_state = uni_control_state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = consume_uni_stream(
                    recv,
                    registry,
                    qpack,
                    control_state,
                    max_control_frame_payload_bytes,
                    uni_read_timeout,
                )
                .await
                {
                    close_connection(&conn, err);
                }
            });
        }
    });

    let max_streams = settings.max_concurrent_streams_per_connection.max(1);
    let request_semaphore = Arc::new(Semaphore::new(max_streams));
    // Pending admission budget reuses the existing concurrency setting: the
    // channel holds at most `pending_budget` decoded requests and each queued
    // request carries its decode permit, so decoding plus queued work never
    // exceeds that budget. Stream-type classification happens before this
    // semaphore; its waiting streams remain bounded by the QUIC connection's
    // configured bidi stream limit. The budget is a fixed 4x multiple of
    // `max_streams`, matching qpxd's admission queue and QUIC headroom so more
    // than one request can wait for a slot even when `max_streams` is 1.
    let pending_budget = max_streams.saturating_mul(4).max(1);
    let (admit_tx, admit_rx) = mpsc::channel::<QueuedAdmission>(pending_budget);
    let decode_semaphore = Arc::new(Semaphore::new(pending_budget));

    let sched_handler = handler.clone();
    let sched_conn_info = conn_info.clone();
    let sched_settings = settings.clone();
    let sched_connection = connection.clone();
    let sched_registry = session_registry.clone();
    let sched_datagrams = datagram_dispatch.clone();
    let sched_qpack = qpack.clone();
    let sched_control = control_state.clone();
    let sched_semaphore = request_semaphore.clone();
    let scheduler_task = tokio::spawn(async move {
        run_admission_scheduler(
            admit_rx,
            sched_semaphore,
            sched_handler,
            sched_conn_info,
            sched_settings,
            sched_connection,
            sched_registry,
            sched_datagrams,
            sched_qpack,
            sched_control,
        )
        .await;
    });

    // One-shot age deadline: unset arms nothing. At expiry stop accepting
    // new bidi streams, let in-flight requests drain via the admission
    // scheduler, then close gracefully with H3_NO_ERROR. In-flight streams
    // run to completion; idle connections close at expiry. Datagram and
    // WebTransport-associated handlers are independent streams and are ended
    // by the connection close, never awaited by the drain.
    // Reuses the absolute deadline armed before the handshake above: the
    // post-handshake wait counts toward the same cap, not a fresh one.
    let age_armed = age_deadline.is_some();
    let mut age_expired = false;
    let mut next_seq: u64 = 0;
    loop {
        tokio::select! {
            biased;
            () = async {
                match age_deadline.as_mut() {
                    Some(deadline) => deadline.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            }, if age_armed && age_deadline.is_some() => {
                age_expired = true;
                break;
            }
            accepted = connection.accept_bi() => {
                let (send, mut recv) = match accepted {
                    Ok(stream) => stream,
                    Err(quinn::ConnectionError::ApplicationClosed(_))
                    | Err(quinn::ConnectionError::LocallyClosed)
                    | Err(quinn::ConnectionError::TimedOut)
                    | Err(quinn::ConnectionError::ConnectionClosed(_))
                    | Err(quinn::ConnectionError::Reset) => break,
                    Err(err) => return Err(err.into()),
                };

        // Classify the first stream type before waiting for request admission.
        // This lets associated WebTransport bidi streams reach their session
        // even when earlier ordinary requests fill the bounded decode budget.
        let seq = next_seq;
        next_seq = next_seq.wrapping_add(1);
        let decode_ctx = RequestStreamContext {
            conn_info: conn_info.clone(),
            settings: settings.clone(),
            connection: connection.clone(),
            session_registry: session_registry.clone(),
            datagram_dispatch: datagram_dispatch.clone(),
            qpack: qpack.clone(),
            control: control_state.clone(),
        };
        let via_owned: String = handler.via_received_by().as_ref().to_string();
        let processing = request_semaphore.clone();
        let decode_semaphore = decode_semaphore.clone();
        let admit_tx = admit_tx.clone();
        tokio::spawn(async move {
            let first_frame = match tokio::time::timeout(
                decode_ctx.settings.read_timeout,
                crate::protocol::read_varint(&mut recv),
            )
            .await
            {
                Ok(Ok(Some(frame_type))) => PrefetchedFrame::Type(frame_type),
                Ok(Ok(None)) => PrefetchedFrame::End,
                Ok(Err(err)) => {
                    warn!(error = ?err, "qpx-h3 request stream failed");
                    return;
                }
                Err(_) => PrefetchedFrame::TimedOut,
            };
            if decode_ctx.settings.enable_webtransport
                && matches!(first_frame, PrefetchedFrame::Type(STREAM_WEBTRANSPORT_BIDI))
            {
                if let Err(err) = route_webtransport_bidi_stream(send, recv, &decode_ctx).await {
                    warn!(error = ?err, "qpx-h3 WebTransport bidi stream failed");
                }
                return;
            }
            let decode_permit = match decode_semaphore.acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => return,
            };
            let decoded = match decode_request_for_admission(
                send,
                recv,
                seq,
                first_frame,
                &decode_ctx,
                &via_owned,
                &processing,
            )
            .await
            {
                Ok(DecodeOutcome::Complete) => return,
                Ok(DecodeOutcome::Admit(admitted)) => admitted,
                Err(err) => {
                    warn!(error = ?err, "qpx-h3 request stream failed");
                    return;
                }
            };
            let urgency = decoded.priority.urgency;
            let queued = QueuedAdmission {
                admitted: *decoded,
                _decode_permit: decode_permit,
            };
                    // Backpressure-safe: blocks while the bounded admission queue is
                    // full, still holding the decode permit.
                    if admit_tx.send(queued).await.is_ok() {
                        tracing::trace!(
                            "admission queued urgency={urgency} active={}",
                            max_streams - processing.available_permits()
                        );
                    }
                });
            }
        }
    }

    drop(admit_tx);
    let _ = scheduler_task.await;
    // Expired-only drain: unset or peer-closed paths keep prior behavior
    // exactly. On expiry, in-flight ordinary requests run to completion
    // (slots free when idle), then close gracefully with H3_NO_ERROR.
    if age_expired {
        let _ = request_semaphore
            .acquire_many_owned(max_streams as u32)
            .await;
        // Draining close: `close()` below may drop buffered stream data the
        // peer has not delivered to its application yet (quinn documents the
        // CONNECTION_CLOSE race), so give in-flight responses time to arrive
        // first. The peer closing early ends the wait; otherwise the bounded
        // linger expires and the graceful H3_NO_ERROR close below still runs.
        let _ = tokio::time::timeout(CONNECTION_AGE_DRAIN_LINGER, connection.closed()).await;
        crate::protocol::close_quic_connection(
            &connection,
            &crate::protocol::ConnectionClose::new(
                crate::protocol::H3_NO_ERROR,
                "connection age cap reached",
            ),
        );
    }

    Ok(())
}

/// Admission item carrying its decode-budget permit.
///
/// Holding `_decode_permit` while queued keeps decoding plus queued work
/// within the bounded pending budget derived from
/// `max_concurrent_streams_per_connection`.
struct QueuedAdmission {
    admitted: AdmittedRequest,
    _decode_permit: tokio::sync::OwnedSemaphorePermit,
}

#[allow(clippy::too_many_arguments)]
async fn run_admission_scheduler<H: RequestHandler>(
    mut rx: mpsc::Receiver<QueuedAdmission>,
    processing: Arc<Semaphore>,
    handler: H,
    conn_info: ConnectionInfo,
    settings: Settings,
    connection: quinn::Connection,
    session_registry: WebTransportSessionRegistry,
    datagram_dispatch: Option<Arc<DatagramDispatch>>,
    qpack: QpackConnection,
    control: PeerControlState,
) {
    let mut queue = AdmissionQueue::new();
    let mut closed = false;
    loop {
        drain_admissions(&mut rx, &mut queue, &mut closed);
        if queue.is_empty() {
            if closed {
                break;
            }
            match rx.recv().await {
                Some(queued) => {
                    let urgency = queued.admitted.priority.urgency;
                    let seq = queued.admitted.seq;
                    queue.enqueue(queued, urgency, seq);
                }
                None => break,
            }
            continue;
        }

        let permit = match processing.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        // Requests decoded while the slot was unavailable must take part in
        // the selection; commit to a task only once a slot is actually free.
        drain_admissions(&mut rx, &mut queue, &mut closed);
        let Some(queued) = queue.next_task() else {
            drop(permit);
            if closed {
                break;
            }
            continue;
        };
        // Free the decode budget before dispatch so new heads can decode
        // while this slot is busy. Queued depth stays bounded by the channel
        // plus the decode budget, both derived from the existing setting.
        drop(queued._decode_permit);
        let handler = handler.clone();
        let ctx = RequestStreamContext {
            conn_info: conn_info.clone(),
            settings: settings.clone(),
            connection: connection.clone(),
            session_registry: session_registry.clone(),
            datagram_dispatch: datagram_dispatch.clone(),
            qpack: qpack.clone(),
            control: control.clone(),
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = dispatch_admitted_request(handler, ctx, queued.admitted).await {
                warn!(error = ?err, "qpx-h3 request stream failed");
            }
        });
        if closed && queue.is_empty() && rx.is_empty() {
            // Keep looping until the sender side is gone; `recv` will return
            // `None` and exit cleanly. No extra break here so in-flight
            // decodes blocked on `send` still get selected.
        }
    }
}

fn drain_admissions(
    rx: &mut mpsc::Receiver<QueuedAdmission>,
    queue: &mut AdmissionQueue<QueuedAdmission>,
    closed: &mut bool,
) {
    while let Ok(queued) = rx.try_recv() {
        let urgency = queued.admitted.priority.urgency;
        let seq = queued.admitted.seq;
        queue.enqueue(queued, urgency, seq);
    }
    if rx.is_closed() && rx.is_empty() {
        *closed = true;
    }
}
