mod driver;

#[cfg(test)]
mod tests;

use self::driver::{
    fail_client_setup, open_critical_streams, recv_response_with_interim,
    validate_peer_settings_for_protocol,
};
use crate::H3Result as Result;
use crate::protocol::{PeerControlState, PeerSettings, spawn_uni_driver};
use crate::qpack::{QpackConnection, encode_request_head};
use crate::server::{Protocol, Settings};
use crate::transport::{DatagramDispatch, RequestStream, RequestStreamConfig, StreamDatagrams};
use anyhow::anyhow;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Duration, timeout};

/// Opened extended CONNECT stream and associated resources.
pub struct ExtendedConnectStream {
    /// Interim responses received before the final response.
    pub interim: Vec<http::Response<()>>,
    /// Final response head.
    pub response: http::Response<()>,
    /// Request stream.
    pub request_stream: RequestStream,
    /// Stream datagrams, if enabled.
    pub datagrams: Option<StreamDatagrams>,
    /// Critical stream handles kept alive by this stream.
    pub _critical_streams: Option<(quinn::SendStream, quinn::SendStream)>,
    /// Endpoint kept alive by this stream.
    pub _endpoint: quinn::Endpoint,
    /// Background connection driver task, owned only by fresh connections.
    /// Reusable sessions own their driver and return `None` here.
    pub driver: Option<JoinHandle<()>>,
    /// Background datagram dispatcher task.
    pub datagram_task: Option<JoinHandle<()>>,
    #[doc(hidden)]
    pub _connection_use: Option<ClientConnectionUse>,
    #[doc(hidden)]
    pub _session: Option<ClientSession>,
    #[doc(hidden)]
    _session_stream_use: Option<ClientSessionStreamUse>,
}

/// Opened ordinary HTTP/3 request stream on a reusable session.
///
/// The request head is sent; the caller writes the request body and reads
/// the response with
/// [`RequestRecvStream::recv_response_with_interim`](crate::RequestRecvStream::recv_response_with_interim)
/// after splitting it with [`RequestStream::split`](crate::RequestStream::split).
pub struct ClientRequestStream {
    /// Request stream.
    pub request_stream: RequestStream,
    _session: ClientSession,
    _session_stream_use: ClientSessionStreamUse,
}

static ACTIVE_CLIENT_CONNECTIONS: OnceLock<StdMutex<HashSet<usize>>> = OnceLock::new();

/// Reusable HTTP/3 client session.
#[derive(Clone)]
pub struct ClientSession {
    inner: Arc<ClientSessionInner>,
}

struct ClientSessionInner {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    settings: Settings,
    qpack: QpackConnection,
    control_state: PeerControlState,
    peer_settings: PeerSettings,
    datagram_dispatch: Option<Arc<DatagramDispatch>>,
    inflight_streams: Arc<AtomicUsize>,
    stream_available: Arc<Notify>,
    _critical_streams: (quinn::SendStream, quinn::SendStream),
    _connection_use: ClientConnectionUse,
    driver: JoinHandle<()>,
    datagram_task: Option<JoinHandle<()>>,
}

struct ClientSessionStreamUse {
    inflight_streams: Arc<AtomicUsize>,
    stream_available: Arc<Notify>,
}

impl Drop for ClientSessionStreamUse {
    fn drop(&mut self) {
        self.inflight_streams.fetch_sub(1, Ordering::Relaxed);
        self.stream_available.notify_waiters();
    }
}

fn client_request_stream_config(
    settings: &Settings,
    read_timeout: Duration,
) -> RequestStreamConfig {
    RequestStreamConfig {
        read_timeout,
        max_frame_payload_bytes: settings.max_frame_payload_bytes,
        max_non_data_frame_payload_bytes: settings.max_control_frame_payload_bytes,
        max_field_section_bytes: settings.max_field_section_size.min(usize::MAX as u64) as usize,
        max_request_body_bytes: None,
    }
}

impl Drop for ClientSessionInner {
    fn drop(&mut self) {
        self.driver.abort();
        if let Some(task) = self.datagram_task.as_ref() {
            task.abort();
        }
    }
}

#[doc(hidden)]
pub struct ClientConnectionUse {
    stable_id: usize,
    abort_handles: Vec<AbortHandle>,
    connection: quinn::Connection,
}

impl ClientConnectionUse {
    fn acquire(connection: &quinn::Connection) -> Result<Self> {
        let stable_id = connection.stable_id();
        let active = ACTIVE_CLIENT_CONNECTIONS.get_or_init(|| StdMutex::new(HashSet::new()));
        let mut guard = active
            .lock()
            .map_err(|_| anyhow!("qpx-h3 client connection registry poisoned"))?;
        if !guard.insert(stable_id) {
            return Err(anyhow!(
                "qpx-h3 client connection is already owned by an active HTTP/3 driver"
            )
            .into());
        }
        Ok(Self {
            stable_id,
            abort_handles: Vec::new(),
            connection: connection.clone(),
        })
    }

    fn set_abort_handles(
        &mut self,
        driver: &JoinHandle<()>,
        datagram_task: Option<&JoinHandle<()>>,
    ) {
        self.abort_handles.clear();
        self.abort_handles.push(driver.abort_handle());
        if let Some(datagram_task) = datagram_task {
            self.abort_handles.push(datagram_task.abort_handle());
        }
    }
}

impl Drop for ClientConnectionUse {
    fn drop(&mut self) {
        for handle in self.abort_handles.drain(..) {
            handle.abort();
        }
        self.connection.close(
            quinn::VarInt::from_u32(0x100),
            b"qpx-h3 client connection owner dropped",
        );
        if let Some(active) = ACTIVE_CLIENT_CONNECTIONS.get()
            && let Ok(mut guard) = active.lock()
        {
            guard.remove(&self.stable_id);
        }
    }
}

impl ClientSession {
    /// Creates a reusable HTTP/3 client session on an existing QUIC connection.
    pub async fn new(
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        settings: Settings,
        timeout_dur: Duration,
    ) -> Result<Self> {
        let mut connection_use = ClientConnectionUse::acquire(&connection)?;
        let (control, encoder, decoder) = match open_critical_streams(&connection, &settings).await
        {
            Ok(streams) => streams,
            Err(err) => return fail_client_setup(&connection, err),
        };
        let qpack = QpackConnection::new(
            decoder,
            settings.qpack_max_table_capacity,
            settings.qpack_max_blocked_streams,
            settings.max_field_section_size,
            settings.max_encoder_stream_buffer_bytes,
        );
        let control_state = PeerControlState::default();
        let datagram_dispatch = settings
            .enable_datagram
            .then(|| DatagramDispatch::new(connection.clone(), settings.datagram_channel_capacity));
        let datagram_task = datagram_dispatch.as_ref().map(|dispatch| {
            let dispatch = dispatch.clone();
            tokio::spawn(async move { dispatch.run().await })
        });
        let driver = spawn_uni_driver(
            connection.clone(),
            qpack.clone(),
            control_state.clone(),
            &settings,
            true,
        );
        connection_use.set_abort_handles(&driver, datagram_task.as_ref());
        let peer_settings = match timeout(timeout_dur, control_state.wait_for_settings()).await {
            Ok(settings) => settings,
            Err(_) => {
                return fail_client_setup(
                    &connection,
                    anyhow!("timed out waiting for peer HTTP/3 SETTINGS"),
                );
            }
        };
        Ok(Self {
            inner: Arc::new(ClientSessionInner {
                endpoint,
                connection,
                settings,
                qpack,
                control_state,
                peer_settings,
                datagram_dispatch,
                inflight_streams: Arc::new(AtomicUsize::new(0)),
                stream_available: Arc::new(Notify::new()),
                _critical_streams: (control, encoder),
                _connection_use: connection_use,
                driver,
                datagram_task,
            }),
        })
    }

    /// Returns whether the underlying session is closed.
    pub fn is_closed(&self) -> bool {
        self.inner.driver.is_finished() || self.inner.connection.close_reason().is_some()
    }

    /// Returns true once the peer has sent GOAWAY. The connection stays open
    /// for streams already started, but it is on its way out and a pool
    /// should dial a fresh one instead of reusing it.
    pub fn is_draining(&self) -> bool {
        self.inner.control_state.goaway_id_snapshot().is_some()
    }

    /// Returns the current number of in-flight request streams.
    pub fn inflight_streams(&self) -> usize {
        self.inner.inflight_streams.load(Ordering::Relaxed)
    }

    /// Resolves when the peer sends GOAWAY or the connection closes. Pools
    /// can replace the session without waiting for active streams to finish.
    pub async fn draining_or_closed(&self) {
        if !self.is_closed() {
            tokio::select! {
                _ = self.inner.control_state.wait_for_goaway() => {},
                _ = self.inner.connection.closed() => {},
            }
        }
    }

    /// Returns true when capacity is available or the session needs replacement,
    /// and false if the wait timed out.
    pub async fn wait_for_inflight_below(&self, limit: usize, timeout_dur: Duration) -> bool {
        let available = async {
            loop {
                let notified = self.inner.stream_available.notified();
                if self.inflight_streams() < limit {
                    return;
                }
                notified.await;
            }
        };
        tokio::select! {
            _ = self.draining_or_closed() => true,
            result = timeout(timeout_dur, available) => result.is_ok(),
        }
    }

    /// Opens an ordinary HTTP/3 request stream on this session.
    pub async fn open_request_stream(
        &self,
        request: http::Request<()>,
        timeout_dur: Duration,
    ) -> Result<ClientRequestStream> {
        let inner = self.inner.clone();
        let SessionRequestSetup {
            request_stream,
            session_stream_use,
            ..
        } = open_session_request_stream(&inner, &request, None, timeout_dur).await?;
        Ok(ClientRequestStream {
            request_stream,
            _session: self.clone(),
            _session_stream_use: session_stream_use,
        })
    }

    /// Opens an extended CONNECT stream on this session.
    pub async fn open_extended_connect_stream(
        &self,
        request: http::Request<()>,
        protocol: Option<Protocol>,
        timeout_dur: Duration,
    ) -> Result<ExtendedConnectStream> {
        open_extended_connect_on_session(self.clone(), request, protocol, timeout_dur).await
    }
}

/// Opens an extended CONNECT stream using a fresh HTTP/3 client driver.
pub async fn open_extended_connect_stream(
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    request: http::Request<()>,
    protocol: Option<Protocol>,
    settings: Settings,
    timeout_dur: Duration,
) -> Result<ExtendedConnectStream> {
    let mut connection_use = ClientConnectionUse::acquire(&connection)?;
    let (control, encoder, decoder) = match open_critical_streams(&connection, &settings).await {
        Ok(streams) => streams,
        Err(err) => return fail_client_setup(&connection, err),
    };
    let qpack = QpackConnection::new(
        decoder,
        settings.qpack_max_table_capacity,
        settings.qpack_max_blocked_streams,
        settings.max_field_section_size,
        settings.max_encoder_stream_buffer_bytes,
    );
    let control_state = PeerControlState::default();

    let datagram_dispatch = settings
        .enable_datagram
        .then(|| DatagramDispatch::new(connection.clone(), settings.datagram_channel_capacity));
    let datagram_task = datagram_dispatch.as_ref().map(|dispatch| {
        let dispatch = dispatch.clone();
        tokio::spawn(async move { dispatch.run().await })
    });

    let driver = spawn_uni_driver(
        connection.clone(),
        qpack.clone(),
        control_state.clone(),
        &settings,
        true,
    );
    connection_use.set_abort_handles(&driver, datagram_task.as_ref());

    let peer_settings = match timeout(timeout_dur, control_state.wait_for_settings()).await {
        Ok(settings) => settings,
        Err(_) => {
            return fail_client_setup(
                &connection,
                anyhow!("timed out waiting for peer HTTP/3 SETTINGS"),
            );
        }
    };
    if protocol.is_some() && !peer_settings.enable_extended_connect {
        return fail_client_setup(
            &connection,
            anyhow!("peer did not negotiate HTTP/3 extended CONNECT"),
        );
    }
    if protocol == Some(Protocol::ConnectUdp) && !peer_settings.enable_datagram {
        return fail_client_setup(
            &connection,
            anyhow!("peer did not negotiate HTTP/3 datagrams"),
        );
    }
    let (bidi_send, bidi_recv) = match timeout(timeout_dur, connection.open_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(err)) => return fail_client_setup(&connection, err),
        Err(_) => {
            return fail_client_setup(&connection, anyhow!("extended CONNECT open_bi timed out"));
        }
    };
    let stream_id: u64 = bidi_send.id().into();
    if let Some(goaway_id) = control_state.goaway_id_snapshot()
        && stream_id >= goaway_id
    {
        return fail_client_setup(
            &connection,
            anyhow!("peer GOAWAY disallows opening request stream {stream_id} (limit {goaway_id})"),
        );
    }
    let protocol_name = protocol.as_ref().map(Protocol::as_str);
    let payload = match encode_request_head(&request, protocol_name) {
        Ok(payload) => payload,
        Err(err) => return fail_client_setup(&connection, err),
    };
    let mut request_stream = RequestStream::new_client_request(
        bidi_send,
        bidi_recv,
        connection.clone(),
        qpack.clone(),
        client_request_stream_config(&settings, timeout_dur),
        request.method().clone(),
    );
    if let Err(err) = request_stream.send_headers(&payload).await {
        return fail_client_setup(&connection, err);
    }

    let (interim, response) =
        match recv_response_with_interim(&mut request_stream, timeout_dur).await {
            Ok(response) => response,
            Err(err) => return fail_client_setup(&connection, err),
        };
    let datagrams = if settings.enable_datagram
        && peer_settings.enable_datagram
        && response.status().is_success()
    {
        let Some(dispatch) = datagram_dispatch else {
            return fail_client_setup(&connection, anyhow!("missing datagram dispatch"));
        };
        Some(dispatch.register_stream(stream_id).await?)
    } else {
        None
    };

    Ok(ExtendedConnectStream {
        interim,
        response,
        request_stream,
        datagrams,
        _critical_streams: Some((control, encoder)),
        _endpoint: endpoint,
        driver: Some(driver),
        datagram_task,
        _connection_use: Some(connection_use),
        _session: None,
        _session_stream_use: None,
    })
}

struct SessionRequestSetup {
    request_stream: RequestStream,
    stream_id: u64,
    session_stream_use: ClientSessionStreamUse,
}

/// Opens one request stream on `inner` and sends the request head.
///
/// Ordinary requests and extended CONNECT differ only in the `:protocol`
/// field and in what the caller does with the stream afterwards, so the
/// stream setup lives here once.
async fn open_session_request_stream(
    inner: &ClientSessionInner,
    request: &http::Request<()>,
    protocol: Option<Protocol>,
    timeout_dur: Duration,
) -> Result<SessionRequestSetup> {
    inner.inflight_streams.fetch_add(1, Ordering::Relaxed);
    let session_stream_use = ClientSessionStreamUse {
        inflight_streams: inner.inflight_streams.clone(),
        stream_available: inner.stream_available.clone(),
    };
    let (bidi_send, bidi_recv) = match timeout(timeout_dur, inner.connection.open_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(err)) => {
            drop(session_stream_use);
            return Err(err.into());
        }
        Err(_) => {
            drop(session_stream_use);
            return Err(anyhow!("HTTP/3 request open_bi timed out").into());
        }
    };
    let stream_id: u64 = bidi_send.id().into();
    if let Some(goaway_id) = inner.control_state.goaway_id_snapshot()
        && stream_id >= goaway_id
    {
        drop(session_stream_use);
        return Err(anyhow!(
            "peer GOAWAY disallows opening request stream {stream_id} (limit {goaway_id})"
        )
        .into());
    }
    let protocol_name = protocol.as_ref().map(Protocol::as_str);
    let payload = match encode_request_head(request, protocol_name) {
        Ok(payload) => payload,
        Err(err) => {
            drop(session_stream_use);
            return Err(err);
        }
    };
    let mut request_stream = RequestStream::new_client_request(
        bidi_send,
        bidi_recv,
        inner.connection.clone(),
        inner.qpack.clone(),
        client_request_stream_config(&inner.settings, timeout_dur),
        request.method().clone(),
    );
    if let Err(err) = request_stream.send_headers(&payload).await {
        drop(session_stream_use);
        return Err(err);
    }
    Ok(SessionRequestSetup {
        request_stream,
        stream_id,
        session_stream_use,
    })
}

async fn open_extended_connect_on_session(
    session: ClientSession,
    request: http::Request<()>,
    protocol: Option<Protocol>,
    timeout_dur: Duration,
) -> Result<ExtendedConnectStream> {
    let inner = session.inner.clone();
    validate_peer_settings_for_protocol(
        &inner.connection,
        &inner.peer_settings,
        protocol.as_ref(),
        false,
    )?;
    let SessionRequestSetup {
        mut request_stream,
        stream_id,
        session_stream_use,
    } = open_session_request_stream(&inner, &request, protocol, timeout_dur).await?;
    let (interim, response) = recv_response_with_interim(&mut request_stream, timeout_dur).await?;
    let datagrams = if inner.settings.enable_datagram
        && inner.peer_settings.enable_datagram
        && response.status().is_success()
    {
        let Some(dispatch) = inner.datagram_dispatch.as_ref() else {
            return Err(anyhow!("missing datagram dispatch").into());
        };
        Some(dispatch.register_stream(stream_id).await?)
    } else {
        None
    };

    Ok(ExtendedConnectStream {
        interim,
        response,
        request_stream,
        datagrams,
        _critical_streams: None,
        _endpoint: inner.endpoint.clone(),
        driver: None,
        datagram_task: None,
        _connection_use: None,
        _session: Some(session),
        _session_stream_use: Some(session_stream_use),
    })
}
