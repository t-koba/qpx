use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{Mutex, Notify};
use tokio::time::timeout;

use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};

use super::settings::PeerSettings;
use super::settings::read_varint_from_payload;
use super::{
    FRAME_CANCEL_PUSH, FRAME_CONTINUATION, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS,
    FRAME_MAX_PUSH_ID, FRAME_PING, FRAME_PRIORITY, FRAME_PRIORITY_UPDATE_PUSH,
    FRAME_PRIORITY_UPDATE_REQUEST, FRAME_PUSH_PROMISE, FRAME_SETTINGS, FRAME_WINDOW_UPDATE,
    H3_EXCESSIVE_LOAD, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_GENERAL_PROTOCOL_ERROR, H3_ID_ERROR,
    H3_MESSAGE_ERROR, H3_STREAM_CREATION_ERROR, read_varint_slice,
};

pub(crate) const MAX_BUFFERED_PRIORITY_UPDATES: usize = 1024;
pub(crate) const MAX_TRACKED_PRIORITY_REQUESTS: usize = 4096;

pub use qpx_http::priority::StreamPriority;

/// Handle used to observe peer priority updates for a request stream.
#[derive(Debug, Clone)]
pub struct PriorityUpdates {
    control: PeerControlState,
    stream_id: u64,
}

impl PriorityUpdates {
    pub(crate) fn new(control: PeerControlState, stream_id: u64) -> Self {
        Self { control, stream_id }
    }

    /// Returns the latest priority known for the stream.
    pub async fn latest(&self) -> StreamPriority {
        self.control
            .latest_priority_for_request(self.stream_id)
            .unwrap_or_default()
    }
}

/// RAII pin keeping a started request stream exempt from priority-history eviction.
///
/// Created atomically with priority registration by
/// [`PeerControlState::register_server_request`] while holding the
/// priority-state lock, then owned by the server [`crate::transport::RequestStream`]
/// (including its split halves). Dropping the last clone unpins the stream and
/// trims overflow synchronously. Client streams hold an empty guard.
#[derive(Debug, Clone, Default)]
pub(crate) struct ActivePriorityGuard {
    _inner: Option<std::sync::Arc<ActivePriorityPin>>,
}

#[derive(Debug)]
struct ActivePriorityPin {
    priorities: std::sync::Arc<std::sync::Mutex<PriorityState>>,
    stream_id: u64,
}

impl Drop for ActivePriorityPin {
    fn drop(&mut self) {
        let mut state = self
            .priorities
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        state.release(self.stream_id);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ConnectionClose {
    pub(crate) code: u64,
    pub(crate) message: String,
}

impl ConnectionClose {
    pub(crate) fn new(code: u64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Closes a QUIC connection according to an HTTP/3 connection-close.
pub(crate) fn close_quic_connection(conn: &quinn::Connection, close: &ConnectionClose) {
    if let Ok(code) = quinn::VarInt::from_u64(close.code) {
        conn.close(code, close.message.as_bytes());
    } else {
        conn.close(
            quinn::VarInt::from_u32(super::H3_MESSAGE_ERROR as u32),
            b"invalid close code",
        );
    }
}

/// Priority bookkeeping sidecar, protected by a short-held sync mutex.
///
/// `buffered` holds pre-start `PRIORITY_UPDATE` targets (capped at
/// [`MAX_BUFFERED_PRIORITY_UPDATES`]). `tracked` holds started request
/// priorities (capped at [`MAX_TRACKED_PRIORITY_REQUESTS`] plus temporary
/// active overflow). `active` holds request IDs with a live server guard;
/// `inactive` holds tracked IDs without a live guard, ordered by the
/// monotonically increasing HTTP/3 stream ID so the oldest history is evicted
/// first.
#[derive(Debug, Default)]
struct PriorityState {
    buffered: HashMap<u64, StreamPriority>,
    tracked: HashMap<u64, StreamPriority>,
    active: HashSet<u64>,
    inactive: BTreeSet<u64>,
}

impl PriorityState {
    fn register_server_request(
        &mut self,
        stream_id: u64,
        header_priority: Option<StreamPriority>,
    ) -> StreamPriority {
        let admission_priority = header_priority.unwrap_or_default();
        let observed_priority = self
            .buffered
            .remove(&stream_id)
            .unwrap_or(admission_priority);
        self.active.insert(stream_id);
        self.inactive.remove(&stream_id);
        self.tracked.insert(stream_id, observed_priority);
        self.trim_excess();
        admission_priority
    }

    fn latest(&self, stream_id: u64) -> Option<StreamPriority> {
        self.tracked.get(&stream_id).copied()
    }

    fn release(&mut self, stream_id: u64) {
        if self.active.remove(&stream_id) && self.tracked.contains_key(&stream_id) {
            self.inactive.insert(stream_id);
        }
        self.trim_excess();
        if self.active.is_empty() {
            self.active.shrink_to(0);
            self.tracked.shrink_to(MAX_TRACKED_PRIORITY_REQUESTS);
        }
    }

    fn trim_excess(&mut self) {
        while self.tracked.len() > MAX_TRACKED_PRIORITY_REQUESTS {
            let Some(oldest) = self.inactive.first().copied() else {
                break;
            };
            self.inactive.remove(&oldest);
            self.tracked.remove(&oldest);
            self.buffered.remove(&oldest);
        }
    }
}

#[derive(Debug, Default)]
struct PeerControlInner {
    control_stream_seen: bool,
    settings_seen: bool,
    encoder_stream_seen: bool,
    decoder_stream_seen: bool,
    max_push_id: Option<u64>,
    goaway_id: Option<u64>,
    settings: Option<PeerSettings>,
}

/// Sentinel for "the peer has not sent GOAWAY": a GOAWAY id is a QUIC
/// varint, so it can never reach `u64::MAX`.
const NO_GOAWAY: u64 = u64::MAX;

#[derive(Debug, Clone)]
pub(crate) struct PeerControlState {
    inner: Arc<Mutex<PeerControlInner>>,
    priorities: std::sync::Arc<std::sync::Mutex<PriorityState>>,
    notify: Arc<Notify>,
    /// Mirrors the GOAWAY id held in `inner` so callers that only ask
    /// whether the peer is draining never wait for the state lock.
    goaway_id: Arc<AtomicU64>,
}

impl Default for PeerControlState {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            priorities: Arc::default(),
            notify: Arc::default(),
            goaway_id: Arc::new(AtomicU64::new(NO_GOAWAY)),
        }
    }
}

impl PeerControlState {
    pub(crate) async fn register_control_stream(&self) -> std::result::Result<(), ConnectionClose> {
        let mut inner = self.inner.lock().await;
        if inner.control_stream_seen {
            return Err(ConnectionClose::new(
                H3_STREAM_CREATION_ERROR,
                "received duplicate HTTP/3 control stream",
            ));
        }
        inner.control_stream_seen = true;
        Ok(())
    }

    pub(crate) async fn register_settings(
        &self,
        settings: PeerSettings,
    ) -> std::result::Result<(), ConnectionClose> {
        let mut inner = self.inner.lock().await;
        if inner.settings_seen {
            return Err(ConnectionClose::new(
                H3_FRAME_UNEXPECTED,
                "received duplicate HTTP/3 SETTINGS frame",
            ));
        }
        inner.settings_seen = true;
        inner.settings = Some(settings);
        drop(inner);
        self.notify.notify_waiters();
        Ok(())
    }

    pub(crate) async fn settings_snapshot(&self) -> Option<PeerSettings> {
        self.inner.lock().await.settings.clone()
    }

    pub(crate) async fn register_encoder_stream(&self) -> std::result::Result<(), ConnectionClose> {
        let mut inner = self.inner.lock().await;
        if inner.encoder_stream_seen {
            return Err(ConnectionClose::new(
                H3_STREAM_CREATION_ERROR,
                "received duplicate QPACK encoder stream",
            ));
        }
        inner.encoder_stream_seen = true;
        Ok(())
    }

    pub(crate) async fn register_decoder_stream(&self) -> std::result::Result<(), ConnectionClose> {
        let mut inner = self.inner.lock().await;
        if inner.decoder_stream_seen {
            return Err(ConnectionClose::new(
                H3_STREAM_CREATION_ERROR,
                "received duplicate QPACK decoder stream",
            ));
        }
        inner.decoder_stream_seen = true;
        Ok(())
    }

    pub(crate) async fn wait_for_settings(&self) -> PeerSettings {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(settings) = self.settings_snapshot().await {
                return settings;
            }
            notified.await;
        }
    }

    pub(crate) async fn wait_for_goaway(&self) {
        loop {
            let notified = self.notify.notified();
            if self.goaway_id_snapshot().is_some() {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn goaway_id_snapshot(&self) -> Option<u64> {
        let goaway_id = self.goaway_id.load(Ordering::Relaxed);
        (goaway_id != NO_GOAWAY).then_some(goaway_id)
    }

    /// Registers a server request stream and pins its priority history atomically.
    ///
    /// Holds the short-held priority-state lock across buffered-update
    /// consumption, priority registration, active-pin installation, and history
    /// eviction, so no interleaving registration can evict this stream between
    /// classification and pinning. Returns the initial header priority for
    /// admission; a buffered update only seeds the live observer state. Dropping
    /// the RAII guard (via the owning server `RequestStream` on every exit path)
    /// unpins the history and trims overflow synchronously.
    pub(crate) fn register_server_request(
        &self,
        stream_id: u64,
        header_priority: Option<StreamPriority>,
    ) -> (StreamPriority, ActivePriorityGuard) {
        let mut state = self
            .priorities
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let priority = state.register_server_request(stream_id, header_priority);
        let guard = ActivePriorityGuard {
            _inner: Some(Arc::new(ActivePriorityPin {
                priorities: Arc::clone(&self.priorities),
                stream_id,
            })),
        };
        (priority, guard)
    }

    pub(crate) fn latest_priority_for_request(&self, stream_id: u64) -> Option<StreamPriority> {
        self.priorities
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .latest(stream_id)
    }

    #[cfg(test)]
    pub(crate) fn has_started_request_without_buffered_priority(&self, stream_id: u64) -> bool {
        let state = self
            .priorities
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        state.buffered.is_empty() && state.tracked.contains_key(&stream_id)
    }

    #[cfg(test)]
    pub(crate) fn tracked_priority_count(&self) -> usize {
        self.priorities
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .tracked
            .len()
    }

    pub(crate) async fn handle_control_frame(
        &self,
        frame_ty: u64,
        payload: &[u8],
        endpoint_is_client: bool,
    ) -> std::result::Result<(), ConnectionClose> {
        validate_control_stream_frame(frame_ty, endpoint_is_client)?;
        match frame_ty {
            FRAME_CANCEL_PUSH => {
                let push_id = parse_single_varint_payload(payload, "CANCEL_PUSH")?;
                self.apply_cancel_push(push_id).await
            }
            FRAME_GOAWAY => {
                let goaway_id = parse_single_varint_payload(payload, "GOAWAY")?;
                self.apply_goaway(goaway_id, endpoint_is_client).await
            }
            FRAME_MAX_PUSH_ID => {
                let max_push_id = parse_single_varint_payload(payload, "MAX_PUSH_ID")?;
                self.apply_max_push_id(max_push_id).await
            }
            FRAME_PRIORITY_UPDATE_REQUEST => {
                let (stream_id, priority) = parse_priority_update_payload(payload)?;
                self.apply_priority_update(
                    FRAME_PRIORITY_UPDATE_REQUEST,
                    stream_id,
                    priority,
                    endpoint_is_client,
                )
            }
            FRAME_PRIORITY_UPDATE_PUSH => {
                let (_push_id, _priority) = parse_priority_update_payload(payload)?;
                self.apply_priority_update(
                    FRAME_PRIORITY_UPDATE_PUSH,
                    _push_id,
                    _priority,
                    endpoint_is_client,
                )
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn handle_control_frame_from_reader<R>(
        &self,
        reader: &mut R,
        frame_ty: u64,
        len: u64,
        max_payload_bytes: usize,
        endpoint_is_client: bool,
    ) -> std::result::Result<(), ConnectionClose>
    where
        R: AsyncRead + Unpin,
    {
        validate_control_stream_frame(frame_ty, endpoint_is_client)?;
        if len > max_payload_bytes as u64 {
            return Err(ConnectionClose::new(
                H3_MESSAGE_ERROR,
                format!(
                    "HTTP/3 control frame 0x{frame_ty:x} payload length {len} exceeds limit {max_payload_bytes}"
                ),
            ));
        }
        let mut remaining = len;
        match frame_ty {
            FRAME_CANCEL_PUSH => {
                let push_id =
                    read_single_varint_control_payload(reader, &mut remaining, "CANCEL_PUSH")
                        .await?;
                self.apply_cancel_push(push_id).await
            }
            FRAME_GOAWAY => {
                let goaway_id =
                    read_single_varint_control_payload(reader, &mut remaining, "GOAWAY").await?;
                self.apply_goaway(goaway_id, endpoint_is_client).await
            }
            FRAME_MAX_PUSH_ID => {
                let max_push_id =
                    read_single_varint_control_payload(reader, &mut remaining, "MAX_PUSH_ID")
                        .await?;
                self.apply_max_push_id(max_push_id).await
            }
            FRAME_PRIORITY_UPDATE_REQUEST | FRAME_PRIORITY_UPDATE_PUSH => {
                let (element_id, priority) =
                    read_priority_update_control_payload(reader, &mut remaining).await?;
                self.apply_priority_update(frame_ty, element_id, priority, endpoint_is_client)
            }
            _ => Ok(()),
        }
    }

    async fn apply_cancel_push(&self, push_id: u64) -> std::result::Result<(), ConnectionClose> {
        let inner = self.inner.lock().await;
        let Some(max_push_id) = inner.max_push_id else {
            return Err(ConnectionClose::new(
                H3_ID_ERROR,
                "received CANCEL_PUSH before MAX_PUSH_ID established push space",
            ));
        };
        if push_id > max_push_id {
            return Err(ConnectionClose::new(
                H3_ID_ERROR,
                format!(
                    "received CANCEL_PUSH for push id {push_id} beyond MAX_PUSH_ID {max_push_id}"
                ),
            ));
        }
        Ok(())
    }

    async fn apply_goaway(
        &self,
        goaway_id: u64,
        endpoint_is_client: bool,
    ) -> std::result::Result<(), ConnectionClose> {
        if endpoint_is_client && !goaway_id.is_multiple_of(4) {
            return Err(ConnectionClose::new(
                H3_ID_ERROR,
                format!("received GOAWAY with non-client-bidi stream id {goaway_id}"),
            ));
        }
        let mut inner = self.inner.lock().await;
        if let Some(previous) = inner.goaway_id
            && goaway_id > previous
        {
            return Err(ConnectionClose::new(
                H3_ID_ERROR,
                format!("received GOAWAY id {goaway_id} greater than previous {previous}"),
            ));
        }
        inner.goaway_id = Some(goaway_id);
        self.goaway_id.store(goaway_id, Ordering::Relaxed);
        self.notify.notify_waiters();
        Ok(())
    }

    async fn apply_max_push_id(
        &self,
        max_push_id: u64,
    ) -> std::result::Result<(), ConnectionClose> {
        let mut inner = self.inner.lock().await;
        if let Some(previous) = inner.max_push_id
            && max_push_id < previous
        {
            return Err(ConnectionClose::new(
                H3_ID_ERROR,
                format!("received MAX_PUSH_ID {max_push_id} lower than previous {previous}"),
            ));
        }
        inner.max_push_id = Some(max_push_id);
        Ok(())
    }

    fn apply_priority_update(
        &self,
        frame_ty: u64,
        element_id: u64,
        priority: StreamPriority,
        endpoint_is_client: bool,
    ) -> std::result::Result<(), ConnectionClose> {
        match frame_ty {
            FRAME_PRIORITY_UPDATE_REQUEST => {
                if endpoint_is_client {
                    return Err(ConnectionClose::new(
                        H3_FRAME_UNEXPECTED,
                        "server sent HTTP/3 PRIORITY_UPDATE",
                    ));
                }
                if !is_client_initiated_bidi_stream_id(element_id) {
                    return Err(ConnectionClose::new(
                        H3_ID_ERROR,
                        format!(
                            "PRIORITY_UPDATE request target {element_id} is not a client-initiated bidirectional stream"
                        ),
                    ));
                }
                let mut state = self
                    .priorities
                    .lock()
                    .unwrap_or_else(|err| err.into_inner());
                if let std::collections::hash_map::Entry::Occupied(mut entry) =
                    state.tracked.entry(element_id)
                {
                    entry.insert(priority);
                    return Ok(());
                }
                if !state.buffered.contains_key(&element_id)
                    && state.buffered.len() >= MAX_BUFFERED_PRIORITY_UPDATES
                {
                    return Err(ConnectionClose::new(
                        H3_EXCESSIVE_LOAD,
                        "too many buffered PRIORITY_UPDATE request targets",
                    ));
                }
                state.buffered.insert(element_id, priority);
                Ok(())
            }
            FRAME_PRIORITY_UPDATE_PUSH => {
                if endpoint_is_client {
                    return Err(ConnectionClose::new(
                        H3_FRAME_UNEXPECTED,
                        "server sent HTTP/3 PRIORITY_UPDATE",
                    ));
                }
                Err(ConnectionClose::new(
                    H3_ID_ERROR,
                    "qpx-h3 does not negotiate server push targets for PRIORITY_UPDATE",
                ))
            }
            _ => Ok(()),
        }
    }
}

pub(crate) fn validate_control_stream_frame(
    frame_ty: u64,
    endpoint_is_client: bool,
) -> std::result::Result<(), ConnectionClose> {
    match frame_ty {
        FRAME_CANCEL_PUSH | FRAME_GOAWAY => Ok(()),
        FRAME_PRIORITY_UPDATE_REQUEST | FRAME_PRIORITY_UPDATE_PUSH if !endpoint_is_client => Ok(()),
        FRAME_PRIORITY_UPDATE_REQUEST | FRAME_PRIORITY_UPDATE_PUSH => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            "servers must not send HTTP/3 PRIORITY_UPDATE frames",
        )),
        FRAME_MAX_PUSH_ID if !endpoint_is_client => Ok(()),
        FRAME_SETTINGS => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            "received duplicate HTTP/3 SETTINGS frame",
        )),
        FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE | FRAME_MAX_PUSH_ID => {
            Err(ConnectionClose::new(
                H3_FRAME_UNEXPECTED,
                format!("HTTP/3 frame type 0x{frame_ty:x} is not permitted on this control stream"),
            ))
        }
        ty if is_reserved_http2_frame_type(ty) => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            format!("HTTP/2 frame type 0x{frame_ty:x} is reserved in HTTP/3"),
        )),
        _ => Ok(()),
    }
}

pub(crate) fn control_frame_payload_is_known(frame_ty: u64) -> bool {
    matches!(
        frame_ty,
        FRAME_CANCEL_PUSH
            | FRAME_GOAWAY
            | FRAME_MAX_PUSH_ID
            | FRAME_PRIORITY_UPDATE_REQUEST
            | FRAME_PRIORITY_UPDATE_PUSH
    )
}

#[derive(Clone, Copy)]
pub(crate) enum MessagePhase {
    Head,
    Body,
    Tunnel,
    AfterTrailers,
}

pub(crate) fn validate_message_stream_frame(
    frame_ty: u64,
    phase: MessagePhase,
    client: bool,
) -> std::result::Result<(), ConnectionClose> {
    use MessagePhase::*;
    match frame_ty {
        FRAME_DATA if matches!(phase, Head | AfterTrailers) => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            "HTTP/3 DATA outside message body",
        )),
        FRAME_HEADERS if matches!(phase, Tunnel | AfterTrailers) => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            "unexpected HTTP/3 HEADERS in tunnel or after trailers",
        )),
        // qpx never advertises MAX_PUSH_ID (RFC 9114 §7.2.5).
        FRAME_PUSH_PROMISE if client && !matches!(phase, Tunnel) => {
            Err(ConnectionClose::new(H3_ID_ERROR, "HTTP/3 push not enabled"))
        }
        FRAME_CANCEL_PUSH
        | FRAME_SETTINGS
        | FRAME_GOAWAY
        | FRAME_MAX_PUSH_ID
        | FRAME_PUSH_PROMISE
        | FRAME_PRIORITY_UPDATE_REQUEST
        | FRAME_PRIORITY_UPDATE_PUSH => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            format!("HTTP/3 frame type 0x{frame_ty:x} is not permitted on a message stream"),
        )),
        ty if is_reserved_http2_frame_type(ty) => Err(ConnectionClose::new(
            H3_FRAME_UNEXPECTED,
            format!("HTTP/2 frame type 0x{frame_ty:x} is reserved in HTTP/3"),
        )),
        _ => Ok(()),
    }
}

fn is_reserved_http2_frame_type(frame_ty: u64) -> bool {
    matches!(
        frame_ty,
        FRAME_PRIORITY | FRAME_PING | FRAME_WINDOW_UPDATE | FRAME_CONTINUATION
    )
}

fn parse_single_varint_payload(
    payload: &[u8],
    frame_name: &str,
) -> std::result::Result<u64, ConnectionClose> {
    let (value, used) = read_varint_slice(payload).map_err(|err| {
        ConnectionClose::new(
            H3_FRAME_ERROR,
            format!("malformed {frame_name} payload: {err}"),
        )
    })?;
    if used != payload.len() {
        return Err(ConnectionClose::new(
            H3_FRAME_ERROR,
            format!("{frame_name} payload contained trailing bytes"),
        ));
    }
    Ok(value)
}

pub(crate) fn parse_priority_fields(headers: &impl OrdinaryHeaderMut) -> Option<StreamPriority> {
    let name = OrdinaryHeaderName::try_from("priority").ok()?;
    qpx_http::structured_fields::parse_ordinary_dictionary_fields(headers, &name)
        .ok()
        .flatten()
        .map(|dictionary| qpx_http::priority::from_dictionary(&dictionary))
}

pub(crate) fn parse_priority(value: &str) -> StreamPriority {
    qpx_http::structured_fields::parse_dictionary(value.as_bytes())
        .map(|dictionary| qpx_http::priority::from_dictionary(&dictionary))
        .unwrap_or_default()
}

fn parse_priority_value_bytes(
    value: &[u8],
) -> std::result::Result<StreamPriority, ConnectionClose> {
    if !value.is_ascii() {
        return Err(ConnectionClose::new(
            H3_GENERAL_PROTOCOL_ERROR,
            "PRIORITY_UPDATE value must be ASCII structured field text",
        ));
    }
    let value = std::str::from_utf8(value).map_err(|err| {
        ConnectionClose::new(
            H3_GENERAL_PROTOCOL_ERROR,
            format!("malformed PRIORITY_UPDATE value: {err}"),
        )
    })?;
    Ok(parse_priority(value))
}

fn parse_priority_update_payload(
    payload: &[u8],
) -> std::result::Result<(u64, StreamPriority), ConnectionClose> {
    let (element_id, used) = read_varint_slice(payload).map_err(|err| {
        ConnectionClose::new(
            H3_FRAME_ERROR,
            format!("malformed PRIORITY_UPDATE target id: {err}"),
        )
    })?;
    let priority_value = parse_priority_value_bytes(&payload[used..])?;
    Ok((element_id, priority_value))
}

async fn read_single_varint_control_payload<R>(
    reader: &mut R,
    remaining: &mut u64,
    frame_name: &str,
) -> std::result::Result<u64, ConnectionClose>
where
    R: AsyncRead + Unpin,
{
    let value = read_varint_from_payload(reader, remaining, frame_name)
        .await
        .map_err(|err| {
            ConnectionClose::new(
                H3_FRAME_ERROR,
                format!("malformed {frame_name} payload: {err}"),
            )
        })?;
    if *remaining != 0 {
        return Err(ConnectionClose::new(
            H3_FRAME_ERROR,
            format!("{frame_name} payload contained trailing bytes"),
        ));
    }
    Ok(value)
}

async fn read_priority_update_control_payload<R>(
    reader: &mut R,
    remaining: &mut u64,
) -> std::result::Result<(u64, StreamPriority), ConnectionClose>
where
    R: AsyncRead + Unpin,
{
    let element_id = read_varint_from_payload(reader, remaining, "PRIORITY_UPDATE target id")
        .await
        .map_err(|err| {
            ConnectionClose::new(
                H3_FRAME_ERROR,
                format!("malformed PRIORITY_UPDATE target id: {err}"),
            )
        })?;
    let priority = read_priority_value(reader, remaining).await?;
    Ok((element_id, priority))
}

async fn read_priority_value<R>(
    reader: &mut R,
    remaining: &mut u64,
) -> std::result::Result<StreamPriority, ConnectionClose>
where
    R: AsyncRead + Unpin,
{
    let mut value = Vec::with_capacity((*remaining).min(1024) as usize);
    let mut buf = [0u8; 1024];
    while *remaining != 0 {
        let want = (*remaining as usize).min(buf.len());
        reader.read_exact(&mut buf[..want]).await.map_err(|err| {
            ConnectionClose::new(
                H3_FRAME_ERROR,
                format!("truncated PRIORITY_UPDATE value: {err}"),
            )
        })?;
        *remaining -= want as u64;
        value.extend_from_slice(&buf[..want]);
    }
    parse_priority_value_bytes(&value)
}

fn is_client_initiated_bidi_stream_id(stream_id: u64) -> bool {
    stream_id & 0b11 == 0
}

/// Discards up to `max_bytes` from an HTTP/3 unidirectional stream.
pub(crate) async fn discard_uni_stream(
    recv: &mut quinn::RecvStream,
    max_bytes: usize,
    read_timeout: Duration,
    error_code: u64,
    label: &'static str,
) -> std::result::Result<(), ConnectionClose> {
    let mut discarded = 0usize;
    let mut buf = [0u8; 4096];
    loop {
        let n = timeout(read_timeout, recv.read(&mut buf))
            .await
            .map_err(|_| ConnectionClose::new(error_code, format!("{label} timed out")))?
            .map_err(|err| ConnectionClose::new(error_code, err.to_string()))?;
        let Some(n) = n else {
            return Ok(());
        };
        discarded = discarded.saturating_add(n);
        if discarded > max_bytes {
            return Err(ConnectionClose::new(
                error_code,
                format!("{label} exceeded discard limit"),
            ));
        }
    }
}
