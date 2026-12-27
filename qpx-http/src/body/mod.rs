//! HTTP body abstraction: replayable, streaming, limited and file-backed bodies
//! with trailers and retained transport resources.
pub mod metrics;
pub mod spool;
pub mod tee;

use bytes::Bytes;
use http::HeaderMap;
use http_body::Frame;
use http_body_util::BodyExt as _;
use http_body_util::channel::{Channel, SendError as ChannelSendError, Sender as ChannelSender};
use http_body_util::combinators::UnsyncBoxBody;
use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BodyErrorKind {
    General,
    ConnectProtocol,
    Http2StreamProtocol,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Error produced by [`Body`], [`Sender`] and body helper operations.
pub struct BodyError {
    message: std::sync::Arc<str>,
    kind: BodyErrorKind,
}

impl BodyError {
    /// Creates a general body error with `message`.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: std::sync::Arc::<str>::from(message.into()),
            kind: BodyErrorKind::General,
        }
    }

    /// Creates the error used when a body channel is aborted.
    pub fn aborted() -> Self {
        Self::new("body aborted")
    }

    /// Transport reset for a malformed CONNECT-TCP capsule stream
    /// (draft-ietf-httpbis-connect-tcp-18 §4). The HTTP/2 ingress maps this
    /// error to `CONNECT_ERROR` instead of `CANCEL` when ending the tunnel.
    pub fn connect_protocol_error() -> Self {
        Self {
            message: std::sync::Arc::<str>::from("CONNECT-TCP capsule protocol error"),
            kind: BodyErrorKind::ConnectProtocol,
        }
    }

    /// Whether this error must reset the tunnel with `CONNECT_ERROR`.
    pub fn is_connect_protocol_error(&self) -> bool {
        self.kind == BodyErrorKind::ConnectProtocol
    }

    /// HTTP/2 reset required for a malformed frame sequence on a tunnel stream.
    pub fn http2_stream_protocol_error() -> Self {
        Self {
            message: std::sync::Arc::<str>::from("HTTP/2 CONNECT tunnel received trailing HEADERS"),
            kind: BodyErrorKind::Http2StreamProtocol,
        }
    }

    /// Whether this error requires an HTTP/2 `PROTOCOL_ERROR` reset.
    pub fn is_http2_stream_protocol_error(&self) -> bool {
        self.kind == BodyErrorKind::Http2StreamProtocol
    }
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BodyError {}

impl From<hyper::Error> for BodyError {
    fn from(value: hyper::Error) -> Self {
        Self::new(value.to_string())
    }
}

impl From<ChannelSendError> for BodyError {
    fn from(value: ChannelSendError) -> Self {
        Self::new(value.to_string())
    }
}

/// A response or request body that can be empty, replayed in memory, streamed
/// through a channel, or wrapped from any [`http_body::Body`].
///
/// It can also carry a file extent, trailers, and retained transport
/// resources until the body is dropped.
pub struct Body {
    inner: BodyInner,
    file_region: Option<FileRegion>,
    close_signal: Option<Arc<BodyCloseSignal>>,
    retained_resource: Option<RetainedResource>,
    pending_trailers: Option<Box<HeaderMap>>,
    stream_finished: bool,
    trailers_sanitized: bool,
    read_timeout_enforced: bool,
}

enum RetainedResource {
    Opaque {
        _resource: Box<dyn Send>,
    },
    Semaphore {
        _permit: tokio::sync::OwnedSemaphorePermit,
    },
}

impl fmt::Debug for Body {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Body")
            .field("inner", &self.inner)
            .field("file_region", &self.file_region)
            .field("close_signal", &self.close_signal)
            .field("retained_resource", &self.retained_resource.is_some())
            .field("pending_trailers", &self.pending_trailers)
            .field("stream_finished", &self.stream_finished)
            .field("trailers_sanitized", &self.trailers_sanitized)
            .field("read_timeout_enforced", &self.read_timeout_enforced)
            .finish()
    }
}

/// An immutable file extent that can be transferred directly to a compatible
/// transport while the regular body remains available as a portable fallback.
#[derive(Clone, Debug)]
pub struct FileRegion {
    file: Arc<File>,
    offset: u64,
    len: u64,
    portable_fallback: bool,
}

impl FileRegion {
    /// Returns the backing file.
    pub fn file(&self) -> &File {
        self.file.as_ref()
    }

    /// Returns the starting byte offset of the extent.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Returns the extent length in bytes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Returns whether the extent is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns whether regular body frames remain available when a transport
    /// cannot consume this file extent directly.
    pub fn has_portable_fallback(&self) -> bool {
        self.portable_fallback
    }
}

#[derive(Debug)]
enum BodyInner {
    Empty,
    Once {
        bytes: Option<Bytes>,
        trailers: Option<Box<HeaderMap>>,
    },
    Chunks {
        chunks: VecDeque<Bytes>,
        trailers: Option<Box<HeaderMap>>,
        remaining_len: u64,
    },
    Boxed(UnsyncBoxBody<Bytes, BodyError>),
}

#[derive(Debug)]
struct BodyCloseSignal {
    token: CancellationToken,
}

impl Body {
    /// Creates an empty body with no trailers.
    pub fn empty() -> Self {
        Self {
            inner: BodyInner::Empty,
            file_region: None,
            close_signal: None,
            retained_resource: None,
            pending_trailers: None,
            stream_finished: true,
            trailers_sanitized: false,
            read_timeout_enforced: false,
        }
    }

    /// Creates a channel-backed body and its [`Sender`] with the default
    /// capacity of 16 frames.
    pub fn channel() -> (Sender, Self) {
        Self::channel_with_capacity(16)
    }

    /// Creates a channel-backed body and its [`Sender`] with the given frame
    /// capacity.
    pub fn channel_with_capacity(capacity: usize) -> (Sender, Self) {
        let (sender, body) = Channel::<Bytes, BodyError>::new(capacity);
        let close_signal = Arc::new(BodyCloseSignal {
            token: CancellationToken::new(),
        });
        (
            Sender {
                inner: Some(sender),
                close_signal: close_signal.clone(),
            },
            Self {
                inner: BodyInner::Boxed(body.boxed_unsync()),
                file_region: None,
                close_signal: Some(close_signal),
                retained_resource: None,
                pending_trailers: None,
                stream_finished: false,
                trailers_sanitized: false,
                read_timeout_enforced: false,
            },
        )
    }

    /// Creates a body that replays the given bytes and optional trailers from
    /// memory.
    pub fn replay(bytes: Bytes, trailers: Option<HeaderMap>) -> Self {
        if bytes.is_empty() && trailers.is_none() {
            return Self::empty();
        }
        Self {
            inner: BodyInner::Once {
                bytes: (!bytes.is_empty()).then_some(bytes),
                trailers: trailers.map(Box::new),
            },
            file_region: None,
            close_signal: None,
            retained_resource: None,
            pending_trailers: None,
            stream_finished: false,
            trailers_sanitized: false,
            read_timeout_enforced: false,
        }
    }

    /// Creates a body that replays the given chunks and optional trailers from
    /// memory, dropping empty chunks.
    pub fn replay_chunks(chunks: Vec<Bytes>, trailers: Option<HeaderMap>) -> Self {
        let remaining_len = chunks.iter().map(|chunk| chunk.len() as u64).sum();
        let chunks = chunks
            .into_iter()
            .filter(|chunk| !chunk.is_empty())
            .collect::<VecDeque<_>>();
        if chunks.is_empty() && trailers.is_none() {
            return Self::empty();
        }
        Self {
            inner: BodyInner::Chunks {
                chunks,
                trailers: trailers.map(Box::new),
                remaining_len,
            },
            file_region: None,
            close_signal: None,
            retained_resource: None,
            pending_trailers: None,
            stream_finished: false,
            trailers_sanitized: false,
            read_timeout_enforced: false,
        }
    }

    /// Wraps any `http_body::Body` with matching data and error types.
    pub fn wrap<B>(body: B) -> Self
    where
        B: http_body::Body<Data = Bytes, Error = BodyError> + Send + 'static,
    {
        Self {
            inner: BodyInner::Boxed(body.boxed_unsync()),
            file_region: None,
            close_signal: None,
            retained_resource: None,
            pending_trailers: None,
            stream_finished: false,
            trailers_sanitized: false,
            read_timeout_enforced: false,
        }
    }

    /// Marks that every trailer emitted by this body is already sanitized.
    pub fn mark_trailers_sanitized(mut self) -> Self {
        self.trailers_sanitized = true;
        self
    }

    /// Returns whether trailer sanitization is guaranteed by the body producer.
    pub fn trailers_are_sanitized(&self) -> bool {
        self.trailers_sanitized
    }

    /// Marks that the body producer enforces its own idle read timeout.
    pub fn mark_read_timeout_enforced(mut self) -> Self {
        self.read_timeout_enforced = true;
        self
    }

    /// Returns whether the body producer enforces its own idle read timeout.
    pub fn read_timeout_is_enforced(&self) -> bool {
        self.read_timeout_enforced
    }

    /// Retains a transport resource until this body is dropped.
    pub fn retain_resource<T>(&mut self, resource: T)
    where
        T: Send + 'static,
    {
        debug_assert!(self.retained_resource.is_none());
        self.retained_resource = Some(RetainedResource::Opaque {
            _resource: Box::new(resource),
        });
    }

    /// Retains a semaphore permit without allocating an opaque resource box.
    pub fn retain_semaphore_permit(&mut self, permit: tokio::sync::OwnedSemaphorePermit) {
        debug_assert!(self.retained_resource.is_none());
        self.retained_resource = Some(RetainedResource::Semaphore { _permit: permit });
    }

    /// Returns whether this body is fully materialized instead of streamed.
    pub fn is_materialized(&self) -> bool {
        !matches!(self.inner, BodyInner::Boxed(_))
    }

    /// Returns whether the body has a verified file extent reserved for zero-copy transport.
    pub fn has_file_region(&self) -> bool {
        self.file_region.is_some()
    }

    /// Takes an in-memory body represented by exactly one data frame and no trailers.
    ///
    /// Callers can use this to preserve a single-frame transport fast path without
    /// weakening validation for streamed or trailer-bearing bodies.
    pub fn take_single_frame_without_trailers(&mut self) -> Option<Bytes> {
        if self.close_signal.is_some() || self.pending_trailers.is_some() || self.stream_finished {
            return None;
        }
        let bytes = match &mut self.inner {
            BodyInner::Once { bytes, trailers } if trailers.is_none() => bytes.take(),
            BodyInner::Chunks {
                chunks,
                trailers,
                remaining_len,
            } if trailers.is_none() && chunks.len() == 1 => {
                let bytes = chunks.pop_front();
                *remaining_len = 0;
                bytes
            }
            BodyInner::Empty
            | BodyInner::Once { .. }
            | BodyInner::Chunks { .. }
            | BodyInner::Boxed(_) => None,
        }?;
        self.file_region = None;
        self.stream_finished = true;
        Some(bytes)
    }

    /// Associates a verified immutable file extent with this body. Transports
    /// that cannot use the extent continue to consume the regular body.
    pub fn with_file_region(mut self, file: Arc<File>, offset: u64, len: u64) -> Self {
        self.file_region = Some(FileRegion {
            file,
            offset,
            len,
            portable_fallback: true,
        });
        self
    }

    /// Associates a file extent with a body that is intentionally consumed only by
    /// a compatible zero-copy transport. The caller must route this body exclusively
    /// to a transport that takes the region before polling regular body frames.
    pub fn with_file_region_for_zero_copy(
        mut self,
        file: Arc<File>,
        offset: u64,
        len: u64,
    ) -> Self {
        self.file_region = Some(FileRegion {
            file,
            offset,
            len,
            portable_fallback: false,
        });
        if matches!(self.inner, BodyInner::Empty) {
            self.stream_finished = false;
        }
        self
    }

    /// Takes a file extent only when it exactly represents a single-frame body
    /// without trailers, consuming the fallback frame at the same time.
    pub fn take_file_region_without_trailers(&mut self) -> Option<FileRegion> {
        if self.close_signal.is_some() || self.pending_trailers.is_some() || self.stream_finished {
            return None;
        }
        let region = self.file_region.take()?;
        let bytes = match &mut self.inner {
            BodyInner::Once { bytes, trailers } if trailers.is_none() => bytes,
            BodyInner::Empty if !region.portable_fallback => {
                self.stream_finished = true;
                return Some(region);
            }
            BodyInner::Empty
            | BodyInner::Once { .. }
            | BodyInner::Chunks { .. }
            | BodyInner::Boxed(_) => return None,
        };
        if bytes.as_ref().map(Bytes::len) != usize::try_from(region.len).ok() {
            self.file_region = Some(region);
            return None;
        }
        let _ = bytes.take();
        self.stream_finished = true;
        Some(region)
    }

    /// Wraps the body so reads fail with a limit error once more than
    /// `max_bytes` of data are produced. Materialized bodies already within the
    /// limit are returned unchanged.
    pub fn limit_bytes(self, max_bytes: usize) -> Self {
        if max_bytes == usize::MAX || self.materialized_len_within(max_bytes) {
            return self;
        }
        let trailers_sanitized = self.trailers_sanitized;
        let mut body = Self::wrap(LimitedBody {
            inner: self,
            max_bytes,
            seen: 0,
            exceeded: false,
        });
        body.trailers_sanitized = trailers_sanitized;
        body
    }

    fn materialized_len_within(&self, max_bytes: usize) -> bool {
        match &self.inner {
            BodyInner::Empty => true,
            BodyInner::Once { bytes, .. } => bytes.as_ref().map_or(0, Bytes::len) <= max_bytes,
            BodyInner::Chunks { remaining_len, .. } => *remaining_len <= max_bytes as u64,
            BodyInner::Boxed(_) => false,
        }
    }

    /// Reads the next data frame. Trailers encountered before further data are
    /// stored for [`Self::trailers`], and `None` marks the end of data.
    pub async fn data(&mut self) -> Option<Result<Bytes, BodyError>> {
        self.file_region = None;
        if self.pending_trailers.is_some() || self.stream_finished {
            return None;
        }
        loop {
            match self.next_frame().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => return Some(Ok(data)),
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            self.pending_trailers = Some(Box::new(trailers));
                            self.stream_finished = true;
                            return None;
                        }
                    }
                },
                Some(Err(err)) => return Some(Err(err)),
                None => {
                    self.stream_finished = true;
                    return None;
                }
            }
        }
    }

    /// Returns the trailers after the data ends, draining the stream if
    /// necessary.
    pub async fn trailers(&mut self) -> Result<Option<HeaderMap>, BodyError> {
        self.file_region = None;
        if self.pending_trailers.is_some() {
            return Ok(self.pending_trailers.take().map(|trailers| *trailers));
        }
        if self.stream_finished {
            return Ok(None);
        }
        loop {
            match self.next_frame().await {
                Some(Ok(frame)) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        self.stream_finished = true;
                        return Ok(Some(trailers));
                    }
                }
                Some(Err(err)) => return Err(err),
                None => {
                    self.stream_finished = true;
                    return Ok(None);
                }
            }
        }
    }

    async fn next_frame(&mut self) -> Option<Result<Frame<Bytes>, BodyError>> {
        match &mut self.inner {
            BodyInner::Empty => None,
            BodyInner::Once { bytes, trailers } => {
                if let Some(bytes) = bytes.take() {
                    Some(Ok(Frame::data(bytes)))
                } else {
                    trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(*trailers)))
                }
            }
            BodyInner::Chunks {
                chunks,
                trailers,
                remaining_len,
            } => {
                if let Some(bytes) = chunks.pop_front() {
                    *remaining_len = remaining_len.saturating_sub(bytes.len() as u64);
                    Some(Ok(Frame::data(bytes)))
                } else {
                    trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(*trailers)))
                }
            }
            BodyInner::Boxed(inner) => inner.frame().await,
        }
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<Bytes> for Body {
    fn from(value: Bytes) -> Self {
        Self::replay(value, None)
    }
}

impl From<Vec<u8>> for Body {
    fn from(value: Vec<u8>) -> Self {
        Self::from(Bytes::from(value))
    }
}

impl From<String> for Body {
    fn from(value: String) -> Self {
        Self::from(Bytes::from(value))
    }
}

impl From<&'static str> for Body {
    fn from(value: &'static str) -> Self {
        Self::from(Bytes::from_static(value.as_bytes()))
    }
}

impl From<&'static [u8]> for Body {
    fn from(value: &'static [u8]) -> Self {
        Self::from(Bytes::from_static(value))
    }
}

impl From<hyper::body::Incoming> for Body {
    fn from(value: hyper::body::Incoming) -> Self {
        Self {
            inner: BodyInner::Boxed(value.map_err(BodyError::from).boxed_unsync()),
            file_region: None,
            close_signal: None,
            retained_resource: None,
            pending_trailers: None,
            stream_finished: false,
            trailers_sanitized: false,
            read_timeout_enforced: false,
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Some(signal) = &self.close_signal {
            signal.token.cancel();
        }
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        this.file_region = None;
        if let Some(trailers) = this.pending_trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(*trailers))));
        }
        if this.stream_finished {
            return Poll::Ready(None);
        }
        let poll = match &mut this.inner {
            BodyInner::Empty => Poll::Ready(None),
            BodyInner::Once { bytes, trailers } => {
                if let Some(bytes) = bytes.take() {
                    Poll::Ready(Some(Ok(Frame::data(bytes))))
                } else {
                    Poll::Ready(
                        trailers
                            .take()
                            .map(|trailers| Ok(Frame::trailers(*trailers))),
                    )
                }
            }
            BodyInner::Chunks {
                chunks,
                trailers,
                remaining_len,
            } => {
                if let Some(bytes) = chunks.pop_front() {
                    *remaining_len = remaining_len.saturating_sub(bytes.len() as u64);
                    Poll::Ready(Some(Ok(Frame::data(bytes))))
                } else {
                    Poll::Ready(
                        trailers
                            .take()
                            .map(|trailers| Ok(Frame::trailers(*trailers))),
                    )
                }
            }
            BodyInner::Boxed(inner) => Pin::new(inner).poll_frame(cx),
        };
        match &poll {
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => {
                this.stream_finished = true;
            }
            Poll::Ready(None) => {
                this.stream_finished = true;
            }
            _ => {}
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.pending_trailers.is_none() && (self.stream_finished || self.inner.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl BodyInner {
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Once { bytes, trailers } => bytes.is_none() && trailers.is_none(),
            Self::Chunks {
                chunks, trailers, ..
            } => chunks.is_empty() && trailers.is_none(),
            Self::Boxed(inner) => http_body::Body::is_end_stream(inner),
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self {
            Self::Empty => {
                let mut hint = http_body::SizeHint::new();
                hint.set_exact(0);
                hint
            }
            Self::Once { bytes, .. } => {
                let mut hint = http_body::SizeHint::new();
                let size = bytes.as_ref().map(|bytes| bytes.len() as u64).unwrap_or(0);
                hint.set_exact(size);
                hint
            }
            Self::Chunks { remaining_len, .. } => {
                let mut hint = http_body::SizeHint::new();
                hint.set_exact(*remaining_len);
                hint
            }
            Self::Boxed(inner) => http_body::Body::size_hint(inner),
        }
    }
}

#[derive(Debug)]
/// Writable half of a channel-backed [`Body`].
pub struct Sender {
    inner: Option<ChannelSender<Bytes, BodyError>>,
    close_signal: Arc<BodyCloseSignal>,
}

#[derive(Debug)]
struct LimitedBody {
    inner: Body,
    max_bytes: usize,
    seen: usize,
    exceeded: bool,
}

impl http_body::Body for LimitedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.exceeded {
            return Poll::Ready(None);
        }
        let frame = match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => frame,
            other => return other,
        };
        let data = match frame.into_data() {
            Ok(data) => data,
            Err(frame) => return Poll::Ready(Some(Ok(frame))),
        };
        let next = match self.seen.checked_add(data.len()) {
            Some(next) => next,
            None => {
                self.exceeded = true;
                return Poll::Ready(Some(Err(BodyError::new("response body limit exceeded"))));
            }
        };
        if next > self.max_bytes {
            self.exceeded = true;
            return Poll::Ready(Some(Err(BodyError::new("response body limit exceeded"))));
        }
        self.seen = next;
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.exceeded || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = self.inner.size_hint();
        if let Some(upper) = hint.upper()
            && upper > self.max_bytes as u64
        {
            hint = http_body::SizeHint::new();
        }
        hint
    }
}

impl Sender {
    /// Sends a data frame, waiting for channel capacity.
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), BodyError> {
        match self.inner.as_mut() {
            Some(inner) => inner.send_data(data).await.map_err(BodyError::from),
            None => Err(BodyError::new("body sender closed")),
        }
    }

    /// Attempts to send a data frame without waiting; fails when the channel is
    /// full or the sender is closed.
    pub fn try_send_data(&mut self, data: Bytes) -> Result<(), BodyError> {
        match self.inner.as_mut() {
            Some(inner) => inner
                .try_send(Frame::data(data))
                .map_err(|_| BodyError::new("body channel is full")),
            None => Err(BodyError::new("body sender closed")),
        }
    }

    /// Sends a trailer frame, waiting for channel capacity.
    pub async fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), BodyError> {
        match self.inner.as_mut() {
            Some(inner) => inner.send_trailers(trailers).await.map_err(BodyError::from),
            None => Err(BodyError::new("body sender closed")),
        }
    }

    /// Attempts to send a trailer frame without waiting; fails when the channel
    /// is full or the sender is closed.
    pub fn try_send_trailers(&mut self, trailers: HeaderMap) -> Result<(), BodyError> {
        match self.inner.as_mut() {
            Some(inner) => inner
                .try_send(Frame::trailers(trailers))
                .map_err(|_| BodyError::new("body channel is full")),
            None => Err(BodyError::new("body sender closed")),
        }
    }

    /// Aborts the channel with [`BodyError::aborted`].
    pub fn abort(&mut self) {
        self.abort_with(BodyError::aborted());
    }

    /// Aborts the channel with `error` and closes the sender.
    pub fn abort_with(&mut self, error: BodyError) {
        if let Some(inner) = self.inner.take() {
            inner.abort(error);
        }
    }

    /// Returns whether the receiving [`Body`] has been dropped.
    pub fn is_closed(&self) -> bool {
        self.close_signal.token.is_cancelled()
    }

    /// Resolves when the receiving [`Body`] is dropped.
    pub async fn closed(&self) {
        self.close_signal.token.cancelled().await;
    }
}

/// Collects an entire body into [`Bytes`], converting its error into
/// [`BodyError`].
pub async fn to_bytes<B>(body: B) -> Result<Bytes, BodyError>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<BodyError>,
{
    Ok(body.collect().await.map_err(Into::into)?.to_bytes())
}

#[cfg(test)]
mod tests;
