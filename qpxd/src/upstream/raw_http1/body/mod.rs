use super::response::ResponseBodyKind;
use super::{Http1ConnectionRecycler, Http1ReadLimits, INITIAL_READ_BUF_SIZE};
use crate::http::codec::h1_common::{MAX_CHUNK_LINE_BYTES, parse_header_map, take_crlf_line};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http_body::Frame;
use qpx_http::body::BodyError;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Sleep;

enum BodyState {
    ContentLength { remaining: u64 },
    CloseDelimited,
    Chunked { state: ChunkState },
    Done,
}

enum ChunkState {
    Size,
    Data { remaining: usize },
    CrLf,
    Trailers,
}

pub(super) struct Http1ResponseBody<S> {
    stream: Option<S>,
    buf: BytesMut,
    write_buf: BytesMut,
    state: BodyState,
    pub(super) nominated_trailers: Box<[http::HeaderName]>,
    recycler: Option<Http1ConnectionRecycler<S>>,
    max_frame_size: usize,
    read_limits: Http1ReadLimits,
    read_timer: Option<Pin<Box<Sleep>>>,
    read_timer_armed: bool,
}

impl<S> Http1ResponseBody<S> {
    pub(super) fn new(
        stream: S,
        prefix: BytesMut,
        kind: ResponseBodyKind,
        write_buf: BytesMut,
        recycler: Option<Http1ConnectionRecycler<S>>,
        max_frame_size: usize,
        read_limits: Http1ReadLimits,
    ) -> Self {
        let state = match kind {
            ResponseBodyKind::Empty => BodyState::Done,
            ResponseBodyKind::ContentLength(remaining) => BodyState::ContentLength { remaining },
            ResponseBodyKind::CloseDelimited => BodyState::CloseDelimited,
            ResponseBodyKind::Chunked => BodyState::Chunked {
                state: ChunkState::Size,
            },
        };
        Self {
            stream: Some(stream),
            buf: prefix,
            write_buf,
            state,
            nominated_trailers: Box::default(),
            recycler,
            max_frame_size: max_frame_size.max(1),
            read_limits,
            read_timer: None,
            read_timer_armed: false,
        }
    }

    fn finish(&mut self) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        if self.buf.is_empty()
            && let Some(recycler) = self.recycler.take()
        {
            recycler.recycle(
                stream,
                std::mem::take(&mut self.buf),
                std::mem::take(&mut self.write_buf),
            );
        }
    }

    fn discard(&mut self) {
        self.stream.take();
        self.recycler.take();
    }

    fn is_complete(&self) -> bool {
        self.buf.is_empty()
            && matches!(
                self.state,
                BodyState::Done | BodyState::ContentLength { remaining: 0 }
            )
    }

    fn body_error(message: impl Into<String>) -> BodyError {
        BodyError::new(message)
    }

    fn fail_read(&mut self, error: BodyError) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.state = BodyState::Done;
        self.discard();
        Poll::Ready(Some(Err(error)))
    }
}

impl<S> Drop for Http1ResponseBody<S> {
    fn drop(&mut self) {
        if self.is_complete() {
            self.finish();
        } else {
            self.discard();
        }
    }
}

impl<S> http_body::Body for Http1ResponseBody<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        loop {
            match &mut this.state {
                BodyState::ContentLength { remaining } => {
                    if *remaining == 0 {
                        this.state = BodyState::Done;
                        this.finish();
                        return Poll::Ready(None);
                    }
                    if !this.buf.is_empty() {
                        let take = this
                            .buf
                            .len()
                            .min(*remaining as usize)
                            .min(this.max_frame_size);
                        *remaining -= take as u64;
                        // A split tail, even at zero capacity, would pin the last
                        // frame's allocation in the idle pool. Keep any excess
                        // bytes visible to finish() so they prevent reuse.
                        let frame = if *remaining == 0 && take == this.buf.len() {
                            std::mem::take(&mut this.buf)
                        } else {
                            this.buf.split_to(take)
                        };
                        return Poll::Ready(Some(Ok(Frame::data(frame.freeze()))));
                    }
                    // Bounded read-ahead keeps unexpected bytes from entering the reusable pool.
                    let read_size = (*remaining)
                        .clamp(INITIAL_READ_BUF_SIZE as u64, this.max_frame_size as u64)
                        as usize;
                    match poll_read_with_timeout(this, cx, read_size) {
                        Poll::Ready(Ok(0)) => {
                            this.state = BodyState::Done;
                            this.discard();
                            return Poll::Ready(Some(Err(Self::body_error(
                                "upstream response closed before content-length completed",
                            ))));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(err)) => return this.fail_read(err),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                BodyState::CloseDelimited => {
                    if !this.buf.is_empty() {
                        let take = this.buf.len().min(this.max_frame_size);
                        return Poll::Ready(Some(Ok(Frame::data(
                            this.buf.split_to(take).freeze(),
                        ))));
                    }
                    match poll_read_with_timeout(this, cx, this.max_frame_size) {
                        Poll::Ready(Ok(0)) => {
                            this.state = BodyState::Done;
                            this.discard();
                            return Poll::Ready(None);
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(err)) => return this.fail_read(err),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                BodyState::Chunked { state } => match state {
                    ChunkState::Size => {
                        if let Some(line) = take_crlf_line(&mut this.buf) {
                            let size = parse_chunk_size(&line)?;
                            *state = if size == 0 {
                                ChunkState::Trailers
                            } else {
                                ChunkState::Data { remaining: size }
                            };
                            continue;
                        }
                        if this.buf.len() >= MAX_CHUNK_LINE_BYTES {
                            this.state = BodyState::Done;
                            this.discard();
                            return Poll::Ready(Some(Err(Self::body_error(
                                "HTTP/1 chunk-size line exceeded configured limit",
                            ))));
                        }
                        match poll_read_with_timeout(this, cx, INITIAL_READ_BUF_SIZE) {
                            Poll::Ready(Ok(0)) => {
                                this.state = BodyState::Done;
                                this.discard();
                                return Poll::Ready(Some(Err(Self::body_error(
                                    "upstream connection closed before chunk-size line completed",
                                ))));
                            }
                            Poll::Ready(Ok(_)) => {}
                            Poll::Ready(Err(err)) => return this.fail_read(err),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    ChunkState::Data { remaining } => {
                        if *remaining == 0 {
                            *state = ChunkState::CrLf;
                            continue;
                        }
                        if !this.buf.is_empty() {
                            let take = this.buf.len().min(*remaining).min(this.max_frame_size);
                            *remaining -= take;
                            return Poll::Ready(Some(Ok(Frame::data(
                                this.buf.split_to(take).freeze(),
                            ))));
                        }
                        let read_size = (*remaining).min(this.max_frame_size);
                        match poll_read_with_timeout(this, cx, read_size) {
                            Poll::Ready(Ok(0)) => {
                                this.state = BodyState::Done;
                                this.discard();
                                return Poll::Ready(Some(Err(Self::body_error(
                                    "peer connection closed before chunk payload completed",
                                ))));
                            }
                            Poll::Ready(Ok(_)) => {}
                            Poll::Ready(Err(err)) => return this.fail_read(err),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    ChunkState::CrLf => {
                        if this.buf.len() >= 2 {
                            if &this.buf[..2] != b"\r\n" {
                                this.state = BodyState::Done;
                                this.discard();
                                return Poll::Ready(Some(Err(Self::body_error(
                                    "chunk payload missing trailing CRLF",
                                ))));
                            }
                            this.buf.advance(2);
                            *state = ChunkState::Size;
                            continue;
                        }
                        let read_size = 2usize.saturating_sub(this.buf.len()).max(1);
                        match poll_read_with_timeout(this, cx, read_size) {
                            Poll::Ready(Ok(0)) => {
                                this.state = BodyState::Done;
                                this.discard();
                                return Poll::Ready(Some(Err(Self::body_error(
                                    "upstream connection closed before chunk CRLF completed",
                                ))));
                            }
                            Poll::Ready(Ok(_)) => {}
                            Poll::Ready(Err(err)) => return this.fail_read(err),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    ChunkState::Trailers => {
                        let mut headers = [httparse::EMPTY_HEADER; 128];
                        let limit = this.read_limits.max_header_bytes;
                        match httparse::parse_headers(
                            &this.buf[..this.buf.len().min(limit)],
                            &mut headers,
                        ) {
                            Ok(httparse::Status::Complete((consumed, parsed))) => {
                                let trailers = if parsed.is_empty() {
                                    None
                                } else {
                                    match parse_header_map(parsed) {
                                        Ok(headers) => Some(headers),
                                        Err(err) => {
                                            this.state = BodyState::Done;
                                            this.discard();
                                            return Poll::Ready(Some(Err(Self::body_error(
                                                err.to_string(),
                                            ))));
                                        }
                                    }
                                };
                                this.buf.advance(consumed);
                                this.state = BodyState::Done;
                                this.finish();
                                if let Some(mut trailers) = trailers {
                                    // RFC 9110 §7.6.1 applies the head's Connection options to trailers too.
                                    for name in &this.nominated_trailers {
                                        trailers.remove(name);
                                    }
                                    let removed =
                                        qpx_http::protocol::semantics::sanitize_response_trailers(
                                            &mut trailers,
                                        );
                                    if removed > 0 {
                                        tracing::warn!(
                                            removed,
                                            "dropping forbidden upstream response trailers"
                                        );
                                    }
                                    if !trailers.is_empty() {
                                        return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                                    }
                                }
                                return Poll::Ready(None);
                            }
                            Ok(httparse::Status::Partial) => {
                                if this.buf.len() >= limit {
                                    this.state = BodyState::Done;
                                    this.discard();
                                    return Poll::Ready(Some(Err(Self::body_error(
                                        "HTTP/1 trailer block exceeded configured limit",
                                    ))));
                                }
                                match poll_read_with_timeout(
                                    this,
                                    cx,
                                    INITIAL_READ_BUF_SIZE.min(limit - this.buf.len()),
                                ) {
                                    Poll::Ready(Ok(0)) => {
                                        this.state = BodyState::Done;
                                        this.discard();
                                        return Poll::Ready(Some(Err(Self::body_error(
                                            "upstream connection closed before trailers completed",
                                        ))));
                                    }
                                    Poll::Ready(Ok(_)) => {}
                                    Poll::Ready(Err(err)) => return this.fail_read(err),
                                    Poll::Pending => return Poll::Pending,
                                }
                            }
                            Err(err) => {
                                this.state = BodyState::Done;
                                this.discard();
                                return Poll::Ready(Some(Err(Self::body_error(err.to_string()))));
                            }
                        }
                    }
                },
                BodyState::Done => return Poll::Ready(None),
            }
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        let mut hint = http_body::SizeHint::new();
        if let BodyState::ContentLength { remaining } = self.state {
            hint.set_exact(remaining);
        }
        hint
    }

    fn is_end_stream(&self) -> bool {
        self.is_complete()
    }
}

fn poll_read_with_timeout<S>(
    body: &mut Http1ResponseBody<S>,
    cx: &mut Context<'_>,
    read_size: usize,
) -> Poll<Result<usize, BodyError>>
where
    S: AsyncRead + Unpin,
{
    let Some(stream) = body.stream.as_mut() else {
        return Poll::Ready(Ok(0));
    };
    let read_size = read_size.max(1);
    if body.buf.capacity().saturating_sub(body.buf.len()) < read_size {
        body.buf.reserve(read_size);
    }
    let mut limited = (&mut body.buf).limit(read_size);
    match tokio_util::io::poll_read_buf(Pin::new(stream), cx, &mut limited) {
        Poll::Ready(Ok(n)) => {
            body.read_timer_armed = false;
            Poll::Ready(Ok(n))
        }
        Poll::Ready(Err(err)) => {
            body.read_timer_armed = false;
            Poll::Ready(Err(BodyError::new(err.to_string())))
        }
        Poll::Pending => {
            if !body.read_timer_armed {
                let deadline = tokio::time::Instant::now() + body.read_limits.timeout;
                if let Some(timer) = body.read_timer.as_mut() {
                    timer.as_mut().reset(deadline);
                } else {
                    body.read_timer = Some(Box::pin(tokio::time::sleep_until(deadline)));
                }
                body.read_timer_armed = true;
            }
            if let Some(timer) = body.read_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                body.read_timer_armed = false;
                return Poll::Ready(Err(BodyError::new(
                    "raw HTTP/1 upstream body read timed out",
                )));
            }
            Poll::Pending
        }
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, BodyError> {
    let size_token = line
        .split(|b| *b == b';')
        .next()
        .ok_or_else(|| BodyError::new("invalid chunk-size line"))?;
    let size_str = std::str::from_utf8(size_token)
        .map_err(|err| BodyError::new(err.to_string()))?
        .trim();
    usize::from_str_radix(size_str, 16)
        .map_err(|_| BodyError::new(format!("invalid chunk-size: {size_str}")))
}

#[cfg(test)]
mod tests;
