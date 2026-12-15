use super::response::ResponseBodyKind;
use super::{
    Http1ConnectionRecycler, INITIAL_READ_BUF_SIZE, MAX_EMITTED_BODY_FRAME_SIZE, MAX_HEADER_BYTES,
    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
};
use crate::http::codec::h1_common::{parse_header_map, take_crlf_line};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http_body::Frame;
use qpx_http::body::BodyError;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Duration, Sleep};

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
    recycler: Option<Http1ConnectionRecycler<S>>,
    max_frame_size: usize,
    read_timeout: Duration,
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
    ) -> Self {
        Self::new_with_max_frame_size(
            stream,
            prefix,
            kind,
            write_buf,
            recycler,
            MAX_EMITTED_BODY_FRAME_SIZE,
        )
    }

    pub(super) fn new_with_max_frame_size(
        stream: S,
        prefix: BytesMut,
        kind: ResponseBodyKind,
        write_buf: BytesMut,
        recycler: Option<Http1ConnectionRecycler<S>>,
        max_frame_size: usize,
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
            recycler,
            max_frame_size: max_frame_size.max(1),
            read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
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
                        if this.buf.len() >= MAX_HEADER_BYTES {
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
                        match httparse::parse_headers(this.buf.as_ref(), &mut headers) {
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
                                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                                }
                                return Poll::Ready(None);
                            }
                            Ok(httparse::Status::Partial) => {
                                if this.buf.len() >= MAX_HEADER_BYTES {
                                    this.state = BodyState::Done;
                                    this.discard();
                                    return Poll::Ready(Some(Err(Self::body_error(
                                        "HTTP/1 trailer block exceeded configured limit",
                                    ))));
                                }
                                match poll_read_with_timeout(this, cx, INITIAL_READ_BUF_SIZE) {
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
                let deadline = tokio::time::Instant::now() + body.read_timeout;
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
mod tests {
    use super::*;
    use http_body::Body as _;
    use http_body_util::BodyExt as _;
    use std::future::poll_fn;
    use tokio::io::AsyncWriteExt as _;

    #[tokio::test]
    async fn immediately_ready_body_read_does_not_allocate_timeout_timer() {
        let (mut upstream, proxy) = tokio::io::duplex(64);
        upstream.write_all(b"body").await.expect("write body");
        let mut body = Http1ResponseBody::new(
            proxy,
            BytesMut::new(),
            ResponseBodyKind::ContentLength(4),
            BytesMut::new(),
            None,
        );

        let frame = body
            .frame()
            .await
            .expect("body frame")
            .expect("read body frame");

        assert_eq!(frame.into_data().expect("data frame"), b"body"[..]);
        assert!(body.read_timer.is_none());
        assert!(!body.read_timer_armed);
    }

    #[tokio::test]
    async fn buffered_body_is_emitted_in_fair_bounded_frames() {
        let (_upstream, proxy) = tokio::io::duplex(64);
        let body_bytes = MAX_EMITTED_BODY_FRAME_SIZE * 2 + 7;
        let mut body = Http1ResponseBody::new(
            proxy,
            BytesMut::from(vec![b'x'; body_bytes].as_slice()),
            ResponseBodyKind::ContentLength(body_bytes as u64),
            BytesMut::new(),
            None,
        );

        for expected in [MAX_EMITTED_BODY_FRAME_SIZE, MAX_EMITTED_BODY_FRAME_SIZE, 7] {
            let frame = body
                .frame()
                .await
                .expect("body frame")
                .expect("valid body frame")
                .into_data()
                .expect("data frame");
            assert_eq!(frame.len(), expected);
            if body.is_end_stream() {
                assert!(frame.is_unique(), "idle read buffer still owns final frame");
            }
        }
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn transport_frame_limit_caps_each_upstream_read() {
        const FRAME_LIMIT: usize = 4096;
        let body_bytes = FRAME_LIMIT * 3;
        let (mut upstream, proxy) = tokio::io::duplex(body_bytes * 2);
        upstream
            .write_all(&vec![b'x'; body_bytes])
            .await
            .expect("write body");
        let mut prefix = BytesMut::with_capacity(body_bytes * 2);
        prefix.clear();
        let mut body = Http1ResponseBody::new_with_max_frame_size(
            proxy,
            prefix,
            ResponseBodyKind::ContentLength(body_bytes as u64),
            BytesMut::new(),
            None,
            FRAME_LIMIT,
        );

        for _ in 0..3 {
            let frame = body
                .frame()
                .await
                .expect("body frame")
                .expect("valid body frame")
                .into_data()
                .expect("data frame");
            assert_eq!(frame.len(), FRAME_LIMIT);
        }
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn pending_body_read_arms_timeout_timer() {
        let (_upstream, proxy) = tokio::io::duplex(64);
        let mut body = Http1ResponseBody::new(
            proxy,
            BytesMut::new(),
            ResponseBodyKind::ContentLength(4),
            BytesMut::new(),
            None,
        );

        poll_fn(|cx| {
            assert!(Pin::new(&mut body).poll_frame(cx).is_pending());
            assert!(body.read_timer.is_some());
            assert!(body.read_timer_armed);
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn body_read_reuses_timeout_timer_across_pending_reads() {
        let (mut upstream, proxy) = tokio::io::duplex(64);
        let mut body = Http1ResponseBody::new(
            proxy,
            BytesMut::new(),
            ResponseBodyKind::ContentLength(8),
            BytesMut::new(),
            None,
        );

        poll_fn(|cx| {
            assert!(Pin::new(&mut body).poll_frame(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        upstream.write_all(b"body").await.expect("write body");

        let frame = body
            .frame()
            .await
            .expect("body frame")
            .expect("read body frame");

        assert_eq!(frame.into_data().expect("data frame"), b"body"[..]);
        assert!(body.read_timer.is_some());
        assert!(!body.read_timer_armed);
        poll_fn(|cx| {
            assert!(Pin::new(&mut body).poll_frame(cx).is_pending());
            assert!(body.read_timer.is_some());
            assert!(body.read_timer_armed);
            Poll::Ready(())
        })
        .await;
    }

    const LARGE_CHUNK_SIZE: usize = 1024 * 1024;
    const LARGE_CHUNK_COUNT: usize = 1025;
    const LARGE_CHUNK_HEADER: &[u8] = b"100000\r\n";
    const LARGE_CHUNK_FINAL: &[u8] = b"0\r\n\r\n";
    const LARGE_FILL: [u8; 8192] = [b'x'; 8192];

    struct LargeChunkedUpstream {
        chunks_left: usize,
        header_pos: usize,
        payload_remaining: usize,
        crlf_pos: usize,
        final_pos: usize,
    }

    impl LargeChunkedUpstream {
        fn new() -> Self {
            Self {
                chunks_left: LARGE_CHUNK_COUNT,
                header_pos: 0,
                payload_remaining: LARGE_CHUNK_SIZE,
                crlf_pos: 0,
                final_pos: 0,
            }
        }

        fn poll_fill(&mut self, buf: &mut tokio::io::ReadBuf<'_>) {
            while buf.remaining() > 0 {
                if self.chunks_left > 0 {
                    if self.header_pos < LARGE_CHUNK_HEADER.len() {
                        let n = buf
                            .remaining()
                            .min(LARGE_CHUNK_HEADER.len() - self.header_pos);
                        buf.put_slice(&LARGE_CHUNK_HEADER[self.header_pos..self.header_pos + n]);
                        self.header_pos += n;
                        continue;
                    }
                    if self.payload_remaining > 0 {
                        let n = buf
                            .remaining()
                            .min(self.payload_remaining)
                            .min(LARGE_FILL.len());
                        buf.put_slice(&LARGE_FILL[..n]);
                        self.payload_remaining -= n;
                        continue;
                    }
                    if self.crlf_pos < 2 {
                        let tail = b"\r\n";
                        let n = buf.remaining().min(2 - self.crlf_pos);
                        buf.put_slice(&tail[self.crlf_pos..self.crlf_pos + n]);
                        self.crlf_pos += n;
                        continue;
                    }
                    self.chunks_left -= 1;
                    self.header_pos = 0;
                    self.payload_remaining = LARGE_CHUNK_SIZE;
                    self.crlf_pos = 0;
                    continue;
                }
                if self.final_pos < LARGE_CHUNK_FINAL.len() {
                    let n = buf
                        .remaining()
                        .min(LARGE_CHUNK_FINAL.len() - self.final_pos);
                    buf.put_slice(&LARGE_CHUNK_FINAL[self.final_pos..self.final_pos + n]);
                    self.final_pos += n;
                    continue;
                }
                break;
            }
        }
    }

    impl tokio::io::AsyncRead for LargeChunkedUpstream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.poll_fill(buf);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for LargeChunkedUpstream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn chunked_body_streams_past_previous_1gib_cap_with_bounded_memory() {
        let expected = LARGE_CHUNK_SIZE as u64 * LARGE_CHUNK_COUNT as u64;
        assert!(
            expected > 1024 * 1024 * 1024,
            "streaming test must exceed previous 1GiB framing cap"
        );
        let mut body = Http1ResponseBody::new(
            LargeChunkedUpstream::new(),
            BytesMut::new(),
            ResponseBodyKind::Chunked,
            BytesMut::new(),
            None,
        );
        let mut total = 0u64;
        let mut frames = 0u32;
        let mut max_frame = 0usize;
        while let Some(frame) = body.frame().await {
            let frame = frame.expect("chunked body past 1GiB must stream without framing cap");
            if let Some(data) = frame.data_ref() {
                total += data.len() as u64;
                max_frame = max_frame.max(data.len());
                frames += 1;
                assert!(
                    data.len() <= MAX_EMITTED_BODY_FRAME_SIZE,
                    "response frames stay bounded"
                );
            }
        }
        assert_eq!(
            total, expected,
            "all chunked payload bytes must be delivered"
        );
        assert!(frames > 0, "chunked body must emit data frames");
        assert!(
            max_frame <= MAX_EMITTED_BODY_FRAME_SIZE,
            "no frame exceeds the bounded emission size"
        );
    }
}
