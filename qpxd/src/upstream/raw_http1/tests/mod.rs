use super::io::determine_response_body_kind;
use super::response::{
    ParsedResponseHead, RawResponseHeadDeadline, ResponseBodyKind, build_raw_response,
    build_response_with_timeout, read_finalized_raw_response_head_with_interim,
    read_response_head_with_interim,
};
use super::{
    Http1ConnectionRecycler, INITIAL_READ_BUF_SIZE, MAX_HEADER_BYTES,
    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, RawHttp1ResponseHead, UpstreamConnectionClosed,
    send_http1_request_with_interim,
};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::header::{CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use hyper::{HeaderMap, Method, Request, StatusCode, Version};
use qpx_http::body::Body;
use qpx_http::body::to_bytes;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Duration;

#[cfg(test)]
mod connect;

#[cfg(test)]
mod framing;

#[cfg(test)]
mod recycling;

#[cfg(test)]
mod request_wire;

#[cfg(test)]
mod response_head;

#[cfg(test)]
mod timeouts;

fn get_context(proxy_name: &str) -> super::RawHttp1ResponseContext<'_> {
    super::RawHttp1ResponseContext::new(
        &Method::GET,
        Version::HTTP_11,
        proxy_name,
        MAX_HEADER_BYTES,
    )
}

fn build_response<S>(
    stream: S,
    head: ParsedResponseHead,
    prefix: BytesMut,
    write_buf: BytesMut,
    recycler: Option<Http1ConnectionRecycler<S>>,
) -> hyper::Response<Body>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    build_response_with_timeout(
        stream,
        head,
        prefix,
        write_buf,
        recycler,
        super::Http1ReadLimits::new(RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, MAX_HEADER_BYTES),
    )
}

/// The content-length field lines of a written request.
///
/// The field's name is matched case-insensitively, as HTTP requires, and
/// the carriage return of the line ending is not part of the value.
fn content_length_lines(head: &str) -> Vec<String> {
    head.lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_string)
        .collect()
}

/// Writes a request that declares a length of 42 and returns the bytes
/// that reached the wire.
async fn write_request_with_content_length(headers: HeaderMap) -> String {
    let body = Body::replay(Bytes::from(vec![b'x'; 42]), None);
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .body(body)
        .expect("request");
    *request.headers_mut() = headers;
    let mut written = Vec::new();
    let mut head = BytesMut::new();
    super::request::write_http1_request(&mut written, request, &mut head, Duration::from_secs(1))
        .await
        .expect("written request");
    String::from_utf8(written).expect("UTF-8 request")
}

struct RecordingStream {
    input: Bytes,
    offset: usize,
    max_read_capacity: Arc<AtomicUsize>,
    max_read_size: usize,
    pending_after_input: bool,
    read_polls: usize,
}

impl RecordingStream {
    fn new(input: Bytes, max_read_capacity: Arc<AtomicUsize>) -> Self {
        Self {
            input,
            offset: 0,
            max_read_capacity,
            max_read_size: usize::MAX,
            pending_after_input: false,
            read_polls: 0,
        }
    }

    fn segmented(input: Bytes, max_read_size: usize, pending_after_input: bool) -> Self {
        Self {
            input,
            offset: 0,
            max_read_capacity: Arc::new(AtomicUsize::new(0)),
            max_read_size,
            pending_after_input,
            read_polls: 0,
        }
    }
}

impl AsyncRead for RecordingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read_polls += 1;
        this.max_read_capacity
            .fetch_max(buf.remaining(), Ordering::SeqCst);
        if this.offset == this.input.len() && this.pending_after_input {
            return Poll::Pending;
        }
        let remaining = &this.input[this.offset..];
        let len = remaining.len().min(buf.remaining()).min(this.max_read_size);
        buf.put_slice(&remaining[..len]);
        this.offset += len;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RecordingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Regression for the reverse terminate path when the downstream request body
/// ends short of its declared Content-Length (for example an HTTP/3 HEADERS
/// frame with FIN and no DATA that declares a nonzero length). The upstream
/// request head is written first with the declared length; the body is then
/// rejected before `build_response` can install the recycler. A desynchronized
/// upstream connection must therefore be dropped, never returned to the pool.
async fn assert_short_request_body_never_recycles(make_body: impl FnOnce() -> Body) {
    let (stream, mut peer) = tokio::io::duplex(4096);

    // Stand-in origin: consume the request head and respond early with a
    // reusable keep-alive response. It never sees a complete declared body.
    let origin = tokio::spawn(async move {
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut peer, &mut raw, &mut buf).await;
        let _ = peer
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK")
            .await;
        raw
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, "5")
        .body(make_body())
        .expect("request");

    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let recycler = Http1ConnectionRecycler::new(move |_stream, _read_buf, _write_buf| {
        recycled_in_closure.fetch_add(1, Ordering::SeqCst);
    });

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        super::send_http1_request_with_interim_reusable_with_response_body_timeout(
            stream,
            BytesMut::new(),
            BytesMut::new(),
            request,
            recycler,
            RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            super::Http1ReadLimits::new(RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, MAX_HEADER_BYTES),
        ),
    )
    .await
    .expect("short-body upstream send must not hang");

    assert!(
        result.is_err(),
        "a request body short of its declared Content-Length must fail before the response head is read"
    );
    assert_eq!(
        recycled.load(Ordering::SeqCst),
        0,
        "the desynchronized upstream connection must not be returned to the pool"
    );
    let head = origin.await.expect("origin task");
    assert!(
        String::from_utf8_lossy(&head)
            .to_ascii_lowercase()
            .contains("content-length: 5"),
        "the declared request head must still have been written upstream"
    );
}
