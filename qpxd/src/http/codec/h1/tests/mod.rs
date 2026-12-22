use super::super::h1_common::MAX_HEADER_BYTES;
use super::*;
use crate::upstream::raw_http1::RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT;
use bytes::Bytes;
use http::Response;
use http_body::Frame;
use hyper::header::{CONNECTION, CONTENT_LENGTH, HeaderValue, TRAILER, TRANSFER_ENCODING};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_observability::RequestHandler;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::{TcpListener, TcpStream};

#[cfg(test)]
mod interim;

#[cfg(test)]
mod raw_relay;

#[cfg(test)]
mod request_head;

#[cfg(test)]
mod request_rejection;

#[cfg(test)]
mod static_response;

#[cfg(test)]
mod tcp_and_limits;

struct StalledContinueWriter {
    stall_write: bool,
}

impl tokio::io::AsyncWrite for StalledContinueWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.stall_write {
            Poll::Pending
        } else {
            Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn finalized_response(method: &Method, status: StatusCode) -> OwnerResponse<Body> {
    let response = Response::builder()
        .status(status)
        .header(CONTENT_LENGTH, "7")
        .header(TRAILER, "x-end")
        .body(Body::from("payload"))
        .expect("response");
    crate::http::protocol::l7::finalize_response_for_request(
        method,
        Version::HTTP_11,
        "qpx",
        OwnerResponse::from_http(response),
        false,
    )
}

async fn bind_loopback() -> (TcpListener, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    (listener, addr)
}

/// The common egress shape: a GET response with no interim heads, keep-alive,
/// and the default read/write timeouts.
async fn send_get_response(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    response: Response<Body>,
    head_buf: &mut BytesMut,
) -> bool {
    send_http1_response_with_interim(
        writer,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        head_buf,
    )
    .await
    .expect("send response")
}

struct PendingThenDataBody {
    state: u8,
}

impl http_body::Body for PendingThenDataBody {
    type Data = Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.state {
            0 => {
                self.state = 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            1 => {
                self.state = 2;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"delayed")))))
            }
            _ => Poll::Ready(None),
        }
    }
}

struct CompleteAfterDataBody {
    emitted: bool,
}

impl http_body::Body for CompleteAfterDataBody {
    type Data = Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        assert!(!self.emitted, "completed body must not be polled again");
        self.emitted = true;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"complete")))))
    }

    fn is_end_stream(&self) -> bool {
        self.emitted
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(if self.emitted { 0 } else { 8 })
    }
}

struct OneFrameThenEofBody {
    emitted: bool,
}

impl http_body::Body for OneFrameThenEofBody {
    type Data = Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.emitted {
            Poll::Ready(None)
        } else {
            self.emitted = true;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"complete")))))
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(if self.emitted { 0 } else { 8 })
    }
}

#[derive(Clone)]
struct StaticInterimService;

impl RequestHandler<Request<Body>> for StaticInterimService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        let interim = vec![InterimResponseHead::new(
            StatusCode::from_u16(103).expect("103"),
            {
                let mut headers = HeaderMap::new();
                headers.insert(
                    hyper::header::LINK,
                    HeaderValue::from_static("</app.css>; rel=preload; as=style"),
                );
                headers.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
                headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
                headers.insert(
                    hyper::header::TRAILER,
                    HeaderValue::from_static("x-trailer"),
                );
                headers
            },
        )];
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, "2")
            .body(Body::from("OK"))
            .expect("response");
        response.extensions_mut().insert(interim);
        Ok(OwnerResponse::from_http(response))
    }
}

/// Wrap the legacy head/body arguments in the owner the static writer takes.
fn owned_static_response(
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
) -> OwnerResponse<Bytes> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    OwnerResponse::from_http(response)
}

async fn send_static_response_wire(
    method: &Method,
    response: OwnerResponse<Bytes>,
) -> (Vec<u8>, bool) {
    let (listener, address) = bind_loopback().await;
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let keep_alive = send_static_http1_response(
        &mut server,
        method,
        response,
        true,
        Duration::from_secs(30),
        &mut BytesMut::new(),
    )
    .await
    .expect("send static response");
    drop(server);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.expect("read response");
    (wire, keep_alive)
}

/// The content-length field lines of a response head.
fn content_length_lines(head: &[u8]) -> Vec<String> {
    std::str::from_utf8(head)
        .expect("ASCII head")
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_string)
        .collect()
}

async fn check_raw_relay_with_interim(with_interim: bool) {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let upstream_server = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.expect("accept upstream");
        stream.write_all(b"BODYNEXT").await.expect("write upstream");
    });
    let upstream = TcpStream::connect(upstream_addr)
        .await
        .expect("connect upstream");

    let parsed = [
        httparse::Header {
            name: "Content-Length",
            value: b"4",
        },
        httparse::Header {
            name: "x-Mixed",
            value: b"kept-\xff",
        },
        httparse::Header {
            name: "Set-Cookie",
            value: b"raw=1",
        },
        httparse::Header {
            name: "Set-Cookie",
            value: b"raw=2",
        },
    ];
    let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
        &parsed,
        &Method::GET,
        StatusCode::OK,
        Version::HTTP_11,
    )
    .expect("raw response head");
    raw_head.finalize("qpx");
    let mut expected_final = raw_head.serialized_http11_head().to_vec();
    expected_final.extend_from_slice(b"BODY");

    let (recycled_tx, mut recycled_rx) = tokio::sync::mpsc::unbounded_channel();
    let relay = crate::upstream::raw_http1::RawHttp1ResponseRelay {
        interim: if with_interim {
            ordered_interim_heads()
        } else {
            Vec::new()
        },
        raw: Arc::new(raw_head),
        max_header_bytes: MAX_HEADER_BYTES,
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(upstream),
        read_buf: BytesMut::new(),
        write_buf: BytesMut::new(),
        recycler: Some(crate::upstream::raw_http1::Http1ConnectionRecycler::new(
            move |stream, read_buf, _write_buf| {
                recycled_tx
                    .send((stream, read_buf))
                    .expect("send recycled connection");
            },
        )),
        active_permit: None,
    };

    let downstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind downstream");
    let downstream_addr = downstream_listener
        .local_addr()
        .expect("downstream address");
    let downstream_server = tokio::spawn(async move {
        let (mut stream, _) = downstream_listener
            .accept()
            .await
            .expect("accept downstream");
        let mut head_buf = BytesMut::new();
        let (keep_alive, reusable) = send_raw_http1_response_relay_with_interim(
            &mut stream,
            Version::HTTP_11,
            &Method::GET,
            relay,
            true,
            Duration::from_secs(30),
            &mut head_buf,
        )
        .await
        .expect("relay response");
        assert!(keep_alive);
        assert!(reusable.is_none());
    });

    let mut downstream = TcpStream::connect(downstream_addr)
        .await
        .expect("connect downstream");
    let mut encoded = Vec::new();
    downstream
        .read_to_end(&mut encoded)
        .await
        .expect("read downstream");
    downstream_server.await.expect("downstream task");
    upstream_server.await.expect("upstream task");
    if with_interim {
        assert_ordered_interim_wire(&encoded);
    }
    let final_offset = encoded
        .windows(b"HTTP/1.1 200 OK".len())
        .position(|w| w == b"HTTP/1.1 200 OK")
        .unwrap();
    assert_eq!(&encoded[final_offset..], expected_final);
    assert!(encoded.ends_with(b"\r\n\r\nBODY"));

    let (mut recycled, read_buf) = tokio::time::timeout(Duration::from_secs(1), recycled_rx.recv())
        .await
        .expect("recycle timeout")
        .expect("recycled connection");
    assert!(read_buf.is_empty());
    let mut next = [0_u8; 4];
    recycled
        .read_exact(&mut next)
        .await
        .expect("read pipelined bytes");
    assert_eq!(&next, b"NEXT");
}

#[tokio::test]
async fn send_http1_response_sanitizes_forbidden_trailer_declarations() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
    trailers.insert("authorization", HeaderValue::from_static("Bearer secret"));
    trailers.insert("set-cookie", HeaderValue::from_static("sid=1"));
    trailers.insert("x-checksum", HeaderValue::from_static("abc"));
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::replay(Bytes::new(), Some(trailers)))
        .expect("response");

    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();
    send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        false,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send response");
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("trailer: x-checksum"));
    assert!(lower.contains("x-checksum: abc"));
    for forbidden in ["content-length: 99", "authorization", "set-cookie"] {
        assert!(!lower.contains(forbidden), "leaked {forbidden}: {text}");
    }
}

/// Shared egress check for finalized 204/205/304 owner responses: the body is
/// discarded, the head carries the status-specific framing, and reuse is checked
/// only where the original test required it.
async fn assert_finalized_no_body_egress(
    method: &Method,
    status: StatusCode,
    expected_lengths: &[&str],
    expect_keep_alive: Option<bool>,
    check_trailer_absent: bool,
) {
    let response = finalized_response(method, status);
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        method,
        response,
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send response");
    if let Some(expected) = expect_keep_alive {
        assert_eq!(keep_alive, expected, "{method} {status}");
    }
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(
        raw.starts_with(format!("HTTP/1.1 {}", status.as_u16()).as_bytes()),
        "{method} {status}: {raw:?}"
    );
    let expected = expected_lengths
        .iter()
        .map(|line| (*line).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(content_length_lines(&raw), expected, "{method} {status}");
    if check_trailer_absent {
        assert!(
            !raw.windows(b"Trailer:".len())
                .any(|window| window == b"Trailer:"),
            "{method} {status}: {raw:?}"
        );
    }
    assert!(raw.ends_with(b"\r\n\r\n"), "{method} {status}: {raw:?}");
}

#[tokio::test]
async fn finalized_no_body_statuses_carry_status_specific_http1_framing() {
    for (method, status, expected_lengths, expect_keep_alive, check_trailer_absent) in [
        (&Method::HEAD, StatusCode::NO_CONTENT, &[][..], None, true),
        (
            &Method::GET,
            StatusCode::RESET_CONTENT,
            &["content-length: 0"][..],
            Some(true),
            false,
        ),
        (
            &Method::GET,
            StatusCode::NOT_MODIFIED,
            &["content-length: 7"][..],
            None,
            true,
        ),
    ] {
        assert_finalized_no_body_egress(
            method,
            status,
            expected_lengths,
            expect_keep_alive,
            check_trailer_absent,
        )
        .await;
    }
}

#[tokio::test]
async fn successful_connect_205_omits_content_length_at_http1_egress() {
    let response = Response::builder()
        .status(StatusCode::RESET_CONTENT)
        .header(CONTENT_LENGTH, "7")
        .body(Body::empty())
        .expect("response");
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::CONNECT,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send CONNECT response");
    drop(write_half);
    drop(read_half);

    assert!(!keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert!(content_length_lines(&raw).is_empty());
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn send_http1_no_body_status_removes_trailer_metadata() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::RESET_CONTENT)
        .header(CONTENT_LENGTH, "7")
        .header(TRAILER, "x-end")
        .body(Body::empty())
        .expect("response");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_get_response(&mut write_half, response, &mut head_buf).await;
    drop(write_half);
    drop(read_half);

    assert!(keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 205"));
    assert!(!text.contains("Content-Length:"));
    assert!(!text.contains("Trailer:"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[tokio::test]
async fn send_http1_response_stops_when_response_body_limit_is_exceeded() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::from("abcde").limit_bytes(4))
        .expect("response");
    let mut head_buf = BytesMut::new();

    let err = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect_err("response body cap should fail the send");
    drop(write_half);
    drop(read_half);

    assert!(err.to_string().contains("response body limit exceeded"));
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 200"));
    assert!(!text.ends_with("abcde"));
}

#[derive(Clone)]
struct CountingService {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl CountingService {
    fn new() -> (Self, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        (
            Self {
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

impl RequestHandler<Request<Body>> for CountingService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(OwnerResponse::from_http(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, "2")
                .body(Body::from("OK"))
                .expect("response"),
        ))
    }
}

async fn read_http1_response_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let read = stream.read(&mut chunk).await.expect("read response head");
        assert_ne!(read, 0, "connection ended before response head");
        raw.extend_from_slice(&chunk[..read]);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    raw
}

/// Serve one raw head followed by a valid pipelined request and assert the
/// head is rejected with `expected_status`, the connection closes, and the
/// service is never reached.
async fn assert_served_head_rejected(head: &str, expected_status: &str) {
    let (service, calls) = CountingService::new();
    let (listener, addr) = bind_loopback().await;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let _ = serve_http1_with_interim(socket, service, Duration::from_secs(5)).await;
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let pipelined =
        format!("{head}GET /second HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n");
    stream
        .write_all(pipelined.as_bytes())
        .await
        .expect("write pipelined requests");

    let text = String::from_utf8(read_http1_response_head(&mut stream).await)
        .expect("response head is ASCII");
    assert!(
        text.starts_with(expected_status),
        "expected {expected_status} for {head:?}, got {text:?}"
    );
    assert!(text.contains("Connection: close"), "{head:?}: {text:?}");

    // The server closes after the rejected head; the pipelined request must not
    // receive a second response. Closing with unread request bytes queued can
    // surface as an abrupt close instead of a clean EOF.
    let rest = tokio::time::timeout(Duration::from_secs(2), read_to_close(&mut stream))
        .await
        .expect("connection remained open after rejected head");
    assert!(
        !rest.windows(12).any(|window| window == b"HTTP/1.1 200"),
        "pipelined request must not receive a second response for {head:?}"
    );
    server.await.expect("server task");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "rejected head {head:?} must not reach the service"
    );
}

fn ordered_interim_heads() -> Vec<InterimResponseHead> {
    let mut headers = HeaderMap::new();
    for value in ["</one>; rel=preload", "</two>; rel=preload"] {
        headers.append("link", HeaderValue::from_static(value));
    }
    for value in ["a=1", "b=2"] {
        headers.append("set-cookie", HeaderValue::from_static(value));
    }
    headers.insert("x-opaque", HeaderValue::from_bytes(b"opaque-\xff").unwrap());
    headers.insert(CONNECTION, HeaderValue::from_static("x-private"));
    headers.insert("x-private", HeaderValue::from_static("remove-me"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert("trailer", HeaderValue::from_static("x-trailer"));
    vec![
        InterimResponseHead::new(StatusCode::CONTINUE, HeaderMap::new()),
        InterimResponseHead::new(StatusCode::EARLY_HINTS, headers.clone()),
        InterimResponseHead::new(StatusCode::EARLY_HINTS, headers),
    ]
}

fn assert_ordered_interim_wire(raw: &[u8]) {
    let expected = b"HTTP/1.1 100 Continue\r\n\r\n";
    assert!(raw.starts_with(expected));
    let mut remaining = &raw[expected.len()..];
    for _ in 0..2 {
        assert!(remaining.starts_with(b"HTTP/1.1 103 Early Hints\r\n"));
        let end = remaining.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = &remaining[..end];
        for field in [
            b"link: </one>; rel=preload\r\nlink: </two>; rel=preload\r\n".as_slice(),
            b"set-cookie: a=1\r\nset-cookie: b=2\r\n",
            b"x-opaque: opaque-\xff\r\n",
        ] {
            assert!(
                head.windows(field.len()).any(|w| w == field),
                "missing {field:?} in {head:?}"
            );
        }
        for removed in [
            "Connection:",
            "X-Private:",
            "Content-Length:",
            "Transfer-Encoding:",
            "Trailer:",
        ] {
            assert!(
                !head
                    .windows(removed.len())
                    .any(|w| w.eq_ignore_ascii_case(removed.as_bytes()))
            );
        }
        remaining = &remaining[end..];
    }
    assert!(remaining.starts_with(b"HTTP/1.1 200 OK\r\n"));
}

async fn send_owned_h1_response(
    method: Method,
    response: Response<Body>,
    interim: &[InterimResponseHead],
) -> Vec<u8> {
    let (mut client, mut server) = tokio::io::duplex(8192);
    send_http1_response_with_interim(
        &mut server,
        Version::HTTP_11,
        &method,
        OwnerResponse::from_http(response),
        interim,
        true,
        Duration::from_secs(1),
        Duration::from_secs(30),
        &mut BytesMut::new(),
    )
    .await
    .expect("send owned response");
    drop(server);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.expect("read response");
    wire
}

async fn assert_owner_raw_head_wire(placeholder_lengths: &[&'static str]) {
    let (mut client, server) = tokio::io::duplex(8192);
    let (read_half, mut write_half) = tokio::io::split(server);
    let parsed = [
        httparse::Header {
            name: "Content-Length",
            value: b"4",
        },
        httparse::Header {
            name: "Connection",
            value: b"X-Hop",
        },
        httparse::Header {
            name: "X-Hop",
            value: b"discard",
        },
        httparse::Header {
            name: "Content-Type",
            value: b"text/plain",
        },
    ];
    let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
        &parsed,
        &Method::GET,
        StatusCode::OK,
        Version::HTTP_11,
    )
    .expect("raw response head");
    raw_head.finalize("qpx");
    let mut expected_final = b"HTTP/1.1 200 OK\r\n".to_vec();
    expected_final.extend_from_slice(raw_head.header_lines());
    expected_final.extend_from_slice(b"\r\nbody");
    let mut response = Response::new(Body::from("body"));
    for value in placeholder_lengths {
        response
            .headers_mut()
            .append(CONTENT_LENGTH, HeaderValue::from_static(value));
    }
    response.extensions_mut().insert(Arc::new(raw_head));
    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &ordered_interim_heads(),
        true,
        Duration::from_secs(1),
        Duration::from_secs(30),
        &mut BytesMut::new(),
    )
    .await
    .expect("send owned raw-head response");
    assert!(keep_alive);
    drop(write_half);
    drop(read_half);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.unwrap();
    assert_ordered_interim_wire(&wire);
    let final_start = wire
        .windows(b"HTTP/1.1 200 OK\r\n".len())
        .position(|window| window == b"HTTP/1.1 200 OK\r\n")
        .expect("final response after interim heads");
    assert_eq!(&wire[final_start..], expected_final);
    let text = String::from_utf8_lossy(&wire);
    assert!(text.contains("Content-Length: 4\r\n"));
    assert!(text.contains("Content-Type: text/plain\r\n"));
    assert!(text.contains("Proxy-Status: qpx\r\n"));
    assert!(text.contains("Via: 1.1 qpx\r\n"));
    assert!(!text.contains("X-Hop:"));
    assert!(text.ends_with("\r\n\r\nbody"));
}

/// Cases shared by the codec-direct and relay paths: a nominated
/// Content-Length framing decides keep-alive.
fn connection_nominated_length_cases() -> Vec<(Method, StatusCode, &'static str, &'static str, bool)>
{
    vec![
        (Method::GET, StatusCode::OK, "4", "body", false),
        (Method::GET, StatusCode::OK, "0", "", false),
        (Method::HEAD, StatusCode::OK, "7", "", true),
        (Method::GET, StatusCode::NOT_MODIFIED, "7", "", true),
    ]
}

fn assert_connection_nominated_egress(text: &str, body: &str, keep_alive: bool) {
    assert!(!text.contains("Content-Length:"), "{text}");
    assert!(!text.contains("Transfer-Encoding:"), "{text}");
    assert_eq!(
        text.contains("Connection: close\r\n"),
        !keep_alive,
        "{text}"
    );
    assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
}

#[tokio::test]
async fn direct_raw_http1_connection_nominated_content_length_closes_downstream() {
    for (method, status, length, body, expected_keep_alive) in connection_nominated_length_cases() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let upstream_addr = upstream_listener.local_addr().expect("upstream address");
        let upstream_body = body.to_owned();
        let upstream_server = tokio::spawn(async move {
            let (mut stream, _) = upstream_listener.accept().await.expect("accept upstream");
            stream
                .write_all(upstream_body.as_bytes())
                .await
                .expect("write upstream body");
        });
        let upstream = TcpStream::connect(upstream_addr)
            .await
            .expect("connect upstream");
        let parsed = [
            httparse::Header {
                name: "Content-Length",
                value: length.as_bytes(),
            },
            httparse::Header {
                name: "Connection",
                value: b"Content-Length",
            },
        ];
        let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
            &parsed,
            &method,
            status,
            Version::HTTP_11,
        )
        .expect("raw response head");
        raw_head.finalize("qpx");
        let relay = crate::upstream::raw_http1::RawHttp1ResponseRelay {
            interim: Vec::new(),
            raw: Arc::new(raw_head),
            max_header_bytes: MAX_HEADER_BYTES,
            response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            stream: Some(upstream),
            read_buf: BytesMut::new(),
            write_buf: BytesMut::new(),
            recycler: None,
            active_permit: None,
        };

        let downstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind downstream");
        let downstream_addr = downstream_listener
            .local_addr()
            .expect("downstream address");
        let downstream_server = tokio::spawn(async move {
            let (mut stream, _) = downstream_listener
                .accept()
                .await
                .expect("accept downstream");
            let mut head_buf = BytesMut::new();
            let (keep_alive, reusable) = send_raw_http1_response_relay_with_interim(
                &mut stream,
                Version::HTTP_11,
                &method,
                relay,
                true,
                Duration::from_secs(30),
                &mut head_buf,
            )
            .await
            .expect("relay response");
            assert_eq!(
                keep_alive, expected_keep_alive,
                "{method} {status}, Content-Length: {length}"
            );
            assert!(reusable.is_some());
        });

        let mut downstream = TcpStream::connect(downstream_addr)
            .await
            .expect("connect downstream");
        let mut encoded = Vec::new();
        downstream
            .read_to_end(&mut encoded)
            .await
            .expect("read response");
        downstream_server.await.expect("downstream task");
        upstream_server.await.expect("upstream task");
        let text = String::from_utf8(encoded).expect("UTF-8 response");
        assert_connection_nominated_egress(&text, body, expected_keep_alive);
    }
}

async fn read_http1_response_text(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("response read timed out")
            .expect("response read");
        assert_ne!(read, 0, "connection closed before a full response");
        raw.extend_from_slice(&chunk[..read]);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    // CountingService always sends Content-Length: 2.
    while !raw.ends_with(b"OK") {
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("response body timed out")
            .expect("response body read");
        assert_ne!(read, 0, "connection closed mid-body");
        raw.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8(raw).expect("utf8")
}

/// Read until the peer closes, tolerating the Windows abrupt-close kinds
/// (WSAECONNABORTED surfaces as ConnectionAborted instead of a clean EOF).
async fn read_to_close(stream: &mut TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw).await {
        Ok(_) => {}
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        Err(err) => panic!("read close: {err}"),
    }
    raw
}

#[tokio::test]
async fn serve_http1_tcp_connection_age_cap_bounds_connection_lifetime() {
    enum Client {
        /// An already-expired connection processes nothing: the first request
        /// head is parsed, then the connection closes without a single
        /// response byte.
        ExpiredBeforeRequest,
        /// A live connection serves requests until the cap passes, then closes
        /// instead of looping: the in-flight request completes, the next one
        /// does not.
        SecondRequestAfterCap,
        /// Idle keep-alive must expire at the cap without any further client
        /// bytes.
        IdleKeepAlive,
        /// A trickled partial head must not extend the age cap: the inner
        /// per-read timeout is rearmed on every byte, so without an absolute
        /// outer deadline the connection would stay open indefinitely.
        TrickledHead,
    }

    struct Case {
        client: Client,
        /// Header read timeout; far above the cap for the idle and trickle rows
        /// so only the age cap can close the connection.
        header_timeout: Duration,
        /// How long before "now" the connection is considered to have started.
        started_ago: Duration,
        max_duration: Duration,
    }

    let cases = [
        Case {
            client: Client::ExpiredBeforeRequest,
            header_timeout: Duration::from_secs(1),
            started_ago: Duration::from_secs(60),
            max_duration: Duration::from_millis(1),
        },
        Case {
            client: Client::SecondRequestAfterCap,
            header_timeout: Duration::from_secs(1),
            started_ago: Duration::ZERO,
            max_duration: Duration::from_millis(50),
        },
        Case {
            client: Client::IdleKeepAlive,
            header_timeout: Duration::from_secs(30),
            started_ago: Duration::ZERO,
            max_duration: Duration::from_millis(100),
        },
        Case {
            client: Client::TrickledHead,
            header_timeout: Duration::from_secs(30),
            started_ago: Duration::ZERO,
            max_duration: Duration::from_millis(150),
        },
    ];

    for Case {
        client,
        header_timeout,
        started_ago,
        max_duration,
    } in cases
    {
        let (service, hits) = CountingService::new();
        let (listener, addr) = bind_loopback().await;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            serve_http1_tcp_with_interim_and_capacity(
                socket,
                Bytes::new(),
                service,
                Http1ReadLimits::new(header_timeout, MAX_HEADER_BYTES),
                Duration::from_secs(30),
                16,
                Some(ConnectionAgeLimit {
                    started: std::time::Instant::now() - started_ago,
                    max_duration,
                }),
            )
            .await
            .expect("serve");
        });

        let first = b"GET /first HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n";
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        match client {
            Client::ExpiredBeforeRequest => {
                stream
                    .write_all(
                        b"GET / HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .await
                    .expect("write request");
                let raw = read_to_close(&mut stream).await;
                assert!(raw.is_empty(), "expired connection must not respond");
            }
            Client::SecondRequestAfterCap => {
                stream.write_all(first).await.expect("write first");
                let text = read_http1_response_text(&mut stream).await;
                assert!(text.contains("HTTP/1.1 200"), "{text}");
                tokio::time::sleep(Duration::from_millis(300)).await;
                // Generous margin over the 50 ms cap; well under the 1 s idle
                // timeout, so only the age cap can close this connection.
                stream
                    .write_all(
                        b"GET /second HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .await
                    .expect("write second");
                let raw = read_to_close(&mut stream).await;
                assert!(
                    !raw.windows(9).any(|window| window == b"HTTP/1.1 "),
                    "expired connection must not serve another request: {raw:?}"
                );
            }
            Client::IdleKeepAlive => {
                stream.write_all(first).await.expect("write first");
                let text = read_http1_response_text(&mut stream).await;
                assert!(text.contains("HTTP/1.1 200"), "{text}");
                // Send nothing more: the server must close on its own at the
                // age cap (asserted within ~2 s), well before the 30 s header
                // timeout.
                tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .expect("idle keep-alive must expire at the age cap")
                    .expect("server task");
                // The peer closed: further reads observe EOF.
                let mut buf = [0u8; 1];
                let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .expect("close read timed out")
                    .expect("read");
                assert_eq!(n, 0, "idle connection must be closed at the cap");
            }
            Client::TrickledHead => {
                stream.write_all(first).await.expect("write first");
                let text = read_http1_response_text(&mut stream).await;
                assert!(text.contains("HTTP/1.1 200"), "{text}");
                assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

                // Trickle a second head one byte at a time; each write is well
                // under both the header timeout and the remaining cap, so only
                // an absolute deadline can close the connection.
                let partial =
                    b"GET /second HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n";
                let trickle = tokio::spawn(async move {
                    for byte in partial.iter() {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        if stream.write_all(std::slice::from_ref(byte)).await.is_err() {
                            break;
                        }
                    }
                });
                tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .expect("trickled head must not extend the age cap")
                    .expect("server task");
                trickle.abort();
                assert_eq!(
                    hits.load(std::sync::atomic::Ordering::Relaxed),
                    1,
                    "partial trickled request must never be dispatched"
                );
            }
        }
    }
}

fn request_head_with_total_bytes(total_bytes: usize) -> Vec<u8> {
    let prefix = b"GET / HTTP/1.1\r\nHost: example.test\r\nX-Large: ";
    let suffix = b"\r\n\r\n";
    assert!(total_bytes >= prefix.len() + suffix.len());
    let mut request = Vec::with_capacity(total_bytes);
    request.extend_from_slice(prefix);
    request.resize(total_bytes - suffix.len(), b'x');
    request.extend_from_slice(suffix);
    assert_eq!(request.len(), total_bytes);
    request
}
