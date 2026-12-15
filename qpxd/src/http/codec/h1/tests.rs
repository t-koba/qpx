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

#[tokio::test]
async fn h1_continue_head_keeps_exact_wire_bytes() {
    let (mut reader, mut writer) = tokio::io::duplex(64);
    response::send_continue_head(&mut writer, Duration::from_secs(30))
        .await
        .expect("send continue head");
    drop(writer);

    let mut wire = Vec::new();
    reader
        .read_to_end(&mut wire)
        .await
        .expect("read continue head");
    assert_eq!(wire, b"HTTP/1.1 100 Continue\r\n\r\n");
}

#[tokio::test(start_paused = true)]
async fn h1_continue_write_and_flush_use_response_write_timeout() {
    let config = serde_yaml::from_str("edges: []\nruntime: {idle_timeout_ms: 125}").unwrap();
    let plan = crate::runtime::RuntimeState::compile_plan(config).unwrap();
    let idle = plan.limits.timeouts.idle_timeout();
    assert_eq!(idle, Duration::from_millis(125));
    let start = tokio::time::Instant::now();
    let mut writer = StalledContinueWriter { stall_write: true };
    let error = response::send_continue_head(&mut writer, idle)
        .await
        .expect_err("stalled interim write must time out");
    assert_eq!(start.elapsed(), idle);
    assert!(
        error
            .to_string()
            .contains("HTTP/1 response write timed out")
    );

    let mut writer = StalledContinueWriter { stall_write: false };
    let error = response::send_continue_head(&mut writer, idle)
        .await
        .expect_err("stalled interim flush must time out");
    assert!(
        error
            .to_string()
            .contains("HTTP/1 response flush timed out")
    );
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

fn finalized_head_response(status: StatusCode) -> OwnerResponse<Body> {
    finalized_response(&Method::HEAD, status)
}

#[test]
fn request_head_parser_marks_empty_path_absolute_form_options() {
    for (request_line, expected) in [
        ("OPTIONS http://example.test HTTP/1.1", true),
        ("OPTIONS http://example.test?view=all HTTP/1.1", false),
        ("OPTIONS http://example.test/ HTTP/1.1", false),
        ("GET http://example.test HTTP/1.1", false),
        ("OPTIONS * HTTP/1.1", false),
    ] {
        let raw = format!("{request_line}\r\nHost: example.test\r\n\r\n");
        let parsed = try_parse_http1_request_head(raw.as_bytes())
            .expect("parse")
            .expect("complete");
        assert_eq!(
            parsed.empty_path_absolute_options, expected,
            "{request_line}"
        );
    }
}

#[test]
fn request_head_parser_promotes_storage_for_many_headers() {
    let mut raw = b"GET / HTTP/1.1\r\nHost: example.test\r\n".to_vec();
    for index in 0..40 {
        raw.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");

    let parsed = try_parse_http1_request_head(&raw)
        .expect("parse")
        .expect("complete");
    assert_eq!(parsed.headers.len(), 41);

    let exact = request_head_with_total_bytes(MAX_HEADER_BYTES);
    let parsed = try_parse_http1_request_head(&exact)
        .expect("parse exact limit")
        .expect("complete exact limit");
    assert_eq!(parsed.consumed, MAX_HEADER_BYTES);
    let oversized = request_head_with_total_bytes(MAX_HEADER_BYTES + 1);
    let error = try_parse_http1_request_head(&oversized).expect_err("byte limit");
    assert!(
        error
            .downcast_ref::<RequestHeaderFieldsTooLarge>()
            .is_some()
    );
}

#[test]
fn request_head_parser_rejects_bare_lf_line_endings() {
    // RFC 9112 section 2.2: a recipient may recognize a single LF as a line
    // terminator, but qpx's raw head framing must not accept it: a second
    // reader could disagree about where this head ends.
    for raw in [
        &b"POST / HTTP/1.1\nHost: example.test\n\n"[..],
        b"POST / HTTP/1.1\r\nHost: example.test\n\r\n",
        b"POST / HTTP/1.1\r\nHost: example.test\r\n\n",
    ] {
        assert!(
            try_parse_http1_request_head(raw).is_err(),
            "bare LF must not parse as a head: {raw:?}"
        );
    }

    let parsed = try_parse_http1_request_head(b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .expect("valid CRLF head")
        .expect("complete");
    assert_eq!(parsed.consumed, 39);
}

#[test]
fn request_head_parser_rejects_whitespace_before_field_name_colon() {
    // RFC 9112 section 5.1: no whitespace is allowed between the field name
    // and its colon. Accepting it would let two readers select different
    // field lines from the same bytes.
    for raw in [
        &b"POST / HTTP/1.1\r\nHost : example.test\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost\t: example.test\r\n\r\n",
    ] {
        assert!(
            try_parse_http1_request_head(raw).is_err(),
            "whitespace before colon must not parse: {raw:?}"
        );
    }

    let parsed = try_parse_http1_request_head(b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .expect("valid field line")
        .expect("complete");
    assert_eq!(parsed.headers.len(), 1);
}

#[test]
fn request_head_parser_rejects_more_than_maximum_headers() {
    let mut raw = b"GET / HTTP/1.1\r\nHost: example.test\r\n".to_vec();
    for index in 0..MAX_HTTP1_REQUEST_HEADERS {
        raw.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
    }
    raw.extend_from_slice(b"\r\n");

    let error = try_parse_http1_request_head(&raw).expect_err("header limit");
    assert!(
        error
            .downcast_ref::<RequestHeaderFieldsTooLarge>()
            .is_some()
    );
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

#[tokio::test]
async fn serve_http1_with_interim_emits_early_hints() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_with_interim(socket, StaticInterimService, Duration::from_secs(1))
            .await
            .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /asset HTTP/1.1\r\nHost: reverse_edges.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("HTTP/1.1 103"));
    assert!(text.contains("</app.css>; rel=preload; as=style"));
    let interim_head = text.split("HTTP/1.1 200").next().expect("interim head");
    assert!(!interim_head.contains("Content-Length"));
    assert!(!interim_head.contains("Transfer-Encoding"));
    assert!(!interim_head.contains("Trailer"));
    assert!(text.contains("HTTP/1.1 200"));
    assert!(text.ends_with("OK"));
}

#[tokio::test]
async fn tcp_owned_halves_serve_prefetched_http1_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_tcp_with_interim_and_capacity(
            socket,
            Bytes::from_static(
                b"GET /asset HTTP/1.1\r\nHost: reverse_edges.test\r\nConnection: close\r\n\r\n",
            ),
            StaticInterimService,
            Duration::from_secs(1),
            Duration::from_secs(30),
            16,
            None,
        )
        .await
        .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("HTTP/1.1 103"));
    assert!(text.contains("HTTP/1.1 200"));
    assert!(text.ends_with("OK"));
}

#[tokio::test]
async fn serve_http1_with_interim_parse_errors_send_connection_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.expect("accept");
            let _ = serve_http1_with_interim(socket, StaticInterimService, Duration::from_secs(1))
                .await;
        }
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"BAD REQUEST\r\n\r\n")
        .await
        .expect("write malformed request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 400"));
    assert!(text.contains("Connection: close"));

    let mut stream = TcpStream::connect(addr).await.expect("reconnect");
    stream
        .write_all(&request_head_with_total_bytes(MAX_HEADER_BYTES + 1))
        .await
        .expect("write oversized request");
    // An oversized request can leave bytes unread in the socket receive queue.
    // Closing with unread data may produce a TCP reset after the response, so
    // read through the response head instead of requiring a clean EOF.
    let mut raw = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let read = stream.read(&mut chunk).await.expect("read response head");
        assert_ne!(read, 0, "response ended before its header terminator");
        raw.extend_from_slice(&chunk[..read]);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 431"));
    assert!(text.contains("Connection: close"));

    // Bounded post-header read: accept a clean EOF or the TCP reset observed
    // on macOS when closing with unread request bytes queued. The timeout
    // fails a still-open connection instead of passing immediately, and the
    // byte cap bounds the drain if the peer keeps sending.
    tokio::time::timeout(Duration::from_secs(1), async {
        let mut drained: usize = 0;
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(read) => {
                    drained += read;
                    assert!(
                        drained <= 8 * 1024,
                        "peer sent {drained} bytes after 431 header without closing"
                    );
                }
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("read after 431 response: {error}"),
            }
        }
    })
    .await
    .expect("connection remained open after 431 response");
    server.await.expect("server task");
}

#[tokio::test]
async fn request_header_reader_enforces_count_and_byte_limits() {
    let mut request = String::from("GET / HTTP/1.1\r\nHost: example.com\r\n");
    for index in 0..130 {
        request.push_str(&format!("X-Test-{index}: value\r\n"));
    }
    request.push_str("\r\n");
    let mut reader = tokio::io::empty();
    let mut buffer = BytesMut::from(request.as_bytes());
    let error = read_http1_request_head(&mut reader, &mut buffer, Duration::from_secs(1))
        .await
        .expect_err("header count must be capped");
    assert!(
        error
            .downcast_ref::<RequestHeaderFieldsTooLarge>()
            .is_some()
    );

    let exact_request = request_head_with_total_bytes(MAX_HEADER_BYTES);
    let mut exact_reader =
        tokio::io::BufReader::with_capacity(4093, std::io::Cursor::new(exact_request));
    let mut buffer = BytesMut::with_capacity(MAX_HEADER_BYTES * 2);
    let parsed = read_http1_request_head(&mut exact_reader, &mut buffer, Duration::from_secs(5))
        .await
        .expect("read exact-limit head")
        .expect("complete head");
    assert_eq!(parsed.consumed, MAX_HEADER_BYTES);
    assert_eq!(buffer.len(), MAX_HEADER_BYTES);

    let oversized_request = request_head_with_total_bytes(MAX_HEADER_BYTES + 1);
    let mut oversized_reader =
        tokio::io::BufReader::with_capacity(4093, std::io::Cursor::new(oversized_request));
    let mut buffer = BytesMut::with_capacity(MAX_HEADER_BYTES * 2);
    let error = read_http1_request_head(&mut oversized_reader, &mut buffer, Duration::from_secs(5))
        .await
        .expect_err("oversized head");
    assert!(
        error
            .downcast_ref::<RequestHeaderFieldsTooLarge>()
            .is_some()
    );
    assert_eq!(buffer.len(), MAX_HEADER_BYTES);

    let body = vec![b'b'; MAX_HEADER_BYTES + 1];
    let head = format!(
        "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let head_len = head.len();
    let mut buffer = BytesMut::with_capacity(head_len + body.len());
    buffer.extend_from_slice(head.as_bytes());
    buffer.extend_from_slice(&body);
    let mut reader = tokio::io::empty();
    let parsed = read_http1_request_head(&mut reader, &mut buffer, Duration::from_secs(1))
        .await
        .expect("read head with buffered body")
        .expect("complete head");
    assert_eq!(parsed.consumed, head_len);
    assert_eq!(
        parsed.body_kind,
        RequestBodyKind::ContentLength(body.len() as u64)
    );
    assert_eq!(&buffer[parsed.consumed..], body.as_slice());
}

#[tokio::test]
async fn send_http1_response_with_interim_preserves_upgrade_connection_header() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, "upgrade")
        .header(hyper::header::UPGRADE, "websocket")
        .body(Body::empty())
        .expect("response");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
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
    .expect("send response");
    drop(write_half);
    drop(read_half);

    assert!(!keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 101"));
    assert!(text.contains("Connection: upgrade"));
    assert!(!text.contains("Connection: close"));
}

#[tokio::test]
async fn content_length_response_does_not_repoll_completed_body() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "8")
        .body(Body::wrap(CompleteAfterDataBody { emitted: false }))
        .expect("response");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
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
    .expect("send response");
    drop(write_half);
    drop(read_half);

    assert!(keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(raw.ends_with(b"\r\n\r\ncomplete"));
}

#[tokio::test(flavor = "current_thread")]
async fn static_response_recycles_header_storage() {
    let mut retained = Vec::new();
    for _ in 0..64 {
        retained.push(qpx_http::header_pool::take(1));
    }
    let mut headers = HeaderMap::with_capacity(31);
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("2"));
    let expected_capacity = headers.capacity();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let mut head_buf = BytesMut::new();
    let keep_alive = send_static_http1_response(
        &mut server,
        &Method::GET,
        owned_static_response(StatusCode::OK, headers, Bytes::from_static(b"OK")),
        true,
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send static response");
    assert!(keep_alive);

    let recycled = qpx_http::header_pool::take(1);
    assert!(recycled.capacity() >= expected_capacity);
    qpx_http::header_pool::recycle(recycled);
    for map in retained {
        qpx_http::header_pool::recycle(map);
    }

    let mut raw = vec![0; head_buf.len() + 2];
    client.read_exact(&mut raw).await.expect("read response");
    assert!(raw.ends_with(b"OK"));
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

#[tokio::test]
async fn static_response_writes_one_canonical_content_length_line() {
    // RFC 9110 section 8.6: the value a sender writes is one decimal, so
    // a comma list of equal members leaves as one field line whose value
    // is the resolved decimal, and two field lines of that name leave as
    // one as well.
    for values in [vec!["42, 42"], vec!["42", "42"]] {
        let mut headers = HeaderMap::with_capacity(4);
        for value in &values {
            headers.append(CONTENT_LENGTH, HeaderValue::from_str(value).expect("value"));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let mut client = client.expect("connect");
        let (mut server, _) = accepted.expect("accept");
        let mut head_buf = BytesMut::new();
        send_static_http1_response(
            &mut server,
            &Method::GET,
            owned_static_response(StatusCode::OK, headers, Bytes::from_static(&[b'x'; 42])),
            true,
            Duration::from_secs(30),
            &mut head_buf,
        )
        .await
        .expect("send static response");

        let mut raw = vec![0; head_buf.len() + 42];
        client.read_exact(&mut raw).await.expect("read response");
        assert_eq!(content_length_lines(&raw), vec!["content-length: 42"]);
    }
}

#[tokio::test]
async fn finalized_raw_response_head_uses_direct_http1_serialization() {
    let (mut client, server) = tokio::io::duplex(4096);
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
    let mut response = Response::new(Body::from("body"));
    response.extensions_mut().insert(Arc::new(raw_head));
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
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
    .expect("send response");
    drop(write_half);
    drop(read_half);

    assert!(keep_alive);
    let mut encoded = Vec::new();
    client
        .read_to_end(&mut encoded)
        .await
        .expect("read response");
    let text = String::from_utf8(encoded).expect("UTF-8 response");
    assert!(text.contains("Content-Length: 4\r\n"));
    assert!(text.contains("Content-Type: text/plain\r\n"));
    assert!(text.contains("Proxy-Status: qpx\r\n"));
    assert!(text.contains("Via: 1.1 qpx\r\n"));
    assert!(!text.contains("Connection: X-Hop"));
    assert!(!text.contains("X-Hop:"));
    assert!(text.ends_with("\r\n\r\nbody"));
}

#[tokio::test]
async fn direct_content_length_relay_preserves_pipelined_upstream_bytes() {
    check_raw_relay_with_interim(false).await;
}

#[tokio::test]
async fn direct_content_length_relay_reports_upstream_underflow_after_forwarding_prefix() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let upstream_server = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.expect("accept upstream");
        stream.write_all(b"K").await.expect("write upstream prefix");
    });
    let upstream = TcpStream::connect(upstream_addr)
        .await
        .expect("connect upstream");

    let parsed = [httparse::Header {
        name: "Content-Length",
        value: b"4",
    }];
    let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
        &parsed,
        &Method::GET,
        StatusCode::OK,
        Version::HTTP_11,
    )
    .expect("raw response head");
    raw_head.finalize("qpx");
    let mut expected_wire = raw_head.serialized_http11_head().to_vec();
    expected_wire.extend_from_slice(b"OK");

    let recycled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let relay = crate::upstream::raw_http1::RawHttp1ResponseRelay {
        interim: Vec::new(),
        raw: Arc::new(raw_head),
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(upstream),
        read_buf: BytesMut::from(&b"O"[..]),
        write_buf: BytesMut::new(),
        recycler: Some(crate::upstream::raw_http1::Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
        let error = match send_raw_http1_response_relay_with_interim(
            &mut stream,
            Version::HTTP_11,
            &Method::GET,
            relay,
            true,
            Duration::from_secs(30),
            &mut head_buf,
        )
        .await
        {
            Ok(_) => panic!("truncated direct response body must fail"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "response body ended before declared content-length was satisfied"
        );
    });

    let mut downstream = TcpStream::connect(downstream_addr)
        .await
        .expect("connect downstream");
    let mut encoded = Vec::new();
    downstream
        .read_to_end(&mut encoded)
        .await
        .expect("read truncated response");
    downstream_server.await.expect("downstream task");
    upstream_server.await.expect("upstream task");

    assert_eq!(encoded, expected_wire);
    assert_eq!(recycled.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn direct_content_length_relay_honors_configured_body_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let address = listener.local_addr().expect("listener address");

    // Cover both buffered and splice reads on Linux.
    for content_length in [b"4".as_slice(), b"131072"] {
        let (upstream, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (_idle_upstream_peer, _) = accepted.expect("accept upstream peer");
        let (downstream, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let _downstream_peer = downstream.expect("connect downstream peer");
        let (mut writer, _) = accepted.expect("accept downstream");

        let parsed = [httparse::Header {
            name: "Content-Length",
            value: content_length,
        }];
        let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
            &parsed,
            &Method::GET,
            StatusCode::OK,
            Version::HTTP_11,
        )
        .expect("raw response head");
        raw_head.finalize("qpx");
        let relay = crate::upstream::raw_http1::RawHttp1ResponseRelay {
            interim: Vec::new(),
            raw: Arc::new(raw_head),
            response_body_read_timeout: Duration::from_millis(100),
            stream: Some(upstream.expect("connect upstream")),
            read_buf: BytesMut::new(),
            write_buf: BytesMut::new(),
            recycler: None,
            active_permit: None,
        };

        let mut head_buf = BytesMut::new();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            send_raw_http1_response_relay_with_interim(
                &mut writer,
                Version::HTTP_11,
                &Method::GET,
                relay,
                true,
                Duration::from_secs(30),
                &mut head_buf,
            ),
        )
        .await
        .expect("configured body read timeout must fire before the test deadline");
        let Err(error) = result else {
            panic!("stalled direct response body must fail");
        };
        assert!(error.to_string().contains("read timed out"), "{error}");
    }
}

#[tokio::test]
async fn interim_precedes_unchanged_raw_final_http1_relay() {
    check_raw_relay_with_interim(true).await;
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
async fn rejected_connect_closes_http1_connection() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(CONTENT_LENGTH, "0")
        .body(Body::empty())
        .expect("response");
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
    .expect("send response");
    drop(write_half);
    drop(read_half);

    assert!(!keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 407"));
    assert!(text.contains("Connection: close"));
}

#[tokio::test]
async fn send_http1_head_preserves_content_length_and_removes_trailer() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "123")
        .header(TRAILER, "x-end")
        .body(Body::from("not serialized"))
        .expect("response");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::HEAD,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send response");
    drop(write_half);
    drop(read_half);

    assert!(keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    let lower = text.to_ascii_lowercase();
    assert!(text.starts_with("HTTP/1.1 200"));
    assert!(lower.contains("content-length: 123"));
    assert!(!lower.contains("trailer:"));
    assert!(text.ends_with("\r\n\r\n"));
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

#[tokio::test]
async fn finalized_head_204_owner_response_omits_content_length_at_http1_egress() {
    let response = finalized_head_response(StatusCode::NO_CONTENT);
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::HEAD,
        response,
        &[],
        true,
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
    assert!(raw.starts_with(b"HTTP/1.1 204"));
    assert!(content_length_lines(&raw).is_empty());
    assert!(
        !raw.windows(b"Trailer:".len())
            .any(|window| window == b"Trailer:")
    );
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn finalized_get_205_is_zero_framed_without_content() {
    let response = finalized_response(&Method::GET, StatusCode::RESET_CONTENT);
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        response,
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send response");
    assert!(keep_alive);
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert_eq!(content_length_lines(&raw), ["content-length: 0"]);
    assert!(raw.ends_with(b"\r\n\r\n"));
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
async fn static_205_sanitizes_length_and_zero_frames_persistent_response() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(TRAILER, HeaderValue::from_static("x-end"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_static_http1_response(
        &mut server,
        &Method::GET,
        owned_static_response(
            StatusCode::RESET_CONTENT,
            headers,
            Bytes::from_static(b"must not be sent"),
        ),
        true,
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send reset-content response");
    assert!(keep_alive);

    let mut raw = vec![0; head_buf.len()];
    client
        .read_exact(&mut raw)
        .await
        .expect("read response head");
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert_eq!(content_length_lines(&raw), ["content-length: 0"]);
    assert!(
        !raw.windows(b"Transfer-Encoding:".len())
            .any(|w| w == b"Transfer-Encoding:")
    );
    assert!(!raw.windows(b"Trailer:".len()).any(|w| w == b"Trailer:"));
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn static_successful_connect_205_omits_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_static_http1_response(
        &mut server,
        &Method::CONNECT,
        owned_static_response(StatusCode::RESET_CONTENT, headers, Bytes::new()),
        true,
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send CONNECT response");
    assert!(!keep_alive);

    let mut raw = vec![0; head_buf.len()];
    client.read_exact(&mut raw).await.expect("read response");
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert!(content_length_lines(&raw).is_empty());
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn static_finalized_head_omits_204_length_and_preserves_304_length() {
    for (status, expected_length) in [
        (StatusCode::NO_CONTENT, None),
        (StatusCode::NOT_MODIFIED, Some("content-length: 7")),
    ] {
        let response = finalized_head_response(status)
            .into_http_for_codec()
            .expect("codec response");
        let (parts, _body) = response.into_parts();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("listener address");
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let mut client = client.expect("connect");
        let (mut server, _) = accepted.expect("accept");
        let mut head_buf = BytesMut::new();

        send_static_http1_response(
            &mut server,
            &Method::HEAD,
            owned_static_response(parts.status, parts.headers, Bytes::new()),
            true,
            Duration::from_secs(30),
            &mut head_buf,
        )
        .await
        .expect("send static response");

        let mut raw = vec![0; head_buf.len()];
        client.read_exact(&mut raw).await.expect("read response");
        let expected = expected_length
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(content_length_lines(&raw), expected, "status {status}");
        assert!(
            !raw.windows(b"Trailer:".len())
                .any(|window| window == b"Trailer:")
        );
    }
}

#[tokio::test]
async fn finalized_get_304_preserves_content_length_at_http1_egress() {
    let response = finalized_response(&Method::GET, StatusCode::NOT_MODIFIED);
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        response,
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send 304 response");
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(raw.starts_with(b"HTTP/1.1 304"));
    assert_eq!(content_length_lines(&raw), ["content-length: 7"]);
    assert!(
        !raw.windows(b"Trailer:".len())
            .any(|window| window == b"Trailer:")
    );
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn static_finalized_get_304_preserves_content_length() {
    let response = finalized_response(&Method::GET, StatusCode::NOT_MODIFIED)
        .into_http_for_codec()
        .expect("codec response");
    let (parts, _body) = response.into_parts();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let mut head_buf = BytesMut::new();

    send_static_http1_response(
        &mut server,
        &Method::GET,
        owned_static_response(parts.status, parts.headers, Bytes::new()),
        true,
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send static 304 response");

    let mut raw = vec![0; head_buf.len()];
    client.read_exact(&mut raw).await.expect("read response");
    assert_eq!(content_length_lines(&raw), ["content-length: 7"]);
    assert!(
        !raw.windows(b"Trailer:".len())
            .any(|window| window == b"Trailer:")
    );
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

    let keep_alive = send_http1_response_with_interim(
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
    .expect("send response");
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

#[tokio::test]
async fn response_data_pending_does_not_trigger_destructive_trailer_poll() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "7")
        .body(Body::wrap(PendingThenDataBody { state: 0 }))
        .expect("response");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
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
    .expect("send response");
    drop(write_half);
    drop(read_half);

    assert!(keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(raw.ends_with(b"\r\n\r\ndelayed"));
}

#[test]
fn request_transfer_encoding_allows_only_chunked_singleton() {
    let mut headers = HeaderMap::new();
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    assert_eq!(
        determine_request_body_kind(&headers, Version::HTTP_11).expect("chunked"),
        RequestBodyKind::Chunked
    );

    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("gzip, chunked"));
    assert!(determine_request_body_kind(&headers, Version::HTTP_11).is_err());
}

#[test]
fn request_transfer_encoding_without_single_chunked_is_faulty_framing() {
    for head in [
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: ,\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\nContent-Length: 0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
    ] {
        let error = try_parse_http1_request_head(head.as_bytes())
            .expect_err("request with undeterminable body length must be rejected");
        assert!(
            error.to_string().contains("transfer-encoding"),
            "unexpected error for {head:?}: {error}"
        );
    }

    // Controls: absent Transfer-Encoding keeps its prior framing, and a single
    // chunked coding remains valid.
    let parsed = try_parse_http1_request_head(b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .expect("request without transfer-encoding")
        .expect("complete");
    assert_eq!(parsed.body_kind, RequestBodyKind::Empty);

    let parsed = try_parse_http1_request_head(
        b"GET / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n",
    )
    .expect("request with zero content-length")
    .expect("complete");
    assert_eq!(parsed.body_kind, RequestBodyKind::Empty);

    let parsed = try_parse_http1_request_head(
        b"POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .expect("single chunked coding")
    .expect("complete");
    assert_eq!(parsed.body_kind, RequestBodyKind::Chunked);
}

#[tokio::test]
async fn unsupported_expect_with_100_continue_does_not_send_interim_continue() {
    let mut reader = tokio::io::empty();
    let mut buf = BytesMut::from(
        &b"POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue, x-qpx-unknown\r\nContent-Length: 1\r\n\r\n"[..],
    );
    let parsed = read_http1_request_head(&mut reader, &mut buf, Duration::from_secs(1))
        .await
        .expect("parse")
        .expect("head");
    assert!(!parsed.send_continue);
    let owner = {
        let mut snapshot = http::Request::builder()
            .method(parsed.method.clone())
            .uri(parsed.uri.clone())
            .version(parsed.version)
            .body(())
            .expect("codec snapshot request");
        *snapshot.headers_mut() = parsed.headers.clone();
        qpx_core::http_message::Request::from_http(snapshot)
    };
    assert!(
        qpx_http::protocol::semantics::validate_expect_header(owner.headers()).is_err(),
        "preflight must still reject the unsupported Expect token"
    );
}

#[tokio::test]
async fn raw_response_via_uses_upstream_version_for_http11_downstream() {
    let parsed = [
        httparse::Header {
            name: "Content-Length",
            value: b"4",
        },
        httparse::Header {
            name: "Via",
            value: b"1.0 first",
        },
        httparse::Header {
            name: "Via",
            value: b"1.1 second",
        },
    ];
    let raw = Arc::new(
        crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
            &parsed,
            &Method::GET,
            StatusCode::OK,
            Version::HTTP_10,
        )
        .expect("upstream HTTP/1.0 head"),
    );
    let mut response = Response::builder()
        .version(Version::HTTP_10)
        .body(Body::from("body"))
        .expect("upstream response");
    response.extensions_mut().insert(raw.clone());

    crate::http::protocol::l7::finalize_response_in_place(
        &Method::GET,
        Version::HTTP_11,
        "qpx",
        &mut response,
        false,
    );
    assert_eq!(response.version(), Version::HTTP_10);
    assert!(
        !raw.is_finalized(),
        "shared unfinalized head stays unchanged"
    );
    let finalized = response
        .extensions()
        .get::<Arc<crate::upstream::raw_http1::RawHttp1ResponseHead>>()
        .expect("finalized raw head");
    let headers = finalized.materialized_headers().expect("materialized head");
    let via: Vec<_> = headers
        .get_all("via")
        .iter()
        .map(|value| value.to_str().expect("Via value"))
        .collect();
    assert_eq!(via, ["1.0 first", "1.1 second", "1.0 qpx"]);

    // Clone after warming both header caches and finalize again: neither the
    // upstream provenance nor the already-appended Via may change.
    let serialized = finalized.serialized_http11_head();
    let mut cloned = finalized.as_ref().clone();
    cloned.finalize("qpx");
    assert_eq!(
        cloned.materialized_headers().expect("cloned headers"),
        headers
    );
    assert_eq!(cloned.serialized_http11_head(), serialized);
    assert!(serialized.starts_with(b"HTTP/1.1 200 OK\r\n"));

    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let mut head_buf = BytesMut::new();
    let keep_alive = send_http1_response_with_interim(
        &mut writer,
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
    .expect("encode downstream response");
    drop(writer);
    let mut wire = Vec::new();
    reader.read_to_end(&mut wire).await.expect("read response");
    let wire = std::str::from_utf8(&wire).expect("ASCII response");
    assert!(keep_alive);
    assert!(wire.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(wire.contains("Via: 1.0 first\r\nVia: 1.1 second\r\n"));
    assert!(wire.find("Via: 1.1 second\r\n").unwrap() < wire.find("Via: 1.0 qpx\r\n").unwrap());
    assert!(wire.ends_with("\r\n\r\nbody"));
}

#[test]
fn invalid_content_length_diagnostic_does_not_echo_userinfo() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("http://synthetic-user:synthetic-pass@host/"),
    );
    let error = determine_request_body_kind(&headers, http::Version::HTTP_11).unwrap_err();
    assert_eq!(error.to_string(), "invalid content-length value");
    assert!(!format!("{error:?}").contains("synthetic-"));
}

#[test]
fn http10_with_any_transfer_encoding_is_faulty_framing() {
    for raw in [
        "POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        "POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: gzip\r\n\r\n",
    ] {
        let error =
            try_parse_http1_request_head(raw.as_bytes()).expect_err("HTTP/1.0 + TE must fail");
        assert!(
            error.to_string().contains("transfer-encoding"),
            "unexpected error for {raw:?}: {error}"
        );
    }

    // Controls: valid HTTP/1.0 without TE and valid HTTP/1.1 chunked still parse.
    let parsed = try_parse_http1_request_head(b"GET / HTTP/1.0\r\nHost: example.test\r\n\r\n")
        .expect("valid HTTP/1.0")
        .expect("complete");
    assert_eq!(parsed.body_kind, RequestBodyKind::Empty);

    let parsed = try_parse_http1_request_head(
        b"POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .expect("valid HTTP/1.1 chunked")
    .expect("complete");
    assert_eq!(parsed.body_kind, RequestBodyKind::Chunked);
}

#[derive(Clone)]
struct CountingService {
    calls: Arc<std::sync::atomic::AtomicUsize>,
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

#[tokio::test]
async fn invalid_request_head_framing_is_rejected_and_closes_without_reaching_service() {
    for head in [
        "POST /first HTTP/1.1\nHost: example.test\n\n",
        "POST /first HTTP/1.1\r\nHost : example.test\r\n\r\n",
    ] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = CountingService {
            calls: Arc::clone(&calls),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let _ = serve_http1_with_interim(socket, service, Duration::from_secs(5)).await;
        });

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let pipelined = format!(
            "{head}GET /second HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(pipelined.as_bytes())
            .await
            .expect("write pipelined requests");

        let text = String::from_utf8(read_http1_response_head(&mut stream).await)
            .expect("response head is ASCII");
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "expected 400 for {head:?}, got {text:?}"
        );
        assert!(text.contains("Connection: close"));

        let mut rest = Vec::new();
        match tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest)).await {
            Ok(Ok(_)) => assert!(
                !rest.windows(12).any(|window| window == b"HTTP/1.1 200"),
                "pipelined request must not receive a second response for {head:?}"
            ),
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Ok(Err(error)) => panic!("read after 400 response: {error}"),
            Err(_) => panic!("connection remained open after 400 for {head:?}"),
        }
        server.await.expect("server task");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "rejected framing in {head:?} must not reach the service"
        );
    }
}

#[tokio::test]
async fn framing_rejected_h1_request_never_recycles_upstream_connection() {
    // The recycler is the pool boundary. A request whose framing is rejected
    // by the H1 client writer must be dropped, never handed back as idle.
    let (stream, mut peer) = tokio::io::duplex(1024);
    let recycles = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let recycled = Arc::clone(&recycles);
    let recycler = crate::upstream::raw_http1::Http1ConnectionRecycler::new(
        move |_stream: tokio::io::DuplexStream,
              _read_buf: bytes::BytesMut,
              _write_buf: bytes::BytesMut| {
            recycled.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        },
    );
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/")
        .version(Version::HTTP_11)
        .body(Body::empty())
        .expect("request");
    request
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("5"));
    request
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("6"));

    let error = crate::upstream::raw_http1::send_http1_request_with_interim_reusable(
        stream,
        BytesMut::new(),
        BytesMut::new(),
        request,
        recycler,
    )
    .await
    .err()
    .expect("conflicting content-length must be rejected");
    assert!(
        error.to_string().contains("conflicting content-length"),
        "unexpected error: {error}"
    );
    assert_eq!(recycles.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.expect("upstream EOF");
    assert!(wire.is_empty(), "rejected request was written: {wire:?}");
}

#[tokio::test]
async fn invalid_transfer_encoding_framing_is_rejected_and_closes_without_reaching_service() {
    for head in [
        // HTTP/1.0 does not define Transfer-Encoding.
        "POST /first HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // HTTP/1.0 does not define Transfer-Encoding, even with Content-Length.
        "POST /first HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
        // HTTP/1.1 forbids combining Transfer-Encoding and Content-Length.
        "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
        // An empty or comma-only coding leaves the body length undetermined:
        // the pipelined follow-up must not be parsed as a second request.
        "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\n\r\n",
        "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: ,\r\n\r\n",
        "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\nContent-Length: 0\r\n\r\n",
    ] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = CountingService {
            calls: Arc::clone(&calls),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let _ = serve_http1_with_interim(socket, service, Duration::from_secs(5)).await;
        });

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        // Pipeline a valid second request: it must never reach the service
        // because the faulty first head closes the connection.
        let pipelined = format!(
            "{head}GET /second HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(pipelined.as_bytes())
            .await
            .expect("write pipelined requests");

        let head_bytes = read_http1_response_head(&mut stream).await;
        let text = String::from_utf8(head_bytes).expect("utf8");
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "expected 400 for {head:?}, got {text:?}"
        );
        assert!(text.contains("Connection: close"));

        // The server closes after the faulty head; no second response follows.
        let mut rest = Vec::new();
        match tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest)).await {
            Ok(Ok(_)) => assert!(
                !rest.windows(12).any(|w| w == b"HTTP/1.1 200"),
                "pipelined request must not receive a second response for {head:?}"
            ),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            Ok(Err(error)) => panic!("read after 400 response: {error}"),
            Err(_) => panic!("connection remained open after 400 for {head:?}"),
        }
        server.await.expect("server task");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "invalid framing in {head:?} must not reach the service"
        );
    }
}

#[tokio::test]
async fn http11_chunked_and_http10_plain_controls_reach_service() {
    for request in [
        // Valid chunked control: empty chunked body.
        "POST /chunked HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        // Valid HTTP/1.0 without Transfer-Encoding.
        "GET /plain HTTP/1.0\r\nHost: example.test\r\n\r\n",
        // Valid HTTP/1.1 without Transfer-Encoding.
        "GET /plain HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    ] {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let service = CountingService {
            calls: Arc::clone(&calls),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            serve_http1_with_interim(socket, service, Duration::from_secs(5))
                .await
                .expect("serve control");
        });

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write control request");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(
            text.contains("HTTP/1.1 200") || text.contains("HTTP/1.0 200"),
            "expected 200 for {request:?}, got {text:?}"
        );
        assert!(
            text.ends_with("OK"),
            "control body for {request:?}: {text:?}"
        );
        server.await.expect("server task");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "control {request:?} must reach the service"
        );
    }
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

#[tokio::test]
async fn interim_heads_keep_order_and_bytes_at_http1_egress() {
    for version in [Version::HTTP_11, Version::HTTP_10] {
        let (mut client, mut server) = tokio::io::duplex(8192);
        let response = Response::builder()
            .header(CONTENT_LENGTH, "2")
            .body(Body::from("OK"))
            .unwrap();
        send_http1_response_with_interim(
            &mut server,
            version,
            &Method::GET,
            OwnerResponse::from_http(response),
            &ordered_interim_heads(),
            false,
            Duration::from_secs(1),
            Duration::from_secs(30),
            &mut BytesMut::new(),
        )
        .await
        .unwrap();
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        if version == Version::HTTP_11 {
            assert_ordered_interim_wire(&wire);
        } else {
            assert!(wire.starts_with(b"HTTP/1.0 200 OK\r\n"));
            assert!(!wire.windows(3).any(|w| w == b"103"));
            assert!(!wire.windows(3).any(|w| w == b"100"));
        }
        assert!(wire.ends_with(b"\r\n\r\nOK"));
    }
}

#[tokio::test]
async fn interim_egress_rejects_101_and_final_status_before_writing() {
    for status in [StatusCode::SWITCHING_PROTOCOLS, StatusCode::OK] {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let interim = [InterimResponseHead::new(status, HeaderMap::new())];
        assert!(
            send_http1_response_with_interim(
                &mut server,
                Version::HTTP_11,
                &Method::GET,
                OwnerResponse::from_http(Response::new(Body::empty())),
                &interim,
                false,
                Duration::from_secs(1),
                Duration::from_secs(30),
                &mut BytesMut::new(),
            )
            .await
            .is_err()
        );
        drop(server);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        assert!(wire.is_empty());
    }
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

#[tokio::test]
async fn h1_owner_conversion_preserves_ordinary_framing() {
    let wire = send_owned_h1_response(
        Method::GET,
        Response::builder()
            .header(CONTENT_LENGTH, "2")
            .body(Body::from("OK"))
            .unwrap(),
        &[],
    )
    .await;
    let text = String::from_utf8(wire).expect("UTF-8 response");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.to_ascii_lowercase().contains("content-length: 2"));
    assert!(text.ends_with("\r\n\r\nOK"));

    let wire = send_owned_h1_response(
        Method::HEAD,
        Response::builder()
            .header(CONTENT_LENGTH, "123")
            .header(TRAILER, "x-end")
            .body(Body::from("not serialized"))
            .unwrap(),
        &[],
    )
    .await;
    let text = String::from_utf8(wire).expect("UTF-8 response");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.to_ascii_lowercase().contains("content-length: 123"));
    assert!(!text.to_ascii_lowercase().contains("trailer:"));
    assert!(text.ends_with("\r\n\r\n"));

    let wire = send_owned_h1_response(
        Method::GET,
        Response::builder()
            .status(StatusCode::RESET_CONTENT)
            .header(CONTENT_LENGTH, "7")
            .body(Body::empty())
            .unwrap(),
        &[],
    )
    .await;
    let text = String::from_utf8(wire).expect("UTF-8 response");
    assert!(text.starts_with("HTTP/1.1 205"));
    assert!(!text.contains("Content-Length:"));
    assert!(text.ends_with("\r\n\r\n"));

    let wire = send_owned_h1_response(
        Method::GET,
        Response::builder()
            .header(TRANSFER_ENCODING, "chunked")
            .body(Body::from("chunked-body"))
            .unwrap(),
        &[],
    )
    .await;
    let text = String::from_utf8(wire).expect("UTF-8 response");
    assert!(
        text.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    );
    assert!(text.contains("chunked-body"));
    assert!(text.ends_with("0\r\n\r\n"));
}

#[tokio::test]
async fn h1_streamed_response_content_length_mismatch_preserves_error_order() {
    for (declared, expected_error, expected_wire_body) in [
        (
            "9",
            "response body ended before declared content-length was satisfied",
            Some(b"complete".as_slice()),
        ),
        ("7", "response body exceeded declared content-length", None),
    ] {
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, declared)
            .body(Body::wrap(OneFrameThenEofBody { emitted: false }))
            .expect("streamed response");
        let (mut client, mut server) = tokio::io::duplex(4096);
        let error = send_http1_response_with_interim(
            &mut server,
            Version::HTTP_11,
            &Method::GET,
            OwnerResponse::from_http(response),
            &[],
            true,
            Duration::from_secs(1),
            Duration::from_secs(30),
            &mut BytesMut::new(),
        )
        .await
        .expect_err("declared and streamed body lengths differ");
        assert!(error.to_string().contains(expected_error), "{error}");
        drop(server);

        let mut wire = Vec::new();
        client
            .read_to_end(&mut wire)
            .await
            .expect("read response bytes");
        match expected_wire_body {
            Some(body) => {
                assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
                assert!(
                    wire.windows(b"content-length: 9\r\n".len())
                        .any(|window| { window.eq_ignore_ascii_case(b"content-length: 9\r\n") })
                );
                assert!(wire.ends_with(body), "underflow bytes: {wire:?}");
            }
            None => assert!(
                wire.is_empty(),
                "first-frame overflow must fail before writing the response head: {wire:?}"
            ),
        }
    }
}

#[tokio::test]
async fn h1_owner_no_body_responses_drop_invalid_content_length() {
    for (method, status, value) in [
        (Method::HEAD, StatusCode::OK, "invalid"),
        (Method::GET, StatusCode::NOT_MODIFIED, "0, 1"),
        (Method::HEAD, StatusCode::NO_CONTENT, "invalid"),
    ] {
        let response = Response::builder()
            .status(status)
            .header(CONTENT_LENGTH, value)
            .body(Body::empty())
            .expect("response");
        let (mut client, mut server) = tokio::io::duplex(4096);
        send_http1_response_with_interim(
            &mut server,
            Version::HTTP_11,
            &method,
            OwnerResponse::from_http(response),
            &[],
            true,
            Duration::from_secs(1),
            Duration::from_secs(30),
            &mut BytesMut::new(),
        )
        .await
        .expect("invalid no-body Content-Length is removed");
        drop(server);

        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.expect("read response");
        assert!(wire.starts_with(format!("HTTP/1.1 {status}").as_bytes()));
        assert!(
            content_length_lines(&wire).is_empty(),
            "{method} {status}: {wire:?}"
        );
        assert!(wire.ends_with(b"\r\n\r\n"), "{method} {status}: {wire:?}");
    }
}

#[tokio::test]
async fn h1_owner_invalid_length_fails_after_interim() {
    let (mut client, mut server) = tokio::io::duplex(4096);
    let interim = [InterimResponseHead::new(
        StatusCode::CONTINUE,
        HeaderMap::new(),
    )];
    let response = Response::builder()
        .header(CONTENT_LENGTH, "invalid")
        .body(Body::empty())
        .unwrap();
    let err = send_http1_response_with_interim(
        &mut server,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &interim,
        true,
        Duration::from_secs(1),
        Duration::from_secs(30),
        &mut BytesMut::new(),
    )
    .await
    .expect_err("invalid content-length must fail the owner export");
    assert!(err.to_string().contains("content-length"));
    drop(server);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, b"HTTP/1.1 100 Continue\r\n\r\n");
}

#[tokio::test]
async fn h1_owner_raw_head_keeps_interim_order_and_bytes() {
    assert_owner_raw_head_wire(&[]).await;
}

#[tokio::test]
async fn h1_owner_raw_head_ignores_invalid_placeholder_lengths() {
    for values in [&["invalid"][..], &["4", "5"][..]] {
        assert_owner_raw_head_wire(values).await;
    }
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

#[tokio::test]
async fn raw_http1_407_forwards_only_unnominated_proxy_auth() {
    for nominated in [
        "x-drop",
        "PROXY-AUTHENTICATE",
        "PROXY-AUTHENTICATION-INFO",
        "PROXY-AUTHENTICATE, PROXY-AUTHENTICATION-INFO",
    ] {
        let (mut client, server) = tokio::io::duplex(4096);
        let (read_half, mut write_half) = tokio::io::split(server);
        let parsed = [
            httparse::Header {
                name: "Connection",
                value: b"x-drop",
            },
            httparse::Header {
                name: "Connection",
                value: nominated.as_bytes(),
            },
            httparse::Header {
                name: "x-drop",
                value: b"drop",
            },
            httparse::Header {
                name: "Proxy-Authenticate",
                value: b"Basic realm=\"upstream\"",
            },
            httparse::Header {
                name: "Proxy-Authentication-Info",
                value: b"nextnonce=\"nonce\"",
            },
            httparse::Header {
                name: "Proxy-Authenticate",
                value: b"second",
            },
            httparse::Header {
                name: "Proxy-Authentication-Info",
                value: b"second-info",
            },
            httparse::Header {
                name: "Content-Length",
                value: b"0",
            },
        ];
        let mut raw_head = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
            &parsed,
            &Method::GET,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            Version::HTTP_11,
        )
        .expect("raw response head");
        raw_head.finalize("qpx");
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
        response.extensions_mut().insert(Arc::new(raw_head));
        send_http1_response_with_interim(
            &mut write_half,
            Version::HTTP_11,
            &Method::GET,
            OwnerResponse::from_http(response),
            &[],
            true,
            Duration::from_secs(30),
            Duration::from_secs(30),
            &mut BytesMut::new(),
        )
        .await
        .expect("send response");
        drop(write_half);
        drop(read_half);
        let mut encoded = Vec::new();
        client
            .read_to_end(&mut encoded)
            .await
            .expect("read response");
        let text = String::from_utf8(encoded).expect("UTF-8 response");
        assert!(text.starts_with("HTTP/1.1 407"));
        let actual: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("Proxy-Auth"))
            .collect();
        let expected: Vec<_> = parsed
            .iter()
            .filter(|header| {
                header.name.starts_with("Proxy-Auth")
                    && !nominated
                        .split(", ")
                        .any(|name| name.eq_ignore_ascii_case(header.name))
            })
            .map(|header| {
                format!(
                    "{}: {}",
                    header.name,
                    std::str::from_utf8(header.value).unwrap()
                )
            })
            .collect();
        assert_eq!(actual, expected, "{nominated}");
        assert!(!text.contains("Connection:"));
        assert!(!text.contains("x-drop:"));
    }
}

#[tokio::test]
async fn raw_http1_connection_nominated_content_length_closes_downstream() {
    for (method, status, length, body, expected_keep_alive) in [
        (Method::GET, StatusCode::OK, "4", "body", false),
        (Method::GET, StatusCode::OK, "0", "", false),
        (Method::HEAD, StatusCode::OK, "7", "", true),
        (Method::GET, StatusCode::NOT_MODIFIED, "7", "", true),
    ] {
        let (mut client, server) = tokio::io::duplex(4096);
        let (read_half, mut write_half) = tokio::io::split(server);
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
        let mut response = Response::new(Body::from(body));
        *response.status_mut() = status;
        response.extensions_mut().insert(Arc::new(raw_head));
        let mut head_buf = BytesMut::new();

        let keep_alive = send_http1_response_with_interim(
            &mut write_half,
            Version::HTTP_11,
            &method,
            OwnerResponse::from_http(response),
            &[],
            true,
            Duration::from_secs(30),
            Duration::from_secs(30),
            &mut head_buf,
        )
        .await
        .expect("send response");
        drop(write_half);
        drop(read_half);

        assert_eq!(
            keep_alive, expected_keep_alive,
            "{method} {status}, Content-Length: {length}"
        );
        let mut encoded = Vec::new();
        client
            .read_to_end(&mut encoded)
            .await
            .expect("read response");
        let text = String::from_utf8(encoded).expect("UTF-8 response");
        assert!(!text.contains("Content-Length:"), "{text}");
        assert!(!text.contains("Transfer-Encoding:"), "{text}");
        assert_eq!(
            text.contains("Connection: close\r\n"),
            !expected_keep_alive,
            "{text}"
        );
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
    }
}

#[tokio::test]
async fn direct_raw_http1_connection_nominated_content_length_closes_downstream() {
    for (method, status, length, body, expected_keep_alive) in [
        (Method::GET, StatusCode::OK, "4", "body", false),
        (Method::GET, StatusCode::OK, "0", "", false),
        (Method::HEAD, StatusCode::OK, "7", "", true),
        (Method::GET, StatusCode::NOT_MODIFIED, "7", "", true),
    ] {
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
        assert!(!text.contains("Content-Length:"), "{text}");
        assert!(!text.contains("Transfer-Encoding:"), "{text}");
        assert_eq!(
            text.contains("Connection: close\r\n"),
            !expected_keep_alive,
            "{text}"
        );
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
    }
}

#[tokio::test]
async fn raw_http1_zero_length_with_chunked_transfer_encoding_uses_chunked_fallback() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let upstream_server = tokio::spawn(async move {
        let (mut upstream, _) = upstream_listener.accept().await.expect("accept upstream");
        upstream
            .write_all(b"1\r\na\r\n0\r\n\r\n")
            .await
            .expect("write chunked body");
    });
    let upstream = TcpStream::connect(upstream_addr)
        .await
        .expect("connect upstream");
    let headers = [
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
        httparse::Header {
            name: "Transfer-Encoding",
            value: b"chunked",
        },
    ];
    let raw = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
        &headers,
        &Method::GET,
        StatusCode::OK,
        Version::HTTP_11,
    )
    .expect("raw response head");
    let mut relay = crate::upstream::raw_http1::RawHttp1ResponseRelay {
        interim: Vec::new(),
        raw: Arc::new(raw),
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(upstream),
        read_buf: BytesMut::new(),
        write_buf: BytesMut::new(),
        recycler: None,
        active_permit: None,
    };

    assert!(
        !relay.supports_direct_relay(1024),
        "chunked responses must use the body parser, not the bounded direct relay"
    );
    relay.finalize("qpx");
    let proxied = relay.into_http_response().expect("parsed raw response");
    let (interim, response) = (proxied.interim, proxied.response);
    let (mut downstream_client, mut downstream_server) = tokio::io::duplex(4096);
    let mut head_buf = BytesMut::new();
    let keep_alive = send_http1_response_with_interim(
        &mut downstream_server,
        Version::HTTP_11,
        &Method::GET,
        response,
        &interim,
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send chunked response");
    assert!(keep_alive);
    drop(downstream_server);
    let mut wire = Vec::new();
    downstream_client
        .read_to_end(&mut wire)
        .await
        .expect("read chunked response");
    upstream_server.await.expect("upstream task");

    let text = String::from_utf8(wire).expect("UTF-8 response");
    assert!(text.contains("Transfer-Encoding: chunked\r\n"), "{text}");
    assert!(!text.contains("Content-Length:"), "{text}");
    assert!(text.ends_with("\r\n\r\n1\r\na\r\n0\r\n\r\n"), "{text}");
}

#[tokio::test]
async fn h1_chunked_response_drops_conflicting_content_length() {
    // RFC 9112 section 6.3: a sender must remove the received Content-Length
    // before forwarding a message that carries Transfer-Encoding. Leaving both
    // lets a downstream client that frames by Content-Length read a different
    // message boundary than this chunked body.
    let wire = send_owned_h1_response(
        Method::GET,
        Response::builder()
            .header(CONTENT_LENGTH, "3")
            .header(TRANSFER_ENCODING, "chunked")
            .body(Body::from("hello"))
            .unwrap(),
        &[],
    )
    .await;
    let text = String::from_utf8_lossy(&wire);
    assert!(
        !text.to_ascii_lowercase().contains("content-length:"),
        "conflicting length leaked: {text:?}"
    );
    assert!(
        text.to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
    );
    assert!(text.ends_with("5\r\nhello\r\n0\r\n\r\n"), "{text:?}");
}

#[derive(Clone)]
struct PlainOkService;

impl RequestHandler<Request<Body>> for PlainOkService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        Ok(OwnerResponse::from_http(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, "2")
                .body(Body::from("OK"))
                .expect("response"),
        ))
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
    // PlainOkService always sends Content-Length: 2.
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

#[tokio::test]
async fn serve_http1_tcp_connection_age_cap_skips_expired_requests() {
    // An already-expired connection processes nothing: the first request head
    // is parsed, then the connection closes without a single response byte.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_tcp_with_interim_and_capacity(
            socket,
            Bytes::new(),
            PlainOkService,
            Duration::from_secs(1),
            Duration::from_secs(30),
            16,
            Some(ConnectionAgeLimit {
                started: std::time::Instant::now() - Duration::from_secs(60),
                max_duration: Duration::from_millis(1),
            }),
        )
        .await
        .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write request");
    let mut raw = Vec::new();
    // Windows surfaces an abrupt close as ConnectionAborted (WSAECONNABORTED)
    // instead of a clean EOF; both prove the server closed the connection.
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
    assert!(raw.is_empty(), "expired connection must not respond");

    // A live connection serves requests until the cap passes, then closes
    // instead of looping: the in-flight request completes, the next one does
    // not.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_tcp_with_interim_and_capacity(
            socket,
            Bytes::new(),
            PlainOkService,
            Duration::from_secs(1),
            Duration::from_secs(30),
            16,
            Some(ConnectionAgeLimit {
                started: std::time::Instant::now(),
                max_duration: Duration::from_millis(50),
            }),
        )
        .await
        .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /first HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write first");
    let text = read_http1_response_text(&mut stream).await;
    assert!(text.contains("HTTP/1.1 200"), "{text}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Generous margin over the 50 ms cap; well under the 1 s idle timeout, so
    // only the age cap can close this connection.
    stream
        .write_all(b"GET /second HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write second");
    let mut raw = Vec::new();
    // Windows surfaces an abrupt close as ConnectionAborted (WSAECONNABORTED)
    // instead of a clean EOF; both prove the server closed the connection.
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
    assert!(
        !raw.windows(9).any(|window| window == b"HTTP/1.1 "),
        "expired connection must not serve another request: {raw:?}"
    );
}

#[tokio::test]
async fn serve_http1_tcp_connection_age_cap_closes_idle_keep_alive() {
    // Idle keep-alive must expire at the cap without any further client
    // bytes: cap ~100 ms, header timeout 30 s, assert close within ~2 s.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_tcp_with_interim_and_capacity(
            socket,
            Bytes::new(),
            PlainOkService,
            Duration::from_secs(30),
            Duration::from_secs(30),
            16,
            Some(ConnectionAgeLimit {
                started: std::time::Instant::now(),
                max_duration: Duration::from_millis(100),
            }),
        )
        .await
        .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /first HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write first");
    let text = read_http1_response_text(&mut stream).await;
    assert!(text.contains("HTTP/1.1 200"), "{text}");
    // Send nothing more: the server must close on its own at the age cap,
    // well before the 30 s header timeout.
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

#[derive(Clone)]
struct CountingOkService {
    hits: Arc<std::sync::atomic::AtomicUsize>,
}

impl RequestHandler<Request<Body>> for CountingOkService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, _req: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(OwnerResponse::from_http(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, "2")
                .body(Body::from("OK"))
                .expect("response"),
        ))
    }
}

#[tokio::test]
async fn serve_http1_tcp_connection_age_cap_closes_trickled_head() {
    // Trickled partial head must not extend the age cap: cap ~150 ms, client
    // sends 1 byte every ~60 ms after a first completed request. The inner
    // per-read timeout is rearmed on every byte, so without an absolute outer
    // deadline the connection would stay open indefinitely. The server must
    // close within ~2 s and never dispatch the partial request.
    use tokio::io::AsyncWriteExt;
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service_hits = Arc::clone(&hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_tcp_with_interim_and_capacity(
            socket,
            Bytes::new(),
            CountingOkService { hits: service_hits },
            Duration::from_secs(30),
            Duration::from_secs(30),
            16,
            Some(ConnectionAgeLimit {
                started: std::time::Instant::now(),
                max_duration: Duration::from_millis(150),
            }),
        )
        .await
        .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /first HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n")
        .await
        .expect("write first");
    let text = read_http1_response_text(&mut stream).await;
    assert!(text.contains("HTTP/1.1 200"), "{text}");
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

    // Trickle a second head one byte at a time; each write is well under both
    // the header timeout and the remaining cap, so only an absolute deadline
    // can close the connection.
    let partial = b"GET /second HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n";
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
