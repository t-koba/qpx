use super::*;

#[derive(Clone)]
struct RejectConnectService {
    calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl RequestHandler<Request<Body>> for RejectConnectService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    async fn call(&self, request: Request<Body>) -> Result<OwnerResponse<Body>, Infallible> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let response = if request.method() == Method::CONNECT {
            Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header(CONTENT_LENGTH, "0")
                .body(Body::empty())
                .expect("CONNECT rejection")
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_LENGTH, "6")
                .body(Body::from("second"))
                .expect("pipelined response")
        };
        Ok(OwnerResponse::from_http(response))
    }
}

#[tokio::test]
async fn rejected_connect_closes_http1_connection() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = RejectConnectService {
        calls: Arc::clone(&calls),
    };
    let (listener, addr) = bind_loopback().await;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_with_interim(socket, service, Duration::from_secs(5))
            .await
            .expect("serve rejected CONNECT");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(
            b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\nGET /second HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write CONNECT and pipelined request");
    let raw = tokio::time::timeout(Duration::from_secs(2), read_to_close(&mut stream))
        .await
        .expect("connection remained open after rejected CONNECT");
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 407"), "{text:?}");
    assert!(text.contains("Connection: close"), "{text:?}");
    assert!(
        !text.contains("HTTP/1.1 200"),
        "pipelined request must not receive a response: {text:?}"
    );

    server.await.expect("server task");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only the rejected CONNECT may reach the service"
    );
}

#[tokio::test]
async fn rejected_request_heads_close_without_reaching_service() {
    for (head, expected_status) in [
        // Malformed request line and ambiguous field framing.
        ("BAD REQUEST\r\n\r\n", "HTTP/1.1 400"),
        (
            "POST /first HTTP/1.1\nHost: example.test\n\n",
            "HTTP/1.1 400",
        ),
        (
            "POST /first HTTP/1.1\r\nHost : example.test\r\n\r\n",
            "HTTP/1.1 400",
        ),
        // RFC 9112 §3.2 requires Host on HTTP/1.1 and rejects duplicates or
        // invalid values before any downstream service sees the request.
        ("POST /first HTTP/1.1\r\n\r\n", "HTTP/1.1 400"),
        (
            "POST /first HTTP/1.1\r\nHost: example.test\r\nHost: other.test\r\n\r\n",
            "HTTP/1.1 400",
        ),
        (
            "POST /first HTTP/1.1\r\nHost: example.test/path\r\n\r\n",
            "HTTP/1.1 400",
        ),
        (
            "POST /first HTTP/1.0\r\nHost: example.test\r\nHost: other.test\r\n\r\n",
            "HTTP/1.1 400",
        ),
        // HTTP/1.0 does not define Transfer-Encoding.
        (
            "POST /first HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 400",
        ),
        (
            "POST /first HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 400",
        ),
        // HTTP/1.1 forbids combining Transfer-Encoding and Content-Length.
        (
            "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 400",
        ),
        // An empty or comma-only coding leaves the body length undetermined:
        // the pipelined follow-up must not be parsed as a second request.
        (
            "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\n\r\n",
            "HTTP/1.1 400",
        ),
        (
            "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: ,\r\n\r\n",
            "HTTP/1.1 400",
        ),
        (
            "POST /first HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 400",
        ),
    ] {
        assert_served_head_rejected(head, expected_status).await;
    }

    // An oversized head is refused with 431 instead of being read forever.
    let oversized =
        String::from_utf8(request_head_with_total_bytes(MAX_HEADER_BYTES + 1)).expect("ASCII head");
    assert_served_head_rejected(&oversized, "HTTP/1.1 431").await;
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

    let error = crate::upstream::raw_http1::send_http1_request_with_interim_reusable_with_response_body_timeout(
        stream,
        BytesMut::new(),
        BytesMut::new(),
        request,
        recycler,
        crate::upstream::raw_http1::RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        Http1ReadLimits::new(RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,MAX_HEADER_BYTES),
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
async fn http11_chunked_and_http10_plain_controls_reach_service() {
    for request in [
        // Valid chunked control: empty chunked body.
        "POST /chunked HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        // Valid HTTP/1.0 without Transfer-Encoding; Host is optional there.
        "GET /plain HTTP/1.0\r\nHost: example.test\r\n\r\n",
        "GET /plain HTTP/1.0\r\n\r\n",
        // Valid HTTP/1.1 without Transfer-Encoding.
        "GET /plain HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        // A proxy uses the absolute-form target authority, not this valid but
        // different received Host field.
        "GET http://target.test/path HTTP/1.1\r\nHost: received.test\r\nConnection: close\r\n\r\n",
    ] {
        let (service, calls) = CountingService::new();
        let (listener, addr) = bind_loopback().await;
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
