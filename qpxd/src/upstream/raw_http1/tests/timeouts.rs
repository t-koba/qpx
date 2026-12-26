use super::*;

#[tokio::test]
async fn response_head_idle_timeout_starts_after_request_upload() {
    let (stream, mut origin) = tokio::io::duplex(4096);
    let origin_task = tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(origin.read_u8().await.expect("read request head"));
        }
        assert!(
            String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .contains("content-length: 4")
        );
        let mut body = [0; 4];
        origin
            .read_exact(&mut body)
            .await
            .expect("read full upload");
        assert_eq!(&body, b"ABCD");
        origin
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .expect("write response after complete upload");
    });

    let (mut sender, body) = Body::channel();
    let body_task = tokio::spawn(async move {
        sender
            .send_data(Bytes::from_static(b"AB"))
            .await
            .expect("send first upload chunk");
        tokio::time::sleep(Duration::from_millis(100)).await;
        sender
            .send_data(Bytes::from_static(b"CD"))
            .await
            .expect("send second upload chunk");
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, "4")
        .body(body)
        .expect("request");

    let response = tokio::time::timeout(
        Duration::from_secs(2),
        send_http1_request_with_interim(
            MAX_HEADER_BYTES,
            stream,
            request,
            Duration::from_millis(25),
            RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        ),
    )
    .await
    .expect("upload and response must complete")
    .expect("response head timeout must not run during the upload");
    assert_eq!(response.response.status(), StatusCode::NO_CONTENT);
    body_task.await.expect("body task");
    origin_task.await.expect("origin task");
}

#[tokio::test]
async fn response_head_idle_timeout_still_applies_after_request_upload() {
    let (stream, mut origin) = tokio::io::duplex(4096);
    let origin_task = tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(origin.read_u8().await.expect("read request head"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = origin
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await;
    });
    let request = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "origin.example.test")
        .body(Body::empty())
        .expect("request");

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        send_http1_request_with_interim(
            MAX_HEADER_BYTES,
            stream,
            request,
            Duration::from_millis(25),
            RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        ),
    )
    .await
    .expect("response-head idle timeout must be bounded");
    assert!(
        result.is_err(),
        "response-head idle timeout must remain active after the upload"
    );
    origin_task.await.expect("origin task");
}

#[tokio::test]
async fn early_response_during_incomplete_upload_does_not_recycle_connection() {
    let (stream, mut origin) = tokio::io::duplex(4096);
    let origin_task = tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(origin.read_u8().await.expect("read request head"));
        }
        assert!(
            String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .contains("content-length: 4")
        );
        // The origin answers before the declared upload body arrives and keeps
        // the connection eligible for reuse; qpx must still drop this stream.
        origin
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write early response");
    });

    let (sender, body) = Body::channel();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, "4")
        .body(body)
        .expect("request");
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = Arc::clone(&recycled);
    let recycler = Http1ConnectionRecycler::new(move |_, _, _| {
        recycled_in_closure.fetch_add(1, Ordering::SeqCst);
    });

    let mut response = tokio::time::timeout(
        Duration::from_secs(2),
        super::super::send_http1_request_with_interim_inner(
            stream,
            BytesMut::new(),
            BytesMut::new(),
            request,
            super::super::Http1ExchangeTimeouts {
                head_idle: Duration::from_secs(1),
                request_write_idle: Duration::from_secs(1),
                response_body: super::super::Http1ReadLimits::new(
                    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
                    MAX_HEADER_BYTES,
                ),
            },
            Some(recycler),
        ),
    )
    .await
    .expect("early response must finish the exchange")
    .expect("early response head");
    assert_eq!(response.response.status(), StatusCode::OK);
    // Consume the body so an incorrectly retained recycler would run here.
    let response_body = response.response.body_mut();
    assert_eq!(
        response_body
            .data()
            .await
            .expect("response body chunk")
            .expect("valid response body")
            .as_ref(),
        b"ok"
    );
    assert!(
        response_body.data().await.is_none(),
        "response body must finish"
    );
    drop(sender);
    origin_task.await.expect("origin task");
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_request_write_times_out_without_penalizing_progressing_uploads() {
    let idle_timeout = Duration::from_millis(100);
    let upload_len = 16 * 1024;
    let (stream, mut origin) = tokio::io::duplex(2048);
    let stalled_origin = tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(origin.read_u8().await.expect("read request head"));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = Arc::clone(&recycled);
    let recycler = Http1ConnectionRecycler::new(move |_, _, _| {
        recycled_in_closure.fetch_add(1, Ordering::SeqCst);
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, upload_len.to_string())
        .body(Body::from(vec![b'x'; upload_len]))
        .expect("request");

    let result = tokio::time::timeout(
        Duration::from_millis(600),
        super::super::send_http1_request_with_interim_inner(
            stream,
            BytesMut::new(),
            BytesMut::new(),
            request,
            super::super::Http1ExchangeTimeouts {
                head_idle: idle_timeout,
                request_write_idle: idle_timeout,
                response_body: super::super::Http1ReadLimits::new(
                    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
                    MAX_HEADER_BYTES,
                ),
            },
            Some(recycler),
        ),
    )
    .await
    .expect("stalled upstream write must be bounded");
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("stalled upload must time out"),
    };
    assert!(
        error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::TimedOut),
        "expected request-write idle timeout, got {error:?}"
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
    stalled_origin.abort();
    let _ = stalled_origin.await;

    let (stream, mut origin) = tokio::io::duplex(2048);
    let progressing_origin = tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(origin.read_u8().await.expect("read request head"));
        }
        let mut received = 0;
        let mut chunk = [0_u8; 1024];
        while received < upload_len {
            let limit = (upload_len - received).min(chunk.len());
            let read = origin
                .read(&mut chunk[..limit])
                .await
                .expect("read upload progress");
            assert_ne!(read, 0, "upload ended before its declared length");
            received += read;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        origin
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .expect("write response after upload");
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, upload_len.to_string())
        .body(Body::from(vec![b'x'; upload_len]))
        .expect("request");
    let started = tokio::time::Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        super::super::send_http1_request_with_interim_inner(
            stream,
            BytesMut::new(),
            BytesMut::new(),
            request,
            super::super::Http1ExchangeTimeouts {
                // The origin only answers after draining the upload, so a
                // loaded runner must not turn that into a head-read failure;
                // this case is about the request-write idle timeout.
                head_idle: Duration::from_secs(5),
                request_write_idle: idle_timeout,
                response_body: super::super::Http1ReadLimits::new(
                    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
                    MAX_HEADER_BYTES,
                ),
            },
            None,
        ),
    )
    .await
    .expect("progressing upload must complete")
    .expect("progressing upload must not time out");
    assert_eq!(response.response.status(), StatusCode::NO_CONTENT);
    assert!(
        started.elapsed() > idle_timeout,
        "upload should span more than one idle interval"
    );
    progressing_origin.await.expect("origin task");
}

#[tokio::test]
async fn raw_relay_generic_conversion_honors_configured_body_read_timeout() {
    // The reverse generic path converts the relay with the route's streaming
    // timeout; an idle upstream body must fail fast instead of stalling on the
    // 30-second default.
    let headers = [httparse::Header {
        name: "Content-Length",
        value: b"4",
    }];
    let mut raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw head");
    raw.finalize("qpx");
    // Hold the peer open without body bytes so the read stalls instead of EOF.
    let (_peer, proxy) = tokio::io::duplex(64);
    let relay = super::super::RawHttp1ResponseRelay {
        interim: Vec::new(),
        raw: Arc::new(raw),
        max_header_bytes: MAX_HEADER_BYTES,
        response_body_read_timeout: Duration::from_millis(50),
        stream: Some(proxy),
        read_buf: BytesMut::new(),
        write_buf: BytesMut::new(),
        recycler: None,
        active_permit: None,
    };
    let converted = relay.into_http_response().expect("convert relay");
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        to_bytes(converted.response.into_head_and_body().1),
    )
    .await
    .expect("body read must finish")
    .expect_err("idle upstream body must time out");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected body error: {err}"
    );
}
