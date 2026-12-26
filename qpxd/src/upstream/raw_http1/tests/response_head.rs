use super::*;

#[tokio::test]
async fn partial_upstream_response_heads_progress_and_stay_within_the_limit() {
    let response_bytes = Bytes::from_static(
        b"HTTP/1.1 200 OK\r\nX-Partial: segmented\r\nContent-Length: 4\r\n\r\nBODY",
    );
    let head_len = response_bytes.len() - 4;
    let hints = "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(3);
    let with_hints = Bytes::from(format!("{hints}HTTP/1.1 204 No Content\r\n\r\n"));
    for (wire, required, single_head) in [
        (response_bytes.clone(), head_len, true),
        (with_hints, hints.len(), false),
    ] {
        for limit in [required, required - 1] {
            let mut stream = RecordingStream::segmented(wire.clone(), usize::MAX, false);
            let result = read_finalized_raw_response_head_with_interim(
                &mut stream,
                BytesMut::new(),
                super::super::RawHttp1ResponseContext::new(
                    &Method::GET,
                    Version::HTTP_11,
                    "bounded",
                    limit,
                ),
                RawResponseHeadDeadline::CallerManaged,
                None,
            )
            .await;
            assert_eq!(result.is_ok(), limit == required);
            if single_head {
                assert_eq!(stream.offset, limit);
            }
            let mut stream = RecordingStream::segmented(wire.clone(), usize::MAX, false);
            let result = read_response_head_with_interim(
                &mut stream,
                BytesMut::new(),
                &Method::GET,
                RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
                limit,
                None,
            )
            .await;
            assert_eq!(result.is_ok(), limit == required);
            if single_head {
                assert_eq!(stream.offset, limit);
            }
        }
    }
    let mut parsed_reader = RecordingStream::segmented(response_bytes.clone(), 11, false);
    let (interim, parsed, remainder) = read_response_head_with_interim(
        &mut parsed_reader,
        BytesMut::new(),
        &Method::GET,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        MAX_HEADER_BYTES,
        None,
    )
    .await
    .expect("read fragmented response head");
    assert!(interim.is_empty());
    assert_eq!(parsed.status, StatusCode::OK);
    assert!(matches!(
        parsed.body_kind,
        ResponseBodyKind::ContentLength(4)
    ));
    assert_eq!(remainder.as_ref(), b"BODY");
    assert!(parsed_reader.read_polls > 1);

    let mut raw_reader = RecordingStream::segmented(response_bytes, 11, false);
    let (interim, parsed, remainder) = read_finalized_raw_response_head_with_interim(
        &mut raw_reader,
        BytesMut::new(),
        get_context("segmented-timed-test"),
        RawResponseHeadDeadline::PerReadIdleTimeout,
        None,
    )
    .await
    .expect("read fragmented raw response head");
    assert!(interim.is_empty());
    assert_eq!(parsed.status(), StatusCode::OK);
    assert_eq!(remainder.as_ref(), b"BODY");
    assert!(raw_reader.read_polls > 1);

    let mut incomplete_head = b"HTTP/1.1 200 OK\r\nX-Large: ".to_vec();
    incomplete_head.resize(MAX_HEADER_BYTES, b'x');
    let incomplete_head = Bytes::from(incomplete_head);
    let mut limited_reader = RecordingStream::segmented(incomplete_head.clone(), usize::MAX, false);
    let read_buf = BytesMut::with_capacity(MAX_HEADER_BYTES * 2);
    let error = match read_response_head_with_interim(
        &mut limited_reader,
        read_buf,
        &Method::GET,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        MAX_HEADER_BYTES,
        None,
    )
    .await
    {
        Ok(_) => panic!("partial head at the byte cap must fail"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("HTTP/1 header block exceeded configured limit")
    );
    assert_eq!(limited_reader.read_polls, 1);

    let mut raw_limited_reader = RecordingStream::segmented(incomplete_head, usize::MAX, false);
    let read_buf = BytesMut::with_capacity(MAX_HEADER_BYTES * 2);
    let error = match read_finalized_raw_response_head_with_interim(
        &mut raw_limited_reader,
        read_buf,
        get_context("partial-at-limit-test"),
        RawResponseHeadDeadline::PerReadIdleTimeout,
        None,
    )
    .await
    {
        Ok(_) => panic!("partial raw head at the byte cap must fail"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("HTTP/1 header block exceeded configured limit")
    );
    assert_eq!(raw_limited_reader.read_polls, 1);

    let partial = Bytes::from_static(b"HTTP/1.1 200 OK\r\nX-Partial:");
    let mut eof_reader = RecordingStream::segmented(partial.clone(), usize::MAX, false);
    let error = match read_response_head_with_interim(
        &mut eof_reader,
        BytesMut::new(),
        &Method::GET,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        MAX_HEADER_BYTES,
        None,
    )
    .await
    {
        Ok(_) => panic!("EOF after partial response head must fail"),
        Err(error) => error,
    };
    assert!(error.downcast_ref::<UpstreamConnectionClosed>().is_some());
    assert_eq!(eof_reader.read_polls, 2);

    let mut stalled_reader = RecordingStream::segmented(partial, usize::MAX, true);
    let result = tokio::time::timeout(
        Duration::from_millis(50),
        read_response_head_with_interim(
            &mut stalled_reader,
            BytesMut::new(),
            &Method::GET,
            RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            MAX_HEADER_BYTES,
            None,
        ),
    )
    .await;
    assert!(
        result.is_err(),
        "partial input must yield to the outer deadline"
    );
    assert!(stalled_reader.read_polls >= 2);
}

#[tokio::test]
async fn raw_upstream_response_head_yields_on_stall_and_fails_closed() {
    let partial = Bytes::from_static(b"HTTP/1.1 200 OK\r\nX-Partial:");

    let mut eof_reader = RecordingStream::segmented(partial.clone(), usize::MAX, false);
    let error = match read_finalized_raw_response_head_with_interim(
        &mut eof_reader,
        BytesMut::new(),
        get_context("spin-raw-eof-test"),
        RawResponseHeadDeadline::PerReadIdleTimeout,
        None,
    )
    .await
    {
        Ok(_) => panic!("EOF after partial raw response head must fail"),
        Err(error) => error,
    };
    assert!(error.downcast_ref::<UpstreamConnectionClosed>().is_some());
    assert_eq!(eof_reader.read_polls, 2);

    let mut stalled_reader = RecordingStream::segmented(partial, usize::MAX, true);
    let result = tokio::time::timeout(
        Duration::from_millis(50),
        read_finalized_raw_response_head_with_interim(
            &mut stalled_reader,
            BytesMut::new(),
            get_context("spin-raw-stall-test"),
            RawResponseHeadDeadline::PerReadIdleTimeout,
            None,
        ),
    )
    .await;
    assert!(
        result.is_err(),
        "partial raw input must yield to the outer deadline"
    );
    assert!(stalled_reader.read_polls >= 2);
}

#[tokio::test]
async fn external_deadline_raw_response_head_progresses_and_stays_bounded() {
    let response_bytes = Bytes::from_static(
        b"HTTP/1.1 200 OK\r\nX-Partial: segmented\r\nContent-Length: 4\r\n\r\nBODY",
    );
    let mut segmented_reader = RecordingStream::segmented(response_bytes, 11, false);
    let (interim, parsed, remainder) = read_finalized_raw_response_head_with_interim(
        &mut segmented_reader,
        BytesMut::new(),
        get_context("spin-ext-segmented-test"),
        RawResponseHeadDeadline::CallerManaged,
        None,
    )
    .await
    .expect("read fragmented raw response head under external deadline");
    assert!(interim.is_empty());
    assert_eq!(parsed.status(), StatusCode::OK);
    assert_eq!(remainder.as_ref(), b"BODY");
    assert!(segmented_reader.read_polls > 1);

    let partial = Bytes::from_static(b"HTTP/1.1 200 OK\r\nX-Partial:");
    let mut stalled_reader = RecordingStream::segmented(partial.clone(), usize::MAX, true);
    let result = tokio::time::timeout(
        Duration::from_millis(50),
        read_finalized_raw_response_head_with_interim(
            &mut stalled_reader,
            BytesMut::new(),
            get_context("spin-ext-stall-test"),
            RawResponseHeadDeadline::CallerManaged,
            None,
        ),
    )
    .await;
    assert!(
        result.is_err(),
        "partial raw input must yield to the external deadline"
    );
    assert!(stalled_reader.read_polls >= 2);

    let mut incomplete_head = b"HTTP/1.1 200 OK\r\nX-Large: ".to_vec();
    incomplete_head.resize(MAX_HEADER_BYTES, b'x');
    let mut limited_reader =
        RecordingStream::segmented(Bytes::from(incomplete_head), usize::MAX, false);
    let error = match read_finalized_raw_response_head_with_interim(
        &mut limited_reader,
        BytesMut::with_capacity(MAX_HEADER_BYTES * 2),
        get_context("spin-ext-cap-test"),
        RawResponseHeadDeadline::CallerManaged,
        None,
    )
    .await
    {
        Ok(_) => panic!("partial raw head at the byte cap must fail"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("HTTP/1 header block exceeded configured limit")
    );
    assert_eq!(limited_reader.read_polls, 1);

    let mut eof_reader = RecordingStream::segmented(partial, usize::MAX, false);
    let error = match read_finalized_raw_response_head_with_interim(
        &mut eof_reader,
        BytesMut::new(),
        get_context("spin-ext-eof-test"),
        RawResponseHeadDeadline::CallerManaged,
        None,
    )
    .await
    {
        Ok(_) => panic!("EOF after partial raw response head must fail"),
        Err(error) => error,
    };
    assert!(error.downcast_ref::<UpstreamConnectionClosed>().is_some());
    assert_eq!(eof_reader.read_polls, 2);
}

#[tokio::test]
async fn upstream_response_rejects_non_http_status_class() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
        stream
            .write_all(b"HTTP/1.1 700 Weird\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write response");
    });

    let stream = TcpStream::connect(addr).await.expect("connect");
    let result = send_http1_request_with_interim(
        MAX_HEADER_BYTES,
        stream,
        Request::builder()
            .method(Method::GET)
            .uri("/status")
            .header("host", "origin.test")
            .body(Body::empty())
            .expect("request"),
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
    )
    .await;
    let err = match result {
        Ok(_) => panic!("6xx upstream response status must fail"),
        Err(err) => err,
    };

    assert!(err.to_string().contains("out of range"), "{err}");
}

#[tokio::test]
async fn switching_protocols_is_not_parsed_as_interim() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
        stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                )
                .await
                .expect("write response");
    });

    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let response = send_http1_request_with_interim(
        MAX_HEADER_BYTES,
        stream,
        Request::builder()
            .method(Method::GET)
            .uri("/chat")
            .header("host", "origin.test")
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(Body::empty())
            .expect("request"),
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
    )
    .await
    .expect("proxy response");

    assert!(response.interim.is_empty());
    assert_eq!(response.response.status(), StatusCode::SWITCHING_PROTOCOLS);
}
