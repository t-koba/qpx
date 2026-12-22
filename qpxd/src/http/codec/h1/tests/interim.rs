use super::*;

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

#[tokio::test]
async fn serve_http1_with_interim_emits_early_hints() {
    let (listener, addr) = bind_loopback().await;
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

    let keep_alive = send_get_response(&mut write_half, response, &mut head_buf).await;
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
async fn interim_precedes_unchanged_raw_final_http1_relay() {
    check_raw_relay_with_interim(true).await;
}

#[tokio::test]
async fn unsupported_expect_with_100_continue_does_not_send_interim_continue() {
    let mut reader = tokio::io::empty();
    let mut buf = BytesMut::from(
        &b"POST / HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue, x-qpx-unknown\r\nContent-Length: 1\r\n\r\n"[..],
    );
    let parsed = read_http1_request_head(
        &mut reader,
        &mut buf,
        Http1ReadLimits::new(Duration::from_secs(1), MAX_HEADER_BYTES),
    )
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
