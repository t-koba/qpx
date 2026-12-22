use super::*;

#[tokio::test]
async fn classic_connect_marker_bypasses_only_established_tunnel_framing() {
    for (marked, status, length, expected) in [
        (true, StatusCode::OK, "0", "wire"),
        (true, StatusCode::NO_CONTENT, "invalid", "wire"),
        (false, StatusCode::OK, "invalid", ""),
        (false, StatusCode::NO_CONTENT, "invalid", ""),
        (false, StatusCode::FORBIDDEN, "4", "wire"),
        (true, StatusCode::FORBIDDEN, "4", "wire"),
    ] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let service = qpx_observability::handler_fn(move |_: http::Request<Body>| async move {
                let mut response = Response::builder()
                    .status(status)
                    .header("content-length", length)
                    .header("trailer", "x-test")
                    .body(Body::from("wire"))
                    .map(OwnerResponse::from_http)
                    .unwrap();
                if marked {
                    response.extensions_mut().insert(ClassicConnectTunnel);
                }
                Ok::<_, std::convert::Infallible>(response)
            });
            let (client_io, server_io) = tokio::io::duplex(1024);
            let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
                server_io,
                service,
                false,
                Duration::from_secs(5),
            ));
            let (mut client, connection) = h2::client::handshake(client_io).await.unwrap();
            let driver = tokio::spawn(connection);
            let request = http::Request::builder()
                .method("CONNECT")
                .uri("example.test:443")
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), status);
            if status.is_success() {
                assert!(!response.headers().contains_key("content-length"));
                assert!(!response.headers().contains_key("trailer"));
            }
            assert_eq!(
                to_bytes(h2_response_to_hyper(response).unwrap().into_body())
                    .await
                    .unwrap(),
                expected
            );
            server.abort();
            driver.abort();
        })
        .await
        .expect("CONNECT framing must complete");
    }
}

#[tokio::test]
async fn h2_connect_content_length_rejection_preserves_extended_tunnel_data() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let service_calls = Arc::new(AtomicUsize::new(0));
    let (body_tx, mut body_rx) = tokio::sync::mpsc::unbounded_channel();
    let service = qpx_observability::handler_fn({
        let service_calls = Arc::clone(&service_calls);
        move |request: http::Request<Body>| {
            let body_tx = body_tx.clone();
            service_calls.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let result = to_bytes(request.into_body())
                    .await
                    .map(|bytes| bytes.to_vec())
                    .map_err(|err| err.to_string());
                let _ = body_tx.send(result);
            });
            async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::empty())
                        .map(OwnerResponse::from_http)
                        .expect("response"),
                )
            }
        }
    });
    let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
        server_io,
        service,
        true,
        tokio::time::Duration::from_secs(5),
    ));
    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let driver = tokio::spawn(connection);
    client = client.ready().await.expect("client ready");
    for _ in 0..20 {
        if client.is_extended_connect_protocol_enabled() {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
    }
    assert!(client.is_extended_connect_protocol_enabled());

    let classic = http::Request::builder()
        .method("CONNECT")
        .uri("example.test:443")
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .expect("classic CONNECT request");
    let (response, _) = client
        .send_request(classic, true)
        .expect("send classic CONNECT");
    let err = response
        .await
        .expect_err("Content-Length on classic CONNECT must be rejected before handoff");
    assert!(err.is_reset());
    assert_eq!(err.reason(), Some(h2::Reason::PROTOCOL_ERROR));
    assert_eq!(service_calls.load(Ordering::Relaxed), 0);

    client = client
        .ready()
        .await
        .expect("client ready after classic stream reset");
    let mut extended_with_length = http::Request::builder()
        .method("CONNECT")
        .uri("https://example.test/chat")
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())
        .expect("extended CONNECT request");
    extended_with_length
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, _) = client
        .send_request(extended_with_length, true)
        .expect("send extended CONNECT with Content-Length");
    let err = response
        .await
        .expect_err("Content-Length on extended CONNECT must be rejected before handoff");
    assert!(err.is_reset());
    assert_eq!(err.reason(), Some(h2::Reason::PROTOCOL_ERROR));
    assert_eq!(service_calls.load(Ordering::Relaxed), 0);

    client = client
        .ready()
        .await
        .expect("client ready after extended stream reset");
    let mut extended = http::Request::builder()
        .method("CONNECT")
        .uri("https://example.test/chat")
        .body(())
        .expect("extended CONNECT request without Content-Length");
    extended
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, mut send_stream) = client
        .send_request(extended, false)
        .expect("send extended CONNECT");
    assert_eq!(
        response.await.expect("extended response").status(),
        StatusCode::OK
    );
    send_stream
        .send_data(bytes::Bytes::from_static(b"ws-frame"), true)
        .expect("queue tunnel data");
    let body_result = tokio::time::timeout(tokio::time::Duration::from_secs(2), body_rx.recv())
        .await
        .expect("body reader should finish")
        .expect("body reader result");
    assert_eq!(
        body_result.expect("tunnel body must not be reset"),
        b"ws-frame".to_vec()
    );
    assert_eq!(service_calls.load(Ordering::Relaxed), 1);

    server.abort();
    driver.abort();
}

#[tokio::test]
async fn classic_connect_without_content_length_accepts_tunnel_data_beyond_one_window() {
    const CHUNK_SIZE: usize = 16 * 1024;
    const CHUNK_COUNT: usize = 16;
    const EXPECTED_BYTES: usize = CHUNK_SIZE * CHUNK_COUNT;

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (received_tx, mut received_rx) =
        tokio::sync::mpsc::unbounded_channel::<std::result::Result<usize, String>>();
    let service = qpx_observability::handler_fn(move |request: http::Request<Body>| {
        let received_tx = received_tx.clone();
        async move {
            tokio::spawn(async move {
                let result = to_bytes(request.into_body())
                    .await
                    .map(|bytes| bytes.len())
                    .map_err(|err| err.to_string());
                let _ = received_tx.send(result);
            });

            let mut response = Response::builder()
                .status(StatusCode::OK)
                .body(Body::empty())
                .map(OwnerResponse::from_http)
                .expect("response");
            response.extensions_mut().insert(ClassicConnectTunnel);
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
        server_io,
        service,
        false,
        tokio::time::Duration::from_secs(5),
    ));
    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let driver = tokio::spawn(connection);
    client = client.ready().await.expect("client ready");

    let request = http::Request::builder()
        .method("CONNECT")
        .uri("example.test:443")
        .body(())
        .expect("classic CONNECT request");
    let (response, mut send_stream) = client.send_request(request, false).expect("send CONNECT");
    let response = tokio::time::timeout(tokio::time::Duration::from_secs(5), response)
        .await
        .expect("CONNECT response timeout")
        .expect("CONNECT response");
    assert_eq!(response.status(), StatusCode::OK);

    for index in 0..CHUNK_COUNT {
        let data = Bytes::from(vec![0x5a; CHUNK_SIZE]);
        send_stream.reserve_capacity(data.len());
        let capacity = tokio::time::timeout(
            tokio::time::Duration::from_secs(5),
            poll_fn(|cx| send_stream.poll_capacity(cx)),
        )
        .await
        .expect("tunnel send-capacity timeout")
        .expect("tunnel stream closed")
        .expect("tunnel send capacity");
        assert!(capacity >= data.len(), "capacity {capacity} is too small");
        send_stream
            .send_data(data, index + 1 == CHUNK_COUNT)
            .expect("send tunnel DATA");
    }

    let received = tokio::time::timeout(tokio::time::Duration::from_secs(5), received_rx.recv())
        .await
        .expect("tunnel receive timeout")
        .expect("tunnel receiver closed")
        .expect("tunnel body");
    assert_eq!(received, EXPECTED_BYTES);

    server.abort();
    driver.abort();
}
