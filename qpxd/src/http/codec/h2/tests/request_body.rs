use super::*;

#[tokio::test]
async fn early_h2_response_drains_abandoned_request_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (request, respond) = result.expect("request");
            tokio::spawn(async move {
                let mut request =
                    h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT).expect("convert request");
                assert_eq!(
                    request
                        .body_mut()
                        .data()
                        .await
                        .expect("request data")
                        .expect("first chunk"),
                    Bytes::from_static(b"first")
                );
                drop(request);

                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().expect("grpc status"));
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::replay(
                        Bytes::from_static(b"response"),
                        Some(trailers),
                    ))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::POST,
                    false,
                    H2_BODY_IDLE_TIMEOUT,
                    1,
                )
                .await
                .expect("send response");
            });
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("POST")
        .uri("https://reverse_edges.test/grpc")
        .body(())
        .expect("request");
    let (response_future, mut send_stream) = client.send_request(request, false).expect("send");
    send_stream
        .send_data(Bytes::from_static(b"first"), false)
        .expect("first chunk");
    send_stream
        .send_data(Bytes::from_static(b"second"), true)
        .expect("second chunk");

    let response = response_future.await.expect("response");
    let mut body = h2_response_to_hyper(response)
        .expect("convert response")
        .into_body();
    assert_eq!(
        body.data().await.expect("response data").expect("chunk"),
        Bytes::from_static(b"response")
    );
    let trailers = body.trailers().await.expect("trailers").expect("present");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
}

#[tokio::test]
async fn h2_request_to_hyper_rejects_content_length_mismatch() {
    for (case, tail) in [
        ("underflow", b"".as_slice()),
        ("overflow", b"BAD".as_slice()),
    ] {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let (request_tx, request_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.expect("accept");
                let mut conn = h2::server::handshake(socket).await.expect("handshake");
                let request = conn.accept().await.expect("request").expect("request");
                request_tx.send(request).expect("deliver request");
                // Keep driving DATA and RST_STREAM while the test reads the body.
                let _ = conn.accept().await;
            });

            let socket = TcpStream::connect(addr).await.expect("connect");
            let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
            let client_driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let mut client = client.ready().await.expect("ready");
            let request = ::http::Request::builder()
                .method("POST")
                .uri("https://reverse_edges.test/upload")
                .header(::http::header::CONTENT_LENGTH, "4")
                .body(())
                .expect("request");
            let (response_future, mut send_stream) =
                client.send_request(request, false).expect("send");
            send_stream
                .send_data(Bytes::from_static(b"OK"), false)
                .expect("prefix");

            // Consume a valid prefix before ending the stream, so both cases exercise
            // the converted streaming body rather than rejection at header import.
            let (request, _respond) = request_rx.await.expect("receive request");
            let mut body = h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT)
                .expect("convert")
                .into_body();
            assert_eq!(
                body.data().await.expect("prefix").expect("prefix data"),
                "OK"
            );
            send_stream
                .send_data(Bytes::from_static(tail), true)
                .expect("mismatched END_STREAM");
            body.data()
                .await
                .expect("body error, not clean EOF")
                .expect_err("mismatched DATA must not be delivered");

            // BodyError erases the typed transport error. Assert its protocol cause
            // at the peer instead of depending on h2's internal Display wording.
            let err = response_future.await.expect_err("stream must reset");
            assert!(err.is_reset(), "{case}: {err}");
            assert_eq!(err.reason(), Some(Reason::PROTOCOL_ERROR), "{case}: {err}");
            server.abort();
            client_driver.abort();
            let _ = server.await;
            let _ = client_driver.await;
        })
        .await
        .unwrap_or_else(|_| panic!("{case} timed out"));
    }
}

#[tokio::test]
async fn h2_empty_request_rejects_nonzero_content_length_before_handler() {
    let service_calls = Arc::new(AtomicUsize::new(0));
    let service = qpx_observability::handler_fn({
        let service_calls = Arc::clone(&service_calls);
        move |_request: http::Request<Body>| {
            service_calls.fetch_add(1, Ordering::Relaxed);
            async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .body(Body::empty())
                        .map(OwnerResponse::from_http)
                        .expect("response"),
                )
            }
        }
    });
    let (client_io, server_io) = tokio::io::duplex(4096);
    let server = tokio::spawn(crate::http::codec::interim::serve_h2_with_interim(
        server_io,
        service,
        false,
        H2_BODY_IDLE_TIMEOUT,
    ));
    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let driver = tokio::spawn(connection);
    let request = http::Request::builder()
        .method("POST")
        .uri("https://reverse_edges.test/empty-upload")
        .header(http::header::CONTENT_LENGTH, "4")
        .body(())
        .expect("request");
    let (response, _) = client.send_request(request, true).expect("send");
    let err = response
        .await
        .expect_err("empty request with nonzero Content-Length must reset");
    assert!(err.is_reset());
    assert_eq!(err.reason(), Some(Reason::PROTOCOL_ERROR));
    assert_eq!(service_calls.load(Ordering::Relaxed), 0);

    server.abort();
    driver.abort();
}

#[tokio::test]
async fn h2_request_body_uses_configured_idle_timeout() {
    timeout(Duration::from_secs(2), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (request_tx, request_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            let request = conn.accept().await.expect("request").expect("request");
            request_tx.send(request).expect("deliver request");
            // Keep driving DATA and reset state while the test waits for the body timeout.
            let _ = conn.accept().await;
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        let client_driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("POST")
            .uri("https://reverse_edges.test/idle-body")
            .body(())
            .expect("request");
        let (_response, _send_stream) = client.send_request(request, false).expect("send");

        let (request, _respond) = request_rx.await.expect("receive request");
        let mut body = h2_request_to_hyper(request, Duration::from_millis(25))
            .expect("convert request")
            .into_body();
        let body_result = body.data().await.expect("body timeout must not be EOF");
        assert!(body_result.is_err(), "idle request body must time out");

        server.abort();
        client_driver.abort();
        let _ = server.await;
        let _ = client_driver.await;
    })
    .await
    .expect("configured HTTP/2 request-body idle timeout must fire");
}

#[tokio::test]
async fn h2_extended_connect_body_uses_tunnel_idle_policy() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let (request_tx, request_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut conn = builder.handshake(server_io).await.expect("handshake");
        let request = conn.accept().await.expect("request").expect("request");
        request_tx.send(request).expect("deliver request");
        let _ = conn.accept().await;
    });

    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    let client_driver = tokio::spawn(connection);
    client = client.ready().await.expect("client ready");
    for _ in 0..20 {
        if client.is_extended_connect_protocol_enabled() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_extended_connect_protocol_enabled());

    let mut request = ::http::Request::builder()
        .method("CONNECT")
        .uri("https://example.test/chat")
        .body(())
        .expect("extended CONNECT request");
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, mut send_stream) = client
        .send_request(request, false)
        .expect("send extended CONNECT");
    let (request, mut respond) = request_rx.await.expect("receive request");
    assert!(
        request.extensions().get::<h2::ext::Protocol>().is_some(),
        "the server must decode the extended CONNECT protocol"
    );
    let mut body = h2_request_to_hyper(request, Duration::from_millis(25))
        .expect("convert request")
        .into_body();
    let mut response_stream = respond
        .send_response(
            ::http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .expect("tunnel response"),
            false,
        )
        .expect("accept extended CONNECT");
    assert_eq!(
        response.await.expect("extended response").status(),
        StatusCode::OK
    );

    let idle_read = tokio::time::timeout(Duration::from_millis(60), body.data()).await;
    assert!(
        idle_read.is_err(),
        "an established tunnel must not inherit the HTTP request-body timeout"
    );
    send_stream
        .send_data(Bytes::from_static(b"ws-frame"), true)
        .expect("send tunnel data after idle gap");
    assert_eq!(
        body.data()
            .await
            .expect("tunnel data")
            .expect("tunnel body stays open"),
        "ws-frame"
    );
    response_stream
        .send_data(Bytes::new(), true)
        .expect("finish tunnel response");

    server.abort();
    client_driver.abort();
}
