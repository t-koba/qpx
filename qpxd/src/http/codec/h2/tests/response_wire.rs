use super::*;

#[tokio::test]
async fn send_h2_response_with_interim_emits_early_hints() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_one_h2(socket).await.expect("serve");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/asset")
        .body(())
        .expect("request");
    let (mut response_future, _) = client.send_request(request, true).expect("send");

    let first = poll_fn(|cx| response_future.poll_informational(cx))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.status(), ::http::StatusCode::CONTINUE);
    for _ in 0..2 {
        let interim = poll_fn(|cx| response_future.poll_informational(cx)).await;
        let interim = interim
            .expect("informational state")
            .expect("informational ok");
        assert_eq!(interim.status(), ::http::StatusCode::EARLY_HINTS);
        assert_eq!(
            interim
                .headers()
                .get(::http::header::LINK)
                .and_then(|value: &::http::HeaderValue| value.to_str().ok()),
            Some("</app.css>; rel=preload; as=style")
        );
        assert!(
            !interim
                .headers()
                .contains_key(::http::header::CONTENT_LENGTH)
        );
        assert!(!interim.headers().contains_key(::http::header::TRAILER));
        assert!(
            !interim
                .headers()
                .contains_key(::http::header::TRANSFER_ENCODING)
        );

        assert_eq!(
            interim
                .headers()
                .get_all("link")
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            [
                b"</app.css>; rel=preload; as=style".as_slice(),
                b"</second>; rel=preload"
            ]
        );
        assert_eq!(
            interim
                .headers()
                .get_all("set-cookie")
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            [b"a=1".as_slice(), b"b=2"]
        );
        assert_eq!(interim.headers()["x-opaque"].as_bytes(), b"opaque-\xff");
        assert!(!interim.headers().contains_key("connection"));
        assert!(!interim.headers().contains_key("x-private"));
    }
    let response = response_future.await.expect("final response");
    assert_eq!(response.status(), ::http::StatusCode::OK);
}

#[tokio::test]
async fn send_h2_response_strips_body_framing_for_no_body_status() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            tokio::spawn(async move {
                let response = Response::builder()
                    .status(StatusCode::RESET_CONTENT)
                    .header(http::header::CONTENT_LENGTH, "7")
                    .header(http::header::TRANSFER_ENCODING, "chunked")
                    .header(http::header::TRAILER, "x-trailer")
                    .body(Body::from("payload"))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::GET,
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
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/reset")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    assert_eq!(response.status(), ::http::StatusCode::RESET_CONTENT);
    assert!(
        !response
            .headers()
            .contains_key(::http::header::CONTENT_LENGTH)
    );
    assert!(
        !response
            .headers()
            .contains_key(::http::header::TRANSFER_ENCODING)
    );
    assert!(!response.headers().contains_key(::http::header::TRAILER));
    let owner = h2_response_to_owner(H2_BODY_IDLE_TIMEOUT, response).expect("convert");
    assert_eq!(owner.status(), StatusCode::RESET_CONTENT);
    assert_eq!(owner.version(), http::Version::HTTP_2);
    assert!(
        to_bytes(owner.into_http_for_library().into_body())
            .await
            .expect("body")
            .is_empty()
    );
}

#[tokio::test]
async fn h2_response_writes_one_canonical_content_length_field() {
    // RFC 9110 section 8.6: a sender writes one decimal value, so a comma
    // list or a repeated field leaves as one field with the resolved
    // decimal, an already-canonical value passes through, and a response
    // that carried no field carries none on the wire.
    for (case, values, expected) in [
        ("comma list", &["42, 42"][..], &["42"][..]),
        ("two values", &["42", "42"][..], &["42"][..]),
        ("single canonical", &["42"][..], &["42"][..]),
        ("absent", &[][..], &[][..]),
    ] {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static(value),
            );
        }

        let fields = received_h2_content_length_fields(headers).await;

        assert_eq!(
            fields.iter().map(String::as_str).collect::<Vec<_>>(),
            expected,
            "{case}"
        );
    }
}

#[tokio::test]
async fn send_h2_response_sanitizes_response_trailers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            tokio::spawn(async move {
                let mut trailers = http::HeaderMap::new();
                trailers.insert(http::header::CONTENT_LENGTH, "2".parse().unwrap());
                trailers.insert(
                    http::header::AUTHORIZATION,
                    "Bearer secret".parse().unwrap(),
                );
                trailers.insert("x-allowed-trailer", "ok".parse().unwrap());
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::replay(Bytes::from_static(b"OK"), Some(trailers)))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::GET,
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
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/trailers")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    let mut body = h2_response_to_hyper(response).expect("convert").into_body();
    assert_eq!(
        body.data().await.expect("data").expect("chunk"),
        Bytes::from_static(b"OK")
    );
    let trailers = body.trailers().await.expect("trailers").expect("present");
    assert!(!trailers.contains_key(http::header::CONTENT_LENGTH));
    assert!(!trailers.contains_key(http::header::AUTHORIZATION));
    assert_eq!(
        trailers
            .get("x-allowed-trailer")
            .and_then(|value| value.to_str().ok()),
        Some("ok")
    );
}

#[tokio::test]
async fn send_h2_response_with_interim_rejects_content_length_mismatch() {
    for (declared_length, response_body, expected_error) in [
        ("4", "OK", "ended before declared content-length"),
        ("1", "OK", "exceeded declared content-length"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let (error_tx, error_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            let mut error_tx = Some(error_tx);
            while let Some(result) = conn.accept().await {
                let (_request, respond) = result.expect("request");
                let Some(error_tx) = error_tx.take() else {
                    continue;
                };
                tokio::spawn(async move {
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, declared_length)
                        .body(Body::from(response_body))
                        .expect("response");
                    let err = send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &[],
                        &hyper::Method::GET,
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        1,
                    )
                    .await
                    .expect_err("mismatch should fail");
                    let _ = error_tx.send(err.to_string());
                });
            }
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut client = client.ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/mismatch")
            .body(())
            .expect("request");
        let (response_future, _) = client.send_request(request, true).expect("send");
        let err = response_future.await.expect_err("response should reset");
        assert!(err.is_reset());
        assert_eq!(err.reason(), Some(Reason::PROTOCOL_ERROR));
        let writer_error = error_rx.await.expect("writer result");
        assert!(writer_error.contains(expected_error), "{writer_error}");
    }
}

#[tokio::test]
async fn send_h2_response_with_interim_rejects_streamed_content_length_mismatches() {
    let first_chunk = Bytes::from(vec![b'a'; 8 * 1024]);
    let second_chunk = Bytes::from(vec![b'b'; 8 * 1024]);
    for (declared_length, chunks, expected_body, expected_error) in [
        (
            "16385",
            vec![first_chunk.clone(), second_chunk.clone()],
            [first_chunk.as_ref(), second_chunk.as_ref()].concat(),
            "HTTP/2 response body ended before declared content-length was satisfied",
        ),
        (
            "16385",
            vec![
                first_chunk.clone(),
                second_chunk.clone(),
                Bytes::from_static(b"x"),
                Bytes::from_static(b"y"),
            ],
            [first_chunk.as_ref(), second_chunk.as_ref()].concat(),
            "HTTP/2 response body exceeded declared content-length",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let (error_tx, error_rx) = tokio::sync::oneshot::channel();
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            let mut error_tx = Some(error_tx);
            let mut start_rx = Some(start_rx);
            let mut chunks = Some(chunks);
            while let Some(result) = conn.accept().await {
                let (_request, respond) = result.expect("request");
                let Some(error_tx) = error_tx.take() else {
                    continue;
                };
                let Some(start_rx) = start_rx.take() else {
                    continue;
                };
                let Some(chunks) = chunks.take() else {
                    continue;
                };
                tokio::spawn(async move {
                    start_rx.await.expect("client response reader is ready");
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, declared_length)
                        .body(Body::replay_chunks(chunks, None))
                        .expect("response");
                    let err = send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &[],
                        &hyper::Method::GET,
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        2,
                    )
                    .await
                    .expect_err("streamed mismatch should fail");
                    let _ = error_tx.send(err.to_string());
                });
            }
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut client = client.ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/streamed-mismatch")
            .body(())
            .expect("request");
        let (response_future, _) = client.send_request(request, true).expect("send");
        let client_task = tokio::spawn(async move {
            let response = response_future
                .await
                .expect("response headers precede streamed body mismatch");
            assert_eq!(response.status(), ::http::StatusCode::OK);
            let mut body = response.into_body();
            let mut observed_body = Vec::new();
            let reset = loop {
                match body.data().await {
                    Some(Ok(chunk)) => {
                        observed_body.extend_from_slice(&chunk);
                        body.flow_control()
                            .release_capacity(chunk.len())
                            .expect("release response flow-control capacity");
                    }
                    Some(Err(error)) => break error,
                    None => panic!("mismatched response body ended without a stream reset"),
                }
            };
            assert!(reset.is_reset());
            assert_eq!(reset.reason(), Some(Reason::PROTOCOL_ERROR));
            observed_body
        });
        start_tx
            .send(())
            .expect("start response after client is polling");
        let observed_body = client_task.await.expect("client response task");
        let writer_error = error_rx.await.expect("writer result");
        assert_eq!(writer_error, expected_error);
        assert_eq!(
            observed_body.len(),
            expected_body.len(),
            "observed body length for Content-Length {declared_length}"
        );
        assert!(
            observed_body == expected_body,
            "observed body bytes for Content-Length {declared_length}"
        );
    }
}

#[tokio::test]
async fn send_h2_response_resets_when_response_body_limit_is_exceeded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        if let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            let response = Response::builder()
                .status(StatusCode::OK)
                .body(Body::from("abcde").limit_bytes(4))
                .expect("response");
            let err = send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &[],
                &hyper::Method::GET,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect_err("response body cap should fail the send");
            let _ = result_tx.send(err.to_string());
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/limited")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    match response_future.await {
        Ok(response) => {
            let mut body = response.into_body();
            let body_err = body
                .data()
                .await
                .expect("body result")
                .expect_err("body should reset");
            assert!(body_err.is_reset());
            assert_eq!(body_err.reason(), Some(Reason::CANCEL));
        }
        Err(err) => {
            assert!(
                err.is_reset() || err.is_io(),
                "unexpected H2 response error after body cap: {err}"
            );
        }
    }

    let server_err = result_rx.await.expect("server result");
    assert!(server_err.contains("response body limit exceeded"));
}

#[tokio::test]
async fn send_h2_response_with_interim_preserves_successful_extended_connect_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut conn = builder.handshake(socket).await.expect("handshake");
        while let Some(result) = conn.accept().await {
            let (_request, respond) = result.expect("request");
            tokio::spawn(async move {
                let response = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from("tunnel-bytes"))
                    .expect("response");
                send_h2_response_with_interim(
                    respond,
                    OwnerResponse::from_http(response),
                    &[],
                    &hyper::Method::CONNECT,
                    true,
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
        let _ = connection.await;
    });

    let mut client = client.ready().await.expect("ready");
    let mut request = ::http::Request::builder()
        .method("CONNECT")
        .uri("https://reverse_edges.test/chat")
        .body(())
        .expect("request");
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    let body = h2_response_to_hyper(response).expect("convert");
    assert_eq!(
        to_bytes(body.into_body()).await.expect("body"),
        "tunnel-bytes"
    );
}

#[tokio::test]
async fn upstream_h2_response_body_idle_timeout_uses_configured_timeout() {
    // The reverse origin converts the upstream H2 response with the route's
    // streaming timeout; an idle body must fail fast instead of stalling on
    // the 30-second default.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(socket).await.expect("handshake");
        let (request, mut respond) = connection
            .accept()
            .await
            .expect("request state")
            .expect("request");
        drop(request);
        let response = ::http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        // Headers only: keep the stream open without DATA so the body idles.
        let _stream = respond
            .send_response(response, false)
            .expect("send response");
        poll_fn(|cx| connection.poll_closed(cx))
            .await
            .expect("connection close");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/idle-body")
        .body(())
        .expect("request");
    let (response, _) = client.send_request(request, true).expect("send request");
    let response = response.await.expect("response headers");
    assert!(
        !response.body().is_end_stream(),
        "test response body must stay open"
    );
    let converted = h2_response_to_owner_with_inflight_and_timeout(
        response,
        InflightCounterGuard::reserve(None),
        Duration::from_millis(50),
    )
    .expect("convert response");
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        to_bytes(converted.into_head_and_body().1),
    )
    .await
    .expect("body read must finish")
    .expect_err("idle upstream body must time out");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected body error: {err}"
    );
}
