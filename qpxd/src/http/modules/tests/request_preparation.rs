use super::*;

#[tokio::test]
async fn upstream_module_stage_validates_replaced_http11_body_trailers() {
    use http_body_util::BodyExt as _;

    let configs: Vec<HttpModuleConfig> =
        serde_yaml::from_str("- type: replacing_body").expect("module config");
    let mut registry = HttpModuleRegistryBuilder::new();
    registry
        .register_factory("replacing_body", ReplacingBodyFactory)
        .expect("register module");
    let chain = compile_http_modules(&configs, &registry.build()).expect("module chain");
    let runtime = module_test_runtime();
    let state = runtime.state();
    let mut request = OwnerRequest::from_http(
        Request::builder()
            .version(http::Version::HTTP_11)
            .body(Body::from("original"))
            .expect("request"),
    );
    let mut execution = chain.start_for_request(&state, &request, || {
        test_session_init(crate::http::dispatch::ProxyKind::Forward)
    });

    execution
        .on_upstream_request(&mut request)
        .await
        .expect("upstream request module");
    let mut body = request.into_head_and_body().1;
    assert_eq!(
        body.frame()
            .await
            .expect("data frame")
            .expect("data frame result")
            .into_data()
            .expect("data"),
        Bytes::from_static(b"module payload")
    );
    assert_eq!(
        body.frame()
            .await
            .expect("trailer validation error")
            .expect_err("forbidden Content-Length trailer")
            .to_string(),
        "body aborted"
    );
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn module_replaced_request_trailers_are_validated_after_mitm_preparation() {
    use crate::http::protocol::l7::{
        prepare_module_request_body_in_place, prepare_request_with_headers_in_place,
    };
    use http_body_util::BodyExt as _;

    for version in [http::Version::HTTP_2, http::Version::HTTP_11] {
        for declared in [false, true] {
            for forbidden in [false, true] {
                let mut request = OwnerRequest::from_http(
                    Request::builder()
                        .version(version)
                        .uri("https://example.test/upload")
                        .body(Body::from("original"))
                        .unwrap(),
                );
                if declared {
                    request.headers_mut().insert(
                        OrdinaryHeaderName::try_from(http::header::TRAILER).unwrap(),
                        HeaderValue::from_static("x-allowed"),
                    );
                }
                // The actual MITM order: prepare, normalize, module events,
                // then prepare only a replaced body before upstream consumption.
                prepare_request_with_headers_in_place(&mut request, "qpx", None, false);
                *request.version_mut() = http::Version::HTTP_11;
                assert!(
                    !request.headers().contains_key(
                        &OrdinaryHeaderName::try_from(http::header::TRAILER).unwrap()
                    )
                );
                let mut trailers = super::super::Trailers::new();
                trailers.append(
                    HeaderName::from_static("x-allowed"),
                    HeaderValue::from_static("first"),
                );
                trailers.append(
                    HeaderName::from_static("x-allowed"),
                    HeaderValue::from_static("second"),
                );
                if forbidden {
                    trailers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("99"));
                }
                super::super::HttpModuleRequest::new(&mut request).set_body(
                    super::super::Body::replay_chunks(
                        vec![Bytes::from_static(b"one"), Bytes::from_static(b"two")],
                        Some(trailers),
                    ),
                );
                prepare_module_request_body_in_place(&mut request);
                // This is the prepared body's upstream-sender boundary: forbidden
                // trailers become an error, never a frame the sender could emit.
                let mut body = request.into_head_and_body().1;
                for expected in ["one", "two"] {
                    assert_eq!(
                        body.frame().await.unwrap().unwrap().into_data().unwrap(),
                        expected
                    );
                }
                let frame = body.frame().await.unwrap();
                if forbidden {
                    assert_eq!(frame.unwrap_err().to_string(), "body aborted");
                } else {
                    let trailers = frame.unwrap().into_trailers().unwrap();
                    let values = trailers.get_all("x-allowed").iter().collect::<Vec<_>>();
                    assert_eq!(values, ["first", "second"]);
                }
                assert!(body.frame().await.is_none());
            }
        }
    }
}

#[tokio::test]
async fn module_request_preparation_leaves_untouched_bodies_and_consumes_replacement_once() {
    use crate::http::protocol::l7::{
        prepare_module_request_body_in_place, prepare_request_with_headers_in_place,
    };
    for preparation in ["untouched", "backend", "mitm"] {
        let mut request = OwnerRequest::from_http(
            Request::builder()
                .version(http::Version::HTTP_2)
                .body(Body::from("original"))
                .unwrap(),
        );
        prepare_request_with_headers_in_place(&mut request, "qpx", None, false);
        if preparation != "untouched" {
            *request.version_mut() = http::Version::HTTP_11;
            super::super::HttpModuleRequest::new(&mut request)
                .set_body(super::super::Body::from("replacement"));
            if preparation == "backend" {
                prepare_request_with_headers_in_place(&mut request, "qpx", None, false);
            } else {
                prepare_module_request_body_in_place(&mut request);
            }
        }
        // A transport marker is observable only inside the owner. Reboxing would
        // clear it, so it detects unnecessary validation passes without exposing
        // the raw body publicly. No replacement, or an already consumed marker,
        // must not add another wrapper to the prepared body.
        let body = std::mem::replace(request.body_mut(), Body::empty());
        *request.body_mut() = body.mark_read_timeout_enforced();
        prepare_module_request_body_in_place(&mut request);
        assert!(request.body().read_timeout_is_enforced());
    }
}

#[tokio::test]
async fn module_absolute_requests_use_runtime_request_and_body_idle_timeouts() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    #[derive(Clone, Copy)]
    enum Outcome {
        RequestTimeout,
        BodyIdleTimeout,
        BodyOutlivesIdleLimit,
    }

    async fn origin(
        head_delay: Duration,
        after_first_chunk: Duration,
        after_second_chunk: Duration,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            loop {
                let mut buffer = [0; 1024];
                let count = socket.read(&mut buffer).await.expect("read request");
                if count == 0 {
                    return;
                }
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
                assert!(request.len() <= 8192, "request headers exceeded test bound");
            }
            tokio::time::sleep(head_delay).await;
            if socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n",
                )
                .await
                .is_err()
            {
                return;
            }
            tokio::time::sleep(after_first_chunk).await;
            if socket.write_all(b"1\r\nb\r\n").await.is_err() {
                return;
            }
            tokio::time::sleep(after_second_chunk).await;
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });
        (address, server)
    }

    fn request(address: std::net::SocketAddr) -> OwnerRequest<super::super::Body> {
        OwnerRequest::from_http(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{address}/"))
                .body(super::super::Body::empty())
                .expect("request"),
        )
    }

    let runtime_config = RuntimeConfig {
        upstream_http_timeout_ms: 500,
        ..RuntimeConfig::default()
    };
    let context = module_test_context_for_runtime(
        module_test_runtime_with_config(runtime_config),
        Some("alice"),
    );
    // Leave 200 ms per idle interval for cross-platform scheduling jitter.
    let bound = Duration::from_secs(2);
    for (head_delay, after_first, after_second, outcome) in [
        (
            Duration::from_millis(700),
            Duration::ZERO,
            Duration::ZERO,
            Outcome::RequestTimeout,
        ),
        (
            Duration::ZERO,
            Duration::from_millis(700),
            Duration::ZERO,
            Outcome::BodyIdleTimeout,
        ),
        (
            Duration::ZERO,
            Duration::from_millis(300),
            Duration::from_millis(300),
            Outcome::BodyOutlivesIdleLimit,
        ),
    ] {
        let (address, server) = origin(head_delay, after_first, after_second).await;
        let response =
            tokio::time::timeout(bound, context.send_absolute_request(request(address))).await;
        match outcome {
            Outcome::RequestTimeout => {
                let error = match response {
                    Ok(Err(error)) => error,
                    Ok(Ok(_)) => {
                        panic!("runtime upstream timeout must bound response-head arrival")
                    }
                    Err(_) => panic!("module request exceeded the external test bound"),
                };
                assert!(
                    error
                        .to_string()
                        .contains("upstream HTTP request timed out")
                );
            }
            Outcome::BodyIdleTimeout => {
                let response = response
                    .expect("response-head request is bounded")
                    .expect("response head arrives promptly");
                let error = tokio::time::timeout(
                    bound,
                    qpx_http::body::to_bytes(response.into_owner().into_head_and_body().1),
                )
                .await
                .expect("idle body read is bounded")
                .expect_err("runtime upstream timeout must bound an idle body read");
                assert!(error.to_string().contains("timed out"));
            }
            Outcome::BodyOutlivesIdleLimit => {
                let response = response
                    .expect("response-head request is bounded")
                    .expect("response head arrives promptly");
                let body = tokio::time::timeout(
                    bound,
                    qpx_http::body::to_bytes(response.into_owner().into_head_and_body().1),
                )
                .await
                .expect("body read is bounded")
                .expect("each idle interval is below the runtime limit");
                assert_eq!(body.as_ref(), b"ab");
            }
        }
        tokio::time::timeout(bound, server)
            .await
            .expect("origin server exits")
            .expect("server task");
    }
}

#[tokio::test]
async fn module_context_absolute_dispatch_keeps_backend_request_trailer_validation() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    // Exercise both public helpers, not just the body conversion. Module-owned
    // bodies are validated at backend preparation even when HTTP/1.1 omitted a
    // Trailer declaration.
    for pinned in [false, true] {
        for version in [http::Version::HTTP_2, http::Version::HTTP_11] {
            for forbidden in [false, true] {
                for declared in [false, true] {
                    if version == http::Version::HTTP_2 && !declared {
                        continue;
                    }
                    if version == http::Version::HTTP_11 && !forbidden && !declared {
                        continue;
                    }
                    tokio::time::timeout(Duration::from_secs(5), async {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let server = async {
                        let (mut socket, _) = listener.accept().await.unwrap();
                        let mut received = Vec::new();
                        loop {
                            let mut buffer = [0; 1024];
                            let count = socket.read(&mut buffer).await.unwrap();
                            if count == 0 {
                                break;
                            }
                            received.extend_from_slice(&buffer[..count]);
                            assert!(received.len() <= 16 * 1024);
                            if received.windows(5).any(|w| w == b"\r\n0\r\n")
                                && received.ends_with(b"\r\n\r\n")
                            {
                                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                                break;
                            }
                        }
                        received
                    };
                    let context = module_test_context();
                    // Channel bodies have unknown size so the sender must poll
                    // the trailer frame rather than stopping at a byte count.
                    let (mut sender, body) = super::super::Body::channel_with_capacity(2);
                    sender.try_send_data(Bytes::from_static(b"payload")).unwrap();
                    let mut trailers = super::super::Trailers::new();
                    trailers.insert(
                        if forbidden { http::header::CONTENT_LENGTH } else { HeaderName::from_static("x-allowed") },
                        HeaderValue::from_static("99"),
                    );
                    sender.try_send_trailers(trailers).unwrap();
                    drop(sender);
                    let mut request = OwnerRequest::from_http(Request::builder()
                        .method(Method::POST)
                        .version(version)
                        .uri(format!("http://{addr}/upload"))
                        .body(body)
                        .unwrap());
                    if version == http::Version::HTTP_11 && declared {
                        request.headers_mut().insert(OrdinaryHeaderName::try_from(http::header::TRAILER).unwrap(), HeaderValue::from_static("x-allowed"));
                    }
                    let client = async {
                        if pinned {
                            context.send_absolute_request_to_addr(request, addr).await
                        } else {
                            context.send_absolute_request(request).await
                        }
                    };
                    let (result, received) = tokio::join!(client, server);
                    if forbidden {
                        assert!(result.is_err(), "backend must reject the body, not silently drop forbidden trailers");
                        assert!(!received.windows(b"content-length: 99".len()).any(|w| w.eq_ignore_ascii_case(b"content-length: 99")));
                    } else {
                        assert_eq!(result.unwrap().status(), StatusCode::OK);
                    }
                    }).await.expect("bounded local context dispatch");
                }
            }
        }
    }
}

#[test]
fn owned_module_request_keeps_literal_framing_in_live_and_frozen_templates() {
    use http::header::CONTENT_LENGTH;

    let template = compile_template("{request.header.content-length:urlquery}").unwrap();
    let mut ctx = module_test_context();
    let mut req = OwnerRequest::new(Body::empty());
    assert!(!HttpModuleRequestView::from_request(&req).has_header(&CONTENT_LENGTH));
    for (first, second, output, length) in [
        ("0", None, "0", Some(0)),
        (" 007 ", Some("7"), "%20007%20", Some(7)),
        ("invalid", None, "invalid", None),
        ("1", Some("2"), "1", None),
    ] {
        {
            let mut module = HttpModuleRequest::new(&mut req);
            module.set_header(CONTENT_LENGTH, HeaderValue::from_str(first).unwrap());
            if let Some(second) = second {
                module.append_header(CONTENT_LENGTH, HeaderValue::from_str(second).unwrap());
            }
            assert!(module.has_header(&CONTENT_LENGTH));
        }
        assert_eq!(
            req.headers().declared_content_length().ok().flatten(),
            length
        );
        assert!(ctx.sync_frozen_request(&req));
        assert!(!ctx.sync_frozen_request(&req));
        for view in [
            HttpModuleRequestView::from_request(&req),
            ctx.frozen_request().unwrap(),
        ] {
            assert!(view.has_header(&CONTENT_LENGTH));
            assert_eq!(render_template(&template, &view, &ctx).unwrap(), output);
        }
    }
    assert!(HttpModuleRequest::new(&mut req).remove_header(&CONTENT_LENGTH));
    assert!(!HttpModuleRequest::new(&mut req).remove_header(&CONTENT_LENGTH));
    assert_eq!(req.headers().declared_content_length().unwrap(), None);
}
