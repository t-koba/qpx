use super::*;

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
        max_header_bytes: MAX_HEADER_BYTES,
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
            max_header_bytes: MAX_HEADER_BYTES,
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

#[tokio::test]
async fn h1_owner_conversion_preserves_framing_and_interim_contract() {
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

    // HEAD keeps the declared length but never serializes the body or trailers.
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

    // 205 is bodyless, so its Content-Length is dropped.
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

    // Transfer-Encoding stays chunked and terminates with the last chunk.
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

    // Bodyless responses drop an invalid Content-Length instead of failing.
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
        let wire = send_owned_h1_response(method.clone(), response, &[]).await;
        assert!(wire.starts_with(format!("HTTP/1.1 {status}").as_bytes()));
        assert!(
            content_length_lines(&wire).is_empty(),
            "{method} {status}: {wire:?}"
        );
        assert!(wire.ends_with(b"\r\n\r\n"), "{method} {status}: {wire:?}");
    }

    // A bogus length on a bodied response fails after the interim bytes were sent.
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

    // The raw head owns the final framing: placeholder Content-Length values
    // on the owner response (invalid, or conflicting with it) change nothing.
    for placeholder_lengths in [&[][..], &["invalid"][..], &["4", "5"][..]] {
        assert_owner_raw_head_wire(placeholder_lengths).await;
    }
}

#[tokio::test]
async fn h1_streamed_response_body_preserves_framing_and_error_order() {
    for (declared, body, expected_error, expected_wire_tail, expect_chunked) in [
        (
            "9",
            Body::wrap(OneFrameThenEofBody { emitted: false }),
            Some("response body ended before declared content-length was satisfied"),
            Some(b"8\r\ncomplete\r\n".as_slice()),
            true,
        ),
        (
            "7",
            Body::wrap(OneFrameThenEofBody { emitted: false }),
            Some("response body exceeded declared content-length"),
            None,
            false,
        ),
        (
            "8",
            Body::wrap(CompleteAfterDataBody { emitted: false }),
            None,
            Some(b"\r\n\r\ncomplete".as_slice()),
            false,
        ),
        (
            "7",
            Body::wrap(PendingThenDataBody { state: 0 }),
            None,
            Some(b"7\r\ndelayed\r\n0\r\n\r\n".as_slice()),
            true,
        ),
    ] {
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_LENGTH, declared)
            .body(body)
            .expect("streamed response");
        let (mut client, mut server) = tokio::io::duplex(4096);
        let result = send_http1_response_with_interim(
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
        .await;
        match expected_error {
            Some(expected_error) => {
                let error = result.expect_err("declared and streamed body lengths differ");
                assert!(error.to_string().contains(expected_error), "{error}");
            }
            None => assert!(
                result.expect("streamed body is polled to its end"),
                "a fully framed response keeps the connection alive"
            ),
        }
        drop(server);

        let mut wire = Vec::new();
        client
            .read_to_end(&mut wire)
            .await
            .expect("read response bytes");
        match expected_wire_tail {
            Some(expected_tail) => {
                assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
                if expect_chunked {
                    assert!(wire.windows(28).any(|window| {
                        window.eq_ignore_ascii_case(b"transfer-encoding: chunked\r\n")
                    }));
                    assert!(
                        !wire
                            .windows(15)
                            .any(|window| { window.eq_ignore_ascii_case(b"content-length:") })
                    );
                } else {
                    let content_length = format!("content-length: {declared}\r\n");
                    assert!(
                        wire.windows(content_length.len())
                            .any(|window| window.eq_ignore_ascii_case(content_length.as_bytes()))
                    );
                }
                assert!(wire.ends_with(expected_tail), "written bytes: {wire:?}");
            }
            None => assert!(
                wire.is_empty(),
                "first-frame overflow must fail before writing the response head: {wire:?}"
            ),
        }
    }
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
        send_get_response(&mut write_half, response, &mut BytesMut::new()).await;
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
    for (method, status, length, body, expected_keep_alive) in connection_nominated_length_cases() {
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
        assert_connection_nominated_egress(&text, body, expected_keep_alive);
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
        max_header_bytes: MAX_HEADER_BYTES,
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
