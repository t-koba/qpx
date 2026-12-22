use super::*;

#[test]
fn h2_response_owner_import_preserves_other_headers_and_message_metadata() {
    use http::header::{CONTENT_LENGTH, COOKIE, SET_COOKIE};
    use http::{HeaderValue, Response, StatusCode, Version};

    let mut response = Response::builder()
        .status(StatusCode::NON_AUTHORITATIVE_INFORMATION)
        .version(Version::HTTP_11)
        .body("body")
        .expect("response");
    response.extensions_mut().insert(42u32);
    response
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    response
        .headers_mut()
        .append(COOKIE, HeaderValue::from_static("a=1"));
    let mut second_cookie = HeaderValue::from_static("b=2");
    second_cookie.set_sensitive(true);
    response.headers_mut().append(COOKIE, second_cookie);
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static("first=1"));
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static("second=2"));
    let expected_headers = h1_headers_to_http(response.headers()).expect("expected headers");

    let owner = own_h2_response(response, "HTTP/2 response").expect("own response");
    assert_eq!(owner.status(), StatusCode::NON_AUTHORITATIVE_INFORMATION);
    assert_eq!(owner.version(), Version::HTTP_2);
    assert_eq!(owner.extensions().get::<u32>(), Some(&42));
    assert_eq!(owner.body(), &"body");
    let exported = owner.into_http_for_library();
    assert_eq!(exported.headers(), &expected_headers);
    let content_lengths = exported
        .headers()
        .get_all(CONTENT_LENGTH)
        .iter()
        .map(|value| value.as_bytes())
        .collect::<Vec<_>>();
    assert_eq!(content_lengths, [b"0".as_slice(), b"invalid".as_slice()]);
    let cookies = exported
        .headers()
        .get_all(COOKIE)
        .iter()
        .collect::<Vec<_>>();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0].as_bytes(), b"a=1; b=2");
    assert!(cookies[0].is_sensitive());
    assert_eq!(
        exported
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|value| value.as_bytes())
            .collect::<Vec<_>>(),
        [b"first=1".as_slice(), b"second=2".as_slice()]
    );
}

#[test]
fn h2_cookie_fields_are_merged_for_generic_context() {
    let mut headers = ::http::HeaderMap::new();
    headers.append(
        ::http::header::COOKIE,
        ::http::HeaderValue::from_static("a=1"),
    );
    let mut second_cookie = ::http::HeaderValue::from_static("b=2");
    second_cookie.set_sensitive(true);
    headers.append(::http::header::COOKIE, second_cookie);

    let converted = h1_headers_to_http(&headers).expect("convert headers");
    let cookie = converted
        .get(http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("cookie header");
    assert_eq!(cookie, "a=1; b=2");
    assert!(
        converted
            .get(http::header::COOKIE)
            .expect("cookie header")
            .is_sensitive()
    );
    assert_eq!(converted.get_all(http::header::COOKIE).iter().count(), 1);
}

#[tokio::test]
async fn h2_request_preserves_cookie_occurrences_for_policy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(socket).await.unwrap();
        let (request, _respond) = conn.accept().await.unwrap().unwrap();
        let request = h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT).unwrap();
        assert_eq!(
            request
                .headers()
                .get_all(http::header::COOKIE)
                .iter()
                .map(|v| v.as_bytes())
                .collect::<Vec<_>>(),
            [b"a=1".as_slice(), b"b=2".as_slice()]
        );
    });
    let socket = TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(socket).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.unwrap();
    let request = http::Request::builder()
        .uri("https://example.com/")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(())
        .unwrap();
    let _ = client.send_request(request, true).unwrap();
    server.await.unwrap();
}

#[test]
fn h2_owned_framing_matches_http1_no_body_rules() {
    for (method, status) in [
        (&hyper::Method::HEAD, StatusCode::OK),
        (&hyper::Method::GET, StatusCode::NO_CONTENT),
        (&hyper::Method::HEAD, StatusCode::NO_CONTENT),
        (&hyper::Method::GET, StatusCode::RESET_CONTENT),
        (&hyper::Method::GET, StatusCode::NOT_MODIFIED),
        (&hyper::Method::HEAD, StatusCode::NOT_MODIFIED),
        (&hyper::Method::GET, StatusCode::OK),
        (&hyper::Method::CONNECT, StatusCode::OK),
    ] {
        let no_body = method == hyper::Method::HEAD
            || response_status_has_no_body(status, false)
            || (method == hyper::Method::CONNECT && status.is_success());
        for values in [
            vec![],
            vec!["0"],
            vec!["007", "7"],
            vec!["bad"],
            vec!["1", "2"],
        ] {
            let mut original = http::HeaderMap::new();
            for value in values {
                original.append(http::header::CONTENT_LENGTH, value.parse().unwrap());
            }
            original.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
            original.insert(http::header::TRAILER, "x-end".parse().unwrap());
            original.append("x-test", "one".parse().unwrap());
            original.append("x-test", "two".parse().unwrap());
            let mut expected = original.clone();
            let expected_length = if no_body {
                expected.remove(http::header::TRANSFER_ENCODING);
                expected.remove(http::header::TRAILER);
                if response_status_forbids_content_length(status)
                    || (method != hyper::Method::HEAD && status != StatusCode::NOT_MODIFIED)
                {
                    expected.remove(http::header::CONTENT_LENGTH);
                } else {
                    match parse_declared_content_length(&expected) {
                        Ok(Some(length)) => {
                            expected.insert(
                                http::header::CONTENT_LENGTH,
                                qpx_core::http_content_length::canonical_content_length_value(
                                    length,
                                ),
                            );
                        }
                        Ok(None) => {}
                        Err(_) => {
                            expected.remove(http::header::CONTENT_LENGTH);
                        }
                    }
                }
                Ok(None)
            } else {
                parse_declared_content_length(&expected).inspect(|&length| {
                    if let Some(length) = length {
                        expected.insert(
                            http::header::CONTENT_LENGTH,
                            qpx_core::http_content_length::canonical_content_length_value(length),
                        );
                    }
                })
            };
            let mut standard = Response::new(());
            *standard.headers_mut() = original;
            *standard.status_mut() = status;
            let mut owned = OwnerResponse::from_http(standard);
            let actual_length =
                prepare_h2_response_content_length(owned.headers_mut(), no_body, method, status);
            assert_eq!(actual_length.as_ref().ok(), expected_length.as_ref().ok());
            if let (Err(actual), Err(expected)) = (&actual_length, &expected_length) {
                assert_eq!(actual.to_string(), expected.to_string());
            } else {
                assert!(actual_length.is_ok() && expected_length.is_ok());
                assert_eq!(owned.into_http_for_codec().unwrap().headers(), &expected);
            }
        }
    }
}

#[tokio::test]
async fn h2_no_body_content_length_and_raw_placeholder_keep_interim_order() {
    for (raw_head, is_head, status, initial_length, expected_length) in [
        (false, true, StatusCode::OK, "invalid", None),
        (true, true, StatusCode::OK, "invalid", Some("7")),
        (true, false, StatusCode::OK, "invalid", Some("0")),
        (false, false, StatusCode::NOT_MODIFIED, "007", Some("7")),
        (false, true, StatusCode::NO_CONTENT, "7", None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            if let Some(result) = conn.accept().await {
                let (_, respond) = result.unwrap();
                tokio::spawn(async move {
                    let mut response = Response::new(Body::empty());
                    response.headers_mut().insert(
                        http::header::CONTENT_LENGTH,
                        initial_length.parse().unwrap(),
                    );
                    *response.status_mut() = status;
                    if raw_head {
                        let fields = [
                            httparse::Header {
                                name: "content-length",
                                value: if is_head { b"7" } else { b"0" },
                            },
                            httparse::Header {
                                name: "x-raw",
                                value: b"present",
                            },
                        ];
                        let mut raw = RawHttp1ResponseHead::from_parsed(
                            &fields,
                            if is_head {
                                &hyper::Method::HEAD
                            } else {
                                &hyper::Method::GET
                            },
                            status,
                            http::Version::HTTP_11,
                        )
                        .unwrap();
                        raw.finalize("test");
                        response.extensions_mut().insert(Arc::new(raw));
                    }
                    let interim = [InterimResponseHead::new(
                        StatusCode::EARLY_HINTS,
                        http::HeaderMap::new(),
                    )];
                    let result = send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &interim,
                        if is_head {
                            &hyper::Method::HEAD
                        } else {
                            &hyper::Method::GET
                        },
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        1,
                    )
                    .await;
                    let _ = result_tx.send(result);
                });
            }
            let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
        });
        let socket = TcpStream::connect(addr).await.unwrap();
        let (client, connection) = h2::client::handshake(socket).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.unwrap();
        let request = http::Request::builder()
            .method(if is_head { "HEAD" } else { "GET" })
            .uri("https://example.test/")
            .body(())
            .unwrap();
        let (mut future, _) = client.send_request(request, true).unwrap();
        assert_eq!(
            poll_fn(|cx| future.poll_informational(cx))
                .await
                .unwrap()
                .unwrap()
                .status(),
            StatusCode::EARLY_HINTS
        );
        let response = future.await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .map(http::HeaderValue::as_bytes),
            expected_length.map(str::as_bytes)
        );
        if raw_head {
            assert_eq!(response.headers().get("x-raw").unwrap(), "present");
        }
        result_rx.await.unwrap().unwrap();
    }
}
