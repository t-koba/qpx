use super::*;

#[tokio::test]
async fn send_http1_request_with_interim_preserves_absolute_form_target() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .expect("write response");
        raw
    });

    let stream = TcpStream::connect(addr).await.expect("connect");
    let response = send_http1_request_with_interim(
        MAX_HEADER_BYTES,
        stream,
        Request::builder()
            .method(Method::GET)
            .uri("http://origin.example.test/path?view=all")
            .header("host", "origin.example.test")
            .body(Body::empty())
            .expect("request"),
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
    )
    .await
    .expect("proxy response");
    assert_eq!(response.response.status(), StatusCode::NO_CONTENT);
    let raw = server.await.expect("server");
    assert!(
        String::from_utf8_lossy(&raw)
            .starts_with("GET http://origin.example.test/path?view=all HTTP/1.1\r\n"),
        "request was not serialized with absolute-form:\n{}",
        String::from_utf8_lossy(&raw)
    );
}

#[tokio::test]
async fn send_http1_request_with_interim_parses_early_hints() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
        assert!(
            std::str::from_utf8(&raw)
                .expect("utf8")
                .starts_with("GET /asset HTTP/1.1\r\n")
        );
        stream
                .write_all(
                    b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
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
            .uri("/asset")
            .header("host", "origin.test")
            .body(Body::empty())
            .expect("request"),
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
    )
    .await
    .expect("proxy response");

    assert_eq!(response.interim.len(), 1);
    assert_eq!(
        response.interim[0].status,
        StatusCode::from_u16(103).unwrap()
    );
    assert_eq!(
        response.interim[0]
            .headers_for_egress()
            .get("link")
            .and_then(|value| value.to_str().ok()),
        Some("</app.css>; rel=preload; as=style")
    );
    assert_eq!(response.response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.response.into_head_and_body().1)
            .await
            .expect("body bytes"),
        Bytes::from_static(b"OK")
    );
}

#[tokio::test]
async fn write_http1_request_writes_one_canonical_content_length_line() {
    // RFC 9110 section 8.6: a sender writes one decimal value, so a comma
    // list or a repeated field leaves as one line with the resolved
    // decimal, an already-canonical value passes through, and a request
    // that carried no field carries none on the wire.
    for (case, values, expected) in [
        ("comma list", &["42, 42"][..], &["content-length: 42"][..]),
        ("two values", &["42", "42"][..], &["content-length: 42"][..]),
        ("single canonical", &["42"][..], &["content-length: 42"][..]),
        ("absent", &[][..], &[][..]),
    ] {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(CONTENT_LENGTH, HeaderValue::from_static(value));
        }

        let written = write_request_with_content_length(headers).await;

        assert_eq!(content_length_lines(&written), expected, "{case}");
    }
}

#[tokio::test]
async fn write_http1_request_announces_chunked_request_trailers() {
    for (version, declared, payload) in [
        (Version::HTTP_11, None, ""),
        (Version::HTTP_2, Some(0), ""),
        (Version::HTTP_3, Some(2), "ok"),
        (Version::HTTP_2, Some(1), "ok"),
        (Version::HTTP_3, Some(3), "ok"),
    ] {
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("x-checksum"),
            HeaderValue::from_static("abc123"),
        );
        let mut request = Request::builder()
            .version(version)
            .method(Method::POST)
            .uri("/trailers");
        if let Some(length) = declared {
            request = request
                .header(CONTENT_LENGTH, length.to_string())
                .header("trailer", "Content-Length, X-Checksum");
        }
        let request = request
            .body(Body::replay(
                Bytes::from_static(payload.as_bytes()),
                Some(trailers),
            ))
            .unwrap();
        let prepared = crate::upstream::origin::prepare_proxy_http1_request(
            qpx_core::http_message::Request::from_http(request),
            "origin.test",
            "qpx",
        )
        .unwrap();
        let request = crate::upstream::http1::into_http1_for_codec(prepared).unwrap();
        let mut raw = Vec::new();
        let result = super::super::request::write_http1_request(
            &mut raw,
            request,
            &mut BytesMut::new(),
            Duration::from_secs(1),
        )
        .await;
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("transfer-encoding: chunked\r\n"), "{text}");
        assert!(!text.contains("content-length:"), "{text}");
        assert!(text.contains("trailer: x-checksum\r\n"), "{text}");
        if declared.is_some_and(|length| length != payload.len()) {
            assert!(result.is_err());
            assert!(!text.contains("x-checksum: abc123"));
        } else {
            result.unwrap();
            let data = if payload.is_empty() {
                ""
            } else {
                "2\r\nok\r\n"
            };
            assert!(
                text.ends_with(&format!("\r\n\r\n{data}0\r\nx-checksum: abc123\r\n\r\n")),
                "{text}"
            );
        }
    }
}
