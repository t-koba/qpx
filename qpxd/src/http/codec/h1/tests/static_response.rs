use super::*;

#[tokio::test(flavor = "current_thread")]
async fn static_response_recycles_header_storage() {
    let mut retained = Vec::new();
    for _ in 0..64 {
        retained.push(qpx_http::header_pool::take(1));
    }
    let mut headers = HeaderMap::with_capacity(31);
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("2"));
    let expected_capacity = headers.capacity();

    let (raw, keep_alive) = send_static_response_wire(
        &Method::GET,
        owned_static_response(StatusCode::OK, headers, Bytes::from_static(b"OK")),
    )
    .await;
    assert!(keep_alive);

    let recycled = qpx_http::header_pool::take(1);
    assert!(recycled.capacity() >= expected_capacity);
    qpx_http::header_pool::recycle(recycled);
    for map in retained {
        qpx_http::header_pool::recycle(map);
    }

    assert!(raw.ends_with(b"OK"));
}

#[tokio::test]
async fn static_response_writes_one_canonical_content_length_line() {
    // RFC 9110 section 8.6: the value a sender writes is one decimal, so
    // a comma list of equal members leaves as one field line whose value
    // is the resolved decimal, and two field lines of that name leave as
    // one as well.
    for values in [vec!["42, 42"], vec!["42", "42"]] {
        let mut headers = HeaderMap::with_capacity(4);
        for value in &values {
            headers.append(CONTENT_LENGTH, HeaderValue::from_str(value).expect("value"));
        }

        let (raw, _) = send_static_response_wire(
            &Method::GET,
            owned_static_response(StatusCode::OK, headers, Bytes::from_static(&[b'x'; 42])),
        )
        .await;
        assert_eq!(content_length_lines(&raw), vec!["content-length: 42"]);
    }
}

#[tokio::test]
async fn static_205_sanitizes_length_and_zero_frames_persistent_response() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("invalid"));
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(TRAILER, HeaderValue::from_static("x-end"));
    let (raw, keep_alive) = send_static_response_wire(
        &Method::GET,
        owned_static_response(
            StatusCode::RESET_CONTENT,
            headers,
            Bytes::from_static(b"must not be sent"),
        ),
    )
    .await;
    assert!(keep_alive);
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert_eq!(content_length_lines(&raw), ["content-length: 0"]);
    assert!(
        !raw.windows(b"Transfer-Encoding:".len())
            .any(|w| w == b"Transfer-Encoding:")
    );
    assert!(!raw.windows(b"Trailer:".len()).any(|w| w == b"Trailer:"));
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn static_successful_connect_205_omits_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
    let (raw, keep_alive) = send_static_response_wire(
        &Method::CONNECT,
        owned_static_response(StatusCode::RESET_CONTENT, headers, Bytes::new()),
    )
    .await;
    assert!(!keep_alive);
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert!(content_length_lines(&raw).is_empty());
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn static_finalized_no_body_statuses_keep_their_http1_framing() {
    for (method, status, expected_length) in [
        (&Method::HEAD, StatusCode::NO_CONTENT, None),
        (
            &Method::HEAD,
            StatusCode::NOT_MODIFIED,
            Some("content-length: 7"),
        ),
        (
            &Method::GET,
            StatusCode::NOT_MODIFIED,
            Some("content-length: 7"),
        ),
    ] {
        let response = finalized_response(method, status)
            .into_http_for_codec()
            .expect("codec response");
        let (parts, _body) = response.into_parts();
        let (raw, _) = send_static_response_wire(
            method,
            owned_static_response(parts.status, parts.headers, Bytes::new()),
        )
        .await;
        let expected = expected_length
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(content_length_lines(&raw), expected, "{method} {status}");
        assert!(
            !raw.windows(b"Trailer:".len())
                .any(|window| window == b"Trailer:")
        );
        assert!(raw.ends_with(b"\r\n\r\n"), "{method} {status}");
    }
}
