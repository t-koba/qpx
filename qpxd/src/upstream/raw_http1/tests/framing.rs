use super::*;

#[tokio::test]
async fn raw_response_with_chunked_and_zero_length_relays_chunk_payload() {
    let (mut proxy, mut origin) = tokio::io::duplex(1024);
    origin
        .write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\nConnection: x-hop\r\n\r\n5\r\nHELLO\r\n0\r\nX-Hop: local\r\nX-End: kept\r\n\r\n",
        )
        .await
        .expect("write upstream response");
    drop(origin);

    let (interim, head, prefix) = read_finalized_raw_response_head_with_interim(
        &mut proxy,
        BytesMut::new(),
        get_context("qpx"),
        RawResponseHeadDeadline::CallerManaged,
        None,
    )
    .await
    .expect("parse raw response head");
    assert!(interim.is_empty());

    let response = build_raw_response(MAX_HEADER_BYTES, proxy, head, prefix, BytesMut::new(), None);
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    assert_eq!(
        body.data().await.unwrap().unwrap(),
        Bytes::from_static(b"HELLO")
    );
    assert!(body.data().await.is_none());
    let trailers = body.trailers().await.unwrap().unwrap();
    assert!(!trailers.contains_key("x-hop"));
    assert_eq!(trailers["x-end"], "kept");
}

#[test]
fn bodyless_responses_validate_content_length_without_using_it_for_framing() {
    for (method, status, valid_length) in [
        (Method::HEAD, StatusCode::OK, Some("42")),
        (Method::GET, StatusCode::NO_CONTENT, None),
        (Method::GET, StatusCode::NOT_MODIFIED, Some("42")),
    ] {
        let mut headers = HeaderMap::new();
        if let Some(value) = valid_length {
            headers.insert(CONTENT_LENGTH, HeaderValue::from_static(value));
        }
        assert!(matches!(
            determine_response_body_kind(&method, status, &headers).expect("valid declaration"),
            ResponseBodyKind::Empty
        ));

        let mut invalid = HeaderMap::new();
        invalid.insert(CONTENT_LENGTH, HeaderValue::from_static("+42"));
        assert!(
            determine_response_body_kind(&method, status, &invalid).is_err(),
            "{method} {status} must reject invalid Content-Length syntax"
        );

        let mut conflicting = HeaderMap::new();
        conflicting.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
        conflicting.append(CONTENT_LENGTH, HeaderValue::from_static("43"));
        assert!(
            determine_response_body_kind(&method, status, &conflicting).is_err(),
            "{method} {status} must reject conflicting Content-Length values"
        );
    }
}

#[test]
fn reset_content_response_validates_declared_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("+1"));
    let error = determine_response_body_kind(&Method::GET, StatusCode::RESET_CONTENT, &headers)
        .expect_err("invalid 205 framing must be rejected");
    assert_eq!(error.to_string(), "invalid content-length value");
}

#[tokio::test]
async fn zero_length_reset_content_response_can_recycle_upstream() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    let body_kind = determine_response_body_kind(&Method::GET, StatusCode::RESET_CONTENT, &headers)
        .expect("body kind");
    assert!(matches!(body_kind, ResponseBodyKind::Empty));

    let (stream, _peer) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_response(
        stream,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::RESET_CONTENT,
            headers,
            body_kind,
        },
        BytesMut::new(),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );

    assert!(
        to_bytes(response.into_body())
            .await
            .expect("empty reset-content body")
            .is_empty()
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unframed_reset_content_response_does_not_recycle_upstream() {
    let headers = HeaderMap::new();
    let body_kind = determine_response_body_kind(&Method::GET, StatusCode::RESET_CONTENT, &headers)
        .expect("body kind");
    assert!(matches!(body_kind, ResponseBodyKind::Empty));

    let (stream, _peer) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_response(
        stream,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::RESET_CONTENT,
            headers,
            body_kind,
        },
        BytesMut::new(),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );

    assert!(
        to_bytes(response.into_body())
            .await
            .expect("empty reset-content body")
            .is_empty()
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn raw_reset_content_recycles_only_after_explicit_zero_length_framing() {
    for (declared_length, expected_recycles) in [
        (None, false),
        (Some(b"0".as_slice()), true),
        (Some(b"1".as_slice()), false),
    ] {
        let headers: Vec<httparse::Header<'_>> = declared_length
            .map(|value| {
                vec![httparse::Header {
                    name: "Content-Length",
                    value,
                }]
            })
            .unwrap_or_default();
        let mut raw = RawHttp1ResponseHead::from_parsed(
            &headers,
            &Method::GET,
            StatusCode::RESET_CONTENT,
            Version::HTTP_11,
        )
        .expect("raw 205 head");
        raw.finalize("qpx");

        let (stream, _peer) = tokio::io::duplex(64);
        let recycled = Arc::new(AtomicUsize::new(0));
        let recycled_in_closure = recycled.clone();
        let response = build_raw_response(
            MAX_HEADER_BYTES,
            stream,
            Arc::new(raw),
            BytesMut::new(),
            BytesMut::new(),
            Some(Http1ConnectionRecycler::new(
                move |_stream, _read_buf, _write_buf| {
                    recycled_in_closure.fetch_add(1, Ordering::SeqCst);
                },
            )),
        );
        assert!(
            to_bytes(response.into_body())
                .await
                .expect("empty raw 205 body")
                .is_empty()
        );
        assert_eq!(recycled.load(Ordering::SeqCst) == 1, expected_recycles);
    }
}

#[tokio::test]
async fn chunked_response_build_removes_conflicting_content_length() {
    let mut headers = HeaderMap::new();
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("999"));
    let (stream, _peer) = tokio::io::duplex(64);
    let response = build_response(
        stream,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers,
            body_kind: ResponseBodyKind::Chunked,
        },
        BytesMut::new(),
        BytesMut::new(),
        None,
    );
    assert!(!response.headers().contains_key(CONTENT_LENGTH));
}

#[tokio::test]
async fn chunked_response_with_conflicting_content_length_is_not_recycled() {
    let mut headers = HeaderMap::new();
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("4"));
    let body_kind = determine_response_body_kind(&Method::GET, StatusCode::OK, &headers)
        .expect("declared response framing");
    assert!(matches!(body_kind, ResponseBodyKind::Chunked));

    let (stream, _peer) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_response(
        stream,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers,
            body_kind,
        },
        BytesMut::from(&b"4\r\nBODY\r\n0\r\n\r\n"[..]),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );

    assert!(!response.headers().contains_key(CONTENT_LENGTH));
    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"BODY")
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn raw_chunked_response_with_conflicting_content_length_is_not_recycled() {
    let headers = [
        httparse::Header {
            name: "Transfer-Encoding",
            value: b"chunked",
        },
        httparse::Header {
            name: "Content-Length",
            value: b"4",
        },
    ];
    let mut raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw response head");
    assert!(!raw.upstream_keep_alive());
    raw.finalize("qpx");
    let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
    assert!(!encoded.to_ascii_lowercase().contains("content-length:"));

    let (stream, _peer) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_raw_response(
        MAX_HEADER_BYTES,
        stream,
        Arc::new(raw),
        BytesMut::from(&b"4\r\nBODY\r\n0\r\n\r\n"[..]),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );
    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"BODY")
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn inline_content_length_response_recycles_before_body_release() {
    let (stream, _peer) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_capacity = Arc::new(AtomicUsize::new(0));
    let recycled_write_capacity = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let capacity_in_closure = recycled_capacity.clone();
    let write_capacity_in_closure = recycled_write_capacity.clone();
    let mut prefix = BytesMut::with_capacity(4096);
    prefix.extend_from_slice(b"OK");
    let response = build_response(
        stream,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body_kind: ResponseBodyKind::ContentLength(2),
        },
        prefix,
        BytesMut::with_capacity(512),
        Some(Http1ConnectionRecycler::new(
            move |_stream, read_buf, write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
                capacity_in_closure.store(read_buf.capacity(), Ordering::SeqCst);
                write_capacity_in_closure.store(write_buf.capacity(), Ordering::SeqCst);
            },
        )),
    );

    assert_eq!(recycled.load(Ordering::SeqCst), 1);
    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"OK")
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 1);
    assert!(recycled_capacity.load(Ordering::SeqCst) >= INITIAL_READ_BUF_SIZE);
    assert!(recycled_write_capacity.load(Ordering::SeqCst) >= 512);
}

#[tokio::test]
async fn inline_raw_content_length_response_recycles_before_body_release() {
    let (stream, _peer) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let mut prefix = BytesMut::with_capacity(INITIAL_READ_BUF_SIZE);
    prefix.extend_from_slice(b"OK");
    let headers = [httparse::Header {
        name: "Content-Length",
        value: b"2",
    }];
    let mut raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw response head");
    raw.finalize("qpx");
    let response = build_raw_response(
        MAX_HEADER_BYTES,
        stream,
        Arc::new(raw),
        prefix,
        BytesMut::with_capacity(512),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );

    assert_eq!(recycled.load(Ordering::SeqCst), 1);
    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"OK")
    );
}

#[tokio::test]
async fn pull_content_length_response_recycles_after_complete_body() {
    let (proxy, mut origin) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_response(
        proxy,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body_kind: ResponseBodyKind::ContentLength(2),
        },
        BytesMut::from(&b"O"[..]),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );
    origin.write_all(b"K").await.expect("write body");

    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"OK")
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn short_content_length_response_uses_bounded_read_capacity() {
    let max_read_capacity = Arc::new(AtomicUsize::new(0));
    let stream = RecordingStream::new(Bytes::from_static(b"OK"), max_read_capacity.clone());
    let response = build_response(
        stream,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body_kind: ResponseBodyKind::ContentLength(2),
        },
        BytesMut::with_capacity(INITIAL_READ_BUF_SIZE),
        BytesMut::new(),
        None,
    );

    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"OK")
    );
    assert!(
        max_read_capacity.load(Ordering::SeqCst) <= INITIAL_READ_BUF_SIZE,
        "short body read unexpectedly reserved more than the initial response buffer"
    );
}

#[tokio::test]
async fn truncated_parsed_content_length_response_errors_without_recycling() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("2"));
    let body_kind = determine_response_body_kind(&Method::GET, StatusCode::OK, &headers)
        .expect("declared response framing");
    assert!(matches!(body_kind, ResponseBodyKind::ContentLength(2)));

    let (proxy, origin) = tokio::io::duplex(64);
    drop(origin);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_response(
        proxy,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers,
            body_kind,
        },
        BytesMut::from(&b"O"[..]),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );

    let error = to_bytes(response.into_body())
        .await
        .expect_err("truncated content-length body must fail");
    assert!(
        error
            .to_string()
            .contains("closed before content-length completed")
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn pull_content_length_response_does_not_recycle_with_leftover_bytes() {
    let (proxy, mut origin) = tokio::io::duplex(64);
    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let response = build_response(
        proxy,
        ParsedResponseHead {
            version: Version::HTTP_11,
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body_kind: ResponseBodyKind::ContentLength(2),
        },
        BytesMut::from(&b"O"[..]),
        BytesMut::new(),
        Some(Http1ConnectionRecycler::new(
            move |_stream, _read_buf, _write_buf| {
                recycled_in_closure.fetch_add(1, Ordering::SeqCst);
            },
        )),
    );
    origin.write_all(b"KEXTRA").await.expect("write body");

    assert_eq!(
        to_bytes(response.into_body()).await.expect("body bytes"),
        Bytes::from_static(b"OK")
    );
    assert_eq!(recycled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn chunked_response_reader_sanitizes_trailers_before_exposure() {
    let trailers = b"Content-Length: 9\r\nX-Hop: local\r\nX-Checksum: valid\r\n\r\n";
    let mut prefix = BytesMut::from(&b"0\r\n"[..]);
    prefix.extend_from_slice(trailers);
    let response = |limit| {
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("close, X-Hop"));
        build_response_with_timeout(
            tokio::io::empty(),
            ParsedResponseHead {
                version: Version::HTTP_11,
                status: StatusCode::OK,
                headers,
                body_kind: ResponseBodyKind::Chunked,
            },
            prefix.clone(),
            BytesMut::new(),
            None,
            super::super::Http1ReadLimits::new(RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, limit),
        )
    };
    let mut oversized = response(trailers.len() - 1).into_body();
    assert!(oversized.frame().await.expect("trailer error").is_err());
    let mut body = response(trailers.len()).into_body();
    let frame = body
        .frame()
        .await
        .expect("trailer frame")
        .expect("valid trailer frame");
    let trailers = frame.into_trailers().expect("trailers");
    assert!(!trailers.contains_key(CONTENT_LENGTH));
    assert!(!trailers.contains_key("x-hop"));
    assert_eq!(
        trailers.get("x-checksum"),
        Some(&HeaderValue::from_static("valid"))
    );
    assert!(body.frame().await.is_none());
}
