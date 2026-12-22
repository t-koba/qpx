use super::*;

fn padded_request_head(len: usize, extra_headers: usize) -> Vec<u8> {
    let mut head = b"GET / HTTP/1.1\r\nHost: example.test\r\n".to_vec();
    for _ in 0..extra_headers {
        head.extend_from_slice(b"X-Extra: a\r\n");
    }
    head.extend_from_slice(b"X-Padding: ");
    head.resize(len - 4, b'a');
    head.extend_from_slice(b"\r\n\r\n");
    head
}

#[tokio::test]
async fn request_head_limit_applies_to_complete_and_fragmented_buffers() {
    let reverse = super::super::tests::build_reloadable_reverse(([127, 0, 0, 1], 8080).into());
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
    // Exercise both the common-header parser and its larger-header retry.
    for (extra_headers, limit) in [(0, MAX_HEADER_BYTES), (COMMON_HTTP1_REQUEST_HEADERS, 1024)] {
        for len in [limit, limit + 1] {
            let head = padded_request_head(len, extra_headers);
            let mut cache = RawHttp1ConnectionCache::default();
            for fragmented in [false, true] {
                let mut buffered = BytesMut::new();
                if fragmented {
                    buffered.extend_from_slice(&head[..limit - 2]);
                    assert!(matches!(
                        try_prepare_request(limit, &buffered, &reverse, &conn, &mut cache),
                        FastParse::Partial
                    ));
                    // One additional buffer append crosses the limit and completes the head.
                    buffered.extend_from_slice(&head[limit - 2..]);
                } else {
                    buffered.extend_from_slice(&head);
                }
                let parsed = try_prepare_request(limit, &buffered, &reverse, &conn, &mut cache);
                if len == limit {
                    assert!(
                        matches!(parsed, FastParse::Prepared { consumed, .. } if consumed == len)
                    );
                } else {
                    assert!(matches!(parsed, FastParse::Fallback));
                }
                assert_eq!(buffered.as_ref(), head);
            }
        }
    }
}

#[tokio::test]
async fn raw_fast_path_rejects_bare_lf_head_and_accepts_crlf_head() {
    let reverse = super::super::tests::build_reloadable_reverse(([127, 0, 0, 1], 8080).into());
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
    let mut cache = RawHttp1ConnectionCache::default();

    for head in [
        &b"GET / HTTP/1.1\nHost: example.test\n\n"[..],
        b"GET / HTTP/1.1\r\nHost: example.test\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\n",
    ] {
        // httparse tolerates these heads; only qpx's explicit guard does not.
        let mut headers = [httparse::EMPTY_HEADER; COMMON_HTTP1_REQUEST_HEADERS];
        let mut parsed = httparse::Request::new(&mut headers);
        assert_eq!(
            parsed.parse(head).unwrap(),
            httparse::Status::Complete(head.len())
        );
        assert!(
            matches!(
                try_prepare_request(MAX_HEADER_BYTES, head, &reverse, &conn, &mut cache),
                FastParse::Fallback
            ),
            "bare LF head must not be prepared: {head:?}"
        );
        assert_eq!(cache.cached_prefix_len(&reverse, head), None);
    }

    const HEAD: &[u8] = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut buffered = BytesMut::from(HEAD);
    // An LF in the body is not a head line ending and must not be refused.
    buffered.extend_from_slice(b"line\nnext");
    let FastParse::Prepared { consumed, .. } =
        try_prepare_request(MAX_HEADER_BYTES, &buffered, &reverse, &conn, &mut cache)
    else {
        panic!("CRLF head with an LF-bearing body must be prepared");
    };
    assert_eq!(consumed, HEAD.len());
    assert_eq!(&buffered[consumed..], b"line\nnext");
}

#[tokio::test]
async fn oversized_cached_request_head_falls_back() {
    let reverse = super::super::tests::build_reloadable_reverse(([127, 0, 0, 1], 8080).into());
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
    let head = padded_request_head(MAX_HEADER_BYTES + 1, 0);
    let mut headers = [httparse::EMPTY_HEADER; COMMON_HTTP1_REQUEST_HEADERS];
    let mut parsed = httparse::Request::new(&mut headers);
    assert_eq!(
        parsed.parse(&head).unwrap(),
        httparse::Status::Complete(head.len())
    );
    let mut cache = RawHttp1ConnectionCache::default();
    // Seed transport state directly to exercise the defense-in-depth reuse guard.
    assert!(
        prepare_raw_http1_request(
            &reverse,
            &conn,
            RawHttp1RequestView {
                raw_head: &head,
                method: parsed.method.unwrap(),
                target: parsed.path.unwrap(),
                version: parsed.version.unwrap(),
                headers: parsed.headers,
            },
            &mut cache,
        )
        .is_some()
    );
    assert_eq!(cache.cached_prefix_len(&reverse, &head), Some(head.len()));
    assert!(matches!(
        try_prepare_request(MAX_HEADER_BYTES, &head, &reverse, &conn, &mut cache),
        FastParse::Fallback
    ));
}

#[tokio::test]
async fn legal_request_head_preserves_large_trailing_buffer() {
    let reverse = super::super::tests::build_reloadable_reverse(([127, 0, 0, 1], 8080).into());
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
    let head = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let trailing = head.repeat(MAX_HEADER_BYTES / head.len() + 1);
    let mut cache = RawHttp1ConnectionCache::default();
    // Repeat to cover both freshly parsed and cached-prefix preparations.
    for _ in 0..2 {
        let mut buffered = BytesMut::from(head.as_slice());
        buffered.extend_from_slice(&trailing);
        let FastParse::Prepared { consumed, .. } =
            try_prepare_request(MAX_HEADER_BYTES, &buffered, &reverse, &conn, &mut cache)
        else {
            panic!("legal head with trailing pipeline must be prepared");
        };
        assert_eq!(consumed, head.len());
        buffered.advance(consumed);
        assert_eq!(buffered.as_ref(), trailing);
    }
}

async fn socket_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (server, client)
}

#[test]
fn dispatch_error_owner_matches_standard_finalization() {
    let method = http::Method::GET;
    let proxy_name = "reverse-proxy";
    let body = "configured reverse error";

    let mut standard = Response::new(Body::from(body));
    *standard.status_mut() = StatusCode::BAD_GATEWAY;
    let standard = crate::http::protocol::l7::finalize_response_for_request(
        &method,
        http::Version::HTTP_11,
        proxy_name,
        standard,
        false,
    );
    let owned = reverse_http1_dispatch_error_response(&method, proxy_name, Body::from(body))
        .into_http_for_library();

    let (standard_parts, mut standard_body) = standard.into_parts();
    let (owned_parts, mut owned_body) = owned.into_parts();
    assert_eq!(owned_parts.status, standard_parts.status);
    assert_eq!(owned_parts.version, standard_parts.version);
    assert_eq!(owned_parts.headers, standard_parts.headers);
    assert_eq!(
        owned_body.take_single_frame_without_trailers(),
        standard_body.take_single_frame_without_trailers(),
    );
}

#[tokio::test]
async fn generic_single_frame_reaches_static_writer_and_preserves_wire_output() {
    use http::Method;
    // Compare the migrated branch against the original static codec call, including
    // no-body/CONNECT behavior, canonical lengths and duplicate non-framing fields.
    for (method, status) in [
        (Method::GET, StatusCode::OK),
        (Method::HEAD, StatusCode::OK),
        (Method::GET, StatusCode::NO_CONTENT),
        (Method::GET, StatusCode::NOT_MODIFIED),
        (Method::CONNECT, StatusCode::OK),
    ] {
        let make_response = || {
            Response::builder()
                .status(status)
                .version(http::Version::HTTP_10)
                .header("content-length", " 2, 2\t")
                .header("set-cookie", "a=1")
                .header("set-cookie", "b=2")
                .body(Body::from("OK"))
                .unwrap()
        };
        let mut wires = Vec::new();
        let mut keep_alives = Vec::new();
        for owned in [false, true] {
            let (mut server, mut client) = socket_pair().await;
            let response = make_response();
            let mut head = BytesMut::new();
            let keep_alive = if owned {
                send_generic_response(
                    &mut server,
                    &method,
                    OwnerResponse::from_http(response),
                    &[],
                    true,
                    ResponseTimeouts {
                        body_read: Duration::from_secs(1),
                        write: Duration::from_secs(1),
                    },
                    &mut head,
                )
                .await
                .unwrap()
            } else {
                let (parts, _) = response.into_parts();
                let response = OwnerResponse::from_http(Response::from_parts(
                    parts,
                    Bytes::from_static(b"OK"),
                ));
                send_static_http1_response(
                    &mut server,
                    &method,
                    response,
                    true,
                    tokio::time::Duration::from_secs(1),
                    &mut head,
                )
                .await
                .unwrap()
            };
            server.shutdown().await.unwrap();
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).await.unwrap();
            wires.push(wire);
            keep_alives.push(keep_alive);
        }
        assert_eq!(wires[0], wires[1], "{method} {status}");
        assert_eq!(keep_alives[0], keep_alives[1]);
    }
    // This diagnostic is unique to the static writer: successful output alone
    // could also pass if this fast branch were accidentally replaced by streaming.
    let (mut server, _client) = socket_pair().await;
    let response = Response::builder()
        .header("content-length", "3")
        .body(Body::from("OK"))
        .unwrap();
    let error = send_generic_response(
        &mut server,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        true,
        ResponseTimeouts {
            body_read: Duration::from_secs(1),
            write: Duration::from_secs(1),
        },
        &mut BytesMut::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "static response body length 2 does not match declared content-length 3"
    );
}

#[tokio::test]
async fn generic_interim_and_trailers_still_stream_in_order() {
    let (mut server, mut client) = socket_pair().await;
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-end", http::HeaderValue::from_static("done"));
    let response = Response::builder()
        .header("trailer", "x-end")
        .body(Body::replay(Bytes::from_static(b"OK"), Some(trailers)))
        .unwrap();
    let interim = [103, 102].map(|code| {
        crate::upstream::raw_http1::InterimResponseHead::new(
            StatusCode::from_u16(code).unwrap(),
            http::HeaderMap::new(),
        )
    });
    send_generic_response(
        &mut server,
        &http::Method::GET,
        OwnerResponse::from_http(response),
        &interim,
        false,
        ResponseTimeouts {
            body_read: Duration::from_secs(1),
            write: Duration::from_secs(1),
        },
        &mut BytesMut::new(),
    )
    .await
    .unwrap();
    server.shutdown().await.unwrap();
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.unwrap();
    let wire = String::from_utf8(wire).unwrap();
    assert!(
        wire.starts_with(
            "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 200 OK\r\n"
        ),
        "{wire}"
    );
    assert!(
        wire.ends_with("2\r\nOK\r\n0\r\nx-end: done\r\n\r\n"),
        "{wire}"
    );
}

#[test]
fn the_access_log_counts_the_declared_length_through_the_owner() {
    // A comma list of equal members is one length, so the count is that
    // length instead of no bytes.
    let response = Response::builder()
        .header(http::header::CONTENT_LENGTH, "16, 16")
        .body(Body::empty())
        .expect("response");
    assert_eq!(
        declared_response_bytes(&OwnerResponse::from_http(response)),
        16
    );

    // A declaration the owner refuses names no length, so the count is
    // no bytes.
    let response = Response::builder()
        .header(http::header::CONTENT_LENGTH, "+16")
        .body(Body::empty())
        .expect("response");
    assert_eq!(
        declared_response_bytes(&OwnerResponse::from_http(response)),
        0
    );

    // A response that declares no length counts no bytes either.
    let response = Response::builder().body(Body::empty()).expect("response");
    assert_eq!(
        declared_response_bytes(&OwnerResponse::from_http(response)),
        0
    );
}
