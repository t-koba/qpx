use super::*;

#[test]
fn request_head_parser_marks_empty_path_absolute_form_options() {
    for (request_line, expected) in [
        ("OPTIONS http://example.test HTTP/1.1", true),
        ("OPTIONS http://example.test?view=all HTTP/1.1", false),
        ("OPTIONS http://example.test/ HTTP/1.1", false),
        ("GET http://example.test HTTP/1.1", false),
        ("OPTIONS * HTTP/1.1", false),
    ] {
        let raw = format!("{request_line}\r\nHost: example.test\r\n\r\n");
        let parsed = try_parse_http1_request_head(MAX_HEADER_BYTES, raw.as_bytes())
            .expect("parse")
            .expect("complete");
        assert_eq!(
            parsed.empty_path_absolute_options, expected,
            "{request_line}"
        );
    }
}

#[test]
fn absolute_form_request_keeps_target_authority_when_host_disagrees() {
    let parsed = try_parse_http1_request_head(
        MAX_HEADER_BYTES,
        b"GET http://target.test/path HTTP/1.1\r\nHost: received.test\r\n\r\n",
    )
    .expect("parse")
    .expect("complete");

    assert_eq!(
        parsed.uri.authority().map(|authority| authority.as_str()),
        Some("target.test")
    );
    assert_eq!(
        parsed
            .headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok()),
        Some("received.test")
    );
}

#[test]
fn request_head_parser_rejects_bare_lf_line_endings() {
    // RFC 9112 section 2.2: a recipient may recognize a single LF as a line
    // terminator, but qpx's raw head framing must not accept it: a second
    // reader could disagree about where this head ends.
    for raw in [
        &b"POST / HTTP/1.1\nHost: example.test\n\n"[..],
        b"POST / HTTP/1.1\r\nHost: example.test\n\r\n",
        b"POST / HTTP/1.1\r\nHost: example.test\r\n\n",
    ] {
        assert!(
            try_parse_http1_request_head(MAX_HEADER_BYTES, raw).is_err(),
            "bare LF must not parse as a head: {raw:?}"
        );
    }

    let parsed = try_parse_http1_request_head(
        MAX_HEADER_BYTES,
        b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .expect("valid CRLF head")
    .expect("complete");
    assert_eq!(parsed.consumed, 39);
}

#[test]
fn request_head_parser_rejects_whitespace_before_field_name_colon() {
    // RFC 9112 section 5.1: no whitespace is allowed between the field name
    // and its colon. Accepting it would let two readers select different
    // field lines from the same bytes.
    for raw in [
        &b"POST / HTTP/1.1\r\nHost : example.test\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost\t: example.test\r\n\r\n",
    ] {
        assert!(
            try_parse_http1_request_head(MAX_HEADER_BYTES, raw).is_err(),
            "whitespace before colon must not parse: {raw:?}"
        );
    }

    let parsed = try_parse_http1_request_head(
        MAX_HEADER_BYTES,
        b"POST / HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .expect("valid field line")
    .expect("complete");
    assert_eq!(parsed.headers.len(), 1);
}

#[tokio::test]
async fn request_header_reader_enforces_count_and_byte_limits() {
    for (extra_fields, expected_count) in [
        (
            MAX_HTTP1_REQUEST_HEADERS - 1,
            Some(MAX_HTTP1_REQUEST_HEADERS),
        ),
        (MAX_HTTP1_REQUEST_HEADERS, None),
    ] {
        let mut request = String::from("GET / HTTP/1.1\r\nHost: example.com\r\n");
        for index in 0..extra_fields {
            request.push_str(&format!("X-Test-{index}: value\r\n"));
        }
        request.push_str("\r\n");
        let mut reader = tokio::io::BufReader::with_capacity(4093, std::io::Cursor::new(request));
        let mut buffer = BytesMut::new();
        let result = read_http1_request_head(
            &mut reader,
            &mut buffer,
            Http1ReadLimits::new(Duration::from_secs(1), MAX_HEADER_BYTES),
        )
        .await;

        if let Some(expected_count) = expected_count {
            let parsed = result
                .expect("read maximum header count")
                .expect("complete request head");
            assert_eq!(parsed.headers.len(), expected_count);
        } else {
            let error = result.expect_err("one header above maximum");
            assert!(
                error
                    .downcast_ref::<RequestHeaderFieldsTooLarge>()
                    .is_some()
            );
        }
    }

    for limit in [1024, MAX_HEADER_BYTES, MAX_HEADER_BYTES + 1] {
        let limits = Http1ReadLimits::new(Duration::from_secs(5), limit);
        for len in [limit, limit + 1] {
            let request = request_head_with_total_bytes(len);
            let mut reader =
                tokio::io::BufReader::with_capacity(4093, std::io::Cursor::new(request));
            let mut buffer = BytesMut::with_capacity(limit * 2);
            let result = read_http1_request_head(&mut reader, &mut buffer, limits).await;
            if len == limit {
                assert_eq!(result.unwrap().unwrap().consumed, limit);
            } else {
                assert!(result.unwrap_err().is::<RequestHeaderFieldsTooLarge>());
            }
            assert_eq!(buffer.len(), limit);
        }
    }
    let body = vec![b'b'; MAX_HEADER_BYTES + 1];
    let head = format!(
        "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let head_len = head.len();
    let mut buffer = BytesMut::with_capacity(head_len + body.len());
    buffer.extend_from_slice(head.as_bytes());
    buffer.extend_from_slice(&body);
    let mut reader = tokio::io::empty();
    let parsed = read_http1_request_head(
        &mut reader,
        &mut buffer,
        Http1ReadLimits::new(Duration::from_secs(1), head_len),
    )
    .await
    .expect("read head with buffered body")
    .expect("complete head");
    assert_eq!(parsed.consumed, head_len);
    assert_eq!(
        parsed.body_kind,
        RequestBodyKind::ContentLength(body.len() as u64)
    );
    assert_eq!(&buffer[parsed.consumed..], body.as_slice());
}

#[test]
fn request_head_transfer_encoding_framing_matrix() {
    use RequestBodyKind::{Chunked, Empty};

    // RFC 9112 section 6.1: Transfer-Encoding has no meaning in HTTP/1.0, and
    // in HTTP/1.1 only a single `chunked` coding leaves the body length
    // determined. Everything else must be rejected: a reader that fell back to
    // an empty body could parse a pipelined follow-up as the next request.
    for (head, expected) in [
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
            Some(Chunked),
        ),
        ("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", Some(Empty)),
        (
            "GET / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n",
            Some(Empty),
        ),
        ("GET / HTTP/1.0\r\nHost: example.test\r\n\r\n", Some(Empty)),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: ,\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding:\r\nContent-Length: 0\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            None,
        ),
        (
            "POST / HTTP/1.0\r\nHost: example.test\r\nTransfer-Encoding: gzip\r\n\r\n",
            None,
        ),
    ] {
        match expected {
            Some(kind) => assert_eq!(
                try_parse_http1_request_head(MAX_HEADER_BYTES, head.as_bytes())
                    .expect("valid head")
                    .expect("complete")
                    .body_kind,
                kind,
                "{head:?}"
            ),
            None => {
                let error = try_parse_http1_request_head(MAX_HEADER_BYTES, head.as_bytes())
                    .expect_err("faulty framing must be rejected");
                assert!(
                    error.to_string().contains("transfer-encoding"),
                    "unexpected error for {head:?}: {error}"
                );
            }
        }
    }
}

#[tokio::test]
async fn request_trailers_exclude_fields_nominated_by_the_head() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("close, X-Hop"));
    let (mut body, _reader) = prepare_request_body(
        tokio::io::empty(),
        BytesMut::from(&b"0\r\nX-Hop: local\r\nX-End: kept\r\n\r\n"[..]),
        RequestBodyKind::Chunked,
        &headers,
        Http1ReadLimits::new(Duration::from_secs(1), MAX_HEADER_BYTES),
        1,
    );
    assert!(body.data().await.is_none());
    let trailers = body.trailers().await.unwrap().unwrap();
    assert!(!trailers.contains_key("x-hop"));
    assert_eq!(trailers["x-end"], "kept");
}
