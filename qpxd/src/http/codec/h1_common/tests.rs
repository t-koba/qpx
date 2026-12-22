use super::*;

#[test]
fn take_crlf_line_preserves_bytes_after_the_terminator() {
    let mut buf = BytesMut::from(&b"line\r\nnext"[..]);

    assert_eq!(take_crlf_line(&mut buf).as_deref(), Some(&b"line"[..]));
    assert_eq!(&buf[..], b"next");
}

#[test]
fn take_crlf_line_leaves_incomplete_buffer_unchanged() {
    let mut buf = BytesMut::from(&b"line\r"[..]);

    assert!(take_crlf_line(&mut buf).is_none());
    assert_eq!(&buf[..], b"line\r");
}

#[test]
fn http_10_close_overrides_keep_alive_in_parsed_connection() {
    let mut headers = HeaderMap::new();
    headers.append(CONNECTION, HeaderValue::from_static("keep-alive, close"));
    assert!(!http1_keep_alive(Version::HTTP_10, &headers));

    let mut keep_alive_only = HeaderMap::new();
    keep_alive_only.append(CONNECTION, HeaderValue::from_static("keep-alive"));
    assert!(http1_keep_alive(Version::HTTP_10, &keep_alive_only));
}

#[test]
fn raw_connection_token_matching_trims_and_ignores_ascii_case() {
    let headers = [
        httparse::Header {
            name: "X-Connection",
            value: b"upgrade",
        },
        httparse::Header {
            name: "Connection",
            value: b"keep-alive,\tUpGrAdE  ",
        },
        httparse::Header {
            name: "connection",
            value: b" close ",
        },
    ];

    assert!(!raw_has_connection_token(&headers[..1], b"upgrade"));
    assert!(raw_has_connection_token(&headers, b"upgrade"));
    assert!(raw_has_connection_token(&headers, b"keep-alive"));
    assert!(raw_has_connection_token(&headers, b"close"));
    assert!(!raw_has_connection_token(&headers, b"keep"));
    assert!(!raw_has_connection_token(&headers, b"upgrade-extra"));
}

#[test]
fn hop_header_filter_preserves_proxy_auth_only_when_requested() {
    let common_hop_headers: [&[u8]; 8] = [
        b"connection",
        b"keep-alive",
        b"proxy-authorization",
        b"proxy-connection",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
    ];
    for name in common_hop_headers {
        assert!(is_sanitized_hop_header(name, false), "{name:?}");
        assert!(is_sanitized_hop_header(name, true), "{name:?}");
    }

    for name in [
        b"proxy-authenticate".as_slice(),
        b"proxy-authentication-info",
    ] {
        assert!(is_sanitized_hop_header(name, false), "{name:?}");
        assert!(!is_sanitized_hop_header(name, true), "{name:?}");
    }
    assert!(!is_sanitized_hop_header(b"X-End-To-End", false));
    assert!(!is_sanitized_hop_header(b"x-end-to-end", true));
}

#[test]
fn transfer_encoding_classifier_requires_one_chunked_coding() {
    assert!(!has_only_chunked_transfer_encoding_values(std::iter::empty()).unwrap());
    assert!(has_only_chunked_transfer_encoding_values([Ok("Chunked")]).unwrap());
    assert!(has_only_chunked_transfer_encoding_values([Ok("chunked,"), Ok(" 	")]).unwrap());
    assert_eq!(
        has_only_chunked_transfer_encoding_values([Ok("gzip, chunked")])
            .unwrap_err()
            .to_string(),
        "unsupported transfer-encoding: only a single chunked coding is supported"
    );
    assert!(has_only_chunked_transfer_encoding_values([Ok("chunked"), Ok("chunked")]).is_err());
    assert_eq!(
        has_only_chunked_transfer_encoding_values([Err(
            TransferEncodingClassificationError::InvalidHeader,
        )])
        .unwrap_err()
        .to_string(),
        "invalid transfer-encoding header"
    );
}

#[test]
fn response_parser_interns_bounded_non_sensitive_values() {
    let parsed = [httparse::Header {
        name: "Content-Type",
        value: b"application/qpx-intern-test",
    }];

    let first = parse_header_map_recycled(&parsed).expect("first parse");
    let second = parse_header_map_recycled(&parsed).expect("second parse");

    assert_eq!(
        first[http::header::CONTENT_TYPE].as_bytes().as_ptr(),
        second[http::header::CONTENT_TYPE].as_bytes().as_ptr()
    );
}

#[test]
fn response_parser_never_interns_set_cookie_values() {
    let parsed = [httparse::Header {
        name: "Set-Cookie",
        value: b"session=qpx-sensitive-test; Secure; HttpOnly",
    }];

    let first = parse_header_map_recycled(&parsed).expect("first parse");
    let second = parse_header_map_recycled(&parsed).expect("second parse");

    assert_ne!(
        first[http::header::SET_COOKIE].as_bytes().as_ptr(),
        second[http::header::SET_COOKIE].as_bytes().as_ptr()
    );
}

#[test]
fn request_parser_interns_host_but_not_cookie() {
    let parsed = [
        httparse::Header {
            name: "Host",
            value: b"example.test",
        },
        httparse::Header {
            name: "Cookie",
            value: b"session=qpx-sensitive-test",
        },
    ];

    let first = parse_header_map_recycled(&parsed).expect("first parse");
    let second = parse_header_map_recycled(&parsed).expect("second parse");

    assert_eq!(
        first[http::header::HOST].as_bytes().as_ptr(),
        second[http::header::HOST].as_bytes().as_ptr()
    );
    assert_ne!(
        first[http::header::COOKIE].as_bytes().as_ptr(),
        second[http::header::COOKIE].as_bytes().as_ptr()
    );
}

#[test]
fn header_name_fast_path_is_case_insensitive_and_preserves_extensions() {
    assert_eq!(
        parse_header_name(b"cOnTeNt-LeNgTh").unwrap(),
        CONTENT_LENGTH
    );
    assert_eq!(
        parse_header_name(b"X-Qpx-Extension").unwrap(),
        HeaderName::from_static("x-qpx-extension")
    );
}
