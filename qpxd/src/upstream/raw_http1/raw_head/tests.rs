use super::*;

#[test]
fn raw_head_sanitizes_and_preserves_end_to_end_fields() {
    let headers = [
        httparse::Header {
            name: "Content-Length",
            value: b"4",
        },
        httparse::Header {
            name: "Connection",
            value: b"keep-alive, X-Hop",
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
    let mut raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw head");
    raw.finalize("qpx");
    let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
    assert!(encoded.contains("Content-Length: 4\r\n"));
    assert!(encoded.contains("Content-Type: text/plain\r\n"));
    assert!(!encoded.contains("Connection:"));
    assert!(!encoded.contains("X-Hop:"));
    assert!(encoded.contains("Proxy-Status: qpx\r\n"));
    assert!(encoded.contains("Via: 1.1 qpx\r\n"));
    let materialized = raw.materialized_headers().expect("materialized headers");
    assert_eq!(materialized.get(http::header::CONTENT_LENGTH).unwrap(), "4");
    assert_eq!(materialized.get("content-type").unwrap(), "text/plain");
    assert_eq!(materialized.get("proxy-status").unwrap(), "qpx");
    assert_eq!(materialized.get("via").unwrap(), "1.1 qpx");
    assert!(!materialized.contains_key("connection"));
    assert!(!materialized.contains_key("x-hop"));
    assert_eq!(raw.framing(), RawHttp1BodyFraming::ContentLength(4));
    assert!(raw.upstream_keep_alive());
}

#[test]
fn raw_http_10_close_overrides_keep_alive() {
    let headers = [
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
        httparse::Header {
            name: "Connection",
            value: b"keep-alive",
        },
        httparse::Header {
            name: "Connection",
            value: b"close",
        },
    ];
    let raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_10)
            .expect("raw head");
    assert!(!raw.upstream_keep_alive());

    let keep_alive_only = [
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
        httparse::Header {
            name: "Connection",
            value: b"keep-alive",
        },
    ];
    let raw = RawHttp1ResponseHead::from_parsed(
        &keep_alive_only,
        &Method::GET,
        StatusCode::OK,
        Version::HTTP_10,
    )
    .expect("raw head");
    assert!(raw.upstream_keep_alive());
}

#[test]
fn raw_head_uses_shared_transfer_encoding_classification() {
    let valid = [httparse::Header {
        name: "Transfer-Encoding",
        value: b"Chunked",
    }];
    let raw =
        RawHttp1ResponseHead::from_parsed(&valid, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("single chunked coding");
    assert_eq!(raw.framing(), RawHttp1BodyFraming::Chunked);

    for value in [
        b"gzip".as_slice(),
        b"gzip, chunked",
        b"chunked, chunked",
        b"chunked, \xff",
    ] {
        let headers = [httparse::Header {
            name: "Transfer-Encoding",
            value,
        }];
        let error = RawHttp1ResponseHead::from_parsed(
            &headers,
            &Method::GET,
            StatusCode::OK,
            Version::HTTP_11,
        )
        .expect_err("unsupported transfer coding");
        assert!(error.to_string().contains("transfer-encoding"));
    }
}

#[test]
fn ordinary_raw_head_prefers_chunked_over_zero_content_length() {
    let headers = [
        httparse::Header {
            name: "Transfer-Encoding",
            value: b"chunked",
        },
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
    ];
    let mut raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("ordinary response head");

    assert_eq!(raw.framing(), RawHttp1BodyFraming::Chunked);
    raw.finalize("qpx");
    let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
    assert!(content_length_lines(encoded).is_empty());
}

#[test]
fn response_with_transfer_encoding_and_content_length_is_not_reusable() {
    // RFC 9112 §6.3: TE overrides CL, but a message carrying both has
    // ambiguous framing and must not leave a connection in the pool.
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
    let raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("ordinary response head");
    assert_eq!(raw.framing(), RawHttp1BodyFraming::Chunked);
    assert!(!raw.upstream_keep_alive());
}

/// The content-length field lines of a head.
///
/// The field's name is matched case-insensitively, as HTTP requires,
/// and the carriage return of the line ending is not part of the
/// value.
fn content_length_lines(head: &str) -> Vec<String> {
    head.lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_string)
        .collect()
}

#[test]
fn raw_head_preserves_only_unnominated_407_proxy_authentication() {
    for status in [StatusCode::OK, StatusCode::PROXY_AUTHENTICATION_REQUIRED] {
        for nominated in [
            b"x-drop".as_slice(),
            b"PROXY-AUTHENTICATE",
            b"PROXY-AUTHENTICATION-INFO",
            b"PROXY-AUTHENTICATE, PROXY-AUTHENTICATION-INFO",
        ] {
            let headers = [
                httparse::Header {
                    name: "Connection",
                    value: b"x-drop",
                },
                httparse::Header {
                    name: "cOnNeCtIoN",
                    value: nominated,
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
                    name: "Proxy-Authorization",
                    value: b"Basic dXNlcjpwYXNz",
                },
            ];
            let mut raw =
                RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, status, Version::HTTP_11)
                    .expect("raw head");
            raw.finalize("qpx");
            let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
            let actual: Vec<_> = encoded
                .lines()
                .filter(|line| line.starts_with("Proxy-Auth"))
                .collect();
            let expected: Vec<_> = headers
                .iter()
                .filter(|header| {
                    status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                        && header.name.starts_with("Proxy-Auth")
                        && header.name != "Proxy-Authorization"
                        && !nominated.split(|byte| *byte == b',').any(|name| {
                            std::str::from_utf8(name)
                                .unwrap()
                                .trim()
                                .eq_ignore_ascii_case(header.name)
                        })
                })
                .map(|header| {
                    format!(
                        "{}: {}",
                        header.name,
                        std::str::from_utf8(header.value).unwrap()
                    )
                })
                .collect();
            assert_eq!(actual, expected, "{status} {nominated:?}");
            assert!(!encoded.contains("Connection:"));
            assert!(!encoded.contains("x-drop:"));
        }
    }
}

#[test]
fn raw_head_preserves_304_length_but_forbids_204_length_even_for_head() {
    let headers = [httparse::Header {
        name: "Content-Length",
        value: b"42",
    }];

    let mut not_modified = RawHttp1ResponseHead::from_parsed(
        &headers,
        &Method::GET,
        StatusCode::NOT_MODIFIED,
        Version::HTTP_11,
    )
    .expect("304 head");
    assert_eq!(not_modified.framing(), RawHttp1BodyFraming::Empty);
    not_modified.finalize("qpx");
    let encoded = std::str::from_utf8(not_modified.header_lines()).expect("ASCII head");
    assert_eq!(content_length_lines(encoded), vec!["Content-Length: 42"]);

    let mut head_response = RawHttp1ResponseHead::from_parsed(
        &headers,
        &Method::HEAD,
        StatusCode::OK,
        Version::HTTP_11,
    )
    .expect("HEAD response");
    assert_eq!(head_response.framing(), RawHttp1BodyFraming::Empty);
    head_response.finalize("qpx");
    let encoded = std::str::from_utf8(head_response.header_lines()).expect("ASCII head");
    assert_eq!(content_length_lines(encoded), vec!["Content-Length: 42"]);

    let mut reset_content_head = RawHttp1ResponseHead::from_parsed(
        &headers,
        &Method::HEAD,
        StatusCode::RESET_CONTENT,
        Version::HTTP_11,
    )
    .expect("HEAD 205 response");
    reset_content_head.finalize("qpx");
    let encoded = std::str::from_utf8(reset_content_head.header_lines()).expect("ASCII head");
    assert_eq!(content_length_lines(encoded), vec!["Content-Length: 42"]);

    let mut no_content = RawHttp1ResponseHead::from_parsed(
        &headers,
        &Method::HEAD,
        StatusCode::NO_CONTENT,
        Version::HTTP_11,
    )
    .expect("204 head");
    assert_eq!(no_content.framing(), RawHttp1BodyFraming::Empty);
    no_content.finalize("qpx");
    let encoded = std::str::from_utf8(no_content.header_lines()).expect("ASCII head");
    assert!(content_length_lines(encoded).is_empty());
}

#[test]
fn raw_head_frames_205_as_empty_and_reuses_only_verified_zero_length_upstream() {
    let cases = [
        (
            None,
            false,
            "X-Before: first\r\nX-After: last\r\nContent-Length: 0\r\n",
        ),
        (
            Some(b"0".as_slice()),
            true,
            "X-Before: first\r\nContent-Length: 0\r\nX-After: last\r\n",
        ),
        (
            Some(b"8".as_slice()),
            false,
            "X-Before: first\r\nContent-Length: 0\r\nX-After: last\r\n",
        ),
    ];

    for (length, reusable, expected_order) in cases {
        let mut headers = vec![httparse::Header {
            name: "X-Before",
            value: b"first",
        }];
        if let Some(value) = length {
            headers.push(httparse::Header {
                name: "Content-Length",
                value,
            });
        }
        headers.push(httparse::Header {
            name: "X-After",
            value: b"last",
        });

        let mut raw = RawHttp1ResponseHead::from_parsed(
            &headers,
            &Method::GET,
            StatusCode::RESET_CONTENT,
            Version::HTTP_11,
        )
        .expect("raw 205 head");
        assert_eq!(raw.framing(), RawHttp1BodyFraming::Empty);
        assert_eq!(raw.upstream_keep_alive(), reusable);
        raw.finalize("qpx");
        let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
        assert_eq!(content_length_lines(encoded), ["Content-Length: 0"]);
        assert!(
            encoded.contains(expected_order),
            "unexpected order: {encoded}"
        );
    }
}

#[test]
fn raw_head_does_not_reuse_205_with_transfer_encoding_or_add_zero_for_connect() {
    let transfer_encoded = [
        httparse::Header {
            name: "Transfer-Encoding",
            value: b"chunked",
        },
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
    ];
    let raw = RawHttp1ResponseHead::from_parsed(
        &transfer_encoded,
        &Method::GET,
        StatusCode::RESET_CONTENT,
        Version::HTTP_11,
    )
    .expect("raw 205 head");
    assert!(!raw.upstream_keep_alive());

    let connect_headers = [httparse::Header {
        name: "Content-Length",
        value: b"0",
    }];
    let mut connect = RawHttp1ResponseHead::from_parsed(
        &connect_headers,
        &Method::CONNECT,
        StatusCode::RESET_CONTENT,
        Version::HTTP_11,
    )
    .expect("successful CONNECT head");
    assert!(!connect.upstream_keep_alive());
    connect.finalize("qpx");
    let encoded = std::str::from_utf8(connect.header_lines()).expect("ASCII head");
    assert!(content_length_lines(encoded).is_empty());
}

#[test]
fn raw_head_writes_one_canonical_content_length_line() {
    // RFC 9110 section 8.6: a sender writes one decimal value, so a comma
    // list or a repeated field leaves as one line with the resolved
    // decimal, an already-canonical value passes through, and a head that
    // carried no field carries none on the wire. The line stays where the
    // first line that carried the field was.
    for (case, headers, expected, adjacent) in [
        (
            "comma list",
            &[
                httparse::Header {
                    name: "Content-Length",
                    value: b"42, 42",
                },
                httparse::Header {
                    name: "X-After",
                    value: b"kept",
                },
            ][..],
            &["Content-Length: 42"][..],
            Some("Content-Length: 42\r\nX-After: kept\r\n"),
        ),
        (
            "two values",
            &[
                httparse::Header {
                    name: "Content-Length",
                    value: b"42",
                },
                httparse::Header {
                    name: "Content-Length",
                    value: b"42",
                },
            ][..],
            &["Content-Length: 42"][..],
            None,
        ),
        (
            "single canonical",
            &[httparse::Header {
                name: "Content-Length",
                value: b"42",
            }][..],
            &["Content-Length: 42"][..],
            None,
        ),
        (
            "absent",
            &[httparse::Header {
                name: "Content-Type",
                value: b"text/plain",
            }][..],
            &[][..],
            None,
        ),
    ] {
        let mut raw = RawHttp1ResponseHead::from_parsed(
            headers,
            &Method::GET,
            StatusCode::OK,
            Version::HTTP_11,
        )
        .expect("raw head");
        raw.finalize("qpx");
        let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
        assert_eq!(content_length_lines(encoded), expected, "{case}");
        if let Some(adjacent) = adjacent {
            assert!(encoded.contains(adjacent), "{case}");
        }
    }
}

#[test]
fn raw_head_rejects_conflicting_content_length() {
    let headers = [httparse::Header {
        name: "Content-Length",
        value: b"4, 5",
    }];
    let error =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect_err("conflict");
    assert!(error.to_string().contains("conflicting content-length"));
}

#[test]
fn raw_head_refuses_a_signed_content_length() {
    let headers = [httparse::Header {
        name: "Content-Length",
        value: b"+4",
    }];
    let error =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect_err("signed length");
    assert_eq!(error.to_string(), "invalid content-length value");
}

#[test]
fn raw_head_accepts_a_repeated_equal_content_length() {
    let headers = [httparse::Header {
        name: "Content-Length",
        value: b"4, 4",
    }];
    let raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw head");
    assert_eq!(raw.framing(), RawHttp1BodyFraming::ContentLength(4));
}

#[test]
fn raw_head_finds_the_declared_length_whatever_the_field_name_says() {
    // The owner matches the field's name case-insensitively, so a head
    // that spells it in lower case declares the same length.
    let headers = [httparse::Header {
        name: "content-length",
        value: b"4",
    }];
    let raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw head");
    assert_eq!(raw.framing(), RawHttp1BodyFraming::ContentLength(4));
}

#[test]
fn connection_nominated_proxy_status_is_not_forwarded() {
    let headers = [
        httparse::Header {
            name: "Connection",
            value: b"Proxy-Status",
        },
        httparse::Header {
            name: "Proxy-Status",
            value: b"untrusted",
        },
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
    ];
    let mut raw =
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_11)
            .expect("raw head");
    raw.finalize("qpx");
    let encoded = std::str::from_utf8(raw.header_lines()).expect("ASCII head");
    assert!(encoded.contains("Proxy-Status: qpx\r\n"));
    assert!(!encoded.contains("untrusted"));
}
