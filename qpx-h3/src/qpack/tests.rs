use super::{
    DEFAULT_DYNAMIC_TABLE_CAPACITY, DEFAULT_MAX_BLOCKED_STREAMS, DecoderState, FieldDecodeError,
    STATIC_TABLE, decode_field_section_prefix, decode_request_head_from_fields,
    decode_required_insert_count, decode_response_status, encode_header_prefix,
    encode_prefixed_int, encode_request_head, encode_response_head, encode_string, encode_trailers,
    fuzz_qpack_decoder, static_field, validate_h3_regular_field, validate_h3_response_field,
    validate_h3_trailer_field,
};
use http::HeaderValue;
use qpx_core::http_message::OrdinaryHeaderName;

// Exercise both the Vec-fields decoder and the production streaming sink. These
// fields deliberately bypass client encoders, which can reject malformed heads
// before they ever reach the server.
fn decode_request_heads(
    fields: &[(&str, &str)],
) -> [Result<super::DecodedRequestHead, super::HeaderDecodeError>; 2] {
    use super::fields::{DecodedField, FieldSink, RequestHeadSink};

    let buffered = decode_request_head_from_fields(
        fields
            .iter()
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect(),
    );
    let streaming = (|| {
        let mut sink = RequestHeadSink::default();
        for (name, value) in fields {
            sink.push(DecodedField::owned(
                name.to_string(),
                bytes::Bytes::copy_from_slice(value.as_bytes()),
            ))?;
        }
        sink.finish()
    })();
    [buffered, streaming]
}

fn request_authority_fields<'a>(
    scheme: &'a str,
    authority: Option<&'a str>,
    host: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        (":method", "GET"),
        (":scheme", scheme),
        (":path", "/test?q=1"),
    ];
    if let Some(authority) = authority {
        fields.push((":authority", authority));
    }
    if let Some(host) = host {
        fields.push(("host", host));
    }
    fields
}

#[test]
fn request_authority_accepts_matching_values() {
    for (scheme, authority, host) in [
        ("http", "example.com", "example.com"),
        ("https", "example.com", "example.com"),
        ("https", "EXAMPLE.com:443", "EXAMPLE.com:443"),
        ("http", "example.com:80", "example.com:80"),
        ("https", "[2001:db8::1]:8443", "[2001:db8::1]:8443"),
    ] {
        let fields = request_authority_fields(scheme, Some(authority), Some(host));
        for decoded in decode_request_heads(&fields) {
            let request = decoded.expect("matching authorities").request;
            assert_eq!(request.uri().authority().unwrap().as_str(), authority);
            assert_eq!(
                request
                    .headers()
                    .get(&OrdinaryHeaderName::try_from("host").unwrap())
                    .unwrap(),
                host
            );
        }
    }
}

#[test]
fn request_authority_rejects_mismatches() {
    for (scheme, authority, host) in [
        ("https", "example.com", "attacker.invalid"),
        ("https", "example.com:443", "example.com:8443"),
        ("http", "example.com", "example.com:443"),
        ("https", "[2001:db8::1]", "[2001:db8::2]"),
        ("https", "EXAMPLE.com:443", "example.COM"),
        ("https", "example.com:443", "example.com"),
        ("http", "example.com", "EXAMPLE.COM:80"),
    ] {
        let fields = request_authority_fields(scheme, Some(authority), Some(host));
        for decoded in decode_request_heads(&fields) {
            let err = decoded.expect_err("mismatched authorities must not be dispatched");
            assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
            assert!(err.to_string().contains("does not match"));
        }
    }
}

#[test]
fn request_authority_uses_host_only_for_http_and_https() {
    for scheme in ["http", "https"] {
        for host in ["example.com", "example.com:8443", "[2001:db8::1]:8443"] {
            let fields = request_authority_fields(scheme, None, Some(host));
            for decoded in decode_request_heads(&fields) {
                let request = decoded.expect("Host supplies authority").request;
                assert_eq!(request.uri().authority().unwrap().as_str(), host);
                assert_eq!(request.uri().scheme_str(), Some(scheme));
                assert_eq!(request.uri().path_and_query().unwrap(), "/test?q=1");
                assert_eq!(
                    request
                        .headers()
                        .get(&OrdinaryHeaderName::try_from("host").unwrap())
                        .unwrap(),
                    host
                );
            }
        }
        // :authority alone is also sufficient.
        for decoded in
            decode_request_heads(&request_authority_fields(scheme, Some("example.com"), None))
        {
            assert!(decoded.is_ok());
        }
    }
}

#[test]
fn request_authority_rejects_missing_empty_and_malformed_values() {
    for scheme in ["http", "https"] {
        for (authority, host) in [
            (None, None),
            (Some(""), None),
            (Some(""), Some("example.com")),
            (None, Some("")),
            (Some("example.com"), Some("")),
            (Some("user@example.com"), None),
            (None, Some("user@example.com")),
            (Some("user@example.com"), Some("user@example.com")),
            (Some("example.com:bad"), None),
            (None, Some("example.com:65536")),
        ] {
            let fields = request_authority_fields(scheme, authority, host);
            for decoded in decode_request_heads(&fields) {
                let err = decoded.expect_err("invalid authority must not be dispatched");
                assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
            }
        }
    }
    let mut fields = request_authority_fields("https", Some("example.com"), Some("example.com"));
    fields.push(("host", "example.com"));
    for decoded in decode_request_heads(&fields) {
        let err = decoded.expect_err("duplicate Host must fail");
        assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
        assert!(err.to_string().contains("multiple Host"));
    }
}

#[test]
fn http_request_path_must_not_be_empty() {
    for scheme in ["http", "https"] {
        let fields = [
            (":method", "GET"),
            (":scheme", scheme),
            (":authority", "example.com"),
            (":path", ""),
        ];
        for decoded in decode_request_heads(&fields) {
            let err = decoded.expect_err("HTTP(S) :path must not be empty");
            assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
        }
    }
}

#[test]
fn non_http_request_path_must_still_be_path_absolute() {
    let fields = [
        (":method", "GET"),
        (":scheme", "ftp"),
        (":authority", "example.com"),
        (":path", ""),
    ];
    for decoded in decode_request_heads(&fields) {
        let err = decoded.expect_err("non-HTTP :path must still be path-absolute");
        assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
    }
}

#[test]
fn request_path_rejects_raw_fragments_and_preserves_encoded_hashes() {
    for path in ["/private#fragment", "/private?x=1#fragment"] {
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ];
        for decoded in decode_request_heads(&fields) {
            let err = decoded.expect_err("raw fragment delimiter must be rejected");
            assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
        }
    }

    let fields = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/private%23fragment?x=1"),
    ];
    for decoded in decode_request_heads(&fields) {
        let request = decoded.expect("percent-encoded hash is valid").request;
        assert_eq!(
            request.uri().path_and_query().unwrap().as_str(),
            "/private%23fragment?x=1"
        );
    }
}

#[test]
fn request_path_rejects_invalid_uri_component_syntax() {
    for path in [
        "/bad%GG",
        "/bad%",
        "/a|b",
        r"/a\b",
        "/a#fragment",
        "/a?x=%",
        "/a?x=|",
    ] {
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ];
        for decoded in decode_request_heads(&fields) {
            let err = decoded.expect_err("invalid URI component syntax must fail");
            assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
        }
    }
}

#[test]
fn request_path_accepts_and_preserves_uri_component_syntax() {
    for path in ["/a%2Fb?x=%23", "/a?x?y", "/a//b", "/"] {
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ];
        for decoded in decode_request_heads(&fields) {
            let request = decoded.expect("valid URI path and query").request;
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
        }
    }
}

#[test]
fn request_path_requires_path_absolute_or_options_asterisk() {
    for (method, path) in [
        ("GET", "?x"),
        ("OPTIONS", "?x"),
        ("GET", "//example.com"),
        ("OPTIONS", "//example.com"),
    ] {
        let fields = [
            (":method", method),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ];
        for decoded in decode_request_heads(&fields) {
            let err = decoded.expect_err("invalid :path form must not be dispatched");
            assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
        }
    }
}

#[test]
fn request_path_requires_origin_form_or_options_asterisk() {
    for (method, path) in [("GET", "relative"), ("GET", "*"), ("POST", "*")] {
        let fields = [
            (":method", method),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ];
        for decoded in decode_request_heads(&fields) {
            let err = decoded.expect_err("invalid HTTP request path form must fail");
            assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
        }
    }

    let fields = [
        (":method", "OPTIONS"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "*"),
    ];
    for decoded in decode_request_heads(&fields) {
        let request = decoded.expect("OPTIONS * is valid").request;
        assert_eq!(request.uri().path_and_query().unwrap().as_str(), "*");
    }
}

// FTP-over-HTTP is a supported non-HTTP scheme; Host can supply its required
// target authority when :authority is absent.
#[test]
fn ftp_scheme_host_supplies_required_target_authority() {
    let fields = [
        (":method", "GET"),
        (":scheme", "ftp"),
        (":path", "/resource"),
        ("host", "example.test"),
    ];
    for decoded in decode_request_heads(&fields) {
        let request = decoded.expect("Host supplies the target authority").request;
        assert_eq!(request.uri().scheme_str(), Some("ftp"));
        assert_eq!(request.uri().authority().unwrap(), "example.test");
    }

    let fields = [
        (":method", "GET"),
        (":scheme", "ftp"),
        (":path", "/resource"),
    ];
    for decoded in decode_request_heads(&fields) {
        let err = decoded.expect_err("FTP requires an authority");
        assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
    }
}

#[test]
fn request_authority_preserves_expect_for_application_preflight() {
    let mut fields = request_authority_fields("https", Some("example.com"), None);
    fields.push(("expect", "application-specific"));
    for decoded in decode_request_heads(&fields) {
        let request = decoded
            .expect("Expect policy belongs to the application")
            .request;
        assert_eq!(
            request
                .headers()
                .get(&OrdinaryHeaderName::try_from("expect").unwrap())
                .unwrap(),
            "application-specific"
        );
    }
}

#[test]
fn traditional_connect_authority_requires_a_port() {
    let fields = [(":method", "CONNECT"), (":authority", "example.test")];
    for decoded in decode_request_heads(&fields) {
        let err = decoded.expect_err("CONNECT :authority must include a port");
        assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
    }
}

#[test]
fn connect_request_authority_is_validated() {
    for extended in [false, true] {
        for host in ["example.com:443", "attacker.invalid:443"] {
            let mut fields = vec![(":method", "CONNECT"), (":authority", "example.com:443")];
            if extended {
                fields.extend([
                    (":scheme", "https"),
                    (":path", "/tunnel"),
                    (":protocol", "webtransport"),
                ]);
            }
            fields.push(("host", host));
            for decoded in decode_request_heads(&fields) {
                if host == "example.com:443" {
                    let request = decoded.expect("matching CONNECT authorities").request;
                    assert_eq!(request.uri().authority().unwrap(), "example.com:443");
                } else {
                    let err = decoded.expect_err("CONNECT authorities must agree");
                    assert_eq!(err.code(), crate::protocol::H3_MESSAGE_ERROR);
                }
            }
        }
    }
}

#[test]
fn decodes_literal_trailers() {
    let trailers = {
        let state = DecoderState::new(0, DEFAULT_MAX_BLOCKED_STREAMS, u64::MAX);
        state
            .decode_field_lines(&[0, 0, 0x21, b'f', 0x03, b'b', b'a', b'r'])
            .unwrap()
            .fields
    };
    assert_eq!(trailers, vec![("f".to_string(), b"bar".to_vec())]);
}

#[test]
fn decodes_authority_form_connect() {
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(
            http::Uri::builder()
                .authority("example.com:443")
                .build()
                .unwrap(),
        )
        .body(())
        .unwrap();
    let payload = encode_request_head(&request, None).unwrap();
    let state = DecoderState::new(0, DEFAULT_MAX_BLOCKED_STREAMS, u64::MAX);
    let decoded = state.decode_field_lines(&payload).unwrap().fields;
    assert_eq!(decoded[0], (":method".to_string(), b"CONNECT".to_vec()));
}

#[test]
fn encode_request_head_rejects_forbidden_h3_fields() {
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://example.com/")
        .header("connection", "close")
        .body(())
        .unwrap();
    let err = encode_request_head(&request, None).expect_err("connection is forbidden in H3");
    assert!(err.to_string().contains("forbids connection-specific"));
}

#[test]
fn traditional_connect_rejects_scheme_and_path() {
    let fields = vec![
        (":method".to_string(), b"CONNECT".to_vec()),
        (":scheme".to_string(), b"https".to_vec()),
        (":authority".to_string(), b"example.com:443".to_vec()),
        (":path".to_string(), b"/forbidden".to_vec()),
    ];
    let err = decode_request_head_from_fields(fields).expect_err("traditional CONNECT must fail");
    assert!(err.to_string().contains("must not include"));
}

#[test]
fn response_head_roundtrip() {
    let response = http::Response::builder()
        .status(204)
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    let payload = encode_response_head(&response);
    let state = DecoderState::new(0, DEFAULT_MAX_BLOCKED_STREAMS, u64::MAX);
    let decoded = state.decode_field_lines(&payload).unwrap().fields;
    assert_eq!(decoded[0], (":status".to_string(), b"204".to_vec()));
    assert!(
        decoded
            .iter()
            .any(|(name, value)| name == "capsule-protocol" && value.as_slice() == b"?1")
    );
}

#[test]
fn response_status_rejects_non_http_status_class() {
    let err = decode_response_status("700").expect_err("6xx response status must fail");
    assert!(err.to_string().contains("out of range"));
}

#[test]
fn response_fields_reject_te_trailers() {
    assert!(validate_h3_regular_field("te", b"trailers").is_ok());
    assert!(validate_h3_response_field("te", b"trailers").is_err());
}

#[test]
fn dynamic_qpack_indexed_field_decodes_after_insert() {
    let mut state = DecoderState::new(
        DEFAULT_DYNAMIC_TABLE_CAPACITY,
        DEFAULT_MAX_BLOCKED_STREAMS,
        u64::MAX,
    );
    state
        .table
        .set_max_size(DEFAULT_DYNAMIC_TABLE_CAPACITY)
        .unwrap();
    state
        .table
        .insert("x-dynamic".to_string(), b"value".to_vec())
        .unwrap();

    let mut payload = Vec::new();
    encode_header_prefix(&mut payload, 1, 1, DEFAULT_DYNAMIC_TABLE_CAPACITY);
    encode_prefixed_int(&mut payload, 6, 0b10, 0);

    let decoded = state.decode_field_lines(&payload).unwrap();
    assert!(decoded.dynamic_ref);
    assert_eq!(
        decoded.fields,
        vec![("x-dynamic".to_string(), b"value".to_vec())]
    );
}

#[test]
fn dynamic_qpack_name_reference_decodes_after_insert() {
    let mut state = DecoderState::new(
        DEFAULT_DYNAMIC_TABLE_CAPACITY,
        DEFAULT_MAX_BLOCKED_STREAMS,
        u64::MAX,
    );
    state
        .table
        .set_max_size(DEFAULT_DYNAMIC_TABLE_CAPACITY)
        .unwrap();
    state
        .table
        .insert("x-name".to_string(), b"seed".to_vec())
        .unwrap();

    let mut payload = Vec::new();
    encode_header_prefix(&mut payload, 1, 1, DEFAULT_DYNAMIC_TABLE_CAPACITY);
    encode_prefixed_int(&mut payload, 4, 0b0100, 0);
    encode_string(&mut payload, 8, 0, b"next");

    let decoded = state.decode_field_lines(&payload).unwrap();
    assert_eq!(
        decoded.fields,
        vec![("x-name".to_string(), b"next".to_vec())]
    );
}

#[test]
fn missing_dynamic_refs_report_blocking_state() {
    let state = DecoderState::new(
        DEFAULT_DYNAMIC_TABLE_CAPACITY,
        DEFAULT_MAX_BLOCKED_STREAMS,
        u64::MAX,
    );
    let mut payload = Vec::new();
    encode_header_prefix(&mut payload, 1, 1, DEFAULT_DYNAMIC_TABLE_CAPACITY);
    encode_prefixed_int(&mut payload, 6, 0b10, 0);

    match state.decode_field_lines(&payload) {
        Err(FieldDecodeError::MissingRefs(1)) => {}
        other => panic!("unexpected decode result: {other:?}"),
    }
}

#[test]
fn required_insert_count_wraps_against_current_total() {
    let required = decode_required_insert_count(1, 128, DEFAULT_DYNAMIC_TABLE_CAPACITY).unwrap();
    assert_eq!(required, 256);
}

#[test]
fn non_zero_encoded_insert_count_must_not_decode_to_zero() {
    let err = decode_required_insert_count(1, 0, DEFAULT_DYNAMIC_TABLE_CAPACITY)
        .expect_err("non-zero encoded insert count cannot represent zero");
    assert!(matches!(err, FieldDecodeError::DecompressionFailed(_)));
}

#[test]
fn oversized_encoded_insert_count_is_malformed() {
    let max_entries = DEFAULT_DYNAMIC_TABLE_CAPACITY / 32;
    let err =
        decode_required_insert_count(2 * max_entries + 1, 128, DEFAULT_DYNAMIC_TABLE_CAPACITY)
            .expect_err("encoded insert count beyond full range must fail");
    assert!(matches!(err, FieldDecodeError::DecompressionFailed(_)));
}

#[test]
fn encoded_insert_count_underflow_is_malformed() {
    let err = decode_required_insert_count(132, 0, DEFAULT_DYNAMIC_TABLE_CAPACITY)
        .expect_err("wrapped required insert count before zero must fail");
    assert!(matches!(err, FieldDecodeError::DecompressionFailed(_)));
    fuzz_qpack_decoder(&[132, 10]);
}

#[test]
fn field_prefix_roundtrip() {
    let mut payload = Vec::new();
    encode_header_prefix(&mut payload, 10, 5, DEFAULT_DYNAMIC_TABLE_CAPACITY);
    let mut cursor = payload.as_slice();
    let decoded =
        decode_field_section_prefix(&mut cursor, 13, DEFAULT_DYNAMIC_TABLE_CAPACITY).unwrap();
    assert_eq!(decoded.required_insert_count, 10);
    assert_eq!(decoded.base, 5);
}

#[test]
fn trailers_encode_roundtrip_shape() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-end", HeaderValue::from_static("done"));
    let payload = encode_trailers(&trailers);
    let state = DecoderState::new(0, DEFAULT_MAX_BLOCKED_STREAMS, u64::MAX);
    let decoded = state.decode_field_lines(&payload).unwrap().fields;
    assert_eq!(decoded, vec![("x-end".to_string(), b"done".to_vec())]);
}

#[test]
fn request_trailers_reject_prohibited_fields() {
    assert!(validate_h3_trailer_field("x-end", b"done").is_ok());
    assert!(validate_h3_trailer_field("proxy-authentication-info", b"local").is_err());
    assert!(validate_h3_trailer_field("content-length", b"0").is_err());
    assert!(validate_h3_trailer_field("authorization", b"Bearer token").is_err());
    assert!(validate_h3_trailer_field("content-type", b"text/plain").is_err());
}

#[test]
fn static_table_layout_is_stable() {
    assert_eq!(STATIC_TABLE.len(), 99);
    assert_eq!(static_field(17), Some((":method", "GET")));
}

#[test]
fn cookie_fields_are_merged_for_generic_context() {
    use super::fields::{DecodedField, FieldSink, ResponseHeadSink};
    let mut sink = ResponseHeadSink::default();
    sink.push(DecodedField::static_field(":status", "200"))
        .unwrap();
    for (value, sensitive) in [("", false), ("a=1", true), ("b=2", false)] {
        sink.push(DecodedField::static_field("cookie", value).with_sensitive(sensitive))
            .unwrap();
    }
    let response = sink.finish().unwrap().response;
    let headers = response.headers();
    assert!(headers[http::header::COOKIE].is_sensitive());
    assert_eq!(headers[http::header::COOKIE], "; a=1; b=2");
    assert_eq!(headers.get_all(http::header::COOKIE).iter().count(), 1);
}

#[test]
fn never_index_survives_response_and_trailer_relay() {
    use super::fields::{DecodedField, FieldSink, ResponseHeadSink, TrailerSink};
    let mut response = ResponseHeadSink::default();
    response
        .push(DecodedField::owned(
            ":status".into(),
            bytes::Bytes::from_static(b"200"),
        ))
        .unwrap();
    // Age: 0 has an exact static match. Only the second occurrence is sensitive.
    for sensitive in [false, true] {
        response
            .push(
                DecodedField::owned("age".into(), bytes::Bytes::from_static(b"0"))
                    .with_sensitive(sensitive),
            )
            .unwrap();
    }
    let response = response.finish().unwrap().response;
    assert!(encode_response_head(&response).ends_with(&[0xc2, 0x72, 1, b'0']));

    let mut trailers = TrailerSink::default();
    trailers
        .push(
            DecodedField::owned("x-obs".into(), bytes::Bytes::from_static(b"\xff"))
                .with_sensitive(true),
        )
        .unwrap();
    let trailers = trailers.finish().unwrap();
    assert_eq!(encode_trailers(&trailers), b"\0\0\x35x-obs\x01\xff");
    let mut request = http::Request::new(());
    *request.headers_mut() = trailers;
    assert!(
        encode_request_head(&request, None)
            .unwrap()
            .ends_with(b"\x35x-obs\x01\xff")
    );
}

#[test]
fn h3_forbidden_regular_fields_are_rejected() {
    assert!(validate_h3_regular_field("connection", b"close").is_err());
    assert!(validate_h3_regular_field("transfer-encoding", b"chunked").is_err());
    assert!(validate_h3_regular_field("te", b"trailers").is_ok());
    assert!(validate_h3_regular_field("te", b"trailers, gzip").is_err());
}

#[test]
fn decoded_request_preserves_field_occurrences_and_length_states() {
    for (lengths, expected) in [
        (vec![], Ok(None)),
        (vec!["000", "0"], Ok(Some(0))),
        (vec!["7", "007"], Ok(Some(7))),
        (vec!["7", "8"], Err(())),
        (vec!["invalid"], Err(())),
    ] {
        let mut fields = request_authority_fields("https", Some("example.test"), None);
        fields.extend([
            ("cookie", "a=1"),
            ("cookie", "b=2"),
            ("x-repeat", " first "),
            ("x-repeat", "second"),
        ]);
        fields.extend(lengths.iter().map(|value| ("content-length", *value)));
        for decoded in decode_request_heads(&fields) {
            let request = decoded.expect("decoded request").request;
            assert_eq!(request.version(), http::Version::HTTP_3);
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(request.uri(), "https://example.test/test?q=1");
            assert_eq!(request.headers().field_count(), 4 + lengths.len());
            assert_eq!(
                request.headers().declared_content_length().map_err(|_| ()),
                expected
            );
            for (name, expected) in [
                ("cookie", vec!["a=1", "b=2"]),
                ("x-repeat", vec![" first ", "second"]),
            ] {
                let name = OrdinaryHeaderName::try_from(name).unwrap();
                assert_eq!(
                    request
                        .headers()
                        .get_all(&name)
                        .map(|value| value.to_str().unwrap())
                        .collect::<Vec<_>>(),
                    expected
                );
            }
            // Preserve the existing public qpx-h3 Request Clone capability
            // without exporting or canonicalizing its owned field section.
            let cloned = request.clone();
            assert_eq!(cloned.headers(), request.headers());
            assert_eq!(cloned.version(), request.version());
            assert_eq!(cloned.uri(), request.uri());
        }
    }
}

#[test]
fn request_sink_rejects_pseudo_ordering_duplicates_and_authority_mismatch() {
    use super::fields::{DecodedField, FieldSink, RequestHeadSink};

    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[(":method", "GET")], "duplicate :method"),
        (&[(":authority", "example.test")], "duplicate :authority"),
        (
            &[("x-test", "value"), (":path", "/")],
            "pseudo header :path appeared after a regular header",
        ),
        (&[(":status", "200")], "unsupported pseudo header :status"),
        (
            &[("host", "example.test"), ("host", "example.test")],
            "multiple Host headers",
        ),
        (
            &[("host", "other.test")],
            "Host header does not match request authority",
        ),
    ];
    for (fields, expected) in cases {
        let result = (|| {
            let mut sink = RequestHeadSink::default();
            for (name, value) in [
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "example.test"),
                (":path", "/"),
            ]
            .into_iter()
            .chain(fields.iter().copied())
            {
                sink.push(DecodedField::owned(
                    name.to_string(),
                    bytes::Bytes::from_static(value.as_bytes()),
                ))?;
            }
            sink.finish()
        })();
        let err = result.expect_err(expected);
        assert!(err.to_string().contains(expected), "{expected}: {err}");
    }
}

#[test]
fn request_sink_preserves_per_occurrence_sensitivity() {
    use super::fields::{DecodedField, FieldSink, RequestHeadSink};
    let mut sink = RequestHeadSink::default();
    for (name, value, sensitive) in [
        (":method", "GET", false),
        (":scheme", "https", false),
        (":authority", "example.test", false),
        (":path", "/", false),
        ("cookie", "a=1", true),
        ("cookie", "b=2", false),
        ("x-repeat", " first ", false),
        ("x-repeat", "second", true),
        ("content-length", "000", true),
        ("content-length", "0", false),
    ] {
        sink.push(
            DecodedField::owned(
                name.to_string(),
                bytes::Bytes::from_static(value.as_bytes()),
            )
            .with_sensitive(sensitive),
        )
        .unwrap();
    }
    let request = sink.finish().unwrap().request;
    assert_eq!(request.headers().declared_content_length(), Ok(Some(0)));
    assert_eq!(request.headers().field_count(), 6);
    for (name, expected) in [("cookie", [true, false]), ("x-repeat", [false, true])] {
        let name = OrdinaryHeaderName::try_from(name).unwrap();
        assert_eq!(
            request
                .headers()
                .get_all(&name)
                .map(HeaderValue::is_sensitive)
                .collect::<Vec<_>>(),
            expected
        );
    }
}
