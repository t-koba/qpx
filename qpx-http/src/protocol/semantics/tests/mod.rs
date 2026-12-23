use crate::protocol::semantics::*;

#[cfg(test)]
mod connection_headers;

#[cfg(test)]
mod content_length;

#[cfg(test)]
mod h2_retrieval;

#[cfg(test)]
mod request_target;

#[cfg(test)]
mod response;

fn request_with_content_length(value: &str) -> OwnerRequest<()> {
    let mut req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("example.com"));
    req.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(value).expect("header"),
    );
    OwnerRequest::from_http(req)
}

#[test]
fn validate_accepts_h1_chunked_transfer_encoding() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "chunked")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("chunked-final TE must pass");
}

#[test]
fn validate_accepts_h1_transfer_encoding_ending_in_chunked() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "gzip, chunked")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("gzip, chunked must pass");
}

#[test]
fn validate_rejects_h1_chunked_not_final_transfer_encoding() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "chunked, identity")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("chunked, identity must fail");
    assert_eq!(err, RequestValidationError::InvalidTransferEncoding);
}

#[test]
fn validate_rejects_h1_repeated_chunked_transfer_encoding() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "chunked, chunked")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("repeated chunked must fail");
    assert_eq!(err, RequestValidationError::InvalidTransferEncoding);
}

#[test]
fn validate_rejects_h1_chunked_repeated_across_field_lines() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "gzip")
        .header(TRANSFER_ENCODING, "chunked")
        .header(TRANSFER_ENCODING, "chunked")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("repeated chunked across lines must fail");
    assert_eq!(err, RequestValidationError::InvalidTransferEncoding);
}

#[test]
fn validate_rejects_h1_transfer_encoding_without_chunked() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "gzip")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("gzip without chunked must fail");
    assert_eq!(err, RequestValidationError::InvalidTransferEncoding);
    assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
}

#[test]
fn validate_rejects_h1_upgrade_with_content_length() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("http://example.com/chat")
        .header(HOST, "example.com")
        .header("upgrade", "websocket")
        .header(CONTENT_LENGTH, "5")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("Upgrade+CL must fail");
    assert_eq!(err, RequestValidationError::UpgradeWithContentLength);
    assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
}

#[test]
fn validate_accepts_h1_websocket_upgrade_without_body() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("http://example.com/chat")
        .header(HOST, "example.com")
        .header("upgrade", "websocket")
        .header(CONNECTION, "Upgrade")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("bodiless WS upgrade must pass");
}

#[test]
fn capsule_protocol_accepts_boolean_true() {
    for value in ["?1", " ?1 "] {
        let mut headers = HeaderMap::new();
        headers.insert("capsule-protocol", HeaderValue::from_static(value));
        assert!(capsule_protocol_enabled(&headers), "{value:?}");
    }
}

#[test]
fn capsule_protocol_ignores_valid_unknown_parameters() {
    for value in [
        "?1;foo=bar",
        "?1;flag",
        "?1;flag=?0;title=\"unknown, value\";count=1",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("capsule-protocol", HeaderValue::from_static(value));
        assert!(capsule_protocol_enabled(&headers), "{value:?}");
    }
}

#[test]
fn capsule_protocol_absent_or_boolean_false_is_not_enabled() {
    assert!(!capsule_protocol_enabled(&HeaderMap::new()));
    for value in ["?0", "?0;foo=?1"] {
        let mut headers = HeaderMap::new();
        headers.insert("capsule-protocol", HeaderValue::from_static(value));
        assert!(!capsule_protocol_enabled(&headers), "{value:?}");
    }
}

#[test]
fn capsule_protocol_rejects_non_boolean_items() {
    for value in ["true", "\"?1\"", "1", "1.0", ":AQ==:"] {
        let mut headers = HeaderMap::new();
        headers.insert("capsule-protocol", HeaderValue::from_static(value));
        assert!(!capsule_protocol_enabled(&headers), "{value:?}");
    }
}

#[test]
fn capsule_protocol_rejects_malformed_items_and_parameters() {
    for value in [
        "",
        "?2",
        "?1junk",
        "?1;",
        "?1;foo=",
        "?1;Foo=bar",
        "?1;foo=\"unterminated",
        "?1;foo=bar garbage",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("capsule-protocol", HeaderValue::from_static(value));
        assert!(!capsule_protocol_enabled(&headers), "{value:?}");
    }
}

#[test]
fn capsule_protocol_rejects_comma_lists() {
    for value in ["?1, ?1", "?1, ?0", "?1;foo=bar, ?1"] {
        let mut headers = HeaderMap::new();
        headers.insert("capsule-protocol", HeaderValue::from_static(value));
        assert!(!capsule_protocol_enabled(&headers), "{value:?}");
    }
}

#[test]
fn capsule_protocol_rejects_repeated_field_lines() {
    for values in [["?1", "?1"], ["?1", "?0"], ["?0", "?1"], ["", "?1"]] {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("capsule-protocol", HeaderValue::from_static(value));
        }
        assert!(!capsule_protocol_enabled(&headers), "{values:?}");
    }
}

#[test]
fn authority_resolution_preserves_host_errors_even_for_http1_absolute_form() {
    for (values, expected) in [
        (
            vec![b"".as_slice()],
            RequestValidationError::EmptyHostHeader,
        ),
        (
            vec![b" ".as_slice()],
            RequestValidationError::EmptyHostHeader,
        ),
        (
            vec![b"\xff".as_slice()],
            RequestValidationError::InvalidHostHeader,
        ),
        (
            vec![b"exa mple.com".as_slice()],
            RequestValidationError::InvalidHostHeader,
        ),
        (
            vec![b"", b"example.com".as_slice()],
            RequestValidationError::MultipleHostHeaders,
        ),
    ] {
        for version in [
            Version::HTTP_10,
            Version::HTTP_11,
            Version::HTTP_2,
            Version::HTTP_3,
        ] {
            let mut req = http::Request::builder()
                .version(version)
                .uri("https://example.com/")
                .body(())
                .expect("request");
            for value in &values {
                req.headers_mut()
                    .append(HOST, HeaderValue::from_bytes(value).expect("header"));
            }
            let req = OwnerRequest::from_http(req);
            assert_eq!(validate_incoming_request(&req), Err(expected.clone()));
            assert_eq!(
                resolve_request_authority(
                    req.headers(),
                    req.uri().authority(),
                    req.uri().scheme_str()
                ),
                Err(expected.clone())
            );
        }
    }
}

#[test]
fn authority_resolution_preserves_fallback_and_scheme_default_ports() {
    for (host, target, scheme, expected) in [
        (
            None,
            "/",
            Some("http"),
            Err(RequestValidationError::MissingHost),
        ),
        (
            None,
            "/",
            Some("https"),
            Err(RequestValidationError::MissingHost),
        ),
        (None, "/", None, Ok(None)),
        (
            Some("Example.COM:443"),
            "https://example.com/",
            Some("https"),
            Ok(Some("example.com")),
        ),
        (
            Some("example.com:80"),
            "/",
            Some("http"),
            Ok(Some("example.com:80")),
        ),
        (
            Some("other.example"),
            "https://example.com/",
            Some("https"),
            Err(RequestValidationError::HostAuthorityMismatch),
        ),
        (
            Some("example.com"),
            "https://example.com:abc/",
            Some("https"),
            Err(RequestValidationError::InvalidRequestTarget),
        ),
    ] {
        let mut builder = http::Request::builder().uri(target);
        if let Some(host) = host {
            builder = builder.header(HOST, host);
        }
        let req = OwnerRequest::from_http(builder.body(()).expect("request"));
        let result = resolve_request_authority(req.headers(), req.uri().authority(), scheme);
        assert_eq!(
            result
                .as_ref()
                .map(|a| a.as_ref().map(http::uri::Authority::as_str)),
            expected.as_ref().map(|a| *a)
        );
    }
}

#[test]
fn content_length_presence_and_errors_precede_connection_header_validation() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        for (length, expected) in [
            (None, Ok(())),
            (
                Some("0"),
                Err(RequestValidationError::BothTransferEncodingAndContentLength),
            ),
            (
                Some("0, 0"),
                Err(RequestValidationError::BothTransferEncodingAndContentLength),
            ),
            (Some(""), Err(RequestValidationError::InvalidContentLength)),
            (
                Some("0, 1"),
                Err(RequestValidationError::InvalidContentLength),
            ),
        ] {
            let mut builder = http::Request::builder()
                .version(version)
                .uri("https://example.com/")
                .header(HOST, "example.com")
                .header(TRANSFER_ENCODING, "chunked");
            if let Some(length) = length {
                builder = builder.header(CONTENT_LENGTH, length);
            }
            let req = OwnerRequest::from_http(builder.body(()).expect("request"));
            let expected = if length.is_none() && version != Version::HTTP_11 {
                Err(RequestValidationError::InvalidH2H3ConnectionHeader)
            } else {
                expected
            };
            assert_eq!(validate_incoming_request(&req), expected);
        }
    }
}

#[test]
fn common_h2_head_shape_is_sufficient_with_opaque_ordinary_fields() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .version(Version::HTTP_2)
            .method(Method::HEAD)
            .uri("https://example.com/")
            .header(
                "x-opaque",
                HeaderValue::from_bytes(b"\xff").expect("header"),
            )
            .body(())
            .expect("request"),
    );
    assert!(is_intrinsically_valid_common_h2_request(&req));
    validate_incoming_request(&req).expect("fast shape must pass full validation");
}

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
#[test]
fn h3_connect_header_validation_keeps_content_length_error_precedence() {
    let req = OwnerRequest::from_http(
        http::Request::builder()
            .header(CONTENT_LENGTH, "0, 1")
            .header(CONNECTION, "close")
            .body(())
            .expect("request"),
    );
    assert_eq!(
        validate_h2_h3_connect_headers(req.headers()),
        Err(RequestValidationError::InvalidContentLength)
    );
}

#[test]
fn date_header_normalization_preserves_valid_values_and_replaces_unusable_ones() {
    use std::time::{Duration, SystemTime};

    let receipt_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let replacement = http_date_header_value_at(receipt_time).expect("formatted Date");

    let mut headers = HeaderMap::new();
    ensure_date_header(&mut headers, || Ok(replacement.clone()), true).expect("add Date");
    assert_eq!(headers.get(DATE), Some(&replacement));

    let valid = HeaderValue::from_static("Sun, 06 Nov 1994 08:49:37 GMT");
    headers.insert(DATE, valid.clone());
    ensure_date_header(&mut headers, || Ok(replacement.clone()), true)
        .expect("preserve valid Date");
    assert_eq!(headers.get(DATE), Some(&valid));

    headers.insert(DATE, HeaderValue::from_static("invalid"));
    ensure_date_header(&mut headers, || Ok(replacement.clone()), true)
        .expect("replace invalid Date");
    assert_eq!(headers.get(DATE), Some(&replacement));

    headers.append(DATE, valid.clone());
    ensure_date_header(&mut headers, || Ok(replacement.clone()), true)
        .expect("replace repeated Date");
    assert_eq!(headers.get_all(DATE).iter().count(), 1);
    assert_eq!(headers.get(DATE), Some(&replacement));

    let invalid = HeaderValue::from_static("invalid");
    headers.insert(DATE, invalid.clone());
    ensure_date_header(&mut headers, || Ok(replacement), false)
        .expect("forwarding preserves existing Date");
    assert_eq!(headers.get(DATE), Some(&invalid));
}
