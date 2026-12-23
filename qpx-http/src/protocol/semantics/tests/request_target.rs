use super::*;

#[test]
fn sync_host_header_from_absolute_target_uses_owned_headers() {
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    let host = OrdinaryHeaderName::try_from(HOST.clone()).expect("Host is ordinary");
    let extra = OrdinaryHeaderName::try_from("x-extra").expect("ordinary header");
    let mut headers = Headers::new();
    headers.insert(host.clone(), HeaderValue::from_static("old.example"));
    headers.insert(extra.clone(), HeaderValue::from_static("preserved"));

    let absolute: http::Uri = "http://upstream.example:8080/path"
        .parse()
        .expect("absolute URI");
    assert!(sync_host_header_from_absolute_target(&mut headers, &absolute).is_ok());
    assert_eq!(headers.get(&host).unwrap(), "upstream.example:8080");
    assert_eq!(headers.get(&extra).unwrap(), "preserved");

    let relative: http::Uri = "/relative".parse().expect("relative URI");
    assert!(sync_host_header_from_absolute_target(&mut headers, &relative).is_ok());
    assert_eq!(headers.get(&host).unwrap(), "upstream.example:8080");
}

#[test]
fn validate_rejects_multiple_host_headers() {
    let mut req = http::Request::builder()
        .uri("http://example.com/")
        .body(())
        .expect("request");
    req.headers_mut()
        .append(HOST, HeaderValue::from_static("example.com"));
    req.headers_mut()
        .append(HOST, HeaderValue::from_static("example.com"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::MultipleHostHeaders);
}

#[test]
fn validate_rejects_invalid_host_value() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("/path")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("exa mple.com"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidHostHeader);
}

#[test]
fn validate_rejects_host_with_userinfo() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("/path")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("user@example.com"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidHostHeader);
}

#[test]
fn validate_accepts_default_port_equivalence() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("http://example.com:80/path")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("example.com"));
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("must pass");
}

#[test]
fn validation_metadata_reuses_the_parsed_host_authority() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("/path")
        .header(HOST, "example.com:8080")
        .body(())
        .expect("request");

    let req = OwnerRequest::from_http(req);
    let validated = validate_incoming_request_with_metadata(&req).expect("must pass");

    assert_eq!(
        validated.authority().map(http::uri::Authority::as_str),
        Some("example.com:8080")
    );
}

#[test]
fn validation_metadata_prefers_the_absolute_target_authority() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("http://example.com:80/path")
        .header(HOST, "example.com")
        .body(())
        .expect("request");

    let req = OwnerRequest::from_http(req);
    let validated = validate_incoming_request_with_metadata(&req).expect("must pass");

    assert_eq!(
        validated.authority().map(http::uri::Authority::as_str),
        Some("example.com:80")
    );
}

#[test]
fn validate_rejects_missing_host_for_http11() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri("/only-path")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::MissingHost);
}

#[test]
fn absolute_form_uses_target_authority_over_host() {
    for version in [Version::HTTP_10, Version::HTTP_11] {
        let req = http::Request::builder()
            .version(version)
            .method(Method::GET)
            .uri("http://target.example/path")
            .header(HOST, "stale.example")
            .body(())
            .expect("request");

        let req = OwnerRequest::from_http(req);
        let validated = validate_incoming_request_with_metadata(&req)
            .expect("absolute-form target authority takes precedence");
        assert_eq!(
            validated.authority().map(http::uri::Authority::as_str),
            Some("target.example")
        );
    }
}

#[test]
fn validate_rejects_h2_h3_host_authority_mismatch() {
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let mut req = http::Request::builder()
            .version(version)
            .method(Method::GET)
            .uri("http://example.com/path")
            .body(())
            .expect("request");
        req.headers_mut()
            .insert(HOST, HeaderValue::from_static("other.example"));
        let req = OwnerRequest::from_http(req);
        let err = validate_incoming_request(&req).expect_err("must fail");
        assert_eq!(
            err,
            RequestValidationError::HostAuthorityMismatch,
            "{version:?}"
        );
    }
}

#[test]
fn validate_rejects_connect_without_port() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::CONNECT)
        .uri("example.com")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(HOST, HeaderValue::from_static("example.com"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidConnectTarget);
}

#[test]
fn validate_accepts_h2_extended_connect_request() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_2)
        .method(Method::CONNECT)
        .uri("https://example.com:443/chat")
        .body(())
        .expect("request");
    req.extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("must pass");
}

#[test]
fn validate_accepts_h2_extended_connect_default_port_authority() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_2)
        .method(Method::CONNECT)
        .uri("https://example.com/chat")
        .body(())
        .expect("request");
    req.extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("must pass");
}

#[test]
fn validate_rejects_connection_header_for_h2() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://example.com/")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidH2H3ConnectionHeader);
}

#[test]
fn validate_rejects_star_form_for_non_options() {
    let uri = http::Uri::builder()
        .path_and_query("*")
        .build()
        .expect("uri");
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri(uri)
        .header(HOST, "example.com")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidRequestTarget);
}

#[test]
fn validate_allows_star_form_for_options() {
    let uri = http::Uri::builder()
        .path_and_query("*")
        .build()
        .expect("uri");
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::OPTIONS)
        .uri(uri)
        .header(HOST, "example.com")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("must pass");
}

#[test]
fn validate_rejects_origin_form_without_leading_slash() {
    // http 1.5.0 fails closed at Uri parse time (PathDoesNotStartWithSlash);
    // treat a builder refusal as the same fail-closed outcome the validator
    // enforced alone on http 1.4.0.
    let uri = match http::Uri::builder().path_and_query("relative").build() {
        Ok(uri) => uri,
        Err(_) => return,
    };
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::GET)
        .uri(uri)
        .header(HOST, "example.com")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidRequestTarget);
}

#[test]
fn validate_rejects_connect_missing_authority() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::CONNECT)
        .uri("/not-authority-form")
        .header(HOST, "example.com:443")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::MissingConnectAuthority);
}

#[test]
fn validate_rejects_connect_absolute_form() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::CONNECT)
        .uri("http://example.com:443/")
        .header(HOST, "example.com:443")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidConnectTarget);
}

#[test]
fn parse_host_authority_matches_shared_host_validation() {
    for host in [
        "example.test:65536",
        "example.test:",
        "example.test:abc",
        "user@example.test",
        "",
        "   ",
    ] {
        assert!(parse_host_authority(host).is_none(), "{host}");
    }
    for (host, port) in [
        ("example.test", None),
        ("example.test:80", Some(80)),
        ("[::1]", None),
        ("[::1]:80", Some(80)),
    ] {
        let authority = parse_host_authority(host).expect("valid Host");
        assert_eq!(authority.as_str(), host);
        assert_eq!(authority.port_u16(), port);
        assert_eq!(parse_host_authority(&format!(" {host} ")), Some(authority));
    }
}

#[test]
fn validate_rejects_explicit_invalid_host_ports() {
    for host in ["example.test:65536", "example.test:", "example.test:abc"] {
        let mut req = http::Request::builder()
            .version(Version::HTTP_11)
            .method(Method::POST)
            .uri("http://example.test/upload")
            .body(())
            .expect("request");
        req.headers_mut()
            .insert(HOST, HeaderValue::from_str(host).expect("header"));
        let req = OwnerRequest::from_http(req);
        let err = validate_incoming_request(&req).expect_err("must fail");
        assert_eq!(err, RequestValidationError::InvalidHostHeader, "{host}");
    }
}

#[test]
fn validate_rejects_explicit_invalid_uri_authority_ports() {
    for uri in [
        "http://example.test:65536/upload",
        "http://example.test:/upload",
        "http://example.test:abc/upload",
    ] {
        let mut req = http::Request::builder()
            .version(Version::HTTP_11)
            .method(Method::POST)
            .uri(uri)
            .body(())
            .expect("request");
        req.headers_mut()
            .insert(HOST, HeaderValue::from_static("example.test"));
        let req = OwnerRequest::from_http(req);
        let err = validate_incoming_request(&req).expect_err("must fail");
        assert_eq!(err, RequestValidationError::InvalidRequestTarget, "{uri}");
    }
}

#[test]
fn validate_keeps_explicit_valid_host_ports() {
    for (uri, host) in [
        ("http://example.test:8080/upload", "example.test:8080"),
        ("https://example.test:443/upload", "example.test:443"),
    ] {
        let mut req = http::Request::builder()
            .version(Version::HTTP_11)
            .method(Method::POST)
            .uri(uri)
            .body(())
            .expect("request");
        req.headers_mut()
            .insert(HOST, HeaderValue::from_str(host).expect("header"));
        let req = OwnerRequest::from_http(req);
        validate_incoming_request(&req).expect("valid explicit port");
    }
}
