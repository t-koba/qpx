use super::*;

#[test]
fn connection_nominated_header_names_normalizes_valid_tokens() {
    let mut headers = HeaderMap::new();
    headers.append(
        CONNECTION,
        HeaderValue::from_static(" X-Remove, UPGRADE,, "),
    );
    headers.append(CONNECTION, HeaderValue::from_static("x-remove, x-second"));
    headers.append(CONNECTION, HeaderValue::from_static("not a name, x-final"));
    headers.append(
        CONNECTION,
        HeaderValue::from_bytes(b"\xff").expect("opaque value"),
    );

    let names: Vec<_> = connection_nominated_header_names(&headers)
        .map(|name| name.as_str().to_owned())
        .collect();
    assert_eq!(
        names,
        ["x-remove", "upgrade", "x-remove", "x-second", "x-final"]
    );
}

#[test]
fn sanitize_removes_connection_tokens_and_hop_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("keep-alive, x-remove"));
    headers.insert("x-remove", HeaderValue::from_static("1"));
    headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
    headers.insert("te", HeaderValue::from_static("trailers"));
    headers.insert("proxy-authorization", HeaderValue::from_static("Basic abc"));
    headers.insert(
        "proxy-authenticate",
        HeaderValue::from_static("Basic realm=\"qpx\""),
    );

    sanitize_hop_by_hop_headers(&mut headers, false);

    assert!(headers.get(CONNECTION).is_none());
    assert!(headers.get("x-remove").is_none());
    assert!(headers.get("keep-alive").is_none());
    assert!(headers.get("te").is_none());
    assert!(headers.get("proxy-authorization").is_none());
    assert!(headers.get("proxy-authenticate").is_none());
}

#[test]
fn sanitize_preserves_upgrade_pair_for_websocket() {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade, keep-alive"));
    headers.insert("upgrade", HeaderValue::from_static("websocket"));
    headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));

    sanitize_hop_by_hop_headers(&mut headers, true);

    assert_eq!(
        headers.get(CONNECTION).and_then(|v| v.to_str().ok()),
        Some("upgrade")
    );
    assert_eq!(
        headers.get("upgrade").and_then(|v| v.to_str().ok()),
        Some("websocket")
    );
    assert!(headers.get("keep-alive").is_none());
}

#[test]
fn append_via_appends_values() {
    let mut headers = HeaderMap::new();
    headers.insert(VIA, HeaderValue::from_static("1.0 old-proxy"));
    append_via_for_version(&mut headers, Version::HTTP_11, "qpx");

    let values: Vec<_> = headers.get_all(VIA).iter().collect();
    assert_eq!(values.len(), 2);
    assert_eq!(values[1].to_str().ok(), Some("1.1 qpx"));
}

#[test]
fn prohibited_trailer_name_query_matches_the_shared_policy() {
    for name in [
        "content-length",
        "host",
        "authorization",
        "connection",
        "content-type",
    ] {
        let name = HeaderName::from_static(name);
        assert!(is_prohibited_trailer_name(&name), "{name}");
        let mut trailers = HeaderMap::new();
        trailers.insert(name, HeaderValue::from_static("value"));
        assert_eq!(sanitize_response_trailers(&mut trailers), 1);
        assert!(trailers.is_empty());
    }
    assert!(!is_prohibited_trailer_name(&HeaderName::from_static(
        "x-app-metadata"
    )));
}

#[test]
fn validate_accepts_te_trailers_for_h2() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://example.com/")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert("te", HeaderValue::from_static("trailers"));
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("must pass");
}

#[test]
fn validate_rejects_invalid_te_for_h3() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_3)
        .method(Method::GET)
        .uri("https://example.com/")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert("te", HeaderValue::from_static("gzip"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidH2H3TeHeader);
}

#[test]
fn validate_rejects_transfer_encoding_for_h3() {
    let mut req = http::Request::builder()
        .version(Version::HTTP_3)
        .method(Method::POST)
        .uri("https://example.com/")
        .body(())
        .expect("request");
    req.headers_mut()
        .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidH2H3ConnectionHeader);
}

#[test]
fn validate_accepts_expect_100_continue() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(EXPECT, "100-continue")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    validate_incoming_request(&req).expect("must pass");
}

#[test]
fn validate_rejects_unknown_expectations() {
    let req = http::Request::builder()
        .version(Version::HTTP_11)
        .method(Method::POST)
        .uri("http://example.com/upload")
        .header(HOST, "example.com")
        .header(EXPECT, "100-continue, other")
        .body(())
        .expect("request");
    let req = OwnerRequest::from_http(req);
    let err = validate_incoming_request(&req).expect_err("must fail");
    assert_eq!(err, RequestValidationError::InvalidExpectHeader);
}
