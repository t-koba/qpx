use super::*;

#[test]
fn access_log_redacts_uri_and_referer_query_keys() {
    let keys = Arc::<[String]>::from(vec![
        "code".to_string(),
        "access_token".to_string(),
        "id_token".to_string(),
    ]);
    assert_eq!(
        redact_uri_query_keys("/callback?code=secret&ok=1", &keys),
        "/callback?code=<redacted>&ok=1"
    );
    assert_eq!(
        redact_uri_query_keys("https://idp.example/cb?access_token=secret", &keys),
        "https://idp.example/cb?access_token=<redacted>"
    );
    assert_eq!(
        redact_uri_query_keys(
            "https://idp.example/cb#access_token=secret&id_token=jwt&state=ok",
            &keys
        ),
        "https://idp.example/cb#access_token=<redacted>&id_token=<redacted>&state=ok"
    );
}

#[test]
fn combined_access_log_does_not_require_response_context() {
    let mut config = AccessLogConfig::default();
    config.output.enabled = true;
    config.output.format = "combined".to_string();
    assert!(!access_log_response_context_required(&config));

    config.output.format = "json".to_string();
    assert!(access_log_response_context_required(&config));
}

#[test]
fn direct_combined_primitives_are_exact() {
    for (seconds, expected) in [
        (0, "1970-01-01T00:00:00"),
        (-1, "1969-12-31T23:59:59"),
        (951_782_400, "2000-02-29T00:00:00"),
    ] {
        let mut actual = String::new();
        append_utc_second(&mut actual, seconds);
        assert_eq!(actual, expected);
    }

    let mut line = Vec::new();
    append_u64(&mut line, 0);
    line.push(b' ');
    append_u64(&mut line, u64::MAX);
    line.push(b' ');
    append_fixed_width(&mut line, 42, 6);
    line.push(b' ');
    append_quoted(&mut line, br#"a"b\c"#);
    assert_eq!(
        String::from_utf8(line).expect("ASCII log primitives"),
        r#"0 18446744073709551615 000042 "a\"b\\c""#
    );
    for (values, expected) in [
        (vec![], 0),
        (vec!["0"], 0),
        (vec![" 1048576\t"], 1_048_576),
        (vec!["16, 16", "16"], 16),
        (vec!["12 34"], 0),
        (vec!["+16"], 0),
        (vec!["16", "17"], 0),
    ] {
        let mut response = http::Response::new(());
        for value in values {
            response.headers_mut().append(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static(value),
            );
        }
        let response = Response::from_http(response);
        assert_eq!(declared_response_bytes(response.headers()), expected);
    }
}

#[test]
fn combined_template_preserves_fields_and_redaction() {
    let request = Request::builder()
        .method("GET")
        .uri("/items?token=secret&ok=1")
        .header(http::header::REFERER, "https://example.test/?token=secret")
        .header(http::header::USER_AGENT, "agent\\name")
        .body(())
        .expect("request");
    let template = CombinedRequestTemplate::build(
        &request,
        request.headers().get(http::header::REFERER),
        request.headers().get(http::header::USER_AGENT),
        Arc::from(&b"127.0.0.1:8080 - - ["[..]),
        &["token".to_string()],
    );
    assert_eq!(template.remote_prefix.as_ref(), b"127.0.0.1:8080 - - [");
    assert_eq!(
        String::from_utf8(template.request_suffix.to_vec()).expect("ASCII request suffix"),
        "] \"GET /items?token=<redacted>&ok=1 HTTP/1.1\" "
    );
    assert_eq!(
        String::from_utf8(template.metadata_suffix.to_vec()).expect("ASCII metadata suffix"),
        " \"https://example.test/?token=<redacted>\" \"agent\\\\name\" latency_ms="
    );
    assert!(template.matches(
        &request,
        request.headers().get(http::header::REFERER),
        request.headers().get(http::header::USER_AGENT)
    ));
}
