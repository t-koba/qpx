use super::*;

fn redacting_service(headers: &[&str]) -> AccessLogService<()> {
    let mut config = AccessLogConfig::default();
    config.redact.headers = headers.iter().map(|name| name.to_string()).collect();
    config.redact.query_keys = vec!["token".to_string()];
    AccessLogService::new(
        (),
        "127.0.0.1:8080".parse().expect("socket addr"),
        AccessLogContext {
            kind: "test",
            name: Arc::from("test"),
        },
        &config,
    )
}

fn probe_request() -> Request<()> {
    Request::builder()
        .method("GET")
        .uri("/items?token=secret&ok=1")
        .header(http::header::REFERER, "https://example.test/?token=secret")
        .header(http::header::USER_AGENT, "AGENT_PROBE")
        .body(())
        .expect("request")
}

#[test]
fn combined_template_redacts_configured_headers() {
    // Mixed-case names prove case-insensitive matching; whole-header
    // redaction replaces the value before query-key redaction runs.
    let service = redacting_service(&["Referer", "USER-AGENT"]);
    let request = probe_request();
    let template = service.combined_request_template(&request);
    assert_eq!(
        String::from_utf8(template.metadata_suffix.to_vec()).expect("ASCII metadata suffix"),
        " \"<redacted>\" \"<redacted>\" latency_ms="
    );
    // The redacted template must cache-hit on repeat: matches() compares
    // the same redacted values it stores.
    let repeated = service.combined_request_template(&request);
    assert!(Arc::ptr_eq(&template, &repeated));
}

#[test]
fn combined_template_keeps_unconfigured_headers() {
    // Control: headers outside redact.headers keep existing behavior —
    // raw User-Agent, query-key-redacted Referer.
    let service = redacting_service(&["cookie"]);
    let request = probe_request();
    let template = service.combined_request_template(&request);
    assert_eq!(
        String::from_utf8(template.metadata_suffix.to_vec()).expect("ASCII metadata suffix"),
        " \"https://example.test/?token=<redacted>\" \"AGENT_PROBE\" latency_ms="
    );
}

#[test]
fn capture_helpers_match_names_case_insensitively() {
    let service = redacting_service(&["X-Custom-Secret"]);
    assert!(service.header_is_redacted("x-custom-secret"));
    assert!(!service.header_is_redacted("referer"));
    assert_eq!(
        service
            .capture_header_value(
                "x-custom-secret",
                Some(&http::HeaderValue::from_static("s3"))
            )
            .as_ref()
            .and_then(|v| v.to_str().ok()),
        Some("<redacted>")
    );
    assert_eq!(
        service
            .capture_header_value("referer", Some(&http::HeaderValue::from_static("r")))
            .as_ref()
            .and_then(|v| v.to_str().ok()),
        Some("r")
    );
    assert!(
        service
            .capture_header_value("x-custom-secret", None)
            .is_none()
    );
}
