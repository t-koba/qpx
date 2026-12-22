use super::*;

fn redaction_keys() -> Vec<String> {
    vec!["access_token".to_owned(), "custom_secret".to_owned()]
}

#[test]
fn modern_report_url_redacts_configured_query_keys() {
    let payload = serde_json::json!([{
        "type": "csp-violation",
        "url": "https://app.example/callback?access_token=MARKER_TOKEN&custom_secret=MARKER_CUSTOM&next=keep",
        "body": {},
    }]);
    let (count, observed) =
        validate_and_observe_browser_reports(&payload, false, 4, &redaction_keys())
            .expect("valid report");
    assert_eq!(count, 1);
    assert_eq!(observed.len(), 1);
    assert!(
        !observed[0].contains("MARKER_TOKEN") && !observed[0].contains("MARKER_CUSTOM"),
        "observed URL must not carry marker values: {}",
        observed[0]
    );
    assert!(observed[0].contains("access_token=<redacted>"));
    assert!(observed[0].contains("custom_secret=<redacted>"));
    assert!(observed[0].contains("next=keep"));
}

#[test]
fn modern_report_url_redacts_query_like_fragment() {
    let payload = serde_json::json!([{
        "type": "csp-violation",
        "url": "https://app.example/cb#access_token=MARKER_FRAG",
        "body": {},
    }]);
    let (_, observed) = validate_and_observe_browser_reports(&payload, false, 4, &redaction_keys())
        .expect("valid report");
    assert!(
        !observed[0].contains("MARKER_FRAG"),
        "observed: {}",
        observed[0]
    );
    assert!(observed[0].contains("#access_token=<redacted>"));
}

#[test]
fn legacy_document_uri_redacts_configured_query_keys() {
    let payload = serde_json::json!({
        "csp-report": {
            "document-uri": "https://app.example/page?access_token=MARKER_LEGACY&ok=1",
        },
    });
    let (count, observed) =
        validate_and_observe_browser_reports(&payload, true, 4, &redaction_keys())
            .expect("valid legacy report");
    assert_eq!(count, 1);
    assert!(
        !observed[0].contains("MARKER_LEGACY"),
        "observed: {}",
        observed[0]
    );
    assert!(observed[0].contains("access_token=<redacted>"));
    assert!(observed[0].contains("ok=1"));
}

#[test]
fn unconfigured_keys_pass_through() {
    let payload = serde_json::json!([{
        "type": "csp-violation",
        "url": "https://app.example/cb?other=MARKER_PLAIN",
        "body": {},
    }]);
    let (_, observed) = validate_and_observe_browser_reports(&payload, false, 4, &redaction_keys())
        .expect("valid report");
    assert!(
        observed[0].contains("other=MARKER_PLAIN"),
        "observed: {}",
        observed[0]
    );
}
