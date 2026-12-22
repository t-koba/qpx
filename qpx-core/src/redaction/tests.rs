use super::*;

#[test]
fn redacts_percent_encoded_query_keys_with_configured_names() {
    let keys = vec!["api_key".to_string(), "access_token".to_string()];
    assert_eq!(
        redact_uri_query_keys("/login?api%5Fkey=secret&access_token=abc&ok=yes", &keys),
        "/login?api%5Fkey=<redacted>&access_token=<redacted>&ok=yes"
    );
}

#[test]
fn redacts_query_like_fragment_keys_with_configured_names() {
    let keys = vec!["access_token".to_string(), "id_token".to_string()];
    assert_eq!(
        redact_uri_query_keys(
            "https://client.example/cb?code=ok#access_token=secret&id%5Ftoken=jwt&state=s",
            &keys
        ),
        "https://client.example/cb?code=ok#access_token=<redacted>&id%5Ftoken=<redacted>&state=s"
    );
    assert_eq!(
        redact_uri_query_keys("https://client.example/cb#access_token=secret", &keys),
        "https://client.example/cb#access_token=<redacted>"
    );
}

#[test]
fn validates_supported_json_redaction_paths() {
    assert_eq!(
        compile_json_redaction_path("$.detail.secret").expect("path"),
        vec!["detail".to_string(), "secret".to_string()]
    );

    for invalid in ["", "password", "$", "$.", "$.detail.", "$.detail..secret"] {
        assert!(
            compile_json_redaction_path(invalid).is_err(),
            "{invalid} should be rejected"
        );
    }
}
