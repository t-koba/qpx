use super::*;
#[cfg(feature = "basic-auth")]
use qpx_core::config::AuthConfig;

#[cfg(feature = "basic-auth")]
#[test]
fn quoted_header_escape_escapes_quote_and_backslash() {
    let escaped = escape_quoted_header_value("a\"b\\c");
    assert_eq!(escaped, "a\\\"b\\\\c");
}

#[cfg(feature = "basic-auth")]
#[test]
fn audit_uri_redaction_covers_percent_encoded_sensitive_query_keys() {
    let auth = Authenticator::new_with_audit_redaction(
        &AuthConfig::default(),
        "test",
        &["api_key".to_string(), "access_token".to_string()],
    )
    .expect("authenticator");
    assert_eq!(
        auth.redact_audit_uri("/login?api%5Fkey=secret&access%5Ftoken=abc&ok=yes"),
        "/login?api%5Fkey=<redacted>&access%5Ftoken=<redacted>&ok=yes"
    );
}
