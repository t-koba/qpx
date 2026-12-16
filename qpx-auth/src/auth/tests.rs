#[cfg(feature = "digest-auth")]
use super::digest;
use super::*;
#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
use qpx_core::config::AuthConfig;
#[cfg(any(feature = "digest-auth", feature = "ldap-auth"))]
use std::time::Duration;

#[cfg(feature = "ldap-auth")]
#[test]
fn ldap_filter_escape_escapes_reserved_chars() {
    let escaped = ldap_escape_filter_value("*()\\\u{0}");
    assert_eq!(escaped, "\\2a\\28\\29\\5c\\00");
}

#[cfg(feature = "digest-auth")]
#[test]
fn nonce_store_rejects_replayed_nc() {
    let store = NonceStore::new(Duration::from_secs(60));
    let nonce = store.issue_digest_nonce();
    let nc1 = store.parse_digest_nc(&nonce, "00000001").expect("nc1");
    assert!(store.mark_digest_nc_used(&nonce, nc1));
    assert!(store.parse_digest_nc(&nonce, "00000002").is_some());
    assert!(store.parse_digest_nc(&nonce, "00000001").is_none());
    assert!(store.parse_digest_nc(&nonce, "00000000").is_none());
    let nc2 = store.parse_digest_nc(&nonce, "00000002").expect("nc2");
    assert!(store.mark_digest_nc_used(&nonce, nc2));
    assert!(!store.mark_digest_nc_used(&nonce, nc2.saturating_sub(1)));
}

#[cfg(feature = "digest-auth")]
#[test]
fn nonce_store_binds_opaque_to_nonce() {
    let store = NonceStore::new(Duration::from_secs(60));
    let Some(challenge) = store.issue_digest_challenge() else {
        panic!("digest challenge generation should succeed");
    };
    assert_eq!(
        store.validate_digest_nonce(&challenge.nonce, &challenge.opaque, "00000001"),
        digest::NonceCheck::Valid(1)
    );
    assert_eq!(
        store.validate_digest_nonce(&challenge.nonce, "wrong", "00000001"),
        digest::NonceCheck::Invalid
    );
    assert_eq!(
        store.validate_digest_nonce(&challenge.nonce, "", "00000001"),
        digest::NonceCheck::Invalid
    );
}

#[cfg(feature = "digest-auth")]
#[test]
fn nonce_store_reports_stale_nonce() {
    let store = NonceStore::new(Duration::from_millis(1));
    let Some(challenge) = store.issue_digest_challenge() else {
        panic!("digest challenge generation should succeed");
    };
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(
        store.validate_digest_nonce(&challenge.nonce, &challenge.opaque, "00000001"),
        digest::NonceCheck::Stale
    );
}

#[cfg(feature = "digest-auth")]
#[test]
fn nonce_store_caps_growth_on_issue() {
    let store = NonceStore::with_max_entries(Duration::from_secs(3600), 4);
    for _ in 0..32 {
        let _ = store.issue_digest_nonce();
    }
    assert!(store.len() <= 4);
    assert!(store.queue_len() <= 4);
}

#[cfg(feature = "digest-auth")]
#[test]
fn parse_digest_rejects_duplicate_directives() {
    assert!(digest::parse_digest(r#"username="alice", nonce="one", nonce="two""#).is_none());
}

#[cfg(feature = "digest-auth")]
#[test]
fn parse_digest_rejects_malformed_directives() {
    assert!(digest::parse_digest(r#"username="alice, nonce="one""#).is_none());
    assert!(digest::parse_digest(r#"username="alice", broken"#).is_none());
    assert!(digest::parse_digest(r#"username="alice", =value"#).is_none());
    assert!(digest::parse_digest(r#"username=ali"ce, nonce="one""#).is_none());
}

#[cfg(feature = "ldap-auth")]
#[test]
fn no_ldap_config_leaves_ldap_runtime_absent() {
    let auth = Authenticator::new(&AuthConfig::default(), "qpx").expect("authenticator");
    assert!(auth.ldap.is_none());
}

#[cfg(feature = "ldap-auth")]
#[tokio::test]
async fn configured_ldap_uses_the_default_cache_for_basic_auth() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use qpx_core::config::LdapConfig;
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    let mut config = AuthConfig {
        digest_nonce_ttl_secs: None,
        users: Vec::new(),
        ldap: Some(LdapConfig {
            url: "ldap://127.0.0.1:389".to_string(),
            bind_dn: "cn=service,dc=example,dc=test".to_string(),
            // The cache hit needs no LDAP server or real bind credentials.
            bind_password_env: "PATH".to_string(),
            user_base_dn: "ou=users,dc=example,dc=test".to_string(),
            group_base_dn: "ou=groups,dc=example,dc=test".to_string(),
            cache_ttl_secs: None,
            timeout_ms: 25,
            require_starttls: true,
            user_filter: "(uid={username})".to_string(),
            group_filter: "(member={user_dn})".to_string(),
            group_attr: "cn".to_string(),
        }),
    };
    let auth = Authenticator::new(&config, "qpx").expect("authenticator");
    let (_, cache) = auth
        .ldap
        .as_ref()
        .expect("configured LDAP runtime and cache");
    assert_eq!(cache.limits(), (Duration::from_secs(60), 16_384));
    config.ldap.as_mut().unwrap().cache_ttl_secs = Some(17);
    let custom = Authenticator::new(&config, "qpx").expect("custom cache");
    assert_eq!(custom.ldap.unwrap().1.limits().0, Duration::from_secs(17));
    assert!(cache.get("alice", "test-password").is_none());
    cache.put("alice", "test-password", vec!["ops".to_string()]);
    assert!(cache.get("alice", "different-password").is_none());

    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("proxy-authorization").expect("ordinary header name"),
        http::HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("alice:test-password")))
            .expect("Basic header"),
    );
    let outcome = auth
        .authenticate_proxy(None, &headers, &["ldap".to_string()], "GET", "/resource")
        .await
        .expect("authenticate from cache");
    let AuthOutcome::Allowed(user) = outcome else {
        panic!("cached LDAP credentials should be allowed");
    };
    assert_eq!(user.username, "alice");
    assert_eq!(user.provider, "ldap");
    assert_eq!(user.groups, ["ops"]);
}

#[cfg(feature = "ldap-auth")]
#[test]
fn ldap_cache_caps_growth() {
    let cache = LdapCache::with_max_entries(Duration::from_secs(3600), 4);
    for i in 0..32 {
        cache.put(
            format!("user{i}").as_str(),
            format!("pass{i}").as_str(),
            vec!["dev".to_string()],
        );
    }
    assert!(cache.len() <= 4);
}

#[test]
fn quoted_header_escape_escapes_quote_and_backslash() {
    let escaped = escape_quoted_header_value("a\"b\\c");
    assert_eq!(escaped, "a\\\"b\\\\c");
}

#[cfg(feature = "basic-auth")]
#[test]
fn basic_constant_time_compare_handles_different_lengths() {
    assert!(qpx_core::constant_time::constant_time_eq(
        b"secret", b"secret"
    ));
    assert!(!qpx_core::constant_time::constant_time_eq(
        b"secret", b"secre"
    ));
    assert!(!qpx_core::constant_time::constant_time_eq(
        b"secret", b"secret2"
    ));
}

#[cfg(any(feature = "basic-auth", feature = "digest-auth"))]
#[test]
fn audit_uri_redaction_covers_percent_encoded_sensitive_query_keys() {
    let config = AuthConfig::default();
    let auth = Authenticator::new_with_audit_redaction(
        &config,
        "test",
        &["api_key".to_string(), "access_token".to_string()],
    )
    .expect("authenticator");
    let redacted = auth.redact_audit_uri("/login?api%5Fkey=secret&access%5Ftoken=abc&ok=yes");
    assert_eq!(
        redacted,
        "/login?api%5Fkey=<redacted>&access%5Ftoken=<redacted>&ok=yes"
    );
}
