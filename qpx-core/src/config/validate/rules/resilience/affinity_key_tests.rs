use super::*;
use crate::config::ReverseAffinityConfig;

fn affinity(key: &str) -> ReverseAffinityConfig {
    ReverseAffinityConfig {
        key: key.to_string(),
        header: Some("x-key".to_string()),
        cookie: Some("sess".to_string()),
        query: Some("k".to_string()),
    }
}

#[test]
fn known_affinity_keys_are_accepted() {
    for key in [
        "src_ip", "host", "header", "cookie", "user", "tenant", "query",
    ] {
        validate_affinity_config(Some(&affinity(key)), "test").expect("valid key");
    }
}

#[test]
fn unknown_affinity_key_is_rejected() {
    let err = validate_affinity_config(Some(&affinity("source_ip")), "test").unwrap_err();
    assert!(
        err.to_string()
            .contains("affinity.key must be one of: src_ip,")
    );
}
