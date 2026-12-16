use super::*;
use crate::config::{UpstreamTlsTrustConfig, UpstreamTlsTrustProfileConfig};

#[test]
fn upstream_tls_trust_rejects_unpaired_client_key() {
    let err = validate_upstream_tls_trust_config(
        Some(&UpstreamTlsTrustConfig {
            pin_sha256: Vec::new(),
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: Some("/tmp/client.crt".into()),
            client_key: None,
        }),
        "listener test",
    )
    .expect_err("validation should fail");
    assert!(
        err.to_string()
            .contains("client_cert and client_key must be set together")
    );
}

#[test]
fn upstream_tls_trust_rejects_invalid_pin() {
    let err = validate_upstream_tls_trust_config(
        Some(&UpstreamTlsTrustConfig {
            pin_sha256: vec!["xyz".into()],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }),
        "reverse_edge route",
    )
    .expect_err("validation should fail");
    assert!(
        err.to_string()
            .contains("pin_sha256 entries must be 64 hex characters")
    );
}

#[test]
fn upstream_trust_profiles_collect_valid_names() {
    let names = validate_upstream_trust_profiles(&[UpstreamTlsTrustProfileConfig {
        name: "corp".to_string(),
        trust: UpstreamTlsTrustConfig {
            pin_sha256: vec!["aa".repeat(32)],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        },
    }])
    .expect("valid profiles");
    assert!(names.contains("corp"));
}

#[test]
fn upstream_trust_profile_ref_rejects_unknown_name() {
    let err = validate_upstream_trust_profile_ref(
        Some("missing"),
        &HashSet::new(),
        "listener test tls_inspection",
    )
    .expect_err("unknown profile should fail");
    assert!(
        err.to_string()
            .contains("listener test tls_inspection references unknown upstream_trust_profile")
    );
}
