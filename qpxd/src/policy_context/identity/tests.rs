use super::*;
use crate::runtime::Runtime;
use qpx_core::config::Config;
use std::net::Ipv4Addr;

fn runtime_with_identity_sources(yaml: &str) -> std::sync::Arc<RuntimeState> {
    let indented = yaml
        .lines()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let config: Config = serde_yaml::from_str(&format!(
        "edges: []\nsecurity:\n  identity_sources:\n{indented}\n"
    ))
    .expect("config");
    Runtime::new(config).expect("runtime").state()
}

fn header_name(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("header name")
}

#[test]
fn effective_policy_context_merges_sources_and_overlay_decision_service() {
    let base = PolicyContextConfig {
        identity_sources: vec!["a".into(), "b".into()],
        decision_service: Some("base".into()),
    };
    let overlay = PolicyContextConfig {
        identity_sources: vec!["b".into(), "c".into()],
        decision_service: Some("overlay".into()),
    };
    let merged = EffectivePolicyContext::merged(Some(&base), Some(&overlay));
    assert_eq!(merged.identity_sources, ["a", "b", "c"]);
    assert_eq!(merged.decision_service.as_deref(), Some("overlay"));
    assert!(
        EffectivePolicyContext::from_single(None)
            .identity_sources
            .is_empty()
    );
}

#[test]
fn trusted_headers_map_identity_only_for_trusted_direct_peer() {
    let state = runtime_with_identity_sources(
        r#"- name: headers
  type: trusted_headers
  from:
    trusted_peers: [10.0.0.0/8]
  headers:
    user: x-user
    groups: x-groups
    roles: x-roles
    entitlements: x-entitlements
    device_id: x-device
    posture: x-posture
    tenant: x-tenant
    auth_strength: x-strength
    idp: x-idp
"#,
    );
    let policy = EffectivePolicyContext {
        identity_sources: vec!["headers".into()],
        decision_service: None,
    };
    let mut headers = Headers::new();
    headers.append(
        header_name("x-user"),
        http::HeaderValue::from_static("  alice  "),
    );
    headers.append(
        header_name("x-groups"),
        http::HeaderValue::from_static("eng, ops, eng"),
    );
    headers.append(
        header_name("x-groups"),
        http::HeaderValue::from_bytes(b", ops, \xff").expect("group value"),
    );
    headers.append(
        header_name("x-roles"),
        http::HeaderValue::from_static("admin"),
    );
    headers.append(
        header_name("x-entitlements"),
        http::HeaderValue::from_static("repo:a,repo:b"),
    );
    headers.append(
        header_name("x-device"),
        http::HeaderValue::from_static("device-1"),
    );
    headers.append(
        header_name("x-posture"),
        http::HeaderValue::from_static("managed, compliant"),
    );
    headers.append(
        header_name("x-tenant"),
        http::HeaderValue::from_static("tenant-a"),
    );
    headers.append(
        header_name("x-strength"),
        http::HeaderValue::from_static("mfa"),
    );
    headers.append(
        header_name("x-idp"),
        http::HeaderValue::from_static("corp-idp"),
    );

    let trusted = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        Some(&headers),
        None,
    )
    .expect("trusted identity");
    assert_eq!(trusted.user.as_deref(), Some("alice"));
    assert_eq!(trusted.groups, ["eng", "ops"]);
    assert_eq!(trusted.roles, ["admin"]);
    assert_eq!(trusted.entitlements, ["repo:a", "repo:b"]);
    assert_eq!(trusted.device_id.as_deref(), Some("device-1"));
    assert_eq!(trusted.posture, ["managed", "compliant"]);
    assert_eq!(trusted.tenant.as_deref(), Some("tenant-a"));
    assert_eq!(trusted.auth_strength.as_deref(), Some("mfa"));
    assert_eq!(trusted.idp.as_deref(), Some("corp-idp"));
    assert_eq!(trusted.identity_source.as_deref(), Some("headers"));

    let untrusted = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        Some(&headers),
        None,
    )
    .expect("untrusted identity");
    assert!(untrusted.user.is_none());
    assert!(untrusted.groups.is_empty());
    assert!(untrusted.identity_source.is_none());

    let mut stripped = headers.clone();
    sanitize_headers_for_policy(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        &mut stripped,
    )
    .expect("strip untrusted");
    for name in [
        "x-user",
        "x-groups",
        "x-roles",
        "x-entitlements",
        "x-device",
        "x-posture",
        "x-tenant",
        "x-strength",
        "x-idp",
    ] {
        assert!(!stripped.contains_key(&header_name(name)), "{name}");
    }

    let mut preserved = headers.clone();
    sanitize_headers_for_policy(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        &mut preserved,
    )
    .expect("preserve trusted");
    assert_eq!(
        preserved.get(&header_name("x-user")),
        Some(&http::HeaderValue::from_static("  alice  "))
    );
}

#[test]
fn trusted_header_source_strips_declared_headers_even_when_not_selected() {
    let state = runtime_with_identity_sources(
        r#"- name: global-dangerous
  type: trusted_headers
  from:
    trusted_peers: [10.0.0.0/8]
  headers:
    user: x-user
    groups: x-groups
"#,
    );
    let policy = EffectivePolicyContext::default();
    let mut headers = Headers::new();
    headers.append(
        header_name("x-user"),
        http::HeaderValue::from_static("alice"),
    );
    headers.append(
        header_name("x-groups"),
        http::HeaderValue::from_static("eng"),
    );
    sanitize_headers_for_policy(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        &mut headers,
    )
    .expect("strip");
    assert!(!headers.contains_key(&header_name("x-user")));
    assert!(!headers.contains_key(&header_name("x-groups")));
}

#[cfg(feature = "tls-rustls")]
fn peer_certificate_with_uri_and_cn(uri: Option<&str>, cn: &str) -> Vec<Vec<u8>> {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.subject_alt_names = uri
        .into_iter()
        .map(|uri| rcgen::SanType::URI(rcgen::string::Ia5String::try_from(uri).expect("SAN URI")))
        .collect();
    let cert = params.self_signed(&key).expect("certificate");
    vec![cert.der().as_ref().to_vec()]
}

#[cfg(feature = "tls-rustls")]
#[test]
fn mtls_subject_maps_san_uri_then_subject_cn() {
    let state = runtime_with_identity_sources(
        r#"- name: partner-mtls
  type: mtls_subject
  map:
    user_from_san_uri_prefix: spiffe://partners.example/workload/
    user_from_subject_cn: true
    auth_strength: mTLS
    idp: partner-ca
"#,
    );
    let policy = EffectivePolicyContext {
        identity_sources: vec!["partner-mtls".into()],
        decision_service: None,
    };

    let with_uri = peer_certificate_with_uri_and_cn(
        Some("spiffe://partners.example/workload/alice"),
        "fallback-cn",
    );
    let identity = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        Some(&with_uri),
    )
    .expect("identity");
    assert_eq!(identity.user.as_deref(), Some("alice"));
    assert_eq!(identity.auth_strength.as_deref(), Some("mTLS"));
    assert_eq!(identity.idp.as_deref(), Some("partner-ca"));
    assert_eq!(identity.identity_source.as_deref(), Some("partner-mtls"));

    let fallback = peer_certificate_with_uri_and_cn(Some("urn:other:user"), "bob");
    let identity = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        Some(&fallback),
    )
    .expect("identity");
    assert_eq!(identity.user.as_deref(), Some("bob"));

    let none = resolve_identity(&state, &policy, IpAddr::V4(Ipv4Addr::LOCALHOST), None, None)
        .expect("identity");
    assert!(none.user.is_none());
    assert!(none.identity_source.is_none());
}

#[cfg(feature = "tls-rustls")]
#[test]
fn mtls_subject_merges_with_trusted_header_identity() {
    let state = runtime_with_identity_sources(
        r#"- name: headers
  type: trusted_headers
  from:
    trusted_peers: [127.0.0.1/32]
  headers:
    user: x-user
- name: partner-mtls
  type: mtls_subject
  map:
    user_from_san_uri_prefix: spiffe://partners.example/workload/
    auth_strength: mTLS
"#,
    );
    let policy = EffectivePolicyContext {
        identity_sources: vec!["headers".into(), "partner-mtls".into()],
        decision_service: None,
    };
    let mut headers = Headers::new();
    headers.append(
        header_name("x-user"),
        http::HeaderValue::from_static("header-user"),
    );
    let certs = peer_certificate_with_uri_and_cn(
        Some("spiffe://partners.example/workload/cert-user"),
        "fallback-cn",
    );
    let identity = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&headers),
        Some(&certs),
    )
    .expect("identity");
    assert_eq!(identity.user.as_deref(), Some("header-user"));
    assert_eq!(identity.auth_strength.as_deref(), Some("mTLS"));
    assert_eq!(
        identity.identity_source.as_deref(),
        Some("headers,partner-mtls")
    );
}
