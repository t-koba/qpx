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

#[tokio::test]
async fn trusted_headers_map_identity_only_for_trusted_direct_peer() {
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
        None,
    )
    .await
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
        None,
    )
    .await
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

#[tokio::test]
async fn trusted_header_sanitization_respects_shared_header_trust() {
    let state = runtime_with_identity_sources(
        r#"- name: provider-a
  type: trusted_headers
  from:
    trusted_peers: [10.0.0.0/8]
  headers:
    user: x-user
- name: provider-b
  type: trusted_headers
  from:
    trusted_peers: [192.0.2.0/24]
  headers:
    user: x-user
- name: provider-c
  type: trusted_headers
  from:
    trusted_peers: [203.0.113.0/24]
  headers:
    groups: x-groups
"#,
    );
    // This runs before edge/route selection, so provider-b must not veto the
    // shared header trusted by provider-a, while unrelated untrusted headers
    // are still stripped.
    let policy = EffectivePolicyContext::default();
    let mut from_a = Headers::new();
    from_a.append(
        header_name("x-user"),
        http::HeaderValue::from_static("alice"),
    );
    from_a.append(
        header_name("x-groups"),
        http::HeaderValue::from_static("eng"),
    );
    sanitize_headers_for_policy(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        &mut from_a,
    )
    .expect("sanitize provider A request");
    assert!(from_a.contains_key(&header_name("x-user")));
    assert!(!from_a.contains_key(&header_name("x-groups")));

    let policy_a = EffectivePolicyContext {
        identity_sources: vec!["provider-a".into()],
        decision_service: None,
    };
    let identity_a = resolve_identity(
        &state,
        &policy_a,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        Some(&from_a),
        None,
        None,
    )
    .await
    .expect("provider A identity");
    assert_eq!(identity_a.user.as_deref(), Some("alice"));

    let policy_b = EffectivePolicyContext {
        identity_sources: vec!["provider-b".into()],
        decision_service: None,
    };
    let identity_b = resolve_identity(
        &state,
        &policy_b,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
        Some(&from_a),
        None,
        None,
    )
    .await
    .expect("provider B identity");
    assert!(identity_b.user.is_none());

    let mut from_untrusted = Headers::new();
    from_untrusted.append(
        header_name("x-user"),
        http::HeaderValue::from_static("spoofed"),
    );
    sanitize_headers_for_policy(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        &mut from_untrusted,
    )
    .expect("sanitize untrusted request");
    assert!(!from_untrusted.contains_key(&header_name("x-user")));

    let preserve_state = runtime_with_identity_sources(
        r#"- name: preserve
  type: trusted_headers
  from:
    trusted_peers: [10.0.0.0/8]
  headers:
    user: x-user
  strip_from_untrusted: false
"#,
    );
    from_untrusted.append(
        header_name("x-user"),
        http::HeaderValue::from_static("ordinary"),
    );
    sanitize_headers_for_policy(
        &preserve_state,
        &policy,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        &mut from_untrusted,
    )
    .expect("preserve configured ordinary header");
    assert!(from_untrusted.contains_key(&header_name("x-user")));
    let preserve_policy = EffectivePolicyContext {
        identity_sources: vec!["preserve".into()],
        decision_service: None,
    };
    let untrusted_identity = resolve_identity(
        &preserve_state,
        &preserve_policy,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        Some(&from_untrusted),
        None,
        None,
    )
    .await
    .expect("no identity from untrusted peer");
    assert!(untrusted_identity.user.is_none());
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
#[tokio::test]
async fn mtls_subject_maps_san_uri_then_subject_cn() {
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
        None,
    )
    .await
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
        None,
    )
    .await
    .expect("identity");
    assert_eq!(identity.user.as_deref(), Some("bob"));

    let none = resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        None,
        None,
    )
    .await
    .expect("identity");
    assert!(none.user.is_none());
    assert!(none.identity_source.is_none());
}

#[cfg(feature = "tls-rustls")]
#[tokio::test]
async fn mtls_subject_merges_with_trusted_header_identity() {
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
        None,
    )
    .await
    .expect("identity");
    assert_eq!(identity.user.as_deref(), Some("header-user"));
    assert_eq!(identity.auth_strength.as_deref(), Some("mTLS"));
    assert_eq!(
        identity.identity_source.as_deref(),
        Some("headers,partner-mtls")
    );
}

#[test]
fn identity_request_context_builds_absolute_request_uri() {
    let mut headers = Headers::new();
    headers.append(
        header_name("host"),
        http::HeaderValue::from_static("api.example:8443"),
    );
    let origin: http::Uri = "/resource?x=1".parse().expect("uri");
    let context = IdentityRequestContext::from_request_parts("GET", &origin, &headers, "https")
        .expect("origin-form context");
    assert_eq!(context.method, "GET");
    assert_eq!(context.request_uri, "https://api.example:8443/resource?x=1");

    let absolute: http::Uri = "https://absolute.example/path?q=1".parse().expect("uri");
    let context =
        IdentityRequestContext::from_request_parts("POST", &absolute, &Headers::new(), "http")
            .expect("absolute context");
    assert_eq!(context.method, "POST");
    assert_eq!(context.request_uri, "https://absolute.example/path?q=1");

    use crate::http::protocol::base_fields::{BaseRequestContext, extract_base_request_fields};
    let request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method("POST")
            .uri("/resource?x=1")
            .header("host", "api.example")
            .body(())
            .expect("request"),
    );
    let base = extract_base_request_fields(&request, BaseRequestContext::default());
    let context = IdentityRequestContext::from_base(&base, "http").expect("base context");
    assert_eq!(context.method, "POST");
    assert_eq!(context.request_uri, "http://api.example/resource?x=1");
}
