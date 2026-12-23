use super::*;

#[test]
fn connect_tls_fingerprint_requirement_uses_the_compiled_forward_plan() {
    let runtime = connect_runtime();
    assert_eq!(
        super::tunnel::connect_tls_fingerprints_required(&runtime, "forward"),
        cfg!(feature = "mitm"),
    );
    assert!(!super::tunnel::connect_tls_fingerprints_required(
        &runtime, "missing"
    ));
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn connect_client_hello_policy_can_upgrade_tunnel_to_inspect() {
    let runtime = connect_runtime();
    let sanitized_headers = Headers::new();
    let client_hello = TlsClientHelloInfo {
        sni: Some("example.com".to_string()),
        alpn: Some("h2".to_string()),
        tls_version: Some("tls1.3".to_string()),
        ja3: Some("771,4865-4866-4867,0-10-16-43-45,29-23,0".to_string()),
        ja4: Some("t13dh2_03_05_02".to_string()),
    };
    let action = decide_connect_action_from_client_hello(ConnectPolicyInput {
        runtime: &runtime,
        listener_name: "forward",
        remote_addr: SocketAddr::from(([127, 0, 0, 1], 12345)),
        host: "example.com",
        port: 443,
        authority: "example.com:443",
        request_version: http::Version::HTTP_11,
        sanitized_headers: &sanitized_headers,
        client_hello: &client_hello,
        upstream_cert: None,
    })
    .await
    .expect("action");
    assert!(matches!(action.kind, ActionKind::Inspect));
}

#[tokio::test]
async fn connect_client_hello_policy_uses_protocol_cookie_view() {
    use http::{HeaderValue, Version, header::COOKIE};
    use qpx_core::config::HeaderMatch;
    use qpx_core::http_message::OrdinaryHeaderName;

    let cookie_rule = |name: &str, value: &str, kind| RuleConfig {
        name: name.into(),
        r#match: Some(MatchConfig {
            headers: vec![HeaderMatch {
                name: "cookie".into(),
                value: Some(value.into()),
                regex: None,
            }],
            ..Default::default()
        }),
        auth: None,
        action: Some(ActionConfig {
            kind,
            upstream: None,
            local_response: None,
        }),
        headers: None,
        rate_limit: None,
    };
    let mut config = connect_config();
    let qpx_core::config::EdgeConfig::Forward(edge) = &mut config.edges[0] else {
        panic!("forward edge");
    };
    // Put the fragment first so an incorrect per-field H3 match wins instead.
    edge.rules = vec![
        cookie_rule("fragment", "a=1", ActionKind::Block),
        cookie_rule("joined", "a=1; b=2", ActionKind::Direct),
    ];
    let runtime = Runtime::new(config).expect("runtime");
    let name = OrdinaryHeaderName::try_from(COOKIE).unwrap();
    let mut headers = Headers::new();
    let mut first = HeaderValue::from_static("a=1");
    first.set_sensitive(true);
    headers.append(name.clone(), first);
    headers.append(name.clone(), HeaderValue::from_static("b=2"));
    let before = headers.clone();
    let client_hello = TlsClientHelloInfo {
        sni: Some("example.com".into()),
        alpn: Some("h2".into()),
        tls_version: Some("tls1.3".into()),
        ja3: None,
        ja4: None,
    };
    for (version, expected) in [
        (Version::HTTP_3, ActionKind::Direct),
        (Version::HTTP_11, ActionKind::Block),
    ] {
        let action = decide_connect_action_from_client_hello(ConnectPolicyInput {
            runtime: &runtime,
            listener_name: "forward",
            remote_addr: SocketAddr::from(([127, 0, 0, 1], 12345)),
            host: "example.com",
            port: 443,
            authority: "example.com:443",
            request_version: version,
            sanitized_headers: &headers,
            client_hello: &client_hello,
            upstream_cert: None,
        })
        .await
        .expect("action");
        assert_eq!(action.kind, expected, "{version:?}");
        assert_eq!(headers, before);
        assert_eq!(
            headers
                .get_all(&name)
                .map(|v| (v.as_bytes().to_vec(), v.is_sensitive()))
                .collect::<Vec<_>>(),
            vec![(b"a=1".to_vec(), true), (b"b=2".to_vec(), false)]
        );
    }
}

#[tokio::test]
async fn connect_upstream_cert_policy_can_block_after_client_hello() {
    let runtime = Runtime::new(Config {
        security: qpx_core::config::SecurityConfig::default(),
        edges: vec![qpx_core::config::EdgeConfig::Forward(IngressEdgeConfig {
            name: "forward".to_string(),
            mode: IngressEdgeMode::Forward,
            listen: "127.0.0.1:0".to_string(),
            default_action: ActionConfig {
                kind: ActionKind::Tunnel,
                upstream: None,
                local_response: None,
            },
            original_dst: None,
            tls_inspection: None,
            rules: vec![RuleConfig {
                name: "block-present-upstream-cert".to_string(),
                r#match: Some(MatchConfig {
                    upstream_cert: Some(CertificateMatchConfig {
                        present: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                auth: None,
                action: Some(ActionConfig {
                    kind: ActionKind::Block,
                    upstream: None,
                    local_response: None,
                }),
                headers: None,
                rate_limit: None,
            }],
            connection_filter: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: None,
            upstream_proxy: None,
            http3: None,
            connect_tcp: None,
            ftp: Default::default(),
            xdp: None,
            cache: None,
            capture: None,
            rate_limit: None,
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            http_modules: Vec::new(),
        })],
        ..Config::default()
    })
    .expect("runtime");
    let sanitized_headers = Headers::new();
    let client_hello = TlsClientHelloInfo {
        sni: Some("example.com".to_string()),
        alpn: Some("h2".to_string()),
        tls_version: Some("tls1.3".to_string()),
        ja3: Some("771,4865-4866-4867,0-10-16-43-45,29-23,0".to_string()),
        ja4: Some("t13dh2_03_05_02".to_string()),
    };
    let upstream_cert = UpstreamCertificateInfo {
        present: true,
        ..Default::default()
    };

    let action = decide_connect_action_from_tls_metadata(ConnectPolicyInput {
        runtime: &runtime,
        listener_name: "forward",
        remote_addr: SocketAddr::from(([127, 0, 0, 1], 12345)),
        host: "example.com",
        port: 443,
        authority: "example.com:443",
        request_version: http::Version::HTTP_11,
        sanitized_headers: &sanitized_headers,
        client_hello: &client_hello,
        upstream_cert: Some(&upstream_cert),
    })
    .await
    .expect("action");
    assert!(matches!(action.kind, ActionKind::Block));
}
