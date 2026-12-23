use crate::reverse::{ReloadableReverse, reverse_quic_connection_filter_match};
use crate::runtime::Runtime;
use crate::test_util::quic::client_initial;
use qpx_core::config::{
    ActionConfig, ActionKind, Config, MatchConfig, ReverseEdgeConfig, ReverseRouteConfig,
    RuleConfig,
};
use std::sync::Arc;

#[derive(Default)]
struct ReverseTestOptions {
    enforce_sni_host_match: bool,
    guard_json_body: bool,
}

fn build_reloadable_reverse_with_filter(
    connection_filter: Vec<RuleConfig>,
    options: ReverseTestOptions,
) -> ReloadableReverse {
    let reverse_cfg = ReverseEdgeConfig {
        name: "test".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: None,
        http3: None,
        xdp: None,
        enforce_sni_host_match: options.enforce_sni_host_match,
        sni_host_exceptions: Vec::new(),
        policy_context: None,
        connection_filter,
        destination_resolution: None,
        streaming: None,
        grpc: None,
        sse: None,
        routes: vec![ReverseRouteConfig {
            name: Some("route".to_string()),
            r#match: MatchConfig::default(),
            target: qpx_core::config::ReverseRouteTargetConfig::LocalResponse {
                response: Box::new(qpx_core::config::LocalResponseConfig {
                    status: 200,
                    body: "ok".to_string(),
                    ..Default::default()
                }),
            },
            mirrors: Vec::new(),
            headers: None,
            timeout_ms: None,
            health_check: None,
            cache: None,
            capture: None,
            rate_limit: None,
            path_rewrite: None,
            upstream_trust_profile: None,
            upstream_trust: None,
            lifecycle: None,
            affinity: None,
            policy_context: None,
            http: None,
            http_guard_profile: options.guard_json_body.then(|| "json-body".to_string()),
            destination_resolution: None,
            resilience: None,
            http_modules: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: options
                .guard_json_body
                .then_some(qpx_core::config::StreamingRequirement::Preferred),
        }],
        tls_passthrough_routes: Vec::new(),
    };
    let config = Config {
        security: qpx_core::config::SecurityConfig::default(),
        http: qpx_core::config::HttpGlobalConfig {
            guard_profiles: if options.guard_json_body {
                vec![qpx_core::config::HttpGuardProfileConfig {
                    name: "json-body".to_string(),
                    normalize: Default::default(),
                    protocol_safety: Default::default(),
                    limits: Default::default(),
                    json: qpx_core::config::HttpGuardJsonConfig {
                        max_depth: Some(4),
                        ..Default::default()
                    },
                    multipart: Default::default(),
                }]
            } else {
                Vec::new()
            },
            ..Default::default()
        },
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        ..Config::default()
    };
    let runtime = Runtime::new(config).expect("runtime");
    ReloadableReverse::new(
        reverse_cfg,
        runtime,
        Arc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse")
}

#[tokio::test]
async fn reverse_quic_connection_filter_matches_client_hello_metadata() {
    let reverse = build_reloadable_reverse_with_filter(
        vec![RuleConfig {
            name: "block-quic".to_string(),
            r#match: Some(MatchConfig {
                sni: vec!["blocked.example".to_string()],
                alpn: vec!["h3".to_string()],
                tls_version: vec!["tls1.3".to_string()],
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
        ReverseTestOptions::default(),
    );
    let (packet, _) = client_initial("blocked.example", Some(b"h3"));
    let client_hello = crate::transparent::quic::extract_quic_client_hello_info(packet.as_slice())
        .expect("client hello");
    assert_eq!(client_hello.sni.as_deref(), Some("blocked.example"));
    assert_eq!(client_hello.alpn.as_deref(), Some("h3"));
    assert_eq!(client_hello.tls_version.as_deref(), Some("tls1.3"));
    let matched = reverse_quic_connection_filter_match(
        &reverse,
        "127.0.0.1:54000".parse().expect("remote"),
        443,
        packet.as_slice(),
    )
    .expect("matched");
    assert_eq!(
        matched.0,
        crate::tcp_bindings::filter::ConnectionFilterStage::ClientHello
    );
    assert_eq!(matched.1, "block-quic");
    assert_eq!(matched.2.as_deref(), Some("blocked.example"));
}
