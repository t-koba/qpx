use super::decision_service::apply_connect_decision_service;
use super::extended::prepare_h2_upstream_connect_request;
use super::*;
use crate::http::protocol::l7::finalize_response_with_headers_in_place;
use crate::tls::TlsClientHelloInfo;
use http::{Response, StatusCode, Uri};
use qpx_core::config::{
    ActionConfig, ActionKind, CertificateMatchConfig, Config, IngressEdgeConfig, IngressEdgeMode,
    MatchConfig, RuleConfig, TlsFingerprintMatchConfig,
};
use qpx_core::http_message::Headers;
use qpx_core::tls::UpstreamCertificateInfo;

fn connect_config() -> Config {
    Config {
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
            rules: if cfg!(feature = "mitm") {
                vec![RuleConfig {
                    name: "inspect-ja4".to_string(),
                    r#match: Some(MatchConfig {
                        tls_fingerprint: Some(TlsFingerprintMatchConfig {
                            ja3: Vec::new(),
                            ja4: vec!["t13dh2_03_05_02".to_string()],
                        }),
                        ..Default::default()
                    }),
                    auth: None,
                    action: Some(ActionConfig {
                        kind: ActionKind::Inspect,
                        upstream: None,
                        local_response: None,
                    }),
                    headers: None,
                    rate_limit: None,
                }]
            } else {
                Vec::new()
            },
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
    }
}

fn connect_runtime() -> Runtime {
    Runtime::new(connect_config()).expect("runtime")
}

mod classic_h2;
mod decision_service;
mod h2_upstream;
mod owned;
mod policy;
