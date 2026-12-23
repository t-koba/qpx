use super::super::router::{CompiledPathRewrite, CompiledRegexPathRewrite, ReverseRouter};
use super::path_rewrite::apply_path_rewrite;
use super::response_rules::{ResponseRuleInput, apply_response_rules};
use super::*;
use crate::destination::DestinationMetadata;
use crate::http::policy::response_policy::ListenerResponsePolicyDecision;
use crate::http::protocol::base_fields::BaseRequestFields;
use crate::runtime::Runtime;
use crate::test_util::{decode_gzip, spawn_static_http_server, test_decision_service_config};
use http::{Method, header::CONTENT_LENGTH};
use qpx_core::config::{
    AuthConfig, CertificateMatchConfig, Config, DestinationDimensionMatchConfig,
    DestinationMatchConfig, HeaderControl, HttpPolicyConfig, HttpResponseCacheEffectsConfig,
    HttpResponseEffectsConfig, HttpResponseRuleConfig, LocalResponseConfig, MatchConfig,
    NamedSetConfig, NamedSetKind, PolicyContextConfig, RateLimitConfig, RateLimitProfileConfig,
    ReverseEdgeConfig, ReverseRouteConfig, RpcMatchConfig, RuntimeConfig, StreamingConfig,
    StreamingRequirement, UnknownLengthExactSizePolicy, UpstreamConfig,
};
use qpx_core::prefilter::MatchPrefilterContext;
use qpx_core::rules::CompiledHeaderControl;
use qpx_core::tls::UpstreamCertificateInfo;
use qpx_http::body::to_bytes;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use rcgen::generate_simple_self_signed;
use regex::Regex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc as StdArc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn materialized_webdav_file_region_keeps_verified_snapshot() {
    use std::io::Write as _;

    let mut file = tempfile::tempfile().expect("temporary WebDAV file");
    file.write_all(b"changed!").expect("write WebDAV file");
    let region = qpx_webdav::ResourceFileRegion {
        file: StdArc::new(file),
        offset: 0,
        len: 8,
    };
    let body = super::dispatch::apply_webdav_file_region(
        Body::from("snapshot").mark_trailers_sanitized(),
        8,
        region,
    )
    .expect("apply WebDAV file region");

    assert!(!body.has_file_region());
    assert_eq!(to_bytes(body).await.expect("WebDAV body"), "snapshot");
}

#[tokio::test]
async fn empty_webdav_file_region_materializes_portable_body() {
    use std::io::Write as _;

    let mut file = tempfile::tempfile().expect("temporary WebDAV file");
    file.write_all(b"payload").expect("write WebDAV file");
    let region = qpx_webdav::ResourceFileRegion {
        file: StdArc::new(file),
        offset: 0,
        len: 7,
    };
    let body = super::dispatch::apply_webdav_file_region(
        Body::empty().mark_trailers_sanitized(),
        0,
        region,
    )
    .expect("apply WebDAV file region");

    assert!(!body.has_file_region());
    assert_eq!(to_bytes(body).await.expect("WebDAV body"), "payload");
}

fn make_req(uri: &str) -> Request<Body> {
    Request::from_http(
        http::Request::builder()
            .uri(uri)
            .body(Body::empty())
            .expect("test request"),
    )
}

fn compile_headers(name: &str, value: &str) -> Arc<CompiledHeaderControl> {
    let mut response_set = HashMap::new();
    response_set.insert(name.to_string(), value.to_string());
    Arc::new(
        CompiledHeaderControl::compile(&HeaderControl {
            request_set: HashMap::new(),
            request_add: HashMap::new(),
            request_remove: Vec::new(),
            request_regex_replace: Vec::new(),
            response_set,
            response_add: HashMap::new(),
            response_remove: Vec::new(),
            response_regex_replace: Vec::new(),
        })
        .expect("compile headers"),
    )
}

fn make_base_request_fields(
    method: &str,
    authority: &str,
    path: &str,
    query: Option<&str>,
) -> BaseRequestFields {
    let request_uri = match query {
        Some(query) => format!("https://{authority}{path}?{query}"),
        None => format!("https://{authority}{path}"),
    };
    let request = Request::from_http(
        http::Request::builder()
            .method(method)
            .uri(request_uri)
            .body(())
            .expect("request"),
    );
    crate::http::protocol::base_fields::extract_base_request_fields(
        &request,
        crate::http::protocol::base_fields::BaseRequestContext::default(),
    )
}

async fn spawn_decision_service_server(response_body: String, accepts: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind authz");
    let addr = listener.local_addr().expect("authz addr");
    tokio::spawn(async move {
        for _ in 0..accepts {
            let (mut stream, _) = listener.accept().await.expect("authz accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = stream.read(&mut buf).await.expect("authz read");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("authz write");
        }
    });
    addr
}

fn build_router(response_rules: Vec<HttpResponseRuleConfig>) -> ReverseRouter {
    let registry = crate::http::modules::default_http_module_registry();
    ReverseRouter::new(
        ReverseEdgeConfig {
            name: "test".to_string(),
            listen: "127.0.0.1:0".to_string(),
            tls: None,
            http3: None,
            xdp: None,
            enforce_sni_host_match: false,
            sni_host_exceptions: Vec::new(),
            policy_context: None,
            destination_resolution: None,
            connection_filter: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            routes: vec![ReverseRouteConfig {
                name: Some("test".to_string()),
                r#match: MatchConfig::default(),
                target: qpx_core::config::ReverseRouteTargetConfig::Upstream {
                    upstreams: vec!["upstream".to_string()],
                    lb: "round_robin".to_string(),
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
                http: Some(HttpPolicyConfig {
                    response_rules,
                    forwarded: None,
                    api_metadata: None,
                    hsts: None,
                    cors: None,
                    client_certificate: None,
                    cookies: None,
                    fetch_metadata: None,
                    browser_security: None,
                    reporting_collector: None,
                    require_precondition: false,
                    capport: false,
                }),
                http_guard_profile: None,
                destination_resolution: None,
                resilience: None,
                http_modules: Vec::new(),
                streaming: None,
                grpc: None,
                sse: None,
                streaming_requirement: Some(StreamingRequirement::Preferred),
            }],
            tls_passthrough_routes: Vec::new(),
        },
        &[UpstreamConfig {
            name: "upstream".to_string(),
            url: "http://127.0.0.1:8080".to_string(),
            tls_trust_profile: None,
            tls_trust: None,
            discovery: None,
            resilience: None,
        }],
        registry.as_ref(),
    )
    .expect("router")
}

#[test]
fn single_featureless_route_enables_plain_http_dispatch() {
    let router = build_router(Vec::new());

    assert!(router.single_plain_http_route().is_some());
}

/// Shared scenario: an upstream answers 103 Early Hints before its 200, and
/// the interim response must reach a downstream of the given HTTP version.
async fn early_hints_case(version: http::Version, port: u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
        stream
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
            )
            .await
            .expect("write response");
    });

    let reverse_cfg = ReverseEdgeConfig {
        name: "test".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: None,
        http3: None,
        xdp: None,
        enforce_sni_host_match: false,
        sni_host_exceptions: Vec::new(),
        policy_context: None,
        destination_resolution: None,
        connection_filter: Vec::new(),
        streaming: None,
        grpc: None,
        sse: None,
        routes: vec![ReverseRouteConfig {
            name: Some("route".to_string()),
            r#match: MatchConfig::default(),
            target: qpx_core::config::ReverseRouteTargetConfig::Upstream {
                upstreams: vec!["upstream".to_string()],
                lb: "round_robin".to_string(),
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
            http_guard_profile: None,
            destination_resolution: None,
            resilience: None,
            http_modules: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: Some(StreamingRequirement::Preferred),
        }],
        tls_passthrough_routes: Vec::new(),
    };
    let upstream_cfg = UpstreamConfig {
        name: "upstream".to_string(),
        url: format!("http://{}", upstream_addr),
        tls_trust_profile: None,
        tls_trust: None,
        discovery: None,
        resilience: None,
    };
    let config = Config {
        security: qpx_core::config::SecurityConfig::default(),
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        upstreams: vec![upstream_cfg],
        ..Config::default()
    };
    let runtime = Runtime::new(config).expect("runtime");
    let reverse = crate::reverse::ReloadableReverse::new(
        reverse_cfg,
        runtime,
        StdArc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse");
    let request = Request::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri("/asset")
            .header("host", "reverse.test")
            .version(version)
            .body(Body::empty())
            .expect("request"),
    );

    let (interim, response) = handle_request_with_interim(
        request,
        reverse,
        ReverseConnInfo::plain(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            port,
        ),
    )
    .await
    .expect("response");

    assert_eq!(interim.len(), 1);
    assert_eq!(interim[0].status, StatusCode::from_u16(103).unwrap());
    assert_eq!(
        interim[0]
            .headers_for_egress()
            .get("link")
            .and_then(|value| value.to_str().ok()),
        Some("</style.css>; rel=preload; as=style")
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_head_and_body().1)
            .await
            .expect("body bytes"),
        bytes::Bytes::from_static(b"OK")
    );
}

mod authz_interim_tests;
mod cors_tests;
mod interim_tests;
mod module_tests;
mod path_rewrite_tests;
mod response_policy_context_tests;
mod response_policy_rpc_tests;
mod route_selection_tests;

mod service_response_owner_tests;
