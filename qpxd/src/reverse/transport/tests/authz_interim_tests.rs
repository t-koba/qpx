use super::*;

#[tokio::test]
async fn reverse_decision_service_rate_limit_profile_is_enforced() {
    let authz_addr = spawn_decision_service_server(
        r#"{"decision":"allow","rate_limit_profile":"reverse-profile"}"#.to_string(),
        2,
    )
    .await;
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
            target: qpx_core::config::ReverseRouteTargetConfig::LocalResponse {
                response: Box::new(LocalResponseConfig {
                    status: 204,
                    body: String::new(),
                    content_type: None,
                    headers: HashMap::new(),
                    rpc: None,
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
            policy_context: Some(PolicyContextConfig {
                identity_sources: Vec::new(),
                decision_service: Some("authz".to_string()),
            }),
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
    let config = Config {
        security: qpx_core::config::SecurityConfig {
            auth: AuthConfig::default(),
            identity_sources: Vec::new(),
            decisions: qpx_core::config::DecisionConfig {
                services: vec![test_decision_service_config(
                    "authz",
                    format!("http://{}", authz_addr),
                )],
            },
            destination: Default::default(),
            named_sets: Vec::new(),
            upstream_trust_profiles: Vec::new(),
        },
        traffic: qpx_core::config::TrafficConfig {
            rate_limit_profiles: vec![RateLimitProfileConfig {
                name: "reverse-profile".to_string(),
                limit: RateLimitConfig {
                    enabled: true,
                    experimental_rate_limit_fields: false,
                    apply_to: vec![qpx_core::config::RateLimitApplyTo::Request],
                    key: "global".to_string(),
                    requests: Some(qpx_core::config::RateLimitRequestsConfig {
                        rps: Some(1),
                        burst: Some(1),
                        quota: None,
                    }),
                    traffic: None,
                    sessions: None,
                },
            }],
        },
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        ..Config::default()
    };
    let runtime = Runtime::new(config).expect("runtime");
    let reverse = crate::reverse::ReloadableReverse::new(
        reverse_cfg,
        runtime,
        StdArc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse");

    let request = || {
        Request::from_http(
            http::Request::builder()
                .method(Method::GET)
                .uri("/asset")
                .header("host", "reverse.test")
                .version(http::Version::HTTP_11)
                .body(Body::empty())
                .expect("request"),
        )
    };
    let conn = ReverseConnInfo::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345), 80);

    let (_, first) = handle_request_with_interim(request(), reverse.clone(), conn.clone())
        .await
        .expect("first response");
    assert_eq!(first.status(), StatusCode::NO_CONTENT);

    let (_, second) = handle_request_with_interim(request(), reverse, conn)
        .await
        .expect("second response");
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn handle_request_with_interim_returns_early_hints_for_h3_downstream() {
    early_hints_case(http::Version::HTTP_3, 443).await;
}
