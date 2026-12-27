use super::*;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

struct PollCountingBody(StdArc<AtomicUsize>);

impl http_body::Body for PollCountingBody {
    type Data = bytes::Bytes;
    type Error = qpx_http::body::BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(None)
    }
}

#[tokio::test]
async fn route_size_match_does_not_buffer_known_length_incremental_request() {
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
        routes: vec![
            ReverseRouteConfig {
                name: Some("sized".to_string()),
                r#match: MatchConfig {
                    request_size: vec!["4".to_string()],
                    ..Default::default()
                },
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
            },
            ReverseRouteConfig {
                name: Some("fallback".to_string()),
                r#match: MatchConfig::default(),
                target: qpx_core::config::ReverseRouteTargetConfig::LocalResponse {
                    response: Box::new(LocalResponseConfig {
                        status: 409,
                        body: "fallback".to_string(),
                        content_type: Some("text/plain".to_string()),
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
            },
        ],
        tls_passthrough_routes: Vec::new(),
    };
    let config = Config {
        runtime: RuntimeConfig {
            unknown_length_exact_size: UnknownLengthExactSizePolicy::Buffer,
            ..RuntimeConfig::default()
        },
        security: qpx_core::config::SecurityConfig::default(),
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        upstreams: vec![UpstreamConfig {
            name: "upstream".to_string(),
            url: "http://127.0.0.1:8080".to_string(),
            tls_trust_profile: None,
            tls_trust: None,
            discovery: None,
            resilience: None,
        }],
        ..Config::default()
    };
    let runtime = Runtime::new(config).expect("runtime");
    let reverse = crate::reverse::ReloadableReverse::new(
        reverse_cfg,
        runtime,
        StdArc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse");
    let (mut sender, body) = Body::channel();
    tokio::spawn(async move {
        sender
            .send_data(bytes::Bytes::from_static(b"ab"))
            .await
            .expect("send first chunk");
        sender
            .send_data(bytes::Bytes::from_static(b"cd"))
            .await
            .expect("send second chunk");
    });
    let request = Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header("host", "reverse.test")
            .version(http::Version::HTTP_11)
            .body(body)
            .expect("request"),
    );

    let (_, response) = handle_request_with_interim(
        request,
        reverse.clone(),
        ReverseConnInfo::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345), 80),
    )
    .await
    .expect("response");

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let connection =
        || ReverseConnInfo::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345), 80);
    let incremental_request = |content_length: Option<&str>, body| {
        let mut builder = http::Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header("host", "reverse.test")
            .header("incremental", "?1")
            .version(http::Version::HTTP_11);
        if let Some(content_length) = content_length {
            builder = builder.header("content-length", content_length);
        }
        Request::from_http(builder.body(body).expect("incremental request"))
    };

    let known_size_polls = StdArc::new(AtomicUsize::new(0));
    let request = incremental_request(
        Some("4"),
        Body::wrap(PollCountingBody(known_size_polls.clone())),
    );
    let (_, response) = handle_request_with_interim(request, reverse.clone(), connection())
        .await
        .expect("known-size incremental response");
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(known_size_polls.load(Ordering::SeqCst), 0);

    let unknown_size_polls = StdArc::new(AtomicUsize::new(0));
    let request = incremental_request(
        None,
        Body::wrap(PollCountingBody(unknown_size_polls.clone())),
    );
    let (_, response) = handle_request_with_interim(request, reverse.clone(), connection())
        .await
        .expect("unknown-size incremental response");
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(unknown_size_polls.load(Ordering::SeqCst), 0);

    let request = incremental_request(None, Body::empty());
    let (_, response) = handle_request_with_interim(request, reverse, connection())
        .await
        .expect("empty incremental response");
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn reverse_guard_route_refuses_incremental_before_body_polling() {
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
            name: Some("guarded".to_string()),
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
            policy_context: None,
            http: None,
            http_guard_profile: Some("json-body".to_string()),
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
        http: qpx_core::config::HttpGlobalConfig {
            guard_profiles: vec![qpx_core::config::HttpGuardProfileConfig {
                name: "json-body".to_string(),
                normalize: Default::default(),
                protocol_safety: Default::default(),
                limits: Default::default(),
                json: qpx_core::config::HttpGuardJsonConfig {
                    max_depth: Some(4),
                    ..Default::default()
                },
                multipart: Default::default(),
            }],
            ..Default::default()
        },
        security: qpx_core::config::SecurityConfig::default(),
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

    // The route's JSON guard requires buffering the request body, so an
    // Incremental: ?1 request must be refused before the body is polled.
    let polls = StdArc::new(AtomicUsize::new(0));
    let request = Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header("host", "reverse.test")
            .header("content-type", "application/json")
            .header("incremental", "?1")
            .version(http::Version::HTTP_11)
            .body(Body::wrap(PollCountingBody(polls.clone())))
            .expect("incremental request"),
    );
    let (_, response) = handle_request_with_interim(
        request,
        reverse,
        ReverseConnInfo::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345), 80),
    )
    .await
    .expect("guarded incremental response");
    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn selected_body_dependent_route_enforces_route_request_limit_after_observation() {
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
        streaming: Some(StreamingConfig {
            max_request_body_bytes: Some(64 * 1024 * 1024),
            ..Default::default()
        }),
        grpc: None,
        sse: None,
        routes: vec![ReverseRouteConfig {
            name: Some("sized".to_string()),
            r#match: MatchConfig {
                request_size: vec!["4".to_string()],
                ..Default::default()
            },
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
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            resilience: None,
            http_modules: Vec::new(),
            streaming: Some(StreamingConfig {
                max_request_body_bytes: Some(1),
                ..Default::default()
            }),
            grpc: None,
            sse: None,
            streaming_requirement: Some(StreamingRequirement::Preferred),
        }],
        tls_passthrough_routes: Vec::new(),
    };
    let config = Config {
        runtime: RuntimeConfig {
            unknown_length_exact_size: UnknownLengthExactSizePolicy::Buffer,
            ..RuntimeConfig::default()
        },
        security: qpx_core::config::SecurityConfig::default(),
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
    let request = Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("/upload")
            .header("host", "reverse.test")
            .header(CONTENT_LENGTH, "4")
            .version(http::Version::HTTP_11)
            .body(Body::from("data"))
            .expect("request"),
    );

    let (_, response) = handle_request_with_interim(
        request,
        reverse,
        ReverseConnInfo::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345), 80),
    )
    .await
    .expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn route_match_uses_destination_category() {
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
        routes: vec![
            ReverseRouteConfig {
                name: Some("ai".to_string()),
                r#match: MatchConfig {
                    destination: Some(DestinationMatchConfig {
                        category: Some(DestinationDimensionMatchConfig {
                            value: vec!["ai".to_string()],
                            source: Vec::new(),
                            confidence: Vec::new(),
                        }),
                        reputation: None,
                        application: None,
                    }),
                    ..Default::default()
                },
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
            },
            ReverseRouteConfig {
                name: Some("fallback".to_string()),
                r#match: MatchConfig::default(),
                target: qpx_core::config::ReverseRouteTargetConfig::LocalResponse {
                    response: Box::new(LocalResponseConfig {
                        status: 409,
                        body: "fallback".to_string(),
                        content_type: Some("text/plain".to_string()),
                        headers: HashMap::new(),
                        rpc: None,
                    }),
                },
                mirrors: Vec::new(),
                headers: None,
                timeout_ms: None,
                health_check: None,
                rate_limit: None,
                cache: None,
                capture: None,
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
            },
        ],
        tls_passthrough_routes: Vec::new(),
    };
    let config = Config {
        security: qpx_core::config::SecurityConfig {
            auth: AuthConfig::default(),
            identity_sources: Vec::new(),
            decisions: qpx_core::config::DecisionConfig::default(),
            destination: Default::default(),
            named_sets: vec![NamedSetConfig {
                name: "category:ai".to_string(),
                kind: NamedSetKind::Domain,
                values: vec!["*.openai.com".to_string()],
                file: None,
            }],
            upstream_trust_profiles: Vec::new(),
        },
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        ..Config::default()
    };
    let runtime = Runtime::new(config).expect("runtime");
    let reverse = crate::reverse::ReloadableReverse::new(
        reverse_cfg,
        runtime,
        StdArc::<str>::from("reverse_destination_category"),
    )
    .expect("reloadable reverse");
    let request = Request::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri("/")
            .header("host", "api.openai.com")
            .version(http::Version::HTTP_11)
            .body(Body::empty())
            .expect("request"),
    );

    let (_, response) = handle_request_with_interim(
        request,
        reverse,
        ReverseConnInfo::plain(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345), 443),
    )
    .await
    .expect("response");

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[test]
fn destination_override_key_is_stable_and_identity_based() {
    use qpx_core::config::DestinationResolutionOverrideConfig;

    // No override always maps to the reserved zero key.
    assert_eq!(super::dispatch::destination_override_key(None), 0);

    let first = DestinationResolutionOverrideConfig::default();
    let second = DestinationResolutionOverrideConfig::default();
    let first_key = super::dispatch::destination_override_key(Some(&first));
    let second_key = super::dispatch::destination_override_key(Some(&second));

    // A real override never collides with the "no override" key.
    assert_ne!(first_key, 0);
    assert_ne!(second_key, 0);
    // The same compiled override yields the same key for the request lifetime.
    assert_eq!(
        first_key,
        super::dispatch::destination_override_key(Some(&first))
    );
    // Equal values at different addresses stay distinct: cache entries are
    // shared per compiled route override, never across unrelated overrides.
    assert_ne!(first_key, second_key);
}
