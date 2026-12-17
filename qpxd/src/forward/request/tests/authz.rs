use super::*;

async fn spawn_decision_service_server(response_body: &str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind authz");
    let addr = listener.local_addr().expect("authz addr");
    let response_body = response_body.to_string();
    tokio::spawn(async move {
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
    });
    addr
}

#[tokio::test]
async fn decision_service_unknown_rate_limit_profile_fails_closed() {
    let authz_addr =
        spawn_decision_service_server(r#"{"decision":"allow","rate_limit_profile":"missing"}"#)
            .await;
    let runtime = Runtime::new(Config {
        state_dir: None,
        identity: IdentityConfig::default(),
        messages: MessagesConfig::default(),
        runtime: RuntimeConfig::default(),
        telemetry: qpx_core::config::TelemetryConfig {
            system_log: SystemLogConfig::default(),
            access_log: AccessLogConfig::default(),
            audit_log: AuditLogConfig::default(),
            metrics: None,
            otel: None,
            exporter: None,
        },
        security: qpx_core::config::SecurityConfig {
            auth: AuthConfig::default(),
            identity_sources: Vec::new(),
            decisions: qpx_core::config::DecisionConfig {
                services: vec![test_decision_service_config(
                    "authz",
                    format!("http://{authz_addr}"),
                )],
            },
            destination: Default::default(),
            named_sets: Vec::new(),
            upstream_trust_profiles: Vec::new(),
        },
        http: qpx_core::config::HttpGlobalConfig::default(),
        traffic: qpx_core::config::TrafficConfig::default(),
        acme: None,
        edges: vec![qpx_core::config::EdgeConfig::Forward(IngressEdgeConfig {
            name: "forward".to_string(),
            mode: IngressEdgeMode::Forward,
            listen: "127.0.0.1:0".to_string(),
            default_action: ActionConfig {
                kind: ActionKind::Direct,
                upstream: None,
                local_response: None,
            },
            original_dst: None,
            tls_inspection: None,
            rules: Vec::new(),
            connection_filter: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: Some(StreamingRequirement::Preferred),
            upstream_proxy: None,
            http3: None,
            connect_tcp: None,
            ftp: Default::default(),
            xdp: None,
            cache: None,
            capture: None,
            rate_limit: None,
            policy_context: Some(PolicyContextConfig {
                identity_sources: Vec::new(),
                decision_service: Some("authz".to_string()),
            }),
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            http_modules: Vec::new(),
        })],
        upstreams: Vec::new(),
        caches: Vec::new(),
    })
    .expect("runtime");
    let request = http::Request::builder()
        .method(Method::GET)
        .uri("http://example.com/")
        .header("host", "example.com")
        .version(http::Version::HTTP_11)
        .body(Body::empty())
        .expect("request");

    let err = handle_request_inner(
        OwnerRequest::from_http(request),
        runtime,
        "forward",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
    )
    .await
    .expect_err("unknown decision_service profile should fail closed");
    assert!(err.to_string().contains("unknown rate limit profile"));
}

async fn spawn_capturing_decision_service(
    accepts: usize,
) -> (SocketAddr, tokio::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind authz");
    let addr = listener.local_addr().expect("authz addr");
    let (sender, receiver) = tokio::sync::mpsc::channel(accepts);
    tokio::spawn(async move {
        for _ in 0..accepts {
            let (mut stream, _) = listener.accept().await.expect("authz accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut buf).await.expect("authz read");
                assert!(n > 0, "authz request ended before headers");
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
            let content_length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while raw.len() < header_end + content_length {
                let n = stream.read(&mut buf).await.expect("authz body read");
                assert!(n > 0, "authz request ended before body");
                raw.extend_from_slice(&buf[..n]);
            }
            let body =
                String::from_utf8_lossy(&raw[header_end..header_end + content_length]).into_owned();
            let _ = sender.send(body).await;
            let response_body = r#"{"decision":"allow"}"#;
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
    (addr, receiver)
}

#[tokio::test]
async fn trusted_header_identity_reaches_decision_service_and_untrusted_headers_are_stripped() {
    let (authz_addr, mut captured) = spawn_capturing_decision_service(2).await;
    let config: Config = serde_yaml::from_str(&format!(
        r#"
security:
  identity_sources:
  - name: headers
    type: trusted_headers
    from:
      trusted_peers: [10.0.0.0/8]
    headers:
      user: x-user
      groups: x-groups
    strip_from_untrusted: true
  decisions:
    services:
    - name: authz
      endpoint: http://{authz_addr}
      timeout_ms: 1000
      contract:
        driver: schema_mapped_http
        profile_id: test
        schemas: {{}}
      capability:
        effects: [allow]
      request_mapping:
      - target_document: decision_request
        target: /subject/user
        source: $.pep_signal.identity.user
        optional: true
      - target_document: decision_request
        target: /subject/groups
        source: $.pep_signal.identity.groups
        optional: true
      - target_document: decision_request
        target: /subject/source
        source: $.pep_signal.identity.source
        optional: true
      response_mapping:
      - target_document: enforceable_effect
        target: /decision
        source: $.decision_response.decision
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:0
  default_action: {{ type: direct }}
  policy_context:
    identity_sources: [headers]
    decision_service: authz
"#
    ))
    .expect("config");
    let runtime = Runtime::new(config).expect("runtime");

    let trusted_upstream = crate::test_util::spawn_request_head_echo_server().await;
    let request = http::Request::builder()
        .uri(format!("http://{trusted_upstream}/"))
        .header("host", trusted_upstream.to_string())
        .header("x-user", "alice")
        .header("x-groups", "eng, ops")
        .body(Body::empty())
        .expect("request");
    let response = handle_request_inner(
        OwnerRequest::from_http(request),
        runtime.clone(),
        "forward",
        "10.0.0.9:12345".parse().unwrap(),
        "10.0.0.8:54321".parse().unwrap(),
    )
    .await
    .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let head = to_bytes(response.into_head_and_body().1)
        .await
        .expect("echo");
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(head.contains("\r\nx-user: alice\r\n"), "{head}");
    assert!(head.contains("\r\nx-groups: eng, ops\r\n"), "{head}");

    let body: serde_json::Value =
        serde_json::from_str(&captured.recv().await.expect("decision body"))
            .expect("decision json");
    assert_eq!(body["subject"]["user"], "alice");
    assert_eq!(body["subject"]["groups"], serde_json::json!(["eng", "ops"]));
    assert_eq!(body["subject"]["source"], "headers");

    let untrusted_upstream = crate::test_util::spawn_request_head_echo_server().await;
    let request = http::Request::builder()
        .uri(format!("http://{untrusted_upstream}/"))
        .header("host", untrusted_upstream.to_string())
        .header("x-user", "alice")
        .header("x-groups", "eng, ops")
        .body(Body::empty())
        .expect("request");
    let response = handle_request_inner(
        OwnerRequest::from_http(request),
        runtime,
        "forward",
        "10.0.0.9:12345".parse().unwrap(),
        "203.0.113.9:54321".parse().unwrap(),
    )
    .await
    .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let head = to_bytes(response.into_head_and_body().1)
        .await
        .expect("echo");
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(!head.contains("x-user:"), "{head}");
    assert!(!head.contains("x-groups:"), "{head}");

    let body: serde_json::Value =
        serde_json::from_str(&captured.recv().await.expect("decision body"))
            .expect("decision json");
    assert!(body["subject"].get("user").is_none(), "{body}");
    assert!(body["subject"].get("source").is_none(), "{body}");
    assert!(
        body["subject"].get("groups").is_none()
            || body["subject"]["groups"] == serde_json::json!([]),
        "{body}"
    );
}

#[tokio::test]
async fn untrusted_identity_header_is_removed_before_forward_rule_matching() {
    let config: Config = serde_yaml::from_str(
        r#"
security:
  identity_sources:
  - name: headers
    type: trusted_headers
    from:
      trusted_peers: [10.0.0.0/8]
    headers:
      user: x-user
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:0
  default_action: { type: direct }
  policy_context:
    identity_sources: [headers]
  rules:
  - name: block-alice
    match:
      headers:
      - name: x-user
        value: alice
    action: { type: block }
"#,
    )
    .expect("config");
    let runtime = Runtime::new(config).expect("runtime");
    let upstream = crate::test_util::spawn_request_head_echo_server().await;

    let trusted_request = http::Request::builder()
        .uri(format!("http://{upstream}/"))
        .header("host", upstream.to_string())
        .header("x-user", "alice")
        .body(Body::empty())
        .expect("request");
    let trusted_response = handle_request_inner(
        OwnerRequest::from_http(trusted_request),
        runtime.clone(),
        "forward",
        "203.0.113.9:12345".parse().unwrap(),
        "10.0.0.8:54321".parse().unwrap(),
    )
    .await
    .expect("trusted response");
    assert_eq!(trusted_response.status(), StatusCode::FORBIDDEN);

    let untrusted_request = http::Request::builder()
        .uri(format!("http://{upstream}/"))
        .header("host", upstream.to_string())
        .header("x-user", "alice")
        .body(Body::empty())
        .expect("request");
    let untrusted_response = handle_request_inner(
        OwnerRequest::from_http(untrusted_request),
        runtime,
        "forward",
        "10.0.0.8:12345".parse().unwrap(),
        "203.0.113.9:54321".parse().unwrap(),
    )
    .await
    .expect("untrusted response");
    assert_eq!(untrusted_response.status(), StatusCode::OK);
    let head = to_bytes(untrusted_response.into_head_and_body().1)
        .await
        .expect("echo");
    assert!(!String::from_utf8_lossy(&head).contains("x-user:"));
}
