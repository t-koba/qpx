use super::*;

#[test]
fn weighted_backend_selection_is_stable() {
    let backends = vec![
        WeightedBackend {
            weight: 9,
            upstreams: empty_pool(),
            rr_counter: AtomicUsize::new(0),
        },
        WeightedBackend {
            weight: 1,
            upstreams: empty_pool(),
            rr_counter: AtomicUsize::new(0),
        },
    ];
    for seed in 0..9 {
        assert_eq!(select_weighted_backend_idx(&backends, seed), Some(0));
    }
    assert_eq!(select_weighted_backend_idx(&backends, 9), Some(1));
    assert_eq!(select_weighted_backend_idx(&backends, 19), Some(1));
    assert_eq!(select_weighted_backend_idx(&backends, 20), Some(0));
}

#[test]
fn route_policy_uses_configured_values() {
    let cfg = ReverseRouteConfig {
        name: None,
        r#match: MatchConfig::default(),
        target: qpx_core::config::ReverseRouteTargetConfig::Upstream {
            upstreams: vec!["http://127.0.0.1:8080".to_string()],
            lb: "least_conn".to_string(),
        },
        mirrors: Vec::new(),
        headers: None,
        timeout_ms: Some(12_000),
        health_check: Some(HealthCheckConfig {
            interval_ms: 1500,
            timeout_ms: 700,
            fail_threshold: 5,
            cooldown_ms: 9_000,
            http: None,
        }),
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
        resilience: Some(ResilienceConfig {
            retry: Some(ResilienceRetryConfig {
                attempts: 4,
                backoff_ms: 250,
                retry_body_replay: false,
                retry_body_threshold_bytes: 64 * 1024,
                budget: None,
            }),
            ..Default::default()
        }),
        http_modules: Vec::new(),
        streaming: None,
        grpc: None,
        sse: None,
        streaming_requirement: None,
    };
    let policy = RoutePolicy::from_http_config(&cfg).expect("policy");
    assert!(matches!(policy.lb, LoadBalanceStrategy::LeastConnections));
    assert_eq!(policy.retry_attempts, 4);
    assert_eq!(policy.retry_backoff, Duration::from_millis(250));
    assert_eq!(policy.timeout, Duration::from_millis(12_000));
    assert_eq!(policy.health.interval, Duration::from_millis(1500));
    assert_eq!(policy.health.timeout, Duration::from_millis(700));
    assert_eq!(policy.health.fail_threshold, 5);
    assert_eq!(policy.health.cooldown, Duration::from_millis(9_000));
}

#[test]
fn route_policy_default_health_and_lb() {
    let cfg = ReverseRouteConfig {
        name: None,
        r#match: MatchConfig::default(),
        target: qpx_core::config::ReverseRouteTargetConfig::Upstream {
            upstreams: vec!["http://127.0.0.1:8080".to_string()],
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
        streaming_requirement: None,
    };
    let policy = RoutePolicy::from_http_config(&cfg).expect("policy");
    assert!(matches!(policy.lb, LoadBalanceStrategy::RoundRobin));
    assert_eq!(policy.retry_attempts, 1);
    assert_eq!(policy.retry_backoff, Duration::from_millis(0));
    assert_eq!(policy.timeout, Duration::from_millis(30_000));
    assert_eq!(policy.health.interval, Duration::from_secs(5));
    assert_eq!(policy.health.timeout, Duration::from_secs(1));
    assert_eq!(policy.health.fail_threshold, 3);
    assert_eq!(policy.health.cooldown, Duration::from_secs(30));
}

#[test]
fn route_policy_uses_lifecycle_values() {
    let cfg = ReverseRouteConfig {
        name: None,
        r#match: MatchConfig::default(),
        target: qpx_core::config::ReverseRouteTargetConfig::Upstream {
            upstreams: vec!["http://127.0.0.1:8080".to_string()],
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
        lifecycle: Some(qpx_core::config::EndpointLifecycleConfig {
            slow_start_ms: Some(8_000),
            warmup_ms: Some(1_500),
            drain_timeout_ms: Some(9_000),
        }),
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
        streaming_requirement: None,
    };
    let policy = RoutePolicy::from_http_config(&cfg).expect("policy");
    assert_eq!(
        policy.lifecycle.slow_start,
        Some(Duration::from_millis(8_000))
    );
    assert_eq!(policy.lifecycle.warmup, Some(Duration::from_millis(1_500)));
    assert_eq!(
        policy.lifecycle.drain_timeout,
        Some(Duration::from_millis(9_000))
    );
}

#[test]
fn success_rate_config_maps_to_peer_policy_and_sibling_lookup() {
    let config = qpx_core::config::load_config_value(
        serde_yaml::from_str::<serde_yaml::Value>(
            r#"upstreams:
- name: a
  url: http://127.0.0.1:1
- name: b
  url: http://127.0.0.1:2
- name: c
  url: http://127.0.0.1:3
- name: d
  url: http://127.0.0.1:4
- name: e
  url: http://127.0.0.1:5
- name: f
  url: http://127.0.0.1:6
edges:
- kind: reverse
  name: test
  listen: 127.0.0.1:0
  routes:
  - name: route
    match: {}
    resilience:
      outlier_detection:
        success_rate: {}
    target: {type: upstream, upstreams: [a, b, c, d, e, f]}
"#,
        )
        .expect("yaml"),
        "peer success-rate test",
    )
    .expect("success_rate loads");
    let edge = config.reverse_edges().next().expect("edge").clone();
    let registry = crate::http::modules::default_http_module_registry();
    let router = ReverseRouter::new(edge, &config.upstreams, registry.as_ref()).expect("router");
    let route = router.route_at(0).expect("route");
    // Empty `success_rate: {}` must resolve to the documented defaults.
    let success_rate = route
        .policy
        .passive_health
        .as_ref()
        .expect("success_rate alone enables passive health")
        .success_rate
        .expect("success_rate maps to runtime policy");
    assert_eq!(
        (
            success_rate.min_requests,
            success_rate.min_hosts,
            success_rate.stdev_factor_milli,
            success_rate.interval_ms,
            success_rate.include_local_failures,
            success_rate.allow_probe_uneject
        ),
        (
            8,
            5,
            1_900,
            qpx_core::config::AdaptiveThresholdConfig::DEFAULT_INTERVAL_MS,
            qpx_core::config::AdaptiveThresholdConfig::DEFAULT_INCLUDE_LOCAL_FAILURES,
            qpx_core::config::AdaptiveThresholdConfig::DEFAULT_ALLOW_PROBE_UNEJECT
        ),
        "defaults must match AdaptiveThresholdConfig"
    );
    let selected = route.select_upstream(0, 0).expect("selected");
    let (peers, _) = route
        .peer_success_rate_endpoints(&selected)
        .expect("sibling set");
    assert_eq!(peers.len(), 6);
    assert!(peers.iter().any(|peer| Arc::ptr_eq(peer, &selected)));
}
