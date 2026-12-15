use super::compile::{
    ReverseDiscoveryEntry, bounded_refresh, discovery_origins, select_weighted_backend_idx,
};
use super::impls::run_reverse_discovery_loop;
use super::selection::{
    EndpointLifecycleState, count_candidates, endpoint_lifecycle_state, nth_candidate, scope_len,
    select_upstream_inner, select_upstream_inner_at, selection_scope,
};
use super::*;
use crate::upstream::origin::OriginEndpoint;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use qpx_core::config::ReverseTlsPassthroughRouteConfig;
use qpx_core::config::{
    EdgeConfig, HealthCheckConfig, MatchConfig, ResilienceConfig, ResilienceRetryConfig,
    RetryBudgetConfig, ReverseRouteConfig,
};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

fn empty_pool() -> Arc<UpstreamEndpointSet> {
    UpstreamEndpointSet::new(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    )
}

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

#[test]
fn draining_endpoint_is_not_selected_while_healthy_peers_exist() {
    let policy = RoutePolicy {
        retry_attempts: 1,
        retry_backoff: Duration::ZERO,
        retry_body_replay: false,
        retry_body_threshold_bytes: 64 * 1024,
        retry_budget: RetryBudgetRuntime::new(1),
        timeout: Duration::from_secs(30),
        health: HealthCheckRuntime::from_config(None),
        passive_health: None,
        lifecycle: EndpointLifecycleRuntime {
            half_open: Default::default(),
            slow_start: None,
            warmup: None,
            drain_timeout: Some(Duration::from_secs(30)),
        },
        max_upstream_concurrency: None,
        lb: LoadBalanceStrategy::RoundRobin,
    };
    let stable = Arc::new(UpstreamEndpoint::new("http://stable".to_string()));
    let draining = Arc::new(UpstreamEndpoint::new("http://drain".to_string()));
    assert!(draining.mark_draining_at(&policy.lifecycle, now_millis()));
    let selected = select_upstream_inner(
        &[stable.clone(), draining],
        &policy,
        &AtomicUsize::new(0),
        1,
        1,
    )
    .expect("selected");
    assert_eq!(selected.target, stable.target);
}

#[test]
fn half_open_reverse_selection_and_recovery() {
    let mut policy = policy_for(LoadBalanceStrategy::RoundRobin);
    policy.max_upstream_concurrency = None;
    policy.health.fail_threshold = 1;
    policy.health.cooldown = Duration::from_millis(1);
    policy.lifecycle.half_open.max_probes = 2;
    policy.lifecycle.half_open.successes_to_close = 2;
    let endpoint = Arc::new(UpstreamEndpoint::new("http://recovering".to_string()));
    endpoint.mark_failure_at(&policy.health, 100);
    let select = |policy: &RoutePolicy, now| {
        select_upstream_inner_at(
            std::slice::from_ref(&endpoint),
            policy,
            &AtomicUsize::new(0),
            0,
            0,
            now,
        )
        .is_some()
    };
    policy.lifecycle.half_open.probe_timeout_ms = Some(10);
    assert!(select(&policy, 111));
    assert!(select(&policy, 112));
    policy.lifecycle.half_open.probe_timeout_ms = None;
    let reserve = || endpoint.try_hold_inflight(policy.lifecycle.half_open);
    let first = reserve().unwrap();
    assert!(select(&policy, 101));
    let second = reserve().unwrap();
    assert!(reserve().is_none());
    endpoint.mark_passive_success_with_cohort(first.probe, &policy.lifecycle, None, None, None);
    assert!(!select(&policy, 101));
    endpoint.mark_passive_success_with_cohort(second.probe, &policy.lifecycle, None, None, None);
    assert!(select(&policy, 101));
}

#[test]
fn half_open_endpoint_requires_zero_inflight() {
    let policy = RoutePolicy {
        retry_attempts: 1,
        retry_backoff: Duration::ZERO,
        retry_body_replay: false,
        retry_body_threshold_bytes: 64 * 1024,
        retry_budget: RetryBudgetRuntime::new(1),
        timeout: Duration::from_secs(30),
        health: HealthCheckRuntime {
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            fail_threshold: 1,
            cooldown: Duration::from_millis(1),
            http: None,
        },
        passive_health: None,
        lifecycle: EndpointLifecycleRuntime::default(),
        max_upstream_concurrency: None,
        lb: LoadBalanceStrategy::RoundRobin,
    };
    let healthy = Arc::new(UpstreamEndpoint::new("http://healthy".to_string()));
    let half_open = Arc::new(UpstreamEndpoint::new("http://half-open".to_string()));
    // Synthetic clock: fail at t0, observe at the half-open transition
    // (t0 + cooldown) instead of sleeping on the wall clock.
    let failed_at = 1_000_000u64;
    half_open.mark_failure_at(&policy.health, failed_at);
    let now_ms = failed_at.saturating_add(policy.health.cooldown.as_millis() as u64);
    let held = half_open
        .try_hold_inflight(policy.lifecycle.half_open)
        .unwrap();

    let selected = select_upstream_inner_at(
        &[healthy.clone(), half_open.clone()],
        &policy,
        &AtomicUsize::new(0),
        7,
        7,
        now_ms,
    )
    .expect("selected");
    assert_eq!(selected.target, healthy.target);

    drop(held);
    let selected = select_upstream_inner_at(
        std::slice::from_ref(&half_open),
        &policy,
        &AtomicUsize::new(0),
        11,
        11,
        now_ms,
    )
    .expect("selected");
    assert_eq!(selected.target, half_open.target);
}

#[test]
fn recovered_endpoint_enters_warmup_then_slow_start() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://recover".to_string()));
    let health = HealthCheckRuntime::from_config(None);
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: Some(Duration::from_secs(30)),
        warmup: Some(Duration::from_secs(5)),
        drain_timeout: None,
    };
    endpoint.mark_failure(&health);
    endpoint.mark_failure(&health);
    endpoint.mark_failure(&health);
    endpoint.mark_success(endpoint.active_probe(&lifecycle, None), &lifecycle, None);

    let now_ms = now_millis();
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, now_ms),
        EndpointLifecycleState::Warming
    ));
    let after_warmup = endpoint.warmup_until_ms().saturating_add(1);
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, after_warmup),
        EndpointLifecycleState::Ramping(progress) if progress < 0.01
    ));
    let ready_at = endpoint
        .recovery_start_ms()
        .saturating_add(Duration::from_secs(31).as_millis() as u64);
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, ready_at),
        EndpointLifecycleState::Ready
    ));
}

#[test]
fn dynamic_discovery_churn_reuses_draining_endpoint_when_target_returns() {
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: Some(Duration::from_secs(30)),
        warmup: Some(Duration::from_secs(5)),
        drain_timeout: Some(Duration::from_secs(10)),
    };
    let first = Arc::new(UpstreamEndpoint::new("http://a".to_string()));
    let pool = UpstreamEndpointSet::new(vec![], vec![first.clone()], vec![], lifecycle.clone());

    let combined =
        pool.reconcile_dynamic_endpoints(vec![OriginEndpoint::direct("http://b".to_string())]);
    let drained_first = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://a")
        .expect("draining first endpoint")
        .clone();
    let replacement = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://b")
        .expect("replacement endpoint")
        .clone();
    assert!(Arc::ptr_eq(&drained_first, &first));
    assert!(drained_first.is_draining());
    assert!(replacement.warmup_until_ms() > 0);

    pool.publish_endpoints(combined);

    let combined =
        pool.reconcile_dynamic_endpoints(vec![OriginEndpoint::direct("http://a".to_string())]);
    let reactivated_first = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://a")
        .expect("reactivated first endpoint")
        .clone();
    let draining_replacement = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://b")
        .expect("draining replacement endpoint")
        .clone();
    assert!(Arc::ptr_eq(&reactivated_first, &first));
    assert!(!reactivated_first.is_draining());
    assert!(reactivated_first.warmup_until_ms() > 0);
    assert!(draining_replacement.is_draining());
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
fn tls_passthrough_router(addr: std::net::SocketAddr) -> ReverseRouter {
    let cfg = ReverseEdgeConfig {
        name: "rev".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: Some(qpx_core::config::ReverseTlsConfig {
            certificates: Vec::new(),
            client_ca: None,
        }),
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
        routes: Vec::new(),
        tls_passthrough_routes: vec![ReverseTlsPassthroughRouteConfig {
            r#match: qpx_core::config::TlsPassthroughMatchConfig {
                src_ip: Vec::new(),
                dst_port: vec![443],
                sni: vec!["example.com".to_string()],
            },
            upstreams: vec![addr.to_string()],
            lb: "round_robin".to_string(),
            timeout_ms: None,
            health_check: Some(HealthCheckConfig {
                interval_ms: 1500,
                timeout_ms: 700,
                fail_threshold: 1,
                cooldown_ms: 30_000,
                http: None,
            }),
            resilience: None,
            lifecycle: None,
            affinity: None,
        }],
    };

    let registry = crate::http::modules::default_http_module_registry();
    ReverseRouter::new(cfg, &[], registry.as_ref()).expect("router")
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
fn select_tls(router: &ReverseRouter) -> TlsPassthroughUpstream<'_> {
    router
        .select_tls_passthrough_upstream(
            "203.0.113.10".parse().expect("ip"),
            443,
            Some("example.com"),
        )
        .expect("SNI and port suffice without host or path")
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
fn tls_probe(router: &ReverseRouter) -> TlsPassthroughUpstream<'_> {
    let initial = select_tls(router);
    initial.endpoint.mark_failure_at(&initial.policy.health, 1);
    let probe = select_tls(router);
    assert!(probe.guard.as_ref().unwrap().probe.is_some());
    probe
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
#[tokio::test]
async fn tls_passthrough_dial_restores_normal_admission_before_relay() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let router = tls_passthrough_router(addr);
    let probe = tls_probe(&router);
    let stream = probe.connect(Duration::from_secs(2)).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), addr);
    assert!(select_tls(&router).guard.is_none());
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
#[tokio::test]
async fn tls_passthrough_failed_dial_renews_ejection() {
    let origin = tokio::net::TcpSocket::new_v4().unwrap();
    origin.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let router = tls_passthrough_router(origin.local_addr().unwrap());
    let probe = tls_probe(&router);
    let endpoint = probe.endpoint.clone();
    assert!(probe.connect(Duration::from_secs(2)).await.is_err());
    assert!(!endpoint.is_healthy(now_millis()));
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
fn tls_passthrough_router_with_half_open(
    addr: std::net::SocketAddr,
    max_probes: usize,
    successes_to_close: u32,
) -> ReverseRouter {
    let cfg = ReverseEdgeConfig {
        name: "rev".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: Some(qpx_core::config::ReverseTlsConfig {
            certificates: Vec::new(),
            client_ca: None,
        }),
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
        routes: Vec::new(),
        tls_passthrough_routes: vec![ReverseTlsPassthroughRouteConfig {
            r#match: qpx_core::config::TlsPassthroughMatchConfig {
                src_ip: Vec::new(),
                dst_port: vec![443],
                sni: vec!["example.com".to_string()],
            },
            upstreams: vec![addr.to_string()],
            lb: "round_robin".to_string(),
            timeout_ms: None,
            health_check: Some(HealthCheckConfig {
                interval_ms: 1500,
                timeout_ms: 700,
                fail_threshold: 1,
                cooldown_ms: 30_000,
                http: None,
            }),
            resilience: Some(ResilienceConfig {
                half_open: Some(qpx_core::config::HalfOpenConfig {
                    max_probes: Some(max_probes),
                    successes_to_close: Some(successes_to_close),
                    probe_timeout_ms: None,
                }),
                ..Default::default()
            }),
            lifecycle: None,
            affinity: None,
        }],
    };

    let registry = crate::http::modules::default_http_module_registry();
    ReverseRouter::new(cfg, &[], registry.as_ref()).expect("router")
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
#[tokio::test]
async fn tls_passthrough_second_probe_admitted_while_first_tunnel_open() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    // Hold accepted origins open so both tunnels stay alive for the test.
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = origin.accept().await {
            held.push(stream);
        }
    });
    let router = tls_passthrough_router_with_half_open(addr, 1, 2);
    let initial = select_tls(&router);
    let endpoint = initial.endpoint.clone();
    initial.endpoint.mark_failure_at(&initial.policy.health, 1);
    // First recovery probe: dial succeeds (streak 1/2), tunnel stays open.
    let first = select_tls(&router);
    assert!(first.guard.as_ref().unwrap().probe.is_some());
    let first_stream = first.connect(Duration::from_secs(2)).await.unwrap();
    assert_eq!(first_stream.peer_addr().unwrap(), addr);
    // One success (streak 1/2): still recovering, normal admission not restored.
    assert!(select_tls(&router).guard.is_some());
    // Probe slot is released at the dial boundary, so the second success is
    // admitted while the first tunnel is still open.
    let second = router
        .select_tls_passthrough_upstream(
            "203.0.113.10".parse::<std::net::IpAddr>().unwrap(),
            443,
            Some("example.com"),
        )
        .expect("second probe admitted while first tunnel open");
    assert!(second.guard.as_ref().unwrap().probe.is_some());
    let second_stream = second.connect(Duration::from_secs(2)).await.unwrap();
    assert_eq!(second_stream.peer_addr().unwrap(), addr);
    assert!(endpoint.is_healthy(now_millis()));
    assert!(select_tls(&router).guard.is_none());
    drop(first_stream);
    drop(second_stream);
}

#[test]
fn reverse_router_rejects_compiled_route_count_mismatch() {
    let (cfg, compiled, registry) = compiled_reverse_fixture(false);
    let mut bad = compiled.clone();
    bad.routes = Vec::new().into();

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &bad,
    ));
    assert!(err.to_string().contains("compiled route count mismatch"));
}

#[test]
fn reverse_router_rejects_compiled_route_identity_mismatch() {
    let (mut cfg, compiled, registry) = compiled_reverse_fixture(false);
    cfg.routes[0].name = Some("changed".to_string());

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &compiled,
    ));
    assert!(err.to_string().contains("route id mismatch"));
}

#[test]
fn reverse_router_rejects_compiled_route_target_kind_mismatch() {
    let (cfg, compiled, registry) = compiled_reverse_fixture(false);
    let mut routes = compiled.routes.to_vec();
    routes[0].target = CompiledReverseRouteTarget::LocalResponse { status: 204 };
    let mut bad = compiled.clone();
    bad.routes = routes.into();

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &bad,
    ));
    assert!(err.to_string().contains("route target kind mismatch"));
}

#[test]
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
fn reverse_router_rejects_compiled_tls_passthrough_count_mismatch() {
    let (cfg, compiled, registry) = compiled_reverse_fixture(true);
    let mut bad = compiled.clone();
    bad.tls_passthrough_routes = Vec::new().into();

    let err = expect_router_error(ReverseRouter::new_with_plan(
        cfg,
        &[],
        &[],
        registry.as_ref(),
        &bad,
    ));
    assert!(
        err.to_string()
            .contains("compiled TLS passthrough route count mismatch")
    );
}

fn compiled_reverse_fixture(
    include_tls_passthrough: bool,
) -> (
    ReverseEdgeConfig,
    crate::runtime::CompiledReverseEdge,
    Arc<HttpModuleRegistry>,
) {
    let cfg = ReverseEdgeConfig {
        name: "rev".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: include_tls_passthrough.then_some(qpx_core::config::ReverseTlsConfig {
            certificates: Vec::new(),
            client_ca: None,
        }),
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
            name: Some("app".to_string()),
            r#match: MatchConfig {
                host: vec!["example.com".to_string()],
                ..Default::default()
            },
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
        }],
        #[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
        tls_passthrough_routes: if include_tls_passthrough {
            vec![ReverseTlsPassthroughRouteConfig {
                r#match: qpx_core::config::TlsPassthroughMatchConfig {
                    src_ip: Vec::new(),
                    dst_port: vec![443],
                    sni: vec!["tls.example.com".to_string()],
                },
                upstreams: vec!["127.0.0.1:8443".to_string()],
                lb: "round_robin".to_string(),
                timeout_ms: None,
                health_check: None,
                resilience: None,
                lifecycle: None,
                affinity: None,
            }]
        } else {
            Vec::new()
        },
        #[cfg(not(any(feature = "tls-rustls", feature = "tls-native")))]
        tls_passthrough_routes: Vec::new(),
    };
    let registry = crate::http::modules::default_http_module_registry();
    let runtime_config = qpx_core::config::Config {
        state_dir: None,
        identity: Default::default(),
        messages: Default::default(),
        runtime: Default::default(),
        telemetry: Default::default(),
        security: Default::default(),
        http: Default::default(),
        traffic: Default::default(),
        acme: None,
        edges: vec![EdgeConfig::Reverse(cfg.clone())],
        upstreams: Vec::new(),
        caches: Vec::new(),
    };
    let state = crate::runtime::RuntimeState::build_with_http_module_registry(
        runtime_config,
        registry.clone(),
    )
    .expect("runtime state");
    let compiled = state
        .plan
        .reverse_edge(cfg.name.as_str())
        .expect("compiled edge")
        .clone();
    (cfg, compiled, registry)
}

fn expect_router_error(result: Result<ReverseRouter>) -> anyhow::Error {
    match result {
        Ok(_) => panic!("router construction should fail"),
        Err(err) => err,
    }
}

#[test]
fn explicit_retry_budget_credits_retry_percent_units() {
    let config = RetryBudgetConfig {
        retry_percent: 25,
        burst_tokens: 2,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&config));
    assert!(!budget.try_consume_retry());
    for _ in 0..3 {
        budget.record_budget_success();
    }
    assert!(!budget.try_consume_retry());
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    for _ in 0..4 {
        budget.record_budget_success();
    }
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());

    let full = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: 2,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&full));
    assert!(!budget.try_consume_retry());
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    budget.record_budget_success();
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
}

#[test]
fn explicit_retry_budget_caps_drained_balance_and_ignores_legacy_credit() {
    let config = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: 1,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&config));
    for _ in 0..5 {
        budget.record_budget_success();
    }
    budget.record_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    budget.record_budget_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
}

#[test]
fn omitted_retry_budget_keeps_attempt_seeded_credit() {
    let budget = RetryBudgetRuntime::new(3);
    assert!(budget.try_consume_retry());
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    budget.record_success();
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    for _ in 0..16 {
        budget.record_success();
    }
    for _ in 0..16 {
        assert!(budget.try_consume_retry());
    }
    assert!(!budget.try_consume_retry());
}

#[test]
fn explicit_retry_budget_handles_max_accepted_burst() {
    let max_burst = u32::MAX / 100;
    let config = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: max_burst,
    };
    let configured = RetryBudgetRuntime::from_config(2, Some(&config));
    let cap = u64::from(max_burst) * 100;
    assert_eq!(configured.cap, cap);
    assert_eq!(configured.retry_cost, 100);
    assert_eq!(configured.credit_per_success, 100);

    // Seed directly at the boundaries: the maximum burst is checked by the
    // cap arithmetic above, not by millions of atomic updates.
    let at_cap = Arc::new(RetryBudgetRuntime {
        balance: AtomicU64::new(cap),
        cap,
        retry_cost: configured.retry_cost,
        credit_per_success: configured.credit_per_success,
        explicit: true,
    });
    at_cap.record_budget_success();
    assert_eq!(at_cap.balance.load(Ordering::Relaxed), cap);
    assert!(at_cap.try_consume_retry());
    assert_eq!(at_cap.balance.load(Ordering::Relaxed), cap - 100);

    let near_exhaustion = Arc::new(RetryBudgetRuntime {
        balance: AtomicU64::new(50),
        cap,
        retry_cost: configured.retry_cost,
        credit_per_success: configured.credit_per_success,
        explicit: true,
    });
    assert!(!near_exhaustion.try_consume_retry());
    near_exhaustion.record_budget_success();
    assert!(near_exhaustion.try_consume_retry());
    assert_eq!(near_exhaustion.balance.load(Ordering::Relaxed), 50);
    assert!(!near_exhaustion.try_consume_retry());
}

#[test]
fn explicit_retry_budget_grants_exactly_cap_under_concurrency() {
    let config = RetryBudgetConfig {
        retry_percent: 100,
        burst_tokens: 4,
    };
    let budget = RetryBudgetRuntime::from_config(2, Some(&config));
    for _ in 0..4 {
        budget.record_budget_success();
    }
    let granted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let budget = budget.as_ref();
            let granted = &granted;
            scope.spawn(move || {
                while budget.try_consume_retry() {
                    granted.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    assert_eq!(granted.load(Ordering::Relaxed), 4);
}

#[test]
fn retry_budget_requires_success_to_replenish() {
    let budget = RetryBudgetRuntime::new(2);
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    budget.record_success();
    assert!(budget.try_consume_retry());
}

#[test]
fn local_response_target_enables_direct_dispatch() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let config_path = directory.path().join("qpx.yaml");
    std::fs::write(
        &config_path,
        r#"edges:
- kind: reverse
  name: local
  listen: 127.0.0.1:19080
  routes:
  - match:
      host: [bench.local]
      path: [/local]
      method: [GET, HEAD]
    target:
      type: local_response
      response:
        status: 200
        content_type: text/plain
        body: payload
"#,
    )
    .expect("write config");
    let config = qpx_core::config::load_config(&config_path).expect("load config");
    let reverse = config.reverse_edge_configs()[0].clone();
    let registry = crate::http::modules::default_http_module_registry();
    let state =
        crate::runtime::RuntimeState::build_with_http_module_registry(config, registry.clone())
            .expect("runtime state");
    let compiled = state.plan.reverse_edge("local").expect("compiled route");
    let router = ReverseRouter::new_with_plan(reverse, &[], &[], registry.as_ref(), compiled)
        .expect("local-response router");

    let route = router
        .single_direct_local_response_route()
        .expect("direct local-response route");
    assert!(route.supports_raw_local_response_dispatch());
}

#[test]
fn webdav_target_embeds_real_origin_service() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let data = directory.path().join("data");
    let metadata = directory.path().join("metadata.redb");
    let config_path = directory.path().join("qpx.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"origins:
  webdav:
  - name: documents
    root: {}
    metadata: {}
edges:
- kind: reverse
  name: dav
  listen: 127.0.0.1:19080
  routes:
  - match:
      path: ["/dav/**"]
    path_rewrite:
      strip_prefix: /dav
    target:
      type: webdav
      origin: documents
"#,
            data.display(),
            metadata.display()
        ),
    )
    .expect("write config");
    let config = qpx_core::config::load_config(&config_path).expect("load config");
    let reverse = config.reverse_edge_configs()[0].clone();
    let origins = config.http.origins.webdav.clone();
    let registry = crate::http::modules::default_http_module_registry();
    let state =
        crate::runtime::RuntimeState::build_with_http_module_registry(config, registry.clone())
            .expect("runtime state");
    let compiled = state.plan.reverse_edge("dav").expect("compiled route");
    let router = ReverseRouter::new_with_plan(reverse, &[], &origins, registry.as_ref(), compiled)
        .expect("WebDAV router");
    assert!(router.single_direct_webdav_route().is_some());
    let service = router
        .route_at(0)
        .and_then(|route| route.webdav.as_ref())
        .expect("embedded WebDAV origin");
    let request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method("OPTIONS")
            .uri("/dav/")
            .body(Vec::new())
            .expect("request"),
    );
    assert_eq!(
        service
            .handle(request, &qpx_webdav::WebDavRequestContext::default())
            .expect("DAV response")
            .status(),
        http::StatusCode::NO_CONTENT
    );
}

#[test]
fn webdav_target_with_request_features_uses_full_dispatch() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let data = directory.path().join("data");
    let metadata = directory.path().join("metadata.redb");
    let config_path = directory.path().join("qpx.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"origins:
  webdav:
  - name: documents
    root: {}
    metadata: {}
edges:
- kind: reverse
  name: dav
  listen: 127.0.0.1:19080
  routes:
  - match:
      path: ["/dav/**"]
    headers:
      request_set:
        X-Origin-Feature: enabled
    target:
      type: webdav
      origin: documents
"#,
            data.display(),
            metadata.display()
        ),
    )
    .expect("write config");
    let config = qpx_core::config::load_config(&config_path).expect("load config");
    let reverse = config.reverse_edge_configs()[0].clone();
    let origins = config.http.origins.webdav.clone();
    let registry = crate::http::modules::default_http_module_registry();
    let state =
        crate::runtime::RuntimeState::build_with_http_module_registry(config, registry.clone())
            .expect("runtime state");
    let compiled = state.plan.reverse_edge("dav").expect("compiled route");
    let router = ReverseRouter::new_with_plan(reverse, &[], &origins, registry.as_ref(), compiled)
        .expect("WebDAV router");

    assert!(router.single_direct_webdav_route().is_none());
}

fn policy_for(lb: LoadBalanceStrategy) -> RoutePolicy {
    RoutePolicy {
        retry_attempts: 1,
        retry_backoff: Duration::ZERO,
        retry_body_replay: false,
        retry_body_threshold_bytes: 64 * 1024,
        retry_budget: RetryBudgetRuntime::new(1),
        timeout: Duration::from_secs(30),
        health: HealthCheckRuntime::from_config(None),
        passive_health: None,
        lifecycle: EndpointLifecycleRuntime {
            half_open: Default::default(),
            slow_start: None,
            warmup: None,
            drain_timeout: Some(Duration::from_secs(30)),
        },
        max_upstream_concurrency: Some(1),
        lb,
    }
}

#[test]
fn round_robin_excludes_warming_peers_even_at_zero_ramp_weight() {
    let mut policy = policy_for(LoadBalanceStrategy::RoundRobin);
    policy.lifecycle.warmup = Some(Duration::from_millis(100));
    policy.lifecycle.slow_start = Some(Duration::from_millis(1000));
    let pool = ["http://a", "http://b", "http://c"]
        .map(|target| Arc::new(UpstreamEndpoint::new(target.into())));
    for (endpoint, start) in pool.iter().zip([1000, 1000, 1050]) {
        endpoint.begin_recovery_window_at(&policy.lifecycle, start);
    }
    let counter = AtomicUsize::new(0);
    for (now, rotation) in [(1099, [0, 1, 2, 0, 1, 2]), (1100, [0, 1, 0, 1, 0, 1])] {
        for expected in rotation {
            let selected = select_upstream_inner_at(&pool, &policy, &counter, 7, 7, now).unwrap();
            assert!(Arc::ptr_eq(&selected, &pool[expected]), "at {now} ms");
        }
    }
}

#[test]
fn round_robin_slow_start_scales_even_for_a_single_hot_key() {
    let mut policy = policy_for(LoadBalanceStrategy::RoundRobin);
    policy.lifecycle.slow_start = Some(Duration::from_millis(1000));
    let pool =
        ["http://a", "http://b"].map(|target| Arc::new(UpstreamEndpoint::new(target.into())));
    pool[1].begin_recovery_window_at(&policy.lifecycle, 1000);
    let counter = AtomicUsize::new(0);
    let hits = [1000, 1250, 1500, 2000].map(|now| {
        (0..3000)
            .filter(|_| {
                let selected =
                    select_upstream_inner_at(&pool, &policy, &counter, 7, 7, now).unwrap();
                Arc::ptr_eq(&selected, &pool[1])
            })
            .count()
    });
    assert!(matches!(hits, [0, 595..=605, 995..=1005, 1500]), "{hits:?}");
}

#[test]
fn selection_never_returns_rejected_endpoint_when_peer_flaps() {
    use std::sync::atomic::AtomicBool;

    // Endpoint[0] is draining for the whole test, so it is rejected in every
    // scan. Endpoint[1] flaps admission via its inflight counter while
    // selections run: whenever it is eligible at the count scan but gone at
    // the selection scan, the old upstreams[0] fallback returned the draining
    // endpoint. Every strategy must yield [1] or None, never [0].
    for lb in [
        LoadBalanceStrategy::RoundRobin,
        LoadBalanceStrategy::Random,
        LoadBalanceStrategy::LeastConnections,
        LoadBalanceStrategy::PowerOfTwo,
        LoadBalanceStrategy::ConsistentHash,
        LoadBalanceStrategy::Sticky,
    ] {
        let policy = policy_for(lb);
        let rejected = Arc::new(UpstreamEndpoint::new("http://rejected".to_string()));
        assert!(rejected.mark_draining_at(&policy.lifecycle, now_millis()));
        let flapping = Arc::new(UpstreamEndpoint::new("http://flapping".to_string()));
        let upstreams = vec![rejected.clone(), flapping.clone()];
        let stop = Arc::new(AtomicBool::new(false));
        let hammer = std::thread::spawn({
            let flapping = flapping.clone();
            let stop = stop.clone();
            move || {
                let mut n = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    flapping.inflight.store((n % 2) as usize, Ordering::Relaxed);
                    n = n.wrapping_add(1);
                }
            }
        });
        let rr_counter = AtomicUsize::new(0);
        for seed in 0..4_000u64 {
            if let Some(selected) =
                select_upstream_inner(&upstreams, &policy, &rr_counter, seed, seed)
            {
                assert_ne!(
                    selected.target, rejected.target,
                    "strategy {lb:?} returned the draining endpoint"
                );
            }
        }
        stop.store(true, Ordering::Relaxed);
        hammer.join().expect("hammer thread");
    }
}

#[test]
fn stale_count_scan_never_falls_back_to_rejected_endpoint() {
    // Deterministic scan-transition regression: the count scan runs while the
    // flapping endpoint is eligible, then admission flips (inflight hits the
    // concurrency cap) before the selection scan replays with the stale
    // counts. A stale index must resolve to None so the caller takes the
    // no-upstream path; the old `unwrap_or_else(|| upstreams[0].clone())`
    // fallback returned the draining endpoint, rejected in both scans.
    let policy = policy_for(LoadBalanceStrategy::RoundRobin);
    let rejected = Arc::new(UpstreamEndpoint::new("http://rejected".to_string()));
    assert!(rejected.mark_draining_at(&policy.lifecycle, now_millis()));
    let flapping = Arc::new(UpstreamEndpoint::new("http://flapping".to_string()));
    let upstreams = vec![rejected.clone(), flapping.clone()];

    // Steady state while the peer is eligible: the flapping endpoint serves.
    let selected = select_upstream_inner(&upstreams, &policy, &AtomicUsize::new(0), 7, 7)
        .expect("flapping endpoint is eligible");
    assert_eq!(selected.target, flapping.target);

    // Count scan: exactly one candidate (the flapping peer; the draining
    // endpoint is rejected).
    let now_ms = now_millis();
    let gate_seed = 7u64 ^ 7u64;
    let counts = count_candidates(&upstreams, &policy, now_ms, gate_seed);
    let scope = selection_scope(counts);
    let effective_len = scope_len(counts, scope);
    assert_eq!(effective_len, 1);

    // Admission flips between the scans: the peer hits its concurrency cap.
    flapping.inflight.store(1, Ordering::Relaxed);

    // Selection scan with the stale counts: every stale index must miss (None),
    // never fall back to the draining endpoint at upstreams[0].
    for idx in 0..effective_len {
        assert!(
            nth_candidate(&upstreams, &policy, now_ms, gate_seed, scope, counts, idx).is_none(),
            "stale index {idx} must miss after admission flipped"
        );
    }
    // Steady state once both endpoints are rejected: no upstream selected.
    assert!(select_upstream_inner(&upstreams, &policy, &AtomicUsize::new(0), 7, 7).is_none());
    flapping.inflight.store(0, Ordering::Relaxed);
}

#[test]
fn removed_dynamic_endpoint_retires_after_drain_timeout() {
    // A removed endpoint drains once and then retires: repeated discovery
    // refreshes must not renew its drain deadline. Uses a synthetic clock
    // instead of sleeping past the 100ms drain timeout.
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: None,
        warmup: None,
        drain_timeout: Some(Duration::from_millis(100)),
    };
    let first = Arc::new(UpstreamEndpoint::new("http://a".to_string()));
    let pool = UpstreamEndpointSet::new(vec![], vec![first.clone()], vec![], lifecycle.clone());
    let removed_at = 1_000_000u64;

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at,
    );
    assert!(
        combined
            .iter()
            .any(|endpoint| endpoint.target == "http://a")
    );
    pool.publish_endpoints(combined);

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at.saturating_add(150),
    );
    assert!(
        !combined
            .iter()
            .any(|endpoint| endpoint.target == "http://a"),
        "removed endpoint must retire after its drain timeout"
    );
}

#[test]
fn removed_dynamic_endpoint_retires_after_repeated_refreshes() {
    // Repeated discovery refreshes must not renew the drain deadline: the
    // removed endpoint retires once the original timeout elapses even though
    // refreshes outpace it. Uses a synthetic clock (2s drain timeout,
    // refreshes every 300ms, final check past the deadline) instead of
    // sleeping on the wall clock. No in-flight requests, so retention
    // depends only on the deadline.
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: None,
        warmup: None,
        drain_timeout: Some(Duration::from_millis(2000)),
    };
    let first = Arc::new(UpstreamEndpoint::new("http://a".to_string()));
    let pool = UpstreamEndpointSet::new(vec![], vec![first.clone()], vec![], lifecycle.clone());
    let removed_at = 1_000_000u64;

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at,
    );
    let draining = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://a")
        .expect("draining removed endpoint")
        .clone();
    assert!(draining.is_draining());
    assert_eq!(draining.inflight.load(Ordering::Relaxed), 0);
    pool.publish_endpoints(combined);

    for step in 1..=3u64 {
        let now_ms = removed_at.saturating_add(step.saturating_mul(300));
        let combined = pool.reconcile_dynamic_endpoints_at(
            vec![OriginEndpoint::direct("http://b".to_string())],
            now_ms,
        );
        let draining = combined
            .iter()
            .find(|endpoint| endpoint.target == "http://a")
            .expect("removed endpoint stays while its drain timeout holds");
        assert_eq!(draining.inflight.load(Ordering::Relaxed), 0);
        pool.publish_endpoints(combined);
    }

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at.saturating_add(2400),
    );
    assert!(
        !combined
            .iter()
            .any(|endpoint| endpoint.target == "http://a"),
        "removed endpoint must retire after its drain timeout despite refreshes"
    );
}

#[test]
fn slow_start_starts_at_zero_progress_when_warmup_ends() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://boundary".to_string()));
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: Some(Duration::from_millis(1_000)),
        warmup: Some(Duration::from_millis(100)),
        drain_timeout: None,
    };
    endpoint.begin_recovery_window_at(&lifecycle, 1_000);
    assert_eq!(endpoint.recovery_start_ms(), 1_100);

    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, 1_099),
        EndpointLifecycleState::Warming
    ));
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, 1_100),
        EndpointLifecycleState::Ramping(progress) if progress == 0.0
    ));
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, 2_100),
        EndpointLifecycleState::Ready
    ));
}

#[test]
fn power_of_two_respects_route_admission() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("qpx.yaml");
    std::fs::write(
        &path,
        r#"edges:
- kind: reverse
  name: balanced
  listen: 127.0.0.1:19080
  routes:
  - match: {host: [app.example.com]}
    resilience: {max_upstream_concurrency: 3}
    target:
      type: upstream
      lb: power_of_two
      upstreams: [http://a.example.com, http://b.example.com, http://c.example.com]
"#,
    )
    .unwrap();
    let config = qpx_core::config::load_config(&path).unwrap();
    let policy =
        RoutePolicy::from_http_config(&config.reverse_edge_configs()[0].routes[0]).unwrap();
    assert!(matches!(policy.lb, LoadBalanceStrategy::PowerOfTwo));
    let pool =
        ["a", "b", "c"].map(|name| Arc::new(UpstreamEndpoint::new(format!("http://{name}"))));
    let rr = AtomicUsize::new(0);
    let select = || select_upstream_inner(&pool, &policy, &rr, 42, 0);
    for (endpoint, load) in pool.iter().zip([3, 2, 1]) {
        endpoint.inflight.store(load, Ordering::Relaxed);
    }
    assert!(Arc::ptr_eq(&select().unwrap(), &pool[2]));
    pool[2].inflight.store(3, Ordering::Relaxed);
    assert!(Arc::ptr_eq(&select().unwrap(), &pool[1]));
    pool[1].inflight.store(3, Ordering::Relaxed);
    assert!(select().is_none());
}

#[test]
fn power_of_two_preserves_draw_order_and_requires_both_ranks() {
    use super::selection::power_of_two;
    let pool =
        ["a", "b", "c"].map(|name| Arc::new(UpstreamEndpoint::new(format!("http://{name}"))));
    let pick = |first, other| {
        let mut draws = [(3, first), (2, other)].into_iter();
        power_of_two(pool.iter(), 3, |bound| {
            let (expected, value) = draws.next().unwrap();
            assert_eq!(bound, expected);
            Some(value)
        })
        .unwrap()
    };
    assert!(Arc::ptr_eq(&pick(2, 0), &pool[2]));
    pool[1].inflight.store(1, Ordering::Relaxed);
    assert!(Arc::ptr_eq(&pick(1, 1), &pool[2]));
    assert!(Arc::ptr_eq(&pick(1, 0), &pool[0]));
    assert!(power_of_two(pool[..2].iter(), 3, |bound| Some(bound - 1)).is_none());
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_refresh_is_bounded_by_refresh_timeout() {
    let start = tokio::time::Instant::now();
    let budget = Duration::from_millis(25);
    let (stalled, later) = tokio::join!(
        bounded_refresh(std::future::pending(), budget, None),
        bounded_refresh(
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok((Vec::new(), Duration::from_secs(5)))
            },
            Duration::from_secs(10),
            None
        ),
    );
    assert!(stalled.unwrap_err().to_string().contains("timed out"));
    assert!(later.is_ok(), "each entry has its own attempt budget");
    assert_eq!(start.elapsed(), Duration::from_millis(50));
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_refresh_is_bounded_by_armed_deadline() {
    let budget = Duration::from_secs(10);
    let remaining = Duration::from_secs(3);
    let start = tokio::time::Instant::now();
    let stalled = bounded_refresh(std::future::pending(), budget, Some(remaining)).await;
    assert!(stalled.unwrap_err().to_string().contains("timed out"));
    assert_eq!(start.elapsed(), remaining);

    let start = tokio::time::Instant::now();
    let early = bounded_refresh(
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok((vec![OriginEndpoint::direct("http://resolved")], budget))
        },
        budget,
        Some(remaining),
    )
    .await;
    assert!(early.is_ok());
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert!(
        bounded_refresh(std::future::ready(early), budget, Some(Duration::ZERO))
            .await
            .is_err()
    );
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

fn apply_reverse_discovery_outcomes(
    entries: &mut [ReverseDiscoveryEntry],
    outcomes: &[anyhow::Result<(Vec<OriginEndpoint>, Duration)>],
    now_ms: u64,
) -> (Vec<OriginEndpoint>, Duration) {
    assert_eq!(entries.len(), outcomes.len());
    for (entry, outcome) in entries.iter_mut().zip(outcomes) {
        entry.apply(outcome, now_ms);
    }
    let delay = entries
        .iter()
        .map(|entry| entry.delay(now_ms))
        .min()
        .unwrap();
    (discovery_origins(entries), delay)
}

fn reverse_discovery_config(
    interval_ms: u64,
    stale_hold_ms: u64,
) -> qpx_core::config::UpstreamDiscoveryConfig {
    qpx_core::config::UpstreamDiscoveryConfig {
        kind: Default::default(),
        name: None,
        port: None,
        interval_ms,
        min_ttl_ms: 1_000,
        max_ttl_ms: 30_000,
        stale_hold_ms,
        refresh_timeout_ms: 5_000,
    }
}

fn reverse_entry(
    base: &str,
    config: &qpx_core::config::UpstreamDiscoveryConfig,
) -> ReverseDiscoveryEntry {
    ReverseDiscoveryEntry::new(Arc::<str>::from(base), config)
}

fn reverse_targets(pool: &UpstreamEndpointSet) -> Vec<String> {
    pool.endpoints()
        .iter()
        .map(|endpoint| endpoint.target.clone())
        .collect()
}

fn reverse_reconcile_and_store(
    pool: &Arc<UpstreamEndpointSet>,
    flattened: Vec<OriginEndpoint>,
    now_ms: u64,
) {
    let combined = pool.reconcile_dynamic_endpoints_at(flattened, now_ms);
    pool.publish_endpoints(combined);
}

#[test]
fn reverse_discovery_stale_hold_retains_withdraws_and_recovers() {
    // Synthetic clock: valid at t0, empty failure before the deadline retains
    // last-good, repeated failures withdraw at/after the deadline, and a later
    // valid answer recovers the entry.
    let pool = UpstreamEndpointSet::new(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    );
    let config = reverse_discovery_config(10_000, 30_000);
    let mut entries = vec![reverse_entry("upstream-a", &config)];
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let label_a = endpoint_a.label().to_string();
    let ttl = Duration::from_secs(300);

    let (flattened, delay) =
        apply_reverse_discovery_outcomes(&mut entries, &[Ok((vec![endpoint_a.clone()], ttl))], 0);
    assert_eq!(delay, ttl, "unarmed hold keeps the TTL cadence");
    reverse_reconcile_and_store(&pool, flattened, 0);
    assert!(reverse_targets(&pool).contains(&label_a));

    // Empty answers are that entry's failed refresh: last-good is retained.
    let (flattened, delay) =
        apply_reverse_discovery_outcomes(&mut entries, &[Ok((Vec::new(), ttl))], 20_000);
    assert_eq!(
        delay,
        Duration::from_millis(10_000),
        "armed hold caps the wake at the remaining hold"
    );
    assert!(flattened.iter().any(|origin| origin.label() == label_a));
    reverse_reconcile_and_store(&pool, flattened, 20_000);
    assert!(reverse_targets(&pool).contains(&label_a));

    // Still retained just before the deadline.
    let (flattened, _) =
        apply_reverse_discovery_outcomes(&mut entries, &[Err(anyhow::anyhow!("boom"))], 29_999);
    assert!(flattened.iter().any(|origin| origin.label() == label_a));
    reverse_reconcile_and_store(&pool, flattened, 29_999);
    assert!(reverse_targets(&pool).contains(&label_a));

    // At the deadline the entry is withdrawn: the store loses its endpoints.
    let (flattened, delay) =
        apply_reverse_discovery_outcomes(&mut entries, &[Err(anyhow::anyhow!("boom"))], 30_000);
    assert!(flattened.is_empty());
    reverse_reconcile_and_store(&pool, flattened, 30_000);
    assert!(!reverse_targets(&pool).contains(&label_a));
    assert_eq!(
        delay,
        Duration::from_millis(10_000),
        "withdrawn hold falls back to the failure cadence"
    );

    // A later valid answer recovers the entry.
    let (flattened, delay) = apply_reverse_discovery_outcomes(
        &mut entries,
        &[Ok((vec![endpoint_a.clone()], ttl))],
        40_000,
    );
    assert_eq!(delay, ttl);
    reverse_reconcile_and_store(&pool, flattened, 40_000);
    assert!(reverse_targets(&pool).contains(&label_a));
}

#[test]
fn reverse_discovery_zero_stale_hold_withdraws_on_first_failure() {
    let pool = UpstreamEndpointSet::new(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    );
    let config = reverse_discovery_config(10_000, 0);
    let mut entries = vec![reverse_entry("upstream-a", &config)];
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let label_a = endpoint_a.label().to_string();
    let ttl = Duration::from_secs(300);

    let (flattened, _) = apply_reverse_discovery_outcomes(
        &mut entries,
        &[Ok((vec![endpoint_a.clone()], ttl))],
        5_000,
    );
    reverse_reconcile_and_store(&pool, flattened, 5_000);
    assert!(reverse_targets(&pool).contains(&label_a));

    // Zero hold arms at the valid instant itself, so the first failure has an
    // already-expired deadline and withdraws immediately.
    let (flattened, _) =
        apply_reverse_discovery_outcomes(&mut entries, &[Err(anyhow::anyhow!("boom"))], 6_000);
    assert!(flattened.is_empty());
    reverse_reconcile_and_store(&pool, flattened, 6_000);
    assert!(!reverse_targets(&pool).contains(&label_a));
}

#[test]
fn reverse_discovery_failures_before_first_valid_never_withdraw() {
    let seed = Arc::new(UpstreamEndpoint::new("http://seed:8080".to_string()));
    let pool = UpstreamEndpointSet::new(
        Vec::new(),
        vec![seed.clone()],
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    );
    let config = reverse_discovery_config(10_000, 30_000);
    let mut entries = vec![reverse_entry(&seed.target, &config)];
    for (now, outcome) in [
        (20_000, Err(anyhow::anyhow!("boom"))),
        (120_000, Ok((Vec::new(), Duration::from_secs(300)))),
    ] {
        let (flattened, _) = apply_reverse_discovery_outcomes(&mut entries, &[outcome], now);
        reverse_reconcile_and_store(&pool, flattened, now);
        assert_eq!(pool.endpoints().len(), 1);
        assert!(Arc::ptr_eq(&pool.endpoints()[0], &seed));
    }
}

#[test]
fn reverse_discovery_entry_expiry_keeps_static_and_healthy_entries() {
    for b_recovers in [false, true] {
        let fixed = Arc::new(UpstreamEndpoint::new("http://static:8080".to_string()));
        let seed_b = Arc::new(UpstreamEndpoint::new("http://seed-b:8080".to_string()));
        let pool = UpstreamEndpointSet::new(
            vec![fixed.clone()],
            vec![fixed.clone(), seed_b.clone()],
            Vec::new(),
            EndpointLifecycleRuntime::default(),
        );
        let config = reverse_discovery_config(10_000, 30_000);
        let mut entries = [
            reverse_entry("http://seed-a:8080", &config),
            reverse_entry(&seed_b.target, &config),
        ];
        let a = OriginEndpoint::direct("http://10.0.0.1:8081");
        let b = OriginEndpoint::direct("http://10.0.0.2:8082");
        let ttl = Duration::from_secs(300);
        for now in [0, 10_000, 20_000, 30_000] {
            let resolved_b = b_recovers && now >= 20_000;
            let outcomes = [
                if now == 0 {
                    Ok((vec![a.clone()], ttl))
                } else {
                    Err(anyhow::anyhow!("A failed"))
                },
                if resolved_b {
                    Ok((vec![b.clone()], ttl))
                } else {
                    Err(anyhow::anyhow!("B failed"))
                },
            ];
            let (flattened, delay) = apply_reverse_discovery_outcomes(&mut entries, &outcomes, now);
            assert_eq!(delay, Duration::from_secs(10));
            reverse_reconcile_and_store(&pool, flattened, now);
            let mut expected = vec![fixed.target.clone()];
            if now < 30_000 {
                expected.push(a.label().to_string());
            }
            if resolved_b {
                expected.push(b.label().to_string());
            } else {
                expected.push(seed_b.target.clone());
                assert!(pool.endpoints().iter().any(|e| Arc::ptr_eq(e, &seed_b)));
            }
            assert_eq!(reverse_targets(&pool), expected);
        }
    }
}

// ---- Reverse discovery scheduler (through run_reverse_discovery_loop) ----

type ReverseSchedOutcome = anyhow::Result<(Vec<OriginEndpoint>, Duration)>;

enum ReverseSchedStub {
    Ready(ReverseSchedOutcome),
    Hang,
}

fn reverse_sched_config(
    interval_ms: u64,
    stale_hold_ms: u64,
    refresh_timeout_ms: u64,
) -> qpx_core::config::UpstreamDiscoveryConfig {
    qpx_core::config::UpstreamDiscoveryConfig {
        kind: Default::default(),
        name: None,
        port: None,
        interval_ms,
        min_ttl_ms: 1_000,
        max_ttl_ms: 30_000,
        stale_hold_ms,
        refresh_timeout_ms,
    }
}

async fn reverse_sched_pump() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

async fn reverse_sched_advance(clock_ms: &Arc<AtomicU64>, ms: u64) {
    clock_ms.fetch_add(ms, Ordering::Relaxed);
    tokio::time::advance(Duration::from_millis(ms)).await;
    reverse_sched_pump().await;
}

fn reverse_sched_refresh(
    scripts: Vec<Arc<Mutex<VecDeque<ReverseSchedStub>>>>,
) -> impl FnMut(
    usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ReverseSchedOutcome> + Send>>
+ Send
+ 'static {
    move |index| {
        let script = scripts[index].clone();
        Box::pin(async move {
            // Pop on first poll, not on schedule: an attempt bounded to zero
            // by an already-due hold never polls, so it consumes no script.
            let next = script.lock().expect("script lock").pop_front().expect(
                "scripted refresh exhausted: advance/pump drove more attempts than stubbed",
            );
            match next {
                ReverseSchedStub::Ready(outcome) => outcome,
                ReverseSchedStub::Hang => std::future::pending().await,
            }
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = ReverseSchedOutcome> + Send>>
    }
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_ready_changes_publish_once() {
    let targets: Vec<_> = (1..=8).map(|i| format!("http://10.0.0.{i}:8080")).collect();
    let pool = UpstreamEndpointSet::new(
        vec![],
        vec![],
        (0..targets.len())
            .map(|i| DynamicDiscovery {
                base_upstream: format!("upstream-{i}").into(),
                config: reverse_sched_config(10_000, 30_000, 5_000),
            })
            .collect(),
        EndpointLifecycleRuntime::default(),
    );
    let answers = targets.clone();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(run_reverse_discovery_loop(
        pool.clone(),
        shutdown_rx,
        || 0,
        move |i| {
            std::future::ready(Ok((
                vec![OriginEndpoint::direct(&answers[i])],
                Duration::from_secs(10),
            )))
        },
    ));
    reverse_sched_pump().await;
    assert_eq!(reverse_targets(&pool), targets);
    assert_eq!(pool.publications.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_scheduler_withdraws_at_monotonic_deadline() {
    // Three entries share one pool and one published endpoint set: A fails
    // into a 30s hold, B hangs a refresh with a long attempt budget, C has a
    // zero hold. The manual clock is the loop's whole scheduling time base
    // (as monotonic_now_ms is in production); virtual time only fires the
    // Tokio sleeps. A wall clock would not move under paused time, so this
    // test pins the monotonic base: deadlines must expire on schedule.
    let t0 = 1_000_000u64;
    let clock_ms = Arc::new(AtomicU64::new(t0));
    let sched_now = {
        let clock_ms = clock_ms.clone();
        move || clock_ms.load(Ordering::Relaxed)
    };

    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let endpoint_c = OriginEndpoint::direct("http://10.0.0.3:8083");
    let label_a = endpoint_a.label().to_string();
    let label_c = endpoint_c.label().to_string();
    let ttl = Duration::from_secs(10);

    let scripts = vec![
        Arc::new(Mutex::new(VecDeque::from(vec![
            ReverseSchedStub::Ready(Ok((vec![endpoint_a.clone()], ttl))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("a boom"))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("a boom"))),
        ]))),
        Arc::new(Mutex::new(VecDeque::from(vec![ReverseSchedStub::Hang]))),
        Arc::new(Mutex::new(VecDeque::from(vec![
            ReverseSchedStub::Ready(Ok((vec![endpoint_c.clone()], ttl))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("c boom"))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("c boom"))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("c boom"))),
        ]))),
    ];

    let pool = UpstreamEndpointSet::new(
        vec![Arc::new(UpstreamEndpoint::new(
            "http://static:8080".to_string(),
        ))],
        vec![
            Arc::new(UpstreamEndpoint::new("upstream-a".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-b".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-c".to_string())),
        ],
        vec![
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-a"),
                config: reverse_sched_config(10_000, 30_000, 5_000),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-b"),
                config: reverse_sched_config(10_000, 30_000, 3_600_000),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-c"),
                config: reverse_sched_config(10_000, 0, 5_000),
            },
        ],
        EndpointLifecycleRuntime::default(),
    );

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(run_reverse_discovery_loop(
        pool.clone(),
        shutdown_rx,
        sched_now,
        reverse_sched_refresh(scripts.clone()),
    ));
    reverse_sched_pump().await;

    // t0: both valid entries publish; B never saw a valid answer, so its
    // seed is retained while its first refresh hangs.
    assert_eq!(
        reverse_targets(&pool),
        vec![
            "http://static:8080".to_string(),
            label_a.clone(),
            "upstream-b".to_string(),
            label_c.clone(),
        ]
    );

    // t0+10s: A fails once (armed to t0+30s, retained); C fails once and its
    // zero hold withdraws on that first failure.
    reverse_sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        reverse_targets(&pool),
        vec![
            "http://static:8080".to_string(),
            label_a.clone(),
            "upstream-b".to_string(),
        ],
        "zero stale hold withdraws on the first failed refresh while the armed hold retains"
    );

    // t0+20s: A fails again, still retained before the deadline.
    reverse_sched_advance(&clock_ms, 10_000).await;
    assert!(
        reverse_targets(&pool).contains(&label_a),
        "armed hold retains endpoints before the deadline"
    );

    // Just before the deadline A is still retained ...
    reverse_sched_advance(&clock_ms, 9_999).await;
    assert!(
        reverse_targets(&pool).contains(&label_a),
        "armed hold retains endpoints just before the deadline"
    );

    // ... and at the deadline A is withdrawn even though B's refresh is
    // still pending; the static endpoint and B's seed survive.
    reverse_sched_advance(&clock_ms, 1).await;
    assert_eq!(
        reverse_targets(&pool),
        vec!["http://static:8080".to_string(), "upstream-b".to_string(),],
        "armed deadline withdraws the entry while another entry's refresh is still pending"
    );

    // Every scripted attempt ran exactly once: A and C attempts at
    // t0/t0+10s/t0+20s (A's due-hold attempt at t0+30s never polls), C again
    // at t0+30s, and B's single hanging attempt never finished.
    for (index, script) in scripts.iter().enumerate() {
        assert!(
            script.lock().expect("script lock").is_empty(),
            "entry {index} ran exactly its scripted attempts"
        );
    }

    task.abort();
}

/// Unchanged discovery outcomes skip the flatten/reuse-map rebuild and
/// publish; changed outcomes and deadline expiries still publish. Mirrors the
/// `run_reverse_discovery_loop` publish gate (`apply` changed flag plus
/// expired-drain check) with a synthetic clock, observing publication via
/// `Arc` identity of the published pool snapshot.
#[test]
fn reverse_discovery_unchanged_outcomes_skip_pool_rebuild() {
    fn apply_and_maybe_publish(
        pool: &Arc<UpstreamEndpointSet>,
        entries: &mut [ReverseDiscoveryEntry],
        outcomes: Vec<anyhow::Result<(Vec<OriginEndpoint>, Duration)>>,
        now_ms: u64,
    ) -> bool {
        assert_eq!(entries.len(), outcomes.len());
        let mut membership_changed = false;
        for (entry, outcome) in entries.iter_mut().zip(&outcomes) {
            membership_changed |= entry.apply(outcome, now_ms);
        }
        if !membership_changed && !pool.has_expired_draining_at(now_ms) {
            return false;
        }
        let flattened = discovery_origins(entries);
        let combined = pool.reconcile_dynamic_endpoints_at(flattened, now_ms);
        pool.publish_endpoints(combined);
        true
    }

    let fixed = Arc::new(UpstreamEndpoint::new("http://static:8080".to_string()));
    let config = reverse_discovery_config(10_000, 30_000);
    let pool = UpstreamEndpointSet::new(
        vec![fixed.clone()],
        vec![
            Arc::new(UpstreamEndpoint::new("upstream-a".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-b".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-c".to_string())),
        ],
        vec![
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-a"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-b"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-c"),
                config: config.clone(),
            },
        ],
        EndpointLifecycleRuntime::default(),
    );
    let mut entries = vec![
        reverse_entry("upstream-a", &config),
        reverse_entry("upstream-b", &config),
        reverse_entry("upstream-c", &config),
    ];
    let ttl = Duration::from_secs(300);
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let endpoint_b = OriginEndpoint::direct("http://10.0.0.2:8082");
    let endpoint_c = OriginEndpoint::direct("http://10.0.0.3:8083");
    let label_a = endpoint_a.label().to_string();
    let label_b = endpoint_b.label().to_string();
    let label_c = endpoint_c.label().to_string();

    // Initial valid answers publish the full pool (no drain timeout, so the
    // never-valid seeds leave immediately).
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        0,
    ));
    assert_eq!(
        reverse_targets(&pool),
        vec![
            fixed.target.clone(),
            label_a.clone(),
            label_b.clone(),
            label_c.clone(),
        ]
    );

    // One entry refreshing with the identical set (and the others failing
    // within their unexpired holds) changes only scheduling state: no
    // flatten, reuse-map rebuild or publish happens. Repeat many times to
    // cover the old O(N^2) per-round cost.
    let published = pool.endpoints();
    for now in [10_000, 20_000, 21_000, 22_000, 23_000] {
        let published_now = apply_and_maybe_publish(
            &pool,
            &mut entries,
            vec![
                Ok((vec![endpoint_a.clone()], ttl)),
                Err(anyhow::anyhow!("b boom")),
                Err(anyhow::anyhow!("c boom")),
            ],
            now,
        );
        assert!(
            !published_now,
            "unchanged outcome at {now} must skip publish"
        );
        assert!(
            Arc::ptr_eq(&published, &pool.endpoints()),
            "pool snapshot must stay identical across unchanged rounds"
        );
        assert_eq!(
            reverse_targets(&pool),
            vec![
                fixed.target.clone(),
                label_a.clone(),
                label_b.clone(),
                label_c.clone(),
            ]
        );
    }

    // A changed endpoint set still publishes promptly, reusing the
    // untouched entries' endpoint Arcs and keeping the static endpoint.
    let survivor_b = pool.endpoints()[2].clone();
    let survivor_c = pool.endpoints()[3].clone();
    let endpoint_a2 = OriginEndpoint::direct("http://10.0.0.9:8089");
    let label_a2 = endpoint_a2.label().to_string();
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        24_000,
    ));
    assert!(!Arc::ptr_eq(&published, &pool.endpoints()));
    assert_eq!(
        reverse_targets(&pool),
        vec![
            fixed.target.clone(),
            label_a2.clone(),
            label_b.clone(),
            label_c.clone(),
        ]
    );
    assert!(Arc::ptr_eq(&survivor_b, &pool.endpoints()[2]));
    assert!(Arc::ptr_eq(&survivor_c, &pool.endpoints()[3]));

    // A hold expiry withdraws its entry promptly even while the other
    // entries refresh unchanged. B/C stay valid (identical) so their holds
    // stay unarmed; B then fails once within its hold (no publish) and again
    // past its deadline (publishes the withdrawal).
    assert!(
        !apply_and_maybe_publish(
            &pool,
            &mut entries,
            vec![
                Ok((vec![endpoint_a2.clone()], ttl)),
                Err(anyhow::anyhow!("b boom")),
                Ok((vec![endpoint_c.clone()], ttl)),
            ],
            40_000,
        ),
        "failure within the hold must skip publish"
    );
    let pre_withdraw = pool.endpoints();
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Err(anyhow::anyhow!("b expired")),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        70_001,
    ));
    assert!(!Arc::ptr_eq(&pre_withdraw, &pool.endpoints()));
    let targets = reverse_targets(&pool);
    assert!(
        !targets.contains(&label_b),
        "expired hold withdraws its entry"
    );
    assert!(targets.contains(&fixed.target));
    assert!(targets.contains(&label_a2));
    assert!(targets.contains(&label_c));

    // With a drain timeout, an unchanged outcome still publishes once a
    // draining endpoint reaches its deadline, so expiry is not deferred.
    let drain_lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        drain_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let drain_pool = UpstreamEndpointSet::new(
        vec![fixed.clone()],
        Vec::new(),
        vec![DynamicDiscovery {
            base_upstream: Arc::<str>::from("upstream-a"),
            config: config.clone(),
        }],
        drain_lifecycle,
    );
    let mut drain_entries = vec![reverse_entry("upstream-a", &config)];
    assert!(apply_and_maybe_publish(
        &drain_pool,
        &mut drain_entries,
        vec![Ok((vec![endpoint_a.clone()], ttl))],
        0,
    ));
    assert!(drain_pool.endpoints().iter().any(|e| e.target == label_a));
    // Swap to a new endpoint: the predecessor drains but is retained.
    assert!(apply_and_maybe_publish(
        &drain_pool,
        &mut drain_entries,
        vec![Ok((vec![endpoint_a2.clone()], ttl))],
        1_000,
    ));
    assert!(drain_pool.endpoints().iter().any(|e| e.target == label_a));
    let draining_snapshot = drain_pool.endpoints();
    // Before the drain deadline the identical refresh skips the publish and
    // keeps the draining endpoint.
    assert!(
        !apply_and_maybe_publish(
            &drain_pool,
            &mut drain_entries,
            vec![Ok((vec![endpoint_a2.clone()], ttl))],
            5_000,
        ),
        "unchanged outcome before the drain deadline must skip publish"
    );
    assert!(Arc::ptr_eq(&draining_snapshot, &drain_pool.endpoints()));
    // Past the deadline the same unchanged outcome publishes the removal.
    assert!(apply_and_maybe_publish(
        &drain_pool,
        &mut drain_entries,
        vec![Ok((vec![endpoint_a2.clone()], ttl))],
        11_001,
    ));
    assert!(!Arc::ptr_eq(&draining_snapshot, &drain_pool.endpoints()));
    assert!(!drain_pool.endpoints().iter().any(|e| e.target == label_a));
    assert!(drain_pool.endpoints().iter().any(|e| e.target == label_a2));
    assert!(
        drain_pool
            .endpoints()
            .iter()
            .any(|e| e.target == fixed.target)
    );
}

/// Drain-aware unchanged path stays O(1): with a drain timeout configured and
/// a draining endpoint published, many unchanged outcomes skip the rebuild
/// without scanning the full pool, and the same unchanged outcome still
/// publishes once the cached drain deadline passes. The cached deadline plus
/// the small draining snapshot (refreshed only at publish) are the whole
/// time base for the unchanged-path check.
#[test]
fn reverse_discovery_unchanged_outcomes_skip_scan_with_draining_endpoints() {
    fn apply_and_maybe_publish(
        pool: &Arc<UpstreamEndpointSet>,
        entries: &mut [ReverseDiscoveryEntry],
        outcomes: Vec<anyhow::Result<(Vec<OriginEndpoint>, Duration)>>,
        now_ms: u64,
    ) -> bool {
        assert_eq!(entries.len(), outcomes.len());
        let mut membership_changed = false;
        for (entry, outcome) in entries.iter_mut().zip(&outcomes) {
            membership_changed |= entry.apply(outcome, now_ms);
        }
        if !membership_changed && !pool.has_expired_draining_at(now_ms) {
            return false;
        }
        let flattened = discovery_origins(entries);
        let combined = pool.reconcile_dynamic_endpoints_at(flattened, now_ms);
        pool.publish_endpoints(combined);
        true
    }

    let fixed = Arc::new(UpstreamEndpoint::new("http://static:8080".to_string()));
    let config = reverse_discovery_config(10_000, 30_000);
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        drain_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let pool = UpstreamEndpointSet::new(
        vec![fixed.clone()],
        Vec::new(),
        vec![
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-a"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-b"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-c"),
                config: config.clone(),
            },
        ],
        lifecycle,
    );
    let mut entries = vec![
        reverse_entry("upstream-a", &config),
        reverse_entry("upstream-b", &config),
        reverse_entry("upstream-c", &config),
    ];
    let ttl = Duration::from_secs(300);
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let endpoint_a2 = OriginEndpoint::direct("http://10.0.0.9:8089");
    let endpoint_b = OriginEndpoint::direct("http://10.0.0.2:8082");
    let endpoint_c = OriginEndpoint::direct("http://10.0.0.3:8083");
    let label_a = endpoint_a.label().to_string();
    let label_a2 = endpoint_a2.label().to_string();
    let label_b = endpoint_b.label().to_string();
    let label_c = endpoint_c.label().to_string();

    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        0,
    ));

    // Swap entry A: the predecessor drains but stays published until its
    // deadline (removed at 1s, 10s timeout => deadline at 11s wall clock).
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        1_000,
    ));
    assert!(pool.endpoints().iter().any(|e| e.target == label_a));
    assert_eq!(pool.draining.load().len(), 1);
    assert_eq!(pool.drain_deadline_min_ms.load(Ordering::Relaxed), 11_000);

    // Many unchanged rounds before the deadline skip the publish entirely:
    // the cached deadline short-circuits without touching the full pool, so
    // per-round cost stays O(1) rather than O(pool) per entry. The published
    // pool and the draining snapshot both keep their Arc identity.
    let published = pool.endpoints();
    let draining = pool.draining.load_full();
    assert!(!pool.has_expired_draining_at(5_000));
    for now in [
        2_000, 3_000, 4_000, 5_000, 6_000, 7_000, 8_000, 9_000, 10_999,
    ] {
        assert!(
            !apply_and_maybe_publish(
                &pool,
                &mut entries,
                vec![
                    Ok((vec![endpoint_a2.clone()], ttl)),
                    Ok((vec![endpoint_b.clone()], ttl)),
                    Ok((vec![endpoint_c.clone()], ttl)),
                ],
                now,
            ),
            "unchanged outcome at {now} must skip publish while drains hold"
        );
        assert!(
            Arc::ptr_eq(&published, &pool.endpoints()),
            "pool snapshot must stay identical across unchanged rounds"
        );
        assert!(
            Arc::ptr_eq(&draining, &pool.draining.load_full()),
            "draining snapshot must stay identical while no publish happens"
        );
        assert_eq!(
            reverse_targets(&pool),
            vec![
                fixed.target.clone(),
                label_a2.clone(),
                label_b.clone(),
                label_c.clone(),
                label_a.clone(),
            ]
        );
    }

    // At the cached deadline the same unchanged outcome expires the drain
    // and publishes its removal promptly.
    assert!(pool.has_expired_draining_at(11_000));
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        11_000,
    ));
    assert!(!Arc::ptr_eq(&published, &pool.endpoints()));
    assert!(!pool.endpoints().iter().any(|e| e.target == label_a));
    assert!(pool.endpoints().iter().any(|e| e.target == label_a2));
    assert_eq!(pool.draining.load().len(), 0);
    assert_eq!(pool.drain_deadline_min_ms.load(Ordering::Relaxed), 0);
    assert!(!pool.has_expired_draining_at(11_000));
}
