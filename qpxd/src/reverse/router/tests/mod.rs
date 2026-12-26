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

#[cfg(test)]
mod compiled_routes;

#[cfg(test)]
mod discovery;

#[cfg(test)]
mod health;

#[cfg(test)]
mod retry_budget;

#[cfg(test)]
mod selection;

#[cfg(test)]
mod targets;

#[cfg(test)]
mod tls_passthrough;

fn empty_pool() -> Arc<UpstreamEndpointSet> {
    UpstreamEndpointSet::new(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    )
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
        edges: vec![EdgeConfig::Reverse(cfg.clone())],
        ..Default::default()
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
fn retry_budget_requires_success_to_replenish() {
    let budget = RetryBudgetRuntime::new(2);
    assert!(budget.try_consume_retry());
    assert!(!budget.try_consume_retry());
    budget.record_success();
    assert!(budget.try_consume_retry());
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
        nameservers: None,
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
        nameservers: None,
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
