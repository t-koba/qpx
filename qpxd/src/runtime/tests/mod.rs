use super::plan::CompiledEdge;
use super::*;
use qpx_core::config::{
    AccessLogConfig, ActionConfig, ActionKind, AuditLogConfig, AuthConfig, CachePolicyConfig,
    CaptureBodyMode, CapturePlaintextPolicyConfig, CapturePolicyConfig, CaptureRedactionConfig,
    HttpModuleConfig, HttpPolicyConfig, IngressEdgeConfig, IngressEdgeMode, IpcMode,
    IpcUpstreamConfig, MatchConfig, NamedSetConfig, NamedSetKind, OtelConfig, PolicyContextConfig,
    RateLimitApplyTo, RateLimitConfig, RateLimitRequestsConfig, ReverseEdgeConfig,
    ReverseRouteConfig, ReverseRouteTargetConfig, ReverseTlsPassthroughRouteConfig, RuleConfig,
    StreamingRequirement, SystemLogConfig, TlsInspectionConfig, TlsPassthroughMatchConfig,
    UnknownLengthExactSizePolicy, UpstreamTlsTrustConfig, UpstreamTlsTrustProfileConfig, XdpConfig,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn base_config() -> Config {
    Config {
        state_dir: None,
        identity: Default::default(),
        messages: Default::default(),
        runtime: Default::default(),
        telemetry: qpx_core::config::TelemetryConfig {
            system_log: SystemLogConfig::default(),
            access_log: AccessLogConfig::default(),
            audit_log: AuditLogConfig::default(),
            metrics: None,
            otel: None,
            exporter: None,
        },
        security: qpx_core::config::SecurityConfig {
            auth: AuthConfig {
                users: Vec::new(),
                ldap: None,
            },
            identity_sources: Vec::new(),
            decisions: qpx_core::config::DecisionConfig {
                services: Vec::new(),
            },
            destination: Default::default(),
            named_sets: Vec::new(),
            upstream_trust_profiles: Vec::new(),
        },
        http: qpx_core::config::HttpGlobalConfig::default(),
        traffic: qpx_core::config::TrafficConfig::default(),
        acme: None,
        edges: Vec::new(),
        upstreams: Vec::new(),
        caches: Vec::new(),
    }
}

fn push_ingress(config: &mut Config, edge: IngressEdgeConfig) {
    config
        .edges
        .push(qpx_core::config::EdgeConfig::Forward(edge));
}

fn push_reverse(config: &mut Config, edge: ReverseEdgeConfig) {
    config
        .edges
        .push(qpx_core::config::EdgeConfig::Reverse(edge));
}

fn ingress_mut(config: &mut Config, idx: usize) -> &mut IngressEdgeConfig {
    config.ingress_edges_mut().nth(idx).expect("ingress edge")
}

fn ingress(config: &Config, idx: usize) -> &IngressEdgeConfig {
    config.ingress_edges().nth(idx).expect("ingress edge")
}

fn reverse_mut(config: &mut Config, idx: usize) -> &mut ReverseEdgeConfig {
    config.reverse_edges_mut().nth(idx).expect("reverse edge")
}

fn allow_action() -> ActionConfig {
    ActionConfig {
        kind: ActionKind::Direct,
        upstream: None,
        local_response: None,
    }
}

fn reverse_route(name: &str) -> ReverseRouteConfig {
    ReverseRouteConfig {
        name: Some(name.to_string()),
        r#match: MatchConfig::default(),
        target: ReverseRouteTargetConfig::Upstream {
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
        http: Some(HttpPolicyConfig {
            response_rules: Vec::new(),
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
    }
}

fn reverse_edge(route: ReverseRouteConfig) -> ReverseEdgeConfig {
    ReverseEdgeConfig {
        name: "reverse_edges".to_string(),
        listen: "127.0.0.1:19090".to_string(),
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
        routes: vec![route],
        tls_passthrough_routes: Vec::new(),
    }
}

fn single_reverse_route_flags(config: Config) -> PlanFlags {
    let runtime = Runtime::new(config).expect("runtime");
    let state = runtime.state();
    match state.plan.edges.as_ref() {
        [CompiledEdge::Reverse(edge)] => edge.routes[0].plan.flags,
        edges => panic!("expected one reverse_edges edge, got {}", edges.len()),
    }
}

fn single_reverse_route_plan(config: Config) -> ExecutionPlan {
    let runtime = Runtime::new(config).expect("runtime");
    let state = runtime.state();
    match state.plan.edges.as_ref() {
        [CompiledEdge::Reverse(edge)] => edge.routes[0].plan.clone(),
        edges => panic!("expected one reverse_edges edge, got {}", edges.len()),
    }
}

#[test]
fn combined_access_log_does_not_enable_destination_traces() {
    let mut config = base_config();
    config.telemetry.access_log.output.enabled = true;
    config.telemetry.access_log.output.format = "combined".to_string();
    let runtime = Runtime::new(config).expect("runtime");

    assert!(!runtime.state().destination_trace_enabled());
}

#[test]
fn structured_access_log_enables_destination_traces() {
    let mut config = base_config();
    config.telemetry.access_log.output.enabled = true;
    config.telemetry.access_log.output.format = "json".to_string();
    let runtime = Runtime::new(config).expect("runtime");

    assert!(runtime.state().destination_trace_enabled());
}

fn temp_named_set_file(name: &str, contents: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("qpx-{name}-{unique}.txt"));
    fs::write(&path, contents).expect("write named set file");
    path
}

#[cfg(unix)]
fn temp_exporter_shm_path(name: &str) -> String {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    std::env::temp_dir()
        .join(format!("qpx-{name}-{unique}.shm"))
        .to_string_lossy()
        .into_owned()
}

#[cfg(feature = "http3")]
#[test]
fn clamped_seconds_duration_is_stable_under_the_timer_clamp() {
    let cap = MAX_TIMER_DURATION;
    let above_cap = cap.as_secs() + 24 * 60 * 60;
    let effective = clamped_seconds_duration(above_cap);
    assert_eq!(
        effective, cap,
        "configured intervals above the timer limit must be clamped once"
    );
    assert_eq!(
        clamp_timer_duration(effective),
        effective,
        "activity resets must reuse the same effective interval"
    );
    assert_eq!(
        clamped_seconds_duration(30 * 60),
        Duration::from_secs(30 * 60),
        "ordinary configured intervals must be unchanged"
    );
    assert_eq!(
        clamped_seconds_duration(0),
        Duration::from_secs(1),
        "zero must keep the nonzero floor"
    );
}

#[tokio::test(start_paused = true)]
async fn runtime_cache_writeback_concurrency_limits_admission_through_construction() {
    use std::collections::HashMap;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tokio::sync::Notify;

    use qpx_core::http_message::{Request as OwnerRequest, Response as OwnerResponse};
    use qpx_http::body::{Body, to_bytes};
    use qpxd_cache::{CacheBackend, CacheRequestKey, CacheStoreContext, CacheStoreTiming};

    struct CountingBackend {
        body_writes: AtomicUsize,
        body_write_completed: Notify,
    }

    #[async_trait::async_trait]
    impl CacheBackend for CountingBackend {
        async fn get(&self, _namespace: &str, _key: &str) -> anyhow::Result<Option<bytes::Bytes>> {
            Ok(None)
        }

        async fn get_many(
            &self,
            _namespace: &str,
            keys: &[String],
        ) -> anyhow::Result<Vec<Option<bytes::Bytes>>> {
            Ok(vec![None; keys.len()])
        }

        async fn put(
            &self,
            _namespace: &str,
            _key: &str,
            _value: &[u8],
            _ttl_secs: u64,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn put_object_stream(
            &self,
            _namespace: &str,
            _key: &str,
            body: Body,
            _max_body_bytes: usize,
            body_read_timeout: Duration,
            _ttl_secs: u64,
        ) -> anyhow::Result<u64> {
            let bytes = tokio::time::timeout(body_read_timeout, to_bytes(body))
                .await
                .map_err(|_| anyhow::anyhow!("backend body read timed out"))??;
            self.body_writes.fetch_add(1, Ordering::SeqCst);
            self.body_write_completed.notify_one();
            Ok(bytes.len() as u64)
        }

        async fn delete(&self, _namespace: &str, _key: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn cacheable_response(body: Body, content_length: Option<usize>) -> OwnerResponse<Body> {
        let mut builder = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("cache-control", "public, max-age=60");
        if let Some(len) = content_length {
            builder = builder.header("content-length", len.to_string());
        }
        OwnerResponse::from_http(builder.body(body).expect("cacheable response"))
    }

    fn get_request(path: &str) -> OwnerRequest<()> {
        OwnerRequest::from_http(
            http::Request::builder()
                .method(http::Method::GET)
                .uri(format!("http://example.test{path}"))
                .header("host", "example.test")
                .body(())
                .expect("cache request"),
        )
    }

    let mut config = base_config();
    config.runtime.cache_writeback_concurrency = 1;
    let state = RuntimeState::build(config).expect("runtime state builds");

    let backend = Arc::new(CountingBackend {
        body_writes: AtomicUsize::new(0),
        body_write_completed: Notify::new(),
    });
    let backends: HashMap<String, Arc<dyn CacheBackend>> = HashMap::from([(
        "counting".to_string(),
        backend.clone() as Arc<dyn CacheBackend>,
    )]);
    let policy = CachePolicyConfig {
        enabled: true,
        backend: "counting".to_string(),
        namespace: Some("test".to_string()),
        default_ttl_secs: Some(30),
        max_object_bytes: 1024 * 1024,
        allow_set_cookie_store: false,
        allow_authorization_without_vary_store: false,
        target_cdn_cache_control: false,
        enable_cache_groups: false,
        enable_partial_responses: false,
    };
    let timeout = Duration::from_secs(5);

    // The first response uses a pending channel body, so its admitted writeback
    // keeps the sole configured permit until the body is produced and drained.
    let (mut first_sender, first_source) = Body::channel();
    let first_request = get_request("/runtime-writeback-first");
    let first_key = CacheRequestKey::for_lookup(&first_request, "http")
        .expect("first key")
        .expect("first key present");
    let first_pending = qpxd_cache::maybe_store(
        &first_request,
        &first_key,
        &policy,
        cacheable_response(first_source, None),
        CacheStoreContext {
            timing: CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: timeout,
                request_collapse_guard: None,
            },
            writeback_admission: &state.cache.writeback_admission,
            backends: &backends,
        },
    )
    .await
    .expect("first store admitted");

    let second_request = get_request("/runtime-writeback-second");
    let second_key = CacheRequestKey::for_lookup(&second_request, "http")
        .expect("second key")
        .expect("second key present");
    let second_pending = qpxd_cache::maybe_store(
        &second_request,
        &second_key,
        &policy,
        cacheable_response(Body::from("second-body"), Some("second-body".len())),
        CacheStoreContext {
            timing: CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: timeout,
                request_collapse_guard: None,
            },
            writeback_admission: &state.cache.writeback_admission,
            backends: &backends,
        },
    )
    .await
    .expect("second store attempt");
    let second_body = to_bytes(second_pending.into_head_and_body().1)
        .await
        .expect("drain second body");
    assert_eq!(second_body.as_ref(), b"second-body");
    // Paused Tokio time advances this negative deadline without wall-clock delay.
    // A wrongly admitted writeback signals as soon as its body reaches the backend.
    assert!(
        tokio::time::timeout(
            Duration::from_secs(1),
            backend.body_write_completed.notified()
        )
        .await
        .is_err(),
        "saturated writeback must skip the backend body write"
    );
    assert_eq!(backend.body_writes.load(Ordering::SeqCst), 0);

    first_sender
        .send_data(bytes::Bytes::from_static(b"first-body"))
        .await
        .expect("provide first body");
    drop(first_sender);
    let first_body = to_bytes(first_pending.into_head_and_body().1)
        .await
        .expect("drain first body");
    assert_eq!(first_body.as_ref(), b"first-body");
    tokio::time::timeout(timeout, backend.body_write_completed.notified())
        .await
        .expect("draining the first body must complete the single admitted backend body write");
    assert_eq!(
        backend.body_writes.load(Ordering::SeqCst),
        1,
        "exactly one admitted writeback must reach the backend"
    );
}

mod drain;
mod hot_reload;
mod hot_reload_tail_tests;
mod named_sets;
mod plan;
