use super::*;
use qpx_core::http_message::OrdinaryHeaderMut;

#[cfg(test)]
mod cache_hit;

#[cfg(test)]
mod request_wire;

#[cfg(test)]
mod routing;

/// Wait for a background cache writeback to publish the hot entry.
///
/// The writeback runs in a detached task that streams the mirrored body
/// into the disk backend and commits a redb index (the fixture's commit
/// lock has a 1.5s timeout per attempt). Under the all-features parallel
/// test load the whole pipeline can take longer than a short fixed poll,
/// so bound the wait by wall-clock time instead of a tight iteration count.
/// Returning `None` after the deadline keeps the fail-closed expectation.
async fn wait_for_published_raw_cache_hit(fast: &CacheHitFastPath) -> Option<OwnerResponse<Body>> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if let Some(response) = try_raw_cache_hit_response(fast) {
            return Some(response);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// The content-length field lines of a serialized request head.
///
/// The field's name is matched case-insensitively, as HTTP requires,
/// and the carriage return of the line ending is not part of the
/// value.
fn content_length_lines(head: &str) -> Vec<String> {
    head.lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_string)
        .collect()
}

fn prepare_test_head<'a>(
    reverse: &ReloadableReverse,
    conn: &ReverseConnInfo,
    raw_head: &[u8],
    cache: &'a mut RawHttp1ConnectionCache,
) -> Option<&'a PreparedRawHttp1Request> {
    let mut headers = [httparse::EMPTY_HEADER; 4];
    let mut parsed = httparse::Request::new(&mut headers);
    assert!(parsed.parse(raw_head).expect("parse head").is_complete());
    prepare_raw_http1_request(
        reverse,
        conn,
        RawHttp1RequestView {
            raw_head,
            method: parsed.method.expect("method"),
            target: parsed.path.expect("target"),
            version: parsed.version.expect("version"),
            headers: parsed.headers,
        },
        cache,
    )
}

fn build_cache_hit_reverse_fixture(
    upstream_addr: std::net::SocketAddr,
    cache_dir: &std::path::Path,
) -> crate::reverse::ReloadableReverse {
    use qpx_core::config::{
        CacheBackendConfig, CachePolicyConfig, Config, ReverseEdgeConfig, ReverseRouteConfig,
        ReverseRouteTargetConfig, UpstreamConfig,
    };

    let route = ReverseRouteConfig {
        name: Some("route".to_string()),
        r#match: Default::default(),
        target: ReverseRouteTargetConfig::Upstream {
            upstreams: vec!["upstream".to_string()],
            lb: "round_robin".to_string(),
        },
        mirrors: Vec::new(),
        headers: None,
        timeout_ms: None,
        health_check: None,
        cache: Some(CachePolicyConfig {
            enabled: true,
            backend: "disk".to_string(),
            namespace: Some("ns".to_string()),
            default_ttl_secs: Some(600),
            max_object_bytes: 1024 * 1024,
            allow_set_cookie_store: false,
            allow_authorization_without_vary_store: false,
            target_cdn_cache_control: false,
            enable_cache_groups: false,
            enable_partial_responses: false,
        }),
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
    let reverse_cfg = ReverseEdgeConfig {
        name: "test".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: None,
        http3: None,
        xdp: None,
        enforce_sni_host_match: false,
        sni_host_exceptions: Vec::new(),
        policy_context: None,
        connection_filter: Vec::new(),
        destination_resolution: None,
        streaming: None,
        grpc: None,
        sse: None,
        routes: vec![route],
        tls_passthrough_routes: Vec::new(),
    };
    let upstream_cfg = UpstreamConfig {
        name: "upstream".to_string(),
        url: format!("http://{upstream_addr}"),
        tls_trust_profile: None,
        tls_trust: None,
        discovery: None,
        resilience: None,
    };
    let config = Config {
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        upstreams: vec![upstream_cfg],
        caches: vec![CacheBackendConfig {
            writer_mode: Default::default(),
            commit_lock_stripes: 64,
            name: "disk".to_string(),
            kind: "disk".to_string(),
            endpoint: String::new(),
            path: Some(cache_dir.to_string_lossy().to_string()),
            max_bytes: Some(64 * 1024 * 1024),
            sweep_interval_secs: 60,
            timeout_ms: 1500,
            writer_lease_ttl_ms: 5_000,
            allow_local_only_remote_coordination: false,
            max_object_bytes: 1024 * 1024,
            auth_header_env: None,
        }],
        ..Config::default()
    };
    let runtime = crate::runtime::Runtime::new(config).expect("runtime");
    crate::reverse::ReloadableReverse::new(
        reverse_cfg,
        runtime,
        Arc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse")
}

fn prepared_raw_request<'a>(
    reverse: &'a crate::reverse::ReloadableReverse,
    conn: &'a ReverseConnInfo,
    connection_cache: &'a mut RawHttp1ConnectionCache,
) -> &'a PreparedRawHttp1Request {
    let headers = [httparse::Header {
        name: "Host",
        value: b"bench.local",
    }];
    let raw_head: &[u8] = b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\n\r\n";
    let view = RawHttp1RequestView {
        raw_head,
        method: "GET",
        target: "/bench-1",
        version: 1,
        headers: &headers,
    };
    prepare_raw_http1_request(reverse, conn, view, connection_cache).expect("prepared raw request")
}

async fn dispatch_prepared(
    prepared: &PreparedRawHttp1Request,
    reverse: &crate::reverse::ReloadableReverse,
    conn: &ReverseConnInfo,
    session: &mut crate::upstream::origin::PreparedPlainHttp1Session,
    pending_timeout: &mut ReusablePendingTimeout<'_>,
) -> PreparedRawHttp1Response {
    dispatch_prepared_raw_http1_request(prepared, reverse, conn, session, pending_timeout, None)
        .await
        .expect("dispatch")
}
