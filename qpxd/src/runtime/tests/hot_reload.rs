use super::*;

#[test]
fn hot_reload_allows_rule_updates_without_topology_change() {
    let mut old = base_config();
    push_ingress(
        &mut old,
        IngressEdgeConfig {
            name: "forward".to_string(),
            mode: IngressEdgeMode::Forward,
            listen: "127.0.0.1:18080".to_string(),
            default_action: allow_action(),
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
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            http_modules: Vec::new(),
        },
    );

    let mut new = old.clone();
    ingress_mut(&mut new, 0).rules.push(RuleConfig {
        name: "allow-example".to_string(),
        r#match: Some(MatchConfig {
            host: vec!["example.com".to_string()],
            ..Default::default()
        }),
        auth: None,
        action: Some(allow_action()),
        headers: None,
        rate_limit: None,
    });

    ensure_hot_reload_compatible(&old, &new).expect("rule update should be reload-safe");
}

#[test]
fn hot_reload_requires_server_restart_for_listener_topology_change() {
    let mut old = base_config();
    push_ingress(
        &mut old,
        IngressEdgeConfig {
            name: "forward".to_string(),
            mode: IngressEdgeMode::Forward,
            listen: "127.0.0.1:18080".to_string(),
            default_action: allow_action(),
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
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            http_modules: Vec::new(),
        },
    );

    let mut new = old.clone();
    ingress_mut(&mut new, 0).listen = "127.0.0.1:18081".to_string();
    ensure_hot_reload_compatible(&old, &new)
        .expect("listener topology change should be reload-safe with server restart");
    assert!(requires_server_restart(&old, &new));
}

#[cfg(feature = "http3-backend-qpx")]
fn h3_connect_tcp_config() -> Config {
    qpx_core::config::load_config_value(
        serde_yaml::from_str(
            r#"
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:8080
  default_action:
    type: direct
  connect_tcp:
    enabled: true
  http3:
    enabled: true
    listen: 127.0.0.1:8443
"#,
        )
        .expect("yaml"),
        "hot reload CONNECT-TCP transport test",
    )
    .expect("config")
}

#[cfg(feature = "http3-backend-qpx")]
#[test]
fn hot_reload_restarts_when_h3_connect_tcp_transport_switch_changes() {
    let automatic = h3_connect_tcp_config();
    assert!(!requires_server_restart(&automatic, &automatic));

    let mut disabled = automatic.clone();
    ingress_mut(&mut disabled, 0)
        .http3
        .as_mut()
        .expect("HTTP/3 config")
        .connect_tcp_enabled = Some(false);
    ensure_hot_reload_compatible(&automatic, &disabled)
        .expect("transport switch is reload-safe with listener restart");
    assert!(requires_server_restart(&automatic, &disabled));
    assert!(requires_server_restart(&disabled, &automatic));

    let mut explicitly_enabled = automatic.clone();
    ingress_mut(&mut explicitly_enabled, 0)
        .http3
        .as_mut()
        .expect("HTTP/3 config")
        .connect_tcp_enabled = Some(true);
    assert!(!requires_server_restart(&automatic, &explicitly_enabled));
}

#[cfg(feature = "http3-backend-qpx")]
#[test]
fn hot_reload_tracks_only_effective_h3_connect_tcp_policy() {
    let original = h3_connect_tcp_config();
    let mut active_policy_changed = original.clone();
    ingress_mut(&mut active_policy_changed, 0)
        .connect_tcp
        .as_mut()
        .expect("shared CONNECT-TCP policy")
        .idle_timeout_secs += 1;
    ensure_hot_reload_compatible(&original, &active_policy_changed)
        .expect("active shared policy change is reload-safe with listener restart");
    assert!(requires_server_restart(&original, &active_policy_changed));
    assert!(requires_server_restart(&active_policy_changed, &original));

    let mut explicitly_disabled = original.clone();
    ingress_mut(&mut explicitly_disabled, 0)
        .http3
        .as_mut()
        .expect("HTTP/3 config")
        .connect_tcp_enabled = Some(false);
    let mut ignored_policy_changed = explicitly_disabled.clone();
    ingress_mut(&mut ignored_policy_changed, 0)
        .connect_tcp
        .as_mut()
        .expect("shared CONNECT-TCP policy")
        .idle_timeout_secs += 1;
    ensure_hot_reload_compatible(&explicitly_disabled, &ignored_policy_changed)
        .expect("H2-only policy update remains in-place when H3 CONNECT-TCP is disabled");
    assert!(!requires_server_restart(
        &explicitly_disabled,
        &ignored_policy_changed
    ));

    let mut root_disabled = original.clone();
    ingress_mut(&mut root_disabled, 0)
        .connect_tcp
        .as_mut()
        .expect("shared CONNECT-TCP policy")
        .enabled = false;
    let mut ignored_disabled_policy_changed = root_disabled.clone();
    ingress_mut(&mut ignored_disabled_policy_changed, 0)
        .connect_tcp
        .as_mut()
        .expect("shared CONNECT-TCP policy")
        .idle_timeout_secs += 1;
    assert!(!requires_server_restart(
        &root_disabled,
        &ignored_disabled_policy_changed
    ));
}

#[test]
fn hot_reload_requires_server_restart_for_reverse_http3_startup_change() {
    let mut old = base_config();
    push_reverse(
        &mut old,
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
            routes: vec![ReverseRouteConfig {
                name: Some("default".to_string()),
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
            }],
            tls_passthrough_routes: Vec::new(),
        },
    );

    let mut new = old.clone();
    reverse_mut(&mut new, 0).http3 = Some(qpx_core::config::ReverseHttp3Config {
        response_priority_enabled: false,
        enabled: true,
        listen: Some("127.0.0.1:19443".to_string()),
        passthrough_upstreams: Vec::new(),
        passthrough_max_sessions: 1024,
        passthrough_idle_timeout_secs: 30,
        passthrough_max_new_sessions_per_sec: 100,
        passthrough_min_client_bytes: 1024,
        passthrough_max_amplification: 3,
    });

    ensure_hot_reload_compatible(&old, &new)
        .expect("reverse_edges HTTP/3 startup change should be reload-safe with server restart");
    assert!(requires_server_restart(&old, &new));
}

#[test]
fn hot_reload_restarts_listeners_for_h3_transport_changes() {
    let old = base_config();
    assert!(!requires_server_restart(&old, &old));
    for field in 0..6 {
        let mut new = old.clone();
        match field {
            0 => new.runtime.h3_stream_receive_window_bytes += 1,
            1 => new.runtime.h3_connection_receive_window_bytes += 1,
            2 => new.runtime.h3_send_window_bytes += 1,
            3 => new.runtime.max_h3_streams_per_connection += 1,
            4 => new.runtime.h3_max_uni_streams += 1,
            _ => new.runtime.h3_allow_connection_migration = true,
        }
        ensure_hot_reload_compatible(&old, &new).expect("listener restart is reload-safe");
        assert!(requires_server_restart(&old, &new));
    }
}

#[test]
fn hot_reload_requires_server_restart_for_first_reverse_route() {
    let mut old = base_config();
    push_reverse(&mut old, reverse_edge(reverse_route("default")));
    reverse_mut(&mut old, 0).routes.clear();
    reverse_mut(&mut old, 0).http3 = Some(qpx_core::config::ReverseHttp3Config {
        response_priority_enabled: false,
        enabled: true,
        listen: None,
        passthrough_upstreams: vec!["h3-passthrough".to_string()],
        passthrough_max_sessions: 1024,
        passthrough_idle_timeout_secs: 30,
        passthrough_max_new_sessions_per_sec: 100,
        passthrough_min_client_bytes: 1024,
        passthrough_max_amplification: 3,
    });

    let mut new = old.clone();
    reverse_mut(&mut new, 0).routes = vec![reverse_route("default")];

    ensure_hot_reload_compatible(&old, &new)
        .expect("adding the first reverse route should be reload-safe with server restart");
    assert!(requires_server_restart(&old, &new));
}
