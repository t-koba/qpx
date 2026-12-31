use super::*;

#[test]
fn canonical_schema_runtime_accepts_serde_values_and_defaults() {
    for runtime in [
        serde_json::json!({}),
        serde_json::json!({
            "worker_threads": null,
            "max_blocking_threads": null,
            "acceptor_tasks_per_listener": null,
            "max_concurrent_connections": 1,
            "upstream_http_timeout_ms": 1,
            "h2_server_max_concurrent_streams": u32::MAX,
            "tcp_backlog": 1,
            "h3_allow_connection_migration": true,
            "trace_enabled": false,
            "trace_reflect_all_headers": true,
            "reuse_port": false,
            "transparent_udp_max_active_lanes": 32,
            "transparent_udp_max_pending_datagrams": 128,
            "transparent_udp_max_pending_per_lane": 8,
            "unknown_length_exact_size": "buffer",
            "h3_request_body_drain": {
                "mode": "best_effort", "max_concurrent": 1, "timeout_ms": 1
            },
            "sse": {"flush_policy": "batched", "disable_compression": true}
        }),
        serde_json::json!({
            "worker_threads": 1,
            "max_blocking_threads": usize::MAX,
            "acceptor_tasks_per_listener": 1,
            "tcp_backlog": i32::MAX,
            "unknown_length_exact_size": "reject",
            "h3_request_body_drain": {"mode": "abort"},
            "sse": {}
        }),
        serde_json::json!({"h3_request_body_drain": {"mode": "bounded"}}),
    ] {
        let config = serde_json::json!({"edges": [], "runtime": runtime});
        assert_schema_and_serde_agree(&config, true);
    }
    for runtime in [
        serde_json::json!({"worker_threads": "auto"}),
        serde_json::json!({"max_concurrent_connections": null}),
        serde_json::json!({"max_concurrent_connections": -1}),
        serde_json::json!({"upstream_http_timeout_ms": 1.5}),
        serde_json::json!({"cache_writeback_concurrency": null}),
        serde_json::json!({"cache_writeback_concurrency": "16"}),
        serde_json::json!({"h2_server_max_concurrent_streams": u64::from(u32::MAX) + 1}),
        serde_json::json!({"tcp_backlog": i64::from(i32::MIN) - 1}),
        serde_json::json!({"tcp_backlog": i64::from(i32::MAX) + 1}),
        serde_json::json!({"trace_enabled": "yes"}),
        serde_json::json!({"unknown_length_exact_size": "ignore"}),
        serde_json::json!({"h3_request_body_drain": null}),
        serde_json::json!({"h3_request_body_drain": {"mode": "unbounded"}}),
        serde_json::json!({"h3_request_body_drain": {"max_concurrent": -1}}),
        serde_json::json!({"h3_request_body_drain": {"timeout_ms": "fast"}}),
        serde_json::json!({"h3_request_body_drain": {"future_field": true}}),
        serde_json::json!({"sse": null}),
        serde_json::json!({"sse": {"flush_policy": "immediate"}}),
        serde_json::json!({"sse": {"future_field": true}}),
    ] {
        let config = serde_json::json!({"edges": [], "runtime": runtime});
        assert_schema_and_serde_agree(&config, false);
    }
}

#[test]
fn canonical_schema_runtime_rejects_unknown_keys_like_loader() {
    // The loader rejects unknown keys via serde_ignored (load.rs), so the
    // schema must reject unknown runtime keys too; otherwise schema-valid
    // configs fail to boot. Nested runtime objects (h3_request_body_drain,
    // sse) already reject unknown fields in both schema and serde.
    let config =
        serde_json::json!({"edges": [], "runtime": {"future_runtime_field": {"enabled": true}}});
    assert_bounds_agree(&config, false);
}

#[test]
fn canonical_schema_runtime_bounds_match_loader() {
    // Every runtime field the loader rejects at 0 ("must be >= 1" in
    // validate/core.rs) must also reject 0/-1 in the canonical schema;
    // otherwise schema consumers accept configs the daemon refuses.
    const FIELDS: &[&str] = &[
        "acceptor_tasks_per_listener",
        "body_channel_capacity",
        "datagram_channel_capacity",
        "transparent_udp_max_active_lanes",
        "transparent_udp_max_pending_datagrams",
        "transparent_udp_max_pending_per_lane",
        "h2_server_max_concurrent_streams",
        "h2_server_max_header_list_size_bytes",
        "h3_origin_pool_max_connections_per_origin",
        "h3_origin_pool_max_inflight_streams_per_connection",
        "h3_read_timeout_ms",
        "h3_send_window_bytes",
        "http1_max_header_bytes",
        "http_header_read_timeout_ms",
        "max_blocking_threads",
        "max_concurrent_connections",
        "nameserver_cache_ttl_secs",
        "dns_query_timeout_ms",
        "dns_ttl_fallback_secs",
        "connect_handshake_timeout_ms",
        "idle_timeout_ms",
        "rate_limit_entry_ttl_secs",
        "max_connection_duration_ms",
        "max_upstream_connection_duration_ms",
        "max_ftp_concurrency",
        "max_grpc_message_bytes",
        "max_grpc_stream_duration_ms",
        "max_grpc_web_trailer_bytes",
        "max_h3_request_body_bytes",
        "max_h3_response_body_bytes",
        "max_h3_streams_per_connection",
        "max_observed_request_body_bytes",
        "max_observed_response_body_bytes",
        "max_reverse_retry_template_body_bytes",
        "tcp_backlog",
        "tls_peek_timeout_ms",
        "tunnel_idle_timeout_ms",
        "shutdown_drain_deadline_secs",
        "upgrade_drain_deadline_secs",
        "upgrade_wait_timeout_ms",
        "upstream_http_timeout_ms",
        "upstream_max_idle_connections_per_origin",
        "upstream_proxy_max_concurrent_per_endpoint",
        "worker_threads",
    ];
    for field in FIELDS {
        for value in [serde_json::json!(0), serde_json::json!(-1)] {
            let config = serde_json::json!({"edges": [], "runtime": {(*field): value}});
            assert_schema(&config, false);
        }
        let config = serde_json::json!({"edges": [], "runtime": {(*field): 1}});
        assert_schema_and_serde_agree(&config, true);
    }
    // metrics.max_concurrent_connections carries the same loader bound.
    for (value, valid) in [(0, false), (1, true)] {
        let config = serde_json::json!({
            "edges": [],
            "telemetry": {"metrics": {"listen": "127.0.0.1:9090", "max_concurrent_connections": value}}
        });
        assert_schema(&config, valid);
        if valid {
            assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
        }
    }

    // Protocol controls are bounded more tightly than plain integer ranges
    // (validate/core.rs).

    // The loader (validate/core.rs) bounds these protocol controls more
    // tightly than plain integer ranges: h3_max_uni_streams >= 3 (control +
    // two QPACK streams) and <= u32::MAX, QUIC receive windows are 62-bit
    // varints (1..=2^62-1), and HTTP/2 initial windows are signed 31-bit
    // (1..=2^31-1). The exported schema must reject the same out-of-range
    // values, otherwise schema-valid configs fail to boot.
    // (field, below-min invalid, min valid, max valid, above-max invalid)
    let cases: &[(&str, u64, u64, u64, u64)] = &[
        (
            "h3_max_uni_streams",
            2,
            3,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
        ),
        (
            "h3_stream_receive_window_bytes",
            0,
            1,
            (1_u64 << 62) - 1,
            1_u64 << 62,
        ),
        (
            "h3_connection_receive_window_bytes",
            0,
            1,
            (1_u64 << 62) - 1,
            1_u64 << 62,
        ),
        (
            "h3_max_field_section_size_bytes",
            0,
            1,
            (1_u64 << 62) - 1,
            1_u64 << 62,
        ),
        (
            "h2_initial_stream_window_size_bytes",
            0,
            1,
            u64::from((1_u32 << 31) - 1),
            1_u64 << 31,
        ),
        (
            "h2_initial_connection_window_size_bytes",
            0,
            1,
            u64::from((1_u32 << 31) - 1),
            1_u64 << 31,
        ),
    ];
    // Nested h3_request_body_drain fields carry the same loader bounds.
    for field in ["max_concurrent", "timeout_ms"] {
        for (value, valid) in [(0_u64, false), (1_u64, true)] {
            let config = serde_json::json!({"edges": [], "runtime": {"h3_request_body_drain": {field: value}}});
            assert_bounds_agree(&config, valid);
        }
    }
    for &(field, below, min, max, above) in cases {
        for (value, valid) in [(below, false), (min, true), (max, true), (above, false)] {
            let config = serde_json::json!({"edges": [], "runtime": {field: value}});
            assert_schema(&config, valid);
            // Exercise the real loader (serde + validate_config), not just
            // deserialization: schema and loader must agree at every bound.
            assert_loader(&config, valid);
        }
    }

    // Loader caps (validate/core.rs): observed/retry body bytes at 64 MiB,
    // gRPC trailer bytes at 1 MiB, gRPC stream duration at 30 days. The
    // schema previously allowed usize/u64::MAX for all of them.

    // Loader caps (validate/core.rs): observed/retry body bytes at 64 MiB,
    // gRPC trailer bytes at 1 MiB, gRPC stream duration at 30 days. The
    // schema previously allowed usize/u64::MAX for all of them.
    let cases: &[(&str, u64)] = &[
        (
            "max_reverse_retry_template_body_bytes",
            crate::config::MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES as u64,
        ),
        (
            "max_observed_request_body_bytes",
            crate::config::MAX_OBSERVED_BODY_BYTES as u64,
        ),
        (
            "max_observed_response_body_bytes",
            crate::config::MAX_OBSERVED_BODY_BYTES as u64,
        ),
        (
            "max_grpc_web_trailer_bytes",
            crate::config::MAX_GRPC_WEB_TRAILER_BYTES,
        ),
        (
            "max_grpc_stream_duration_ms",
            crate::config::MAX_GRPC_STREAM_DURATION_MS,
        ),
    ];
    for &(field, max) in cases {
        for (value, valid) in [(max, true), (max + 1, false)] {
            let config = serde_json::json!({"edges": [], "runtime": {field: value}});
            assert_bounds_agree(&config, valid);
        }
    }

    // cache_writeback_concurrency defaults to 16 and is capped; the loader
    // reports the field path when it rejects a value.

    let validator = validator();
    let base = serde_json::json!({"edges": [{
        "kind": "forward", "name": "forward", "listen": "127.0.0.1:18080",
        "default_action": {"type": "direct"}
    }]});
    let runtime_with =
        |capacity| Some(serde_json::json!({"cache_writeback_concurrency": capacity}));
    for (runtime, expected) in [
        (None, Some(16)),
        (Some(serde_json::json!({})), Some(16)),
        (runtime_with(1), Some(1)),
        (runtime_with(32), Some(32)),
        (
            runtime_with(MAX_CACHE_WRITEBACK_CONCURRENCY),
            Some(MAX_CACHE_WRITEBACK_CONCURRENCY),
        ),
        (runtime_with(0), None),
        (runtime_with(MAX_CACHE_WRITEBACK_CONCURRENCY + 1), None),
    ] {
        let mut config = base.clone();
        if let Some(runtime) = runtime {
            config["runtime"] = runtime;
        }
        assert_eq!(validator.is_valid(&config), expected.is_some(), "{config}");
        let loaded = load_config_value(serde_yaml::to_value(config).unwrap(), "cache runtime test");
        if let Some(expected) = expected {
            assert_eq!(
                loaded.unwrap().runtime.cache_writeback_concurrency,
                expected
            );
        } else {
            let error = loaded.unwrap_err().to_string();
            assert!(
                error.contains("runtime.cache_writeback_concurrency"),
                "{error}"
            );
        }
    }
}

#[test]
fn canonical_schema_conditional_bounds_match_loader_gating() {
    // Loader truth: the reverse-HTTP3 passthrough limits apply only when the
    // reverse http3 section is enabled (validate/reverse.rs), and the
    // exporter limits only when exporter.enabled
    // (validate/observability.rs returns early otherwise). Absent `enabled`
    // serde-defaults to false, so the schema encodes these as base minimum 0
    // plus if/then on `enabled == true`. Log output rotation_count is
    // validated unconditionally, so its minimum 1 stays unconditional.

    // --- exporter: disabled (or absent `enabled`) accepts 0s in both ---
    for exporter in [
        serde_json::json!({
            "enabled": false,
            "shm_size_mb": 0,
            "max_queue_events": 0,
            "capture": {"max_chunk_bytes": 0},
        }),
        serde_json::json!({
            "shm_size_mb": 0,
            "max_queue_events": 0,
            "capture": {"max_chunk_bytes": 0},
        }),
    ] {
        let config = serde_json::json!({"edges": [], "telemetry": {"exporter": exporter}});
        assert_bounds_agree(&config, true);
    }

    // --- exporter: enabled accepts 1s in both ---
    let enabled_ones = serde_json::json!({
        "edges": [],
        "telemetry": {"exporter": {
            "enabled": true,
            "shm_size_mb": 1,
            "max_queue_events": 1,
            "capture": {"max_chunk_bytes": 1},
        }},
    });
    assert_bounds_agree(&enabled_ones, true);

    // --- exporter: enabled rejects each 0 in both ---
    for (_label, exporter) in [
        (
            "shm_size_mb",
            serde_json::json!({"enabled": true, "shm_size_mb": 0}),
        ),
        (
            "max_queue_events",
            serde_json::json!({"enabled": true, "max_queue_events": 0}),
        ),
        (
            "max_chunk_bytes",
            serde_json::json!({"enabled": true, "capture": {"max_chunk_bytes": 0}}),
        ),
    ] {
        let config = serde_json::json!({"edges": [], "telemetry": {"exporter": exporter}});
        assert_loader(&config, false);
    }

    // --- reverse http3: minimal reverse edge carrying an http3 section ---
    let reverse_edge_with_h3 = |h3: serde_json::Value| {
        serde_json::json!({
            "edges": [{
                "kind": "reverse",
                "name": "back",
                "listen": "127.0.0.1:18080",
                "routes": [{
                    "match": {"host": ["api.example.com"], "path": ["/api/*"]},
                    "target": {"type": "upstream", "upstreams": ["http://127.0.0.1:8080"]},
                }],
                "http3": h3,
            }],
        })
    };
    let passthrough_zeros = serde_json::json!({
        "passthrough_max_sessions": 0,
        "passthrough_idle_timeout_secs": 0,
        "passthrough_max_new_sessions_per_sec": 0,
        "passthrough_min_client_bytes": 0,
        "passthrough_max_amplification": 0,
    });
    let passthrough_ones = serde_json::json!({
        "passthrough_max_sessions": 1,
        "passthrough_idle_timeout_secs": 1,
        "passthrough_max_new_sessions_per_sec": 1,
        "passthrough_min_client_bytes": 1,
        "passthrough_max_amplification": 1,
    });

    // Disabled http3 accepts 0s in both.
    let mut disabled_h3 = passthrough_zeros.clone();
    disabled_h3["enabled"] = serde_json::json!(false);
    let config = reverse_edge_with_h3(disabled_h3);
    assert_bounds_agree(&config, true);

    // Absent `enabled` (serde default false) accepts 0 in both.
    let config = reverse_edge_with_h3(serde_json::json!({"passthrough_max_sessions": 0}));
    assert_bounds_agree(&config, true);

    // Enabled http3 accepts 1s in both.
    let mut enabled_h3 = passthrough_ones.clone();
    enabled_h3["enabled"] = serde_json::json!(true);
    let config = reverse_edge_with_h3(enabled_h3);
    assert_bounds_agree(&config, true);

    // Enabled http3 rejects each 0 in both.
    for field in [
        "passthrough_max_sessions",
        "passthrough_idle_timeout_secs",
        "passthrough_max_new_sessions_per_sec",
        "passthrough_min_client_bytes",
        "passthrough_max_amplification",
    ] {
        let mut h3 = passthrough_ones.clone();
        h3["enabled"] = serde_json::json!(true);
        h3[field] = serde_json::json!(0);
        let config = reverse_edge_with_h3(h3);
        assert_loader(&config, false);
    }

    // --- rotation_count stays unconditional in both ---
    for (value, valid) in [(0_u64, false), (1_u64, true)] {
        for log in ["access_log", "audit_log"] {
            let config =
                serde_json::json!({"edges": [], "telemetry": {log: {"rotation_count": value}}});
            assert_loader(&config, valid);
        }
    }
}
