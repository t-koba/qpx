use super::*;

#[test]
fn canonical_schema_accepts_null_for_optional_root_state_dir() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({"state_dir": null, "edges": []});
    assert!(validator.is_valid(&config));
    assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
}

#[test]
fn canonical_schema_tracks_transport_independent_connect_tcp_configuration() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let valid = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:8080",
            "default_action": {"type": "direct"},
            "http3": {
                "enabled": true,
                "listen": "127.0.0.1:8443",
                "connect_udp": {"enabled": true}
            },
            "connect_tcp": {"enabled": true}
        }]
    });
    assert!(validator.is_valid(&valid), "schema rejected {valid}");
    assert!(serde_json::from_value::<crate::config::Config>(valid).is_ok());

    let removed_h3_field = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:8080",
            "default_action": {"type": "direct"},
            "http3": {
                "enabled": true,
                "listen": "127.0.0.1:8443",
                "connect_tcp": {"enabled": true}
            }
        }]
    });
    assert!(!validator.is_valid(&removed_h3_field));
    assert!(serde_json::from_value::<crate::config::Config>(removed_h3_field).is_err());

    for flag in [true, false] {
        let explicit = serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:8080",
                "default_action": {"type": "direct"},
                "connect_tcp": {"enabled": true},
                "http3": {
                    "enabled": true,
                    "listen": "127.0.0.1:8443",
                    "connect_tcp_enabled": flag
                }
            }]
        });
        assert!(validator.is_valid(&explicit), "schema rejected {explicit}");
        let loaded = serde_json::from_value::<crate::config::Config>(explicit).expect("config");
        let crate::config::EdgeConfig::Forward(edge) = &loaded.edges[0] else {
            panic!("forward edge");
        };
        assert_eq!(
            edge.http3
                .as_ref()
                .and_then(|http3| http3.connect_tcp_enabled),
            Some(flag)
        );
    }

    let unknown_connect_tcp_field = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:8080",
            "default_action": {"type": "direct"},
            "connect_tcp": {"enabled": true, "typo": true}
        }]
    });
    assert!(!validator.is_valid(&unknown_connect_tcp_field));
    assert!(serde_json::from_value::<crate::config::Config>(unknown_connect_tcp_field).is_err());
}

#[test]
fn canonical_schema_runtime_accepts_serde_values_and_defaults() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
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
            "unknown_length_exact_size": "buffer",
            "datagram_overflow_strategy": "drop_newest",
            "h3_request_body_drain": {
                "mode": "best_effort", "max_concurrent": 1, "timeout_ms": 1
            },
            "sse": {"flush_policy": "batched", "disable_compression": true},
            "future_runtime_field": {"enabled": true}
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
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
    }
}

#[test]
fn canonical_schema_runtime_rejects_malformed_known_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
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
        serde_json::json!({"datagram_overflow_strategy": "drop_oldest"}),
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
        assert!(!validator.is_valid(&config), "schema accepted {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_err());
    }
}

#[test]
fn canonical_schema_upgrade_drain_deadline_matches_loader_bounds() {
    // The schema must reject 0 exactly like the loader (>= 1 when set);
    // otherwise schema consumers accept a deadline the daemon refuses.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for runtime in [
        serde_json::json!({"upgrade_drain_deadline_secs": null}),
        serde_json::json!({"upgrade_drain_deadline_secs": 1}),
        serde_json::json!({"upgrade_drain_deadline_secs": 3600}),
    ] {
        let config = serde_json::json!({"edges": [], "runtime": runtime});
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
    }
    for runtime in [
        serde_json::json!({"upgrade_drain_deadline_secs": 0}),
        serde_json::json!({"upgrade_drain_deadline_secs": -1}),
    ] {
        let config = serde_json::json!({"edges": [], "runtime": runtime});
        assert!(!validator.is_valid(&config), "schema accepted {config}");
    }
}

#[test]
fn canonical_schema_minimums_match_loader_for_runtime_fields() {
    // Every runtime field the loader rejects at 0 ("must be >= 1" in
    // validate/core.rs) must also reject 0/-1 in the canonical schema;
    // otherwise schema consumers accept configs the daemon refuses.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    const FIELDS: &[&str] = &[
        "acceptor_tasks_per_listener",
        "body_channel_capacity",
        "datagram_channel_capacity",
        "h2_server_max_concurrent_streams",
        "h2_server_max_header_list_size_bytes",
        "h3_origin_pool_max_connections_per_origin",
        "h3_origin_pool_max_inflight_streams_per_connection",
        "h3_read_timeout_ms",
        "h3_send_window_bytes",
        "http_header_read_timeout_ms",
        "max_blocking_threads",
        "max_concurrent_connections",
        "max_connection_duration_ms",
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
        "upgrade_wait_timeout_ms",
        "upstream_http_timeout_ms",
        "upstream_max_idle_connections_per_origin",
        "upstream_proxy_max_concurrent_per_endpoint",
        "webtransport_datagram_channel_capacity",
        "webtransport_stream_channel_capacity",
        "worker_threads",
    ];
    for field in FIELDS {
        for value in [serde_json::json!(0), serde_json::json!(-1)] {
            let config = serde_json::json!({"edges": [], "runtime": {(*field): value}});
            assert!(!validator.is_valid(&config), "schema accepted {config}");
        }
        let config = serde_json::json!({"edges": [], "runtime": {(*field): 1}});
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
    }
    // metrics.max_concurrent_connections carries the same loader bound.
    for (value, valid) in [(0, false), (1, true)] {
        let config = serde_json::json!({
            "edges": [],
            "telemetry": {"metrics": {"listen": "127.0.0.1:9090", "max_concurrent_connections": value}}
        });
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "metrics config {config}"
        );
        if valid {
            assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
        }
    }
}

fn load_via_loader(
    config: &serde_json::Value,
) -> Result<crate::config::Config, crate::config::ConfigLoadError> {
    // load_config_value takes the YAML value type (same pattern as the
    // cache-runtime test below). The loader requires at least one edge, so
    // give schema-minimal configs a plain forward edge (validates cleanly).
    let mut config = config.clone();
    if config["edges"]
        .as_array()
        .is_some_and(|edges| edges.is_empty())
    {
        config["edges"] = serde_json::json!([{
            "kind": "forward", "name": "forward", "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"}
        }]);
    }
    crate::config::load_config_value(serde_yaml::to_value(config).unwrap(), "boundary test")
}

#[test]
fn canonical_schema_h2_h3_window_bounds_match_loader() {
    // The loader (validate/core.rs) bounds these protocol controls more
    // tightly than plain integer ranges: h3_max_uni_streams >= 3 (control +
    // two QPACK streams) and <= u32::MAX, QUIC receive windows are 62-bit
    // varints (1..=2^62-1), and HTTP/2 initial windows are signed 31-bit
    // (1..=2^31-1). The exported schema must reject the same out-of-range
    // values, otherwise schema-valid configs fail to boot.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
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
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "h3_request_body_drain.{field}={value} in {config}"
            );
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "h3_request_body_drain.{field}={value} loader agreement: {loaded:?}"
            );
        }
    }
    for &(field, below, min, max, above) in cases {
        for (value, valid) in [(below, false), (min, true), (max, true), (above, false)] {
            let config = serde_json::json!({"edges": [], "runtime": {field: value}});
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "{field}={value} in {config}"
            );
            // Exercise the real loader (serde + validate_config), not just
            // deserialization: schema and loader must agree at every bound.
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "{field}={value} loader agreement: {loaded:?}"
            );
        }
    }
}

#[test]
fn canonical_schema_runtime_maximums_match_loader() {
    // Loader caps (validate/core.rs): observed/retry body bytes at 64 MiB,
    // gRPC trailer bytes at 1 MiB, gRPC stream duration at 30 days. The
    // schema previously allowed usize/u64::MAX for all of them.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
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
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "{field}={value} in {config}"
            );
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "{field}={value} loader agreement: {loaded:?}"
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
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");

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
        assert!(validator.is_valid(&config), "schema rejected {config}");
        let loaded = load_via_loader(&config);
        assert!(
            loaded.is_ok(),
            "loader rejected disabled exporter {config}: {loaded:?}"
        );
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
    assert!(
        validator.is_valid(&enabled_ones),
        "schema rejected {enabled_ones}"
    );
    assert!(
        load_via_loader(&enabled_ones).is_ok(),
        "loader rejected {enabled_ones}"
    );

    // --- exporter: enabled rejects each 0 in both ---
    for (label, exporter) in [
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
        assert!(
            !validator.is_valid(&config),
            "schema accepted {label}=0 in {config}"
        );
        let loaded = load_via_loader(&config);
        assert!(loaded.is_err(), "loader accepted {label}=0 in {config}");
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
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(
        load_via_loader(&config).is_ok(),
        "loader rejected disabled http3 {config}"
    );

    // Absent `enabled` (serde default false) accepts 0 in both.
    let config = reverse_edge_with_h3(serde_json::json!({"passthrough_max_sessions": 0}));
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(
        load_via_loader(&config).is_ok(),
        "loader rejected absent-enabled http3 {config}"
    );

    // Enabled http3 accepts 1s in both.
    let mut enabled_h3 = passthrough_ones.clone();
    enabled_h3["enabled"] = serde_json::json!(true);
    let config = reverse_edge_with_h3(enabled_h3);
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(
        load_via_loader(&config).is_ok(),
        "loader rejected enabled http3 with 1s {config}"
    );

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
        assert!(
            !validator.is_valid(&config),
            "schema accepted {field}=0 in {config}"
        );
        let loaded = load_via_loader(&config);
        assert!(loaded.is_err(), "loader accepted {field}=0 in {config}");
    }

    // --- rotation_count stays unconditional in both ---
    for (value, valid) in [(0_u64, false), (1_u64, true)] {
        for log in ["access_log", "audit_log"] {
            let config =
                serde_json::json!({"edges": [], "telemetry": {log: {"rotation_count": value}}});
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "{log}.rotation_count={value} in {config}"
            );
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "{log}.rotation_count={value} loader agreement: {loaded:?}"
            );
        }
    }
}

#[test]
fn cache_writeback_concurrency_matches_schema_and_loader() {
    let schema = canonical_schema_value();
    let runtime_schema = &schema["$defs"]["runtimeConfig"]["properties"];
    assert_eq!(runtime_schema["cache_writeback_concurrency"]["default"], 16);
    let validator = jsonschema::validator_for(&schema).expect("canonical schema compiles");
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
fn canonical_schema_telemetry_matches_serde_contract() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let valid = serde_json::json!({
        "edges": [],
        "telemetry": {
            "system_log": {"format": "json"},
            "access_log": {
                "path": null,
                "redact": {"headers": ["authorization"], "future_field": true}
            },
            "audit_log": {"include": ["subject", "matched_route"]},
            "metrics": null,
            "otel": {
                "endpoint": null,
                "service_name": null,
                "redact": {"query_keys": ["token"]}
            },
            "exporter": {
                "capture": {
                    "plaintext": true,
                    "max_chunk_bytes": 4096,
                    "redact": {"json_paths": ["$.secret"]},
                    "future_field": true
                }
            }
        }
    });
    assert!(validator.is_valid(&valid));
    assert!(serde_json::from_value::<crate::config::Config>(valid).is_ok());

    let unknown_root_field = serde_json::json!({
        "edges": [],
        "telemetry": {"typo": true}
    });
    assert!(!validator.is_valid(&unknown_root_field));
    assert!(serde_json::from_value::<crate::config::Config>(unknown_root_field).is_err());

    let unknown_access_log_field = serde_json::json!({
        "edges": [],
        "telemetry": {"access_log": {"typo": true}}
    });
    assert!(!validator.is_valid(&unknown_access_log_field));
    assert!(serde_json::from_value::<crate::config::Config>(unknown_access_log_field).is_err());

    let missing_metrics_listener = serde_json::json!({
        "edges": [],
        "telemetry": {"metrics": {}}
    });
    assert!(!validator.is_valid(&missing_metrics_listener));
    assert!(serde_json::from_value::<crate::config::Config>(missing_metrics_listener).is_err());

    let malformed_nested_values = [
        serde_json::json!({
            "edges": [],
            "telemetry": {"access_log": {"redact": {"headers": false}}}
        }),
        serde_json::json!({
            "edges": [],
            "telemetry": {"otel": {"redact": {"headers": false}}}
        }),
        serde_json::json!({
            "edges": [],
            "telemetry": {"exporter": {"capture": {"plaintext": "yes"}}}
        }),
    ];
    for malformed in malformed_nested_values {
        assert!(!validator.is_valid(&malformed));
        assert!(serde_json::from_value::<crate::config::Config>(malformed).is_err());
    }
}

#[test]
fn canonical_schema_security_matches_serde_root_contract() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let valid = serde_json::json!({
        "edges": [],
        "security": {
            "auth": {},
            "identity_sources": [],
            "decisions": {},
            "destination": {},
            "named_sets": [],
            "upstream_trust_profiles": []
        }
    });
    assert!(validator.is_valid(&valid));
    assert!(serde_json::from_value::<crate::config::Config>(valid).is_ok());

    let unknown_root_field = serde_json::json!({
        "edges": [],
        "security": {"typo": true}
    });
    assert!(!validator.is_valid(&unknown_root_field));
    assert!(serde_json::from_value::<crate::config::Config>(unknown_root_field).is_err());

    let null_non_optional_field = serde_json::json!({
        "edges": [],
        "security": {"auth": null}
    });
    assert!(!validator.is_valid(&null_non_optional_field));
    assert!(serde_json::from_value::<crate::config::Config>(null_non_optional_field).is_err());
}

#[test]
fn canonical_schema_exposes_acme_dns_hook_deadline() {
    let schema = canonical_schema_value();
    assert_eq!(
        schema
            .pointer("/properties/acme/anyOf/0/$ref")
            .and_then(serde_json::Value::as_str),
        Some("#/$defs/acmeConfig")
    );
    assert_eq!(
        schema
            .pointer("/$defs/acmeConfig/properties/dns_hook/properties/timeout_secs/minimum")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        schema
            .pointer("/$defs/acmeConfig/properties/dns_hook/properties/timeout_secs/default")
            .and_then(serde_json::Value::as_u64),
        Some(60)
    );
}

#[test]
fn canonical_schema_accepts_null_for_optional_acme_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [],
        "acme": {
            "enabled": false,
            "directory_url": null,
            "email": null,
            "http01_listen": null,
            "dns_hook": null
        }
    });
    assert!(validator.is_valid(&config));
    assert!(validator.is_valid(&serde_json::json!({"edges": [], "acme": null})));
}

#[test]
fn canonical_schema_accepts_null_for_optional_api_metadata_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "front",
            "listen": "127.0.0.1:0",
            "default_action": {},
            "http": {
                "api_metadata": {
                    "deprecation_unix_seconds": null,
                    "sunset_unix_seconds": null,
                    "links": [{
                        "target": "/docs",
                        "relation": "describedby",
                        "media_type": null
                    }]
                }
            }
        }]
    });
    assert!(validator.is_valid(&config));

    let null_container = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "front",
            "listen": "127.0.0.1:0",
            "default_action": {},
            "http": {"api_metadata": null}
        }]
    });
    assert!(validator.is_valid(&null_container));
}

#[test]
fn canonical_schema_accepts_null_for_optional_http_policy_containers() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [
            {
                "kind": "forward",
                "name": "front-null-http",
                "listen": "127.0.0.1:0",
                "default_action": {},
                "http": null
            },
            {
                "kind": "forward",
                "name": "front-null-settings",
                "listen": "127.0.0.1:1",
                "default_action": {},
                "http": {
                    "forwarded": null,
                    "hsts": null,
                    "cors": null,
                    "client_certificate": null,
                    "cookies": null,
                    "fetch_metadata": null,
                    "browser_security": null,
                    "reporting_collector": null
                }
            },
            {
                "kind": "reverse",
                "name": "reverse-null-route-http",
                "listen": "127.0.0.1:2",
                "routes": [{
                    "match": {},
                    "target": {"type": "upstream", "upstreams": []},
                    "http": null
                }]
            }
        ]
    });
    assert!(validator.is_valid(&config));
}

#[test]
fn canonical_schema_accepts_null_for_optional_http_policy_scalar_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "front",
            "listen": "127.0.0.1:0",
            "default_action": {},
            "http": {
                "cookies": {"same_site": null},
                "browser_security": {
                    "content_security_policy": null,
                    "content_security_policy_report_only": null,
                    "referrer_policy": null,
                    "permissions_policy": null,
                    "permissions_policy_report_only": null,
                    "cross_origin_opener_policy": null,
                    "cross_origin_opener_policy_report_only": null,
                    "cross_origin_embedder_policy": null,
                    "cross_origin_embedder_policy_report_only": null,
                    "cross_origin_resource_policy": null,
                    "x_content_type_options": null,
                    "origin_agent_cluster": null,
                    "clear_site_data": null,
                    "reporting_endpoints": null,
                    "timing_allow_origin": null,
                    "accept_ch": null,
                    "critical_ch": null
                }
            }
        }]
    });
    assert!(validator.is_valid(&config));
}

#[test]
fn canonical_schema_accepts_null_for_optional_reverse_edge_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [{
            "kind": "reverse",
            "name": "back",
            "listen": "127.0.0.1:2",
            "tls": null,
            "http3": null,
            "xdp": null,
            "policy_context": null,
            "destination_resolution": null,
            "streaming": null,
            "grpc": null,
            "sse": null
        }]
    });
    assert!(validator.is_valid(&config));
    assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
}

#[test]
fn canonical_schema_accepts_null_for_optional_reverse_route_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [{
            "kind": "reverse",
            "name": "back",
            "listen": "127.0.0.1:2",
            "routes": [{
                "match": {},
                "target": {"type": "upstream", "upstreams": ["origin"]},
                "name": null,
                "headers": null,
                "timeout_ms": null,
                "health_check": null,
                "resilience": null,
                "cache": null,
                "capture": null,
                "rate_limit": null,
                "path_rewrite": null,
                "upstream_trust_profile": null,
                "upstream_trust": null,
                "lifecycle": null,
                "affinity": null,
                "policy_context": null,
                "destination_resolution": null,
                "http": null,
                "http_guard_profile": null,
                "streaming": null,
                "grpc": null,
                "sse": null,
                "streaming_requirement": null
            }]
        }]
    });
    assert!(validator.is_valid(&config));
    assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
}

#[test]
fn canonical_schema_accepts_null_for_optional_ingress_edge_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [
            {
                "kind": "forward",
                "name": "front",
                "listen": "127.0.0.1:0",
                "default_action": {"type": "inspect"},
                "upstream_proxy": null,
                "tls_inspection": null,
                "http3": null,
                "xdp": null,
                "cache": null,
                "capture": null,
                "rate_limit": null,
                "policy_context": null,
                "destination_resolution": null,
                "http_guard_profile": null,
                "streaming": null,
                "grpc": null,
                "sse": null,
                "streaming_requirement": null
            },
            {
                "kind": "transparent",
                "name": "intercept",
                "listen": "127.0.0.1:1",
                "default_action": {"type": "inspect"},
                "original_dst": null,
                "tls_inspection": null,
                "http3": null,
                "xdp": null,
                "cache": null,
                "capture": null,
                "rate_limit": null,
                "policy_context": null,
                "destination_resolution": null,
                "http_guard_profile": null,
                "streaming": null,
                "grpc": null,
                "sse": null,
                "streaming_requirement": null
            }
        ]
    });
    assert!(validator.is_valid(&config));
    let parsed = serde_json::from_value::<crate::config::Config>(config.clone());
    assert!(parsed.is_ok(), "serde rejected explicit nulls: {parsed:?}");
}

#[test]
fn canonical_schema_accepts_null_for_optional_http_module_metadata() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "front",
            "listen": "127.0.0.1:0",
            "default_action": {},
            "http_modules": [{
                "type": "response_compression",
                "id": null,
                "order": null,
                "settings": {}
            }]
        }]
    });
    assert!(validator.is_valid(&config));
}

#[test]
fn canonical_schema_http_module_matches_serde_envelope() {
    let schema = canonical_schema_value();
    assert_eq!(
        schema.pointer("/required"),
        Some(&serde_json::json!(["edges"]))
    );
    let http_module = schema
        .pointer("/$defs/httpModule")
        .expect("httpModule schema");
    assert_eq!(
        http_module
            .get("additionalProperties")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert!(http_module.pointer("/properties/settings").is_some());

    let fields = http_module
        .pointer("/properties")
        .and_then(serde_json::Value::as_object)
        .expect("httpModule properties")
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        fields,
        ["id", "order", "settings", "type"]
            .into_iter()
            .map(str::to_string)
            .collect::<BTreeSet<_>>()
    );

    let minimal = serde_yaml::from_str::<HttpModuleConfig>(
        r#"type: response_compression
settings:
  min_body_bytes: 1"#,
    )
    .expect("minimal settings module");
    assert_eq!(minimal.r#type, "response_compression");
    assert!(minimal.settings.get("min_body_bytes").is_some());
}

#[test]
fn canonical_schema_exposes_streaming_grpc_and_sse_knobs() {
    let schema = canonical_schema_value();
    assert!(
        schema
            .pointer("/$defs/streamingConfig/properties/body_channel_capacity")
            .is_some()
    );
    assert!(
        schema
            .pointer("/$defs/grpcConfig/properties/max_web_trailer_bytes")
            .is_some()
    );
    assert_eq!(
        schema
            .pointer("/$defs/grpcConfig/properties/max_web_trailer_bytes/maximum")
            .and_then(serde_json::Value::as_u64),
        Some(MAX_GRPC_WEB_TRAILER_BYTES)
    );
    assert_eq!(
        schema
            .pointer("/$defs/grpcConfig/properties/max_stream_duration_ms/maximum")
            .and_then(serde_json::Value::as_u64),
        Some(MAX_GRPC_STREAM_DURATION_MS)
    );
    assert!(
        schema
            .pointer("/$defs/sseStreamingPolicy/properties/flush_policy")
            .is_some()
    );
    assert_eq!(
        schema
            .pointer("/$defs/sseStreamingPolicy/properties/max_stream_duration_ms/maximum")
            .and_then(serde_json::Value::as_u64),
        Some(MAX_SSE_STREAM_DURATION_MS)
    );
    assert_eq!(
        schema
            .pointer("/$defs/sseStreamingPolicy/properties/max_line_bytes/maximum")
            .and_then(serde_json::Value::as_u64),
        Some(MAX_SSE_LINE_BYTES as u64)
    );
    assert_eq!(
        schema
            .pointer("/$defs/sseStreamingPolicy/properties/max_event_id_bytes/maximum")
            .and_then(serde_json::Value::as_u64),
        Some(MAX_SSE_EVENT_ID_BYTES as u64)
    );

    let edges = schema
        .pointer("/properties/edges/items/oneOf")
        .and_then(serde_json::Value::as_array)
        .expect("edge schemas");
    let forward = &edges[0]["allOf"][1]["properties"];
    assert!(forward.get("streaming").is_some());
    assert!(forward.get("grpc").is_some());
    assert!(forward.get("sse").is_some());

    let reverse = &edges[1]["properties"];
    assert!(reverse.get("streaming").is_some());
    assert!(reverse.get("grpc").is_some());
    assert!(reverse.get("sse").is_some());
    let route = &reverse["routes"]["items"]["properties"];
    assert!(route.get("streaming").is_some());
    assert!(route.get("grpc").is_some());
    assert!(route.get("sse").is_some());
    assert!(route.get("streaming_requirement").is_some());
}

#[test]
fn canonical_schema_exposes_browser_origin_policies() {
    let schema = canonical_schema_value();
    let properties = schema
        .pointer("/$defs/httpPolicy/properties")
        .and_then(serde_json::Value::as_object)
        .expect("HTTP policy properties");
    for name in [
        "cors",
        "client_certificate",
        "cookies",
        "fetch_metadata",
        "browser_security",
        "reporting_collector",
    ] {
        assert!(properties.contains_key(name), "missing {name} schema");
    }
    assert_eq!(
        schema
            .pointer("/$defs/httpPolicy/properties/client_certificate/properties/max_certificate_bytes/minimum")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        schema
            .pointer(
                "/$defs/httpPolicy/properties/reporting_collector/properties/max_reports/minimum"
            )
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
}

#[test]
fn canonical_schema_accepts_hsts_max_age_zero() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = serde_json::json!({
        "edges": [{
            "kind": "reverse",
            "name": "hsts-zero",
            "listen": "127.0.0.1:0",
            "routes": [{
                "match": {},
                "target": {"type": "upstream", "upstreams": []},
                "http": {"hsts": {"max_age_seconds": 0}}
            }]
        }]
    });
    assert!(validator.is_valid(&config));
}

#[test]
fn response_priority_is_boolean_on_forward_and_reverse_edges() {
    let validator = jsonschema::validator_for(&canonical_schema_value()).expect("schema");
    for mut edge in [
        serde_json::json!({"kind":"forward", "default_action":{"type":"direct"}}),
        serde_json::json!({"kind":"reverse"}),
    ] {
        edge["name"] = "local".into();
        edge["listen"] = "127.0.0.1:8443".into();
        edge["http3"] = serde_json::json!({"enabled":true, "response_priority_enabled":true});
        let mut config = serde_json::json!({"edges":[edge]});
        assert!(validator.is_valid(&config), "{config}");
        config["edges"][0]["http3"]["response_priority_enabled"] = "true".into();
        assert!(!validator.is_valid(&config), "{config}");
    }
}

#[test]
fn canonical_schema_otel_sample_percent_matches_loader() {
    // Loader (validate/observability.rs) rejects otel.sample_percent > 100
    // unconditionally; the schema previously had no maximum.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for (value, valid) in [(0_u64, true), (100_u64, true), (101_u64, false)] {
        let config =
            serde_json::json!({"edges": [], "telemetry": {"otel": {"sample_percent": value}}});
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "otel.sample_percent={value} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "otel.sample_percent={value} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_identity_bearer_bounds_match_loader() {
    // Loader (validate/security.rs): bearer.authority_timeout_ms >= 1 and
    // the introspection cache limits >= 1 whenever a bearer source is
    // configured; the schema previously had no identity_sources structure.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let bearer_with = |bearer: serde_json::Value| {
        serde_json::json!({"edges": [], "security": {"identity_sources": [{
            "name": "src", "type": "bearer", "bearer": bearer
        }]}})
    };
    let jwt_bearer = |authority: serde_json::Value| {
        let bearer = serde_json::json!({
            "source": {"mode": "jwt", "issuer": "https://idp.example.test",
                       "audience": "api", "public_key_env": "QPX_TEST_KEY"},
            "claims": {"user_from_sub": true},
            "authority_timeout_ms": authority,
        });
        bearer
    };
    for (authority, valid) in [
        (serde_json::json!(0), false),
        (serde_json::json!(1), true),
        (serde_json::json!(5000), true),
    ] {
        let config = bearer_with(jwt_bearer(authority.clone()));
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "authority_timeout_ms={authority} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "authority_timeout_ms={authority} loader agreement: {loaded:?}"
        );
    }
    // Absent authority_timeout_ms takes the 5000 default in both.
    let bearer = serde_json::json!({
        "source": {"mode": "jwt", "issuer": "https://idp.example.test",
                   "audience": "api", "public_key_env": "QPX_TEST_KEY"},
        "claims": {"user_from_sub": true},
    });
    assert!(bearer.get("authority_timeout_ms").is_none());
    let config = bearer_with(bearer);
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());

    // Introspection cache limits: 0 rejected, 1 accepted, absent accepted.
    for (field, value, valid) in [
        ("positive_cache_seconds", serde_json::json!(0), false),
        ("positive_cache_seconds", serde_json::json!(1), true),
        ("negative_cache_seconds", serde_json::json!(0), false),
        ("negative_cache_seconds", serde_json::json!(1), true),
    ] {
        let mut source = serde_json::json!({
            "mode": "introspection", "endpoint": "https://idp.example.test/i",
            "client_id": "c", "client_secret_env": "S",
        });
        source[field] = value.clone();
        let config = bearer_with(serde_json::json!({
            "source": source, "claims": {"user_from_sub": true},
        }));
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "introspection.{field}={value} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "introspection.{field}={value} loader agreement: {loaded:?}"
        );
    }
    let config = bearer_with(serde_json::json!({
        "source": {"mode": "introspection", "endpoint": "https://idp.example.test/i",
                   "client_id": "c", "client_secret_env": "S"},
        "claims": {"user_from_sub": true},
    }));
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_identity_dpop_bounds_match_loader() {
    // Loader bounds (validate/security.rs validate_dpop_config):
    // max_age 1..=86400, clock_skew <= 3600 (0 allowed), replay_cache
    // 1..=1000000, nonce 1..=512 chars. Absent dpop takes valid defaults.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let with_dpop = |dpop: serde_json::Value| {
        serde_json::json!({"edges": [], "security": {"identity_sources": [{
            "name": "src", "type": "bearer",
            "bearer": {
                "source": {"mode": "jwt", "issuer": "https://idp.example.test",
                           "audience": "api", "public_key_env": "QPX_TEST_KEY"},
                "claims": {"user_from_sub": true},
                "dpop": dpop,
            },
        }]}})
    };
    let cases: &[(&str, serde_json::Value, bool)] = &[
        ("max_age_seconds", serde_json::json!(0), false),
        ("max_age_seconds", serde_json::json!(1), true),
        ("max_age_seconds", serde_json::json!(86400), true),
        ("max_age_seconds", serde_json::json!(86401), false),
        ("clock_skew_seconds", serde_json::json!(0), true),
        ("clock_skew_seconds", serde_json::json!(3600), true),
        ("clock_skew_seconds", serde_json::json!(3601), false),
        ("replay_cache_capacity", serde_json::json!(0), false),
        ("replay_cache_capacity", serde_json::json!(1), true),
        ("replay_cache_capacity", serde_json::json!(1000000), true),
        ("replay_cache_capacity", serde_json::json!(1000001), false),
        ("nonce", serde_json::json!(""), false),
        ("nonce", serde_json::json!("n"), true),
        ("nonce", serde_json::Value::String("n".repeat(512)), true),
        ("nonce", serde_json::Value::String("n".repeat(513)), false),
    ];
    for (field, value, valid) in cases {
        let mut dpop = serde_json::Map::new();
        dpop.insert((*field).to_string(), (*value).clone());
        let config = with_dpop(serde_json::Value::Object(dpop));
        assert_eq!(
            validator.is_valid(&config),
            *valid,
            "dpop.{field}={value} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            *valid,
            "dpop.{field}={value} loader agreement: {loaded:?}"
        );
    }
    // Absent dpop (defaults) is accepted by both.
    let config = serde_json::json!({"edges": [], "security": {"identity_sources": [{
        "name": "src", "type": "bearer",
        "bearer": {
            "source": {"mode": "jwt", "issuer": "https://idp.example.test",
                       "audience": "api", "public_key_env": "QPX_TEST_KEY"},
            "claims": {"user_from_sub": true},
        },
    }]}});
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_decision_service_bounds_match_loader() {
    // Loader (validate/security.rs validate_decision_service_configs):
    // timeout_ms/max_response_bytes >= 1 unconditionally;
    // capability.constraints.max_timeout_override_ms,
    // cache.max_entries and cache.ttl_ms >= 1 when set. The schema
    // previously left `decisions` fully permissive.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let service_with = |service: serde_json::Value| serde_json::json!({"edges": [], "security": {"decisions": {"services": [service]}}});
    let mut base = serde_json::json!({
        "name": "d", "endpoint": "https://decider.example.test",
        "contract": {"driver": "authzen", "profile_id": "p", "schemas": {}},
    });
    for (mutate, value_label, valid) in [
        (
            Box::new(|service: &mut serde_json::Value| {
                service["timeout_ms"] = serde_json::json!(0);
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "timeout_ms=0",
            false,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["timeout_ms"] = serde_json::json!(1);
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "timeout_ms=1",
            true,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["max_response_bytes"] = serde_json::json!(0);
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "max_response_bytes=0",
            false,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["max_response_bytes"] = serde_json::json!(1);
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "max_response_bytes=1",
            true,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["capability"] =
                    serde_json::json!({"constraints": {"max_timeout_override_ms": 0}});
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "max_timeout_override_ms=0",
            false,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["capability"] =
                    serde_json::json!({"constraints": {"max_timeout_override_ms": 1}});
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "max_timeout_override_ms=1",
            true,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["cache"] = serde_json::json!({"max_entries": 0});
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "cache.max_entries=0",
            false,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["cache"] = serde_json::json!({"max_entries": 1});
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "cache.max_entries=1",
            true,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["cache"] = serde_json::json!({"ttl_ms": 0});
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "cache.ttl_ms=0",
            false,
        ),
        (
            Box::new(|service: &mut serde_json::Value| {
                service["cache"] = serde_json::json!({"ttl_ms": 1});
            }) as Box<dyn Fn(&mut serde_json::Value)>,
            "cache.ttl_ms=1",
            true,
        ),
    ] {
        let mut service = base.clone();
        mutate(&mut service);
        let config = service_with(service);
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "{value_label} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{value_label} loader agreement: {loaded:?}"
        );
    }
    // Absent fields (defaults / None) are accepted by both, including
    // explicit null for the Option cache/constraint fields.
    let config = service_with(base.clone());
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
    base["capability"] = serde_json::json!({"constraints": {"max_timeout_override_ms": null}});
    base["cache"] = serde_json::json!({"max_entries": null, "ttl_ms": null});
    let config = service_with(base);
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_auth_ldap_timeout_matches_loader() {
    // Loader (validate/security.rs validate_auth_config) rejects
    // auth.ldap.timeout_ms == 0; ldap itself is optional.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let ldap_with = |timeout: Option<serde_json::Value>| {
        let mut ldap = serde_json::json!({
            "url": "ldaps://ldap.example.test",
            "bind_dn": "cn=qpx,dc=example,dc=test",
            "bind_password_env": "QPX_LDAP_PASSWORD",
            "user_base_dn": "ou=users,dc=example,dc=test",
            "group_base_dn": "ou=groups,dc=example,dc=test",
        });
        if let Some(timeout) = timeout {
            ldap["timeout_ms"] = timeout;
        }
        serde_json::json!({"edges": [], "security": {"auth": {"ldap": ldap}}})
    };
    for (timeout, valid) in [
        (Some(serde_json::json!(0)), false),
        (Some(serde_json::json!(1)), true),
        (None, true),
    ] {
        let config = ldap_with(timeout.clone());
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "ldap.timeout_ms={timeout:?} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "ldap.timeout_ms={timeout:?} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_destination_confidence_matches_loader() {
    // Loader (validate/security.rs validate_destination_min_confidence)
    // rejects min_confidence.* > 100; each field is optional.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for field in ["category", "reputation", "application"] {
        for (value, valid) in [(100_u64, true), (101_u64, false)] {
            let mut confidence = serde_json::Map::new();
            confidence.insert(field.to_string(), serde_json::json!(value));
            let config = serde_json::json!({"edges": [], "security": {
                "destination": {"defaults": {"min_confidence": confidence}}}});
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "min_confidence.{field}={value} in {config}"
            );
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "min_confidence.{field}={value} loader agreement: {loaded:?}"
            );
        }
    }
    let config = serde_json::json!({"edges": [], "security": {
        "destination": {"defaults": {"min_confidence": {}}}}});
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_http_guard_profile_limits_match_loader() {
    // Loader (validate/security.rs validate_http_guard_profiles) rejects
    // each limit == 0 when set; every limit is optional.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let sections: &[(&str, &[&str])] = &[
        (
            "limits",
            &[
                "header_count",
                "header_bytes",
                "path_bytes",
                "query_pairs",
                "query_key_bytes",
                "query_value_bytes",
                "body_bytes",
            ],
        ),
        ("json", &["max_depth", "max_fields"]),
        (
            "multipart",
            &["max_parts", "max_name_bytes", "max_filename_bytes"],
        ),
    ];
    for (section, fields) in sections {
        let section: &str = section;
        for field in *fields {
            for (value, valid) in [(0_u64, false), (1_u64, true)] {
                let mut section_map = serde_json::Map::new();
                section_map.insert((*field).to_string(), serde_json::json!(value));
                let config = serde_json::json!({"edges": [], "http": {
                    "guard_profiles": [{
                        "name": "g", section: section_map}]}});
                assert_eq!(
                    validator.is_valid(&config),
                    valid,
                    "guard_profiles.{section}.{field}={value} in {config}"
                );
                let loaded = load_via_loader(&config);
                assert_eq!(
                    loaded.is_ok(),
                    valid,
                    "guard_profiles.{section}.{field}={value} loader agreement: {loaded:?}"
                );
            }
        }
    }
    // Absent sections/fields and explicit nulls (Option) pass in both.
    for profile in [
        serde_json::json!({"name": "g"}),
        serde_json::json!({"name": "g", "limits": {"header_count": null}}),
    ] {
        let config = serde_json::json!({"edges": [], "http": {"guard_profiles": [profile]}});
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(load_via_loader(&config).is_ok());
    }
}

#[test]
fn canonical_schema_destination_override_confidence_matches_loader() {
    // Loader (validate/security.rs validate_destination_resolution_override)
    // applies the same min_confidence.* <= 100 cap to edge and route
    // destination_resolution overrides; each field is optional.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for (value, valid) in [(100_u64, true), (101_u64, false)] {
        let config = serde_json::json!({"edges": [
            {
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "destination_resolution": {"min_confidence": {"category": value}},
            },
            {
                "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
                "routes": [{
                    "match": {"host": ["api.example.test"], "path": ["/api/*"]},
                    "target": {"type": "upstream", "upstreams": ["http://127.0.0.1:8080"]},
                    "destination_resolution": {"min_confidence": {"reputation": value}},
                }],
            },
        ]});
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "override min_confidence={value} in {config}"
        );
        // Bypass load_via_loader's empty-edges fill: edges are present here.
        let loaded = crate::config::load_config_value(
            serde_yaml::to_value(config.clone()).unwrap(),
            "boundary test",
        );
        assert_eq!(
            loaded.is_ok(),
            valid,
            "override min_confidence={value} loader agreement: {loaded:?}"
        );
    }
}
