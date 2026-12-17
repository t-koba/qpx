use super::*;

#[test]
fn canonical_schema_bounds_bearer_cache_and_requires_positive_refresh_cooldown() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let bearer = |cache_max_entries| {
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "opaque",
                "type": "bearer",
                "bearer": {
                    "source": {
                        "mode": "introspection",
                        "endpoint": "https://issuer.example/introspect",
                        "client_id": "qpx",
                        "client_secret_env": "QPX_TEST_SECRET",
                        "cache_max_entries": cache_max_entries
                    },
                    "claims": {"user_from_sub": true}
                }
            }]}
        })
    };
    for capacity in [1, 1024] {
        let config = bearer(capacity);
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
    }
    let config = bearer(0);
    assert!(!validator.is_valid(&config), "schema accepted {config}");

    let jwt = serde_json::json!({
        "edges": [],
        "security": {"identity_sources": [{
            "name": "signed",
            "type": "bearer",
            "bearer": {
                "source": {
                    "mode": "jwt",
                    "issuer": "https://issuer.example",
                    "audience": "qpx",
                    "jwks_url": "https://issuer.example/jwks",
                    "jwks_refresh_cooldown_seconds": 12
                },
                "claims": {"user_from_sub": true}
            }
        }]}
    });
    assert!(validator.is_valid(&jwt), "schema rejected {jwt}");
    for seconds in [301, 3600] {
        let config = serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "signed",
                "type": "bearer",
                "bearer": {
                    "source": {
                        "mode": "jwt",
                        "issuer": "https://issuer.example",
                        "audience": "qpx",
                        "jwks_url": "https://issuer.example/jwks",
                        "clock_skew_seconds": seconds,
                        "jwks_refresh_cooldown_seconds": seconds
                    },
                    "claims": {"user_from_sub": true}
                }
            }]}
        });
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
    }
    let mut zero_refresh = jwt.clone();
    zero_refresh["security"]["identity_sources"][0]["bearer"]["source"]["jwks_refresh_cooldown_seconds"] =
        serde_json::json!(0);
    assert!(
        !validator.is_valid(&zero_refresh),
        "schema accepted zero JWKS refresh cooldown"
    );
}

#[test]
fn canonical_schema_bounds_bearer_dpop_policy_match_loader() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = |dpop: serde_json::Value| {
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
            "security": {"identity_sources": [{
                "name": "jwt",
                "type": "bearer",
                "bearer": {
                    "source": {
                        "mode": "jwt",
                        "issuer": "https://issuer.example",
                        "audience": "qpx",
                        "jwks_url": "https://issuer.example/jwks"
                    },
                    "claims": {"user_from_sub": true},
                    "dpop": dpop
                }
            }]}
        })
    };
    let load_via_loader = |config: &serde_json::Value| {
        crate::config::load_config_value(
            serde_yaml::to_value(config).expect("yaml"),
            "schema dpop test",
        )
    };
    for (dpop, valid, label) in [
        (serde_json::json!({}), true, "defaults"),
        (
            serde_json::json!({
                "required": false,
                "max_age_seconds": 60,
                "clock_skew_seconds": 0,
                "nonce": "nonce",
                "replay_cache_capacity": 4,
                "algorithms": ["ES256", "RS256", "EdDSA"]
            }),
            true,
            "explicit policy",
        ),
        (
            serde_json::json!({
                "max_age_seconds": 86_401,
                "clock_skew_seconds": 3_601,
                "replay_cache_capacity": 1_000_001
            }),
            true,
            "operator-selected policy values",
        ),
        (
            serde_json::json!({"max_age_seconds": 0}),
            false,
            "max_age 0",
        ),
        (
            serde_json::json!({"replay_cache_capacity": 0}),
            false,
            "capacity 0",
        ),
        (serde_json::json!({"nonce": ""}), false, "empty nonce"),
        (
            serde_json::json!({"nonce": "x".repeat(513)}),
            false,
            "long nonce",
        ),
        (
            serde_json::json!({"algorithms": []}),
            false,
            "empty algorithms",
        ),
        (
            serde_json::json!({"algorithms": ["HS256"]}),
            false,
            "symmetric algorithm",
        ),
    ] {
        let config = config(dpop);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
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
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_ok());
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
        assert!(!validator.is_valid(&config), "schema accepted {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config).is_err());
    }
}

#[test]
fn canonical_schema_runtime_rejects_unknown_keys_like_loader() {
    // The loader rejects unknown keys via serde_ignored (load.rs), so the
    // schema must reject unknown runtime keys too; otherwise schema-valid
    // configs fail to boot. Nested runtime objects (h3_request_body_drain,
    // sse) already reject unknown fields in both schema and serde.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config =
        serde_json::json!({"edges": [], "runtime": {"future_runtime_field": {"enabled": true}}});
    assert!(!validator.is_valid(&config), "schema accepted {config}");
    assert!(
        load_via_loader(&config).is_err(),
        "loader accepted {config}"
    );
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

#[test]
fn canonical_schema_metrics_io_timeout_matches_loader() {
    // The schema must reject 0 exactly like the loader (>= 1 when set);
    // otherwise schema consumers accept a timeout the daemon refuses.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for metrics in [
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": null}),
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": 1}),
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": 5000}),
    ] {
        let config = serde_json::json!({"edges": [], "telemetry": {"metrics": metrics}});
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(serde_json::from_value::<crate::config::Config>(config.clone()).is_ok());
        assert!(load_via_loader(&config).is_ok(), "loader rejected {config}");
    }
    for metrics in [
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": 0}),
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": -1}),
    ] {
        let config = serde_json::json!({"edges": [], "telemetry": {"metrics": metrics}});
        assert!(!validator.is_valid(&config), "schema accepted {config}");
        assert!(
            load_via_loader(&config).is_err(),
            "loader accepted {config}"
        );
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

    let removed_identity_match = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"},
            "rules": [{
                "name": "identity-rule",
                "match": {"identity": {"user": ["alice"]}},
                "action": {"type": "direct"}
            }]
        }]
    });
    assert!(!validator.is_valid(&removed_identity_match));
    assert!(serde_json::from_value::<crate::config::Config>(removed_identity_match).is_err());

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
fn canonical_schema_identity_sources_match_loader() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let valid = serde_json::json!({
        "edges": [],
        "security": {
            "identity_sources": [
                {
                    "name": "headers",
                    "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "x-user", "groups": "x-groups"},
                    "strip_from_untrusted": true
                },
                {
                    "name": "mtls",
                    "type": "mtls_subject",
                    "map": {
                        "user_from_san_uri_prefix": "spiffe://corp.example/user/",
                        "user_from_subject_cn": true,
                        "auth_strength": "mTLS",
                        "idp": "corp"
                    }
                },
                {
                    "name": "jwt",
                    "type": "bearer",
                    "bearer": {
                        "authority_timeout_ms": 500,
                        "source": {
                            "mode": "jwt",
                            "issuer": "https://issuer.example",
                            "audience": "api",
                            "algorithms": ["RS256", "ES256", "EdDSA"],
                            "jwks_url": "https://issuer.example/jwks",
                            "clock_skew_seconds": 30
                        },
                        "claims": {
                            "user_from_sub": true,
                            "groups": "groups",
                            "user": null,
                            "groups_separator": ","
                        }
                    }
                },
                {
                    "name": "signed",
                    "type": "signed_assertion",
                    "assertion": {
                        "header": "x-assertion",
                        "prefix": "Bearer ",
                        "algorithms": ["HS256", "RS256", "ES256", "EdDSA"],
                        "issuer": "https://issuer.example",
                        "audience": "api",
                        "secret_env": "QPX_TEST_ASSERTION_SECRET",
                        "public_key_env": "QPX_TEST_ASSERTION_PUBLIC_KEY",
                        "clock_skew_seconds": 30,
                        "claims": {
                            "user_from_sub": true,
                            "user": "user_claim",
                            "groups": "groups",
                            "groups_separator": ",",
                            "roles": "roles",
                            "entitlements": "entitlements",
                            "device_id": "device",
                            "posture": "posture",
                            "tenant": "tenant",
                            "auth_strength": "amr",
                            "idp": "idp"
                        }
                    }
                }
            ]
        }
    });
    assert!(validator.is_valid(&valid), "schema rejected {valid}");
    assert_eq!(
        load_via_loader(&valid).is_ok(),
        cfg!(feature = "tls-rustls")
    );

    for invalid in [
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "oauth", "type": "bearer", "bearer": {}
            }]}
        }),
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "oauth", "type": "bearer",
                "bearer": {"source": {"mode": "jwt", "issuer": "iss", "audience": "api", "jwks_url": "https://issuer.example/jwks"}},
                "header": "x-token"
            }]}
        }),
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "assertion", "type": "signed_assertion",
                "assertion": {"secret_env": "SECRET", "claims": {"user_from_sub": true}}
            }]}
        }),
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "assertion", "type": "signed_assertion",
                "assertion": {
                    "header": "x-assertion",
                    "secret_env": "SECRET",
                    "claims": {"user_from_sub": true},
                    "typo": true
                }
            }]}
        }),
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "headers", "type": "trusted_headers",
                "from": {"trusted_peers": ["10.0.0.0/8"]},
                "headers": {"user": "x-user"},
                "typo": true
            }]}
        }),
    ] {
        assert!(!validator.is_valid(&invalid), "schema accepted {invalid}");
        assert!(serde_json::from_value::<crate::config::Config>(invalid).is_err());
    }
    let invalid_algorithm = serde_json::json!({
        "edges": [],
        "security": {"identity_sources": [{
            "name": "jwt", "type": "bearer",
            "bearer": {"source": {
                "mode": "jwt", "issuer": "iss", "audience": "api",
                "jwks_url": "https://issuer.example/jwks", "algorithms": ["HS256"]
            }}
        }]}
    });
    assert!(
        !validator.is_valid(&invalid_algorithm),
        "schema accepted {invalid_algorithm}"
    );
}

#[test]
fn canonical_schema_signed_assertion_matches_loader() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config = |assertion: serde_json::Value| {
        serde_json::json!({
            "edges": [],
            "security": {"identity_sources": [{
                "name": "signed",
                "type": "signed_assertion",
                "assertion": assertion
            }]}
        })
    };
    let valid = config(serde_json::json!({
        "header": "x-assertion",
        "prefix": "Bearer ",
        "algorithms": [
            "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
            "ES256", "ES384", "EdDSA"
        ],
        "issuer": "https://issuer.example",
        "audience": "api",
        "secret_env": "QPX_TEST_ASSERTION_SECRET",
        "public_key_env": "QPX_TEST_ASSERTION_PUBLIC_KEY",
        "clock_skew_seconds": 3600,
        "claims": {
            "user_from_sub": true,
            "user": "user_claim",
            "groups": "groups",
            "groups_separator": ",",
            "roles": "roles",
            "entitlements": "entitlements",
            "device_id": "device",
            "posture": "posture",
            "tenant": "tenant",
            "auth_strength": "amr",
            "idp": "idp"
        }
    }));
    assert!(validator.is_valid(&valid), "schema rejected {valid}");
    assert!(load_via_loader(&valid).is_ok(), "loader rejected {valid}");

    let mut zero_skew = valid.clone();
    zero_skew["security"]["identity_sources"][0]["assertion"]["clock_skew_seconds"] =
        serde_json::json!(0);
    assert!(
        validator.is_valid(&zero_skew),
        "schema rejected {zero_skew}"
    );
    assert!(
        load_via_loader(&zero_skew).is_ok(),
        "loader rejected {zero_skew}"
    );

    for invalid in [
        config(serde_json::json!({
            "secret_env": "SECRET",
            "claims": {"user_from_sub": true}
        })),
        config(serde_json::json!({
            "header": "x-assertion",
            "secret_env": "SECRET",
            "clock_skew_seconds": -1,
            "claims": {"user_from_sub": true}
        })),
        config(serde_json::json!({
            "header": "x-assertion",
            "secret_env": "SECRET",
            "prefix": "",
            "claims": {"user_from_sub": true}
        })),
        config(serde_json::json!({
            "header": "x-assertion",
            "secret_env": "SECRET",
            "issuer": " ",
            "claims": {"user_from_sub": true}
        })),
        config(serde_json::json!({
            "header": "x-assertion",
            "secret_env": "SECRET",
            "claims": {"user_from_sub": true},
            "claims_typo": "x"
        })),
        config(serde_json::json!({
            "header": "x-assertion",
            "secret_env": "SECRET",
            "claims": {"user_from_sub": true, "unknown_claim": "x"}
        })),
    ] {
        assert!(!validator.is_valid(&invalid), "schema accepted {invalid}");
        assert!(
            load_via_loader(&invalid).is_err(),
            "loader accepted {invalid}"
        );
    }

    let invalid_algorithm = config(serde_json::json!({
        "header": "x-assertion",
        "secret_env": "SECRET",
        "algorithms": ["PS256"],
        "claims": {"user_from_sub": true}
    }));
    assert!(
        !validator.is_valid(&invalid_algorithm),
        "schema accepted {invalid_algorithm}"
    );
    assert!(
        load_via_loader(&invalid_algorithm).is_err(),
        "loader accepted {invalid_algorithm}"
    );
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
    // Configurable ACME failure backoff bounds reject 0 like the loader.
    for field in ["failure_backoff_initial_secs", "failure_backoff_max_secs"] {
        assert_eq!(
            schema
                .pointer(&format!("/$defs/acmeConfig/properties/{field}/minimum"))
                .and_then(serde_json::Value::as_u64),
            Some(1),
            "schema minimum for {field}",
        );
    }
    assert_eq!(
        schema
            .pointer("/$defs/acmeConfig/properties/failure_backoff_initial_secs/default")
            .and_then(serde_json::Value::as_u64),
        Some(3600)
    );
    assert_eq!(
        schema
            .pointer("/$defs/acmeConfig/properties/failure_backoff_max_secs/default")
            .and_then(serde_json::Value::as_u64),
        Some(86400)
    );
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for value in [serde_json::json!(0), serde_json::json!(-1)] {
        for field in ["failure_backoff_initial_secs", "failure_backoff_max_secs"] {
            let config = serde_json::json!({"edges": [], "acme": {(field): value}});
            assert!(!validator.is_valid(&config), "schema accepted {config}");
        }
    }
    for field in ["failure_backoff_initial_secs", "failure_backoff_max_secs"] {
        let config = serde_json::json!({"edges": [], "acme": {(field): 1}});
        assert!(validator.is_valid(&config), "schema rejected {config}");
        let config = serde_json::json!({"edges": [], "acme": {(field): serde_json::Value::Null}});
        assert!(validator.is_valid(&config), "schema rejected {config}");
    }
}

#[test]
fn canonical_schema_accepts_null_for_optional_fields() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let cases = [
        (
            "root state directory",
            serde_json::json!({"state_dir": null, "edges": []}),
            true,
        ),
        (
            "ACME fields",
            serde_json::json!({
                "edges": [],
                "acme": {
                    "enabled": false,
                    "directory_url": null,
                    "email": null,
                    "http01_listen": null,
                    "dns_hook": null
                }
            }),
            false,
        ),
        (
            "ACME container",
            serde_json::json!({"edges": [], "acme": null}),
            false,
        ),
        (
            "API metadata fields",
            serde_json::json!({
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
            }),
            false,
        ),
        (
            "API metadata container",
            serde_json::json!({
                "edges": [{
                    "kind": "forward",
                    "name": "front",
                    "listen": "127.0.0.1:0",
                    "default_action": {},
                    "http": {"api_metadata": null}
                }]
            }),
            false,
        ),
        (
            "HTTP policy containers",
            serde_json::json!({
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
            }),
            false,
        ),
        (
            "HTTP policy scalar fields",
            serde_json::json!({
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
            }),
            false,
        ),
        (
            "reverse edge fields",
            serde_json::json!({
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
            }),
            true,
        ),
        (
            "reverse route fields",
            serde_json::json!({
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
            }),
            true,
        ),
        (
            "ingress edge fields",
            serde_json::json!({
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
            }),
            true,
        ),
        (
            "HTTP module metadata",
            serde_json::json!({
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
            }),
            false,
        ),
    ];

    let mut failures = Vec::new();
    for (name, config, check_serde) in cases {
        if !validator.is_valid(&config) {
            failures.push(format!("schema rejected {name}: {config}"));
        }
        if check_serde && let Err(error) = serde_json::from_value::<crate::config::Config>(config) {
            failures.push(format!("Serde rejected {name}: {error}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
fn canonical_schema_auth_is_basic_only_and_strict() {
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for (config, valid) in [
        (serde_json::json!({"edges": []}), true),
        (
            serde_json::json!({
                "edges": [],
                "security": {"auth": {"users": [{"username": "alice", "password": "secret"}]}}
            }),
            true,
        ),
        (
            serde_json::json!({"edges": [], "security": {"auth": {"users": [{"username": "alice"}]}}}),
            false,
        ),
        (
            serde_json::json!({"edges": [], "security": {"auth": {"users": [{"username": "alice", "password": " "}]}}}),
            false,
        ),
        (
            serde_json::json!({"edges": [], "security": {"auth": {"users": [{"username": "alice", "password": "secret", "ha1": "00"}]}}}),
            false,
        ),
        (
            serde_json::json!({"edges": [], "security": {"auth": {"ldap": {}}}}),
            false,
        ),
        (
            serde_json::json!({"edges": [], "security": {"auth": {"digest_nonce_ttl_secs": 300}}}),
            false,
        ),
        (
            serde_json::json!({
                "edges": [{
                    "kind": "forward",
                    "name": "edge",
                    "listen": "127.0.0.1:8080",
                    "default_action": {"type": "direct"},
                    "rules": [{"name": "auth", "auth": {"require": ["local"]}}]
                }]
            }),
            true,
        ),
        (
            serde_json::json!({
                "edges": [{
                    "kind": "forward",
                    "name": "edge",
                    "listen": "127.0.0.1:8080",
                    "default_action": {"type": "direct"},
                    "rules": [{"name": "auth", "auth": {"require": ["ldap"]}}]
                }]
            }),
            false,
        ),
        (
            serde_json::json!({
                "edges": [{
                    "kind": "forward",
                    "name": "edge",
                    "listen": "127.0.0.1:8080",
                    "default_action": {"type": "direct"},
                    "rules": [{"name": "auth", "auth": {"groups": ["ops"]}}]
                }]
            }),
            false,
        ),
    ] {
        assert_eq!(validator.is_valid(&config), valid, "schema: {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(loaded.is_ok(), valid, "loader: {config}: {loaded:?}");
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

#[test]
fn canonical_schema_ftp_bounds_match_loader() {
    // Loader (validate/listeners.rs) rejects each ftp limit == 0;
    // FtpConfig is always present, so the bounds are unconditional.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for field in ["max_request_body_bytes", "max_download_bytes", "timeout_ms"] {
        for (value, valid) in [(0_u64, false), (1_u64, true)] {
            let config = serde_json::json!({"edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "ftp": {field: value},
            }]});
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "ftp.{field}={value} in {config}"
            );
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "ftp.{field}={value} loader agreement: {loaded:?}"
            );
        }
    }
    let config = serde_json::json!({"edges": [{
        "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
        "default_action": {"type": "direct"},
    }]});
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_connect_udp_bounds_match_loader() {
    // Loader (validate/listeners.rs) rejects each connect_udp limit == 0
    // whenever connect_udp is present, regardless of http3.enabled.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    for field in ["idle_timeout_secs", "max_capsule_buffer_bytes"] {
        for (value, valid) in [(0_u64, false), (1_u64, true)] {
            let config = serde_json::json!({"edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "http3": {"connect_udp": {field: value}},
            }]});
            assert_eq!(
                validator.is_valid(&config),
                valid,
                "connect_udp.{field}={value} in {config}"
            );
            let loaded = load_via_loader(&config);
            assert_eq!(
                loaded.is_ok(),
                valid,
                "connect_udp.{field}={value} loader agreement: {loaded:?}"
            );
        }
    }
}

#[test]
fn canonical_schema_connect_ip_bounds_match_loader() {
    // Loader (validate/listeners.rs) requires connect_ip mtu >= 1280 and
    // each limit > 0 whenever connect_ip is present. The template and CIDR
    // shape checks stay loader-only; only the numeric edges are mirrored.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let connect_ip_with = |patch: serde_json::Value| -> serde_json::Value {
        let mut connect_ip = serde_json::json!({
            "uri_template": "https://proxy.example.test/masque?target={target}&ipproto={ipproto}",
        });
        for (key, value) in patch.as_object().expect("patch object") {
            connect_ip[key] = value.clone();
        }
        serde_json::json!({"edges": [{
            "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"},
            "http3": {"connect_ip": connect_ip},
        }]})
    };
    for (patch, valid) in [
        (serde_json::json!({"mtu": 1279}), false),
        (serde_json::json!({"mtu": 1280}), true),
        (serde_json::json!({"idle_timeout_secs": 0}), false),
        (serde_json::json!({"idle_timeout_secs": 1}), true),
        (serde_json::json!({"max_capsule_buffer_bytes": 0}), false),
        (serde_json::json!({"max_capsule_buffer_bytes": 1}), true),
    ] {
        let config = connect_ip_with(patch.clone());
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "connect_ip {patch} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "connect_ip {patch} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_edge_cache_bounds_match_loader_gating() {
    // Loader (validate/rules/mod.rs validate_cache_policy, called from
    // validate/listeners.rs) only checks the policy when cache.enabled is
    // true; disabled or absent policies accept zeros. The schema mirrors this
    // with the f00ad000 if/then pattern on enabled.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let caches = serde_json::json!([{
        "name": "c1", "endpoint": "redis://127.0.0.1:6379",
    }]);
    let config_with = |cache: serde_json::Value| {
        serde_json::json!({
            "caches": caches,
            "edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "cache": cache,
            }],
        })
    };
    for (cache, valid) in [
        (
            serde_json::json!({"enabled": true, "backend": "c1", "max_object_bytes": 0}),
            false,
        ),
        (
            serde_json::json!({"enabled": true, "backend": "c1", "max_object_bytes": 1}),
            true,
        ),
        (
            serde_json::json!({"enabled": true, "backend": "c1", "default_ttl_secs": 0}),
            false,
        ),
        (
            serde_json::json!({"enabled": true, "backend": "c1", "default_ttl_secs": null}),
            true,
        ),
        (
            serde_json::json!({"enabled": false, "backend": "c1", "max_object_bytes": 0}),
            true,
        ),
        (
            serde_json::json!({"backend": "c1", "max_object_bytes": 0}),
            true,
        ),
    ] {
        let config = config_with(cache.clone());
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "edge cache {cache} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "edge cache {cache} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_route_cache_bounds_match_loader_gating() {
    // Same enabled gating as the edge cache, on reverse routes
    // (validate/reverse.rs). Local-response targets cannot enable cache, so
    // the route uses an upstream target with a direct URL ref.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let caches = serde_json::json!([{
        "name": "c1", "endpoint": "redis://127.0.0.1:6379",
    }]);
    let config_with = |cache: serde_json::Value| {
        serde_json::json!({
            "caches": caches,
            "edges": [{
                "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
                "routes": [{
                    "match": {},
                    "target": {"type": "upstream", "upstreams": ["http://127.0.0.1:8080"]},
                    "cache": cache,
                }],
            }],
        })
    };
    for (cache, valid) in [
        (
            serde_json::json!({"enabled": true, "backend": "c1", "max_object_bytes": 0}),
            false,
        ),
        (
            serde_json::json!({"enabled": true, "backend": "c1", "max_object_bytes": 1}),
            true,
        ),
        (
            serde_json::json!({"enabled": false, "backend": "c1", "max_object_bytes": 0}),
            true,
        ),
    ] {
        let config = config_with(cache.clone());
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "route cache {cache} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "route cache {cache} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_rate_limit_fields_match_loader() {
    // Loader (validate/rules/rate_limit.rs, via validate/listeners.rs for
    // edges and rules) rejects each present limit == 0 regardless of
    // `enabled`; absent fields pass. Cross-field presence rules
    // (burst requires rps, enabled requires a section) stay loader-only.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config_with = |rate_limit: serde_json::Value| {
        serde_json::json!({"edges": [{
            "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"},
            "rate_limit": rate_limit,
            "rules": [{"name": "r0"}],
        }]})
    };
    for (rate_limit, valid) in [
        (serde_json::json!({"requests": {"rps": 0}}), false),
        (serde_json::json!({"requests": {"rps": 1}}), true),
        (
            serde_json::json!({"requests": {"rps": 1, "burst": 0}}),
            false,
        ),
        (
            serde_json::json!({"requests": {"rps": 1, "burst": 2}}),
            true,
        ),
        (serde_json::json!({"traffic": {"bytes_per_sec": 0}}), false),
        (serde_json::json!({"traffic": {"bytes_per_sec": 1}}), true),
        (
            serde_json::json!({"traffic": {"bytes_per_sec": 1, "burst_bytes": 0}}),
            false,
        ),
        (
            serde_json::json!({"sessions": {"max_concurrency": 0}}),
            false,
        ),
        (
            serde_json::json!({"sessions": {"max_concurrency": 1}}),
            true,
        ),
    ] {
        let config = config_with(rate_limit.clone());
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "rate_limit {rate_limit} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "rate_limit {rate_limit} loader agreement: {loaded:?}"
        );
    }
    // Rule-level rate_limit shares the same shape and loader function.
    for (rate_limit, valid) in [
        (serde_json::json!({"requests": {"rps": 0}}), false),
        (serde_json::json!({"requests": {"rps": 1}}), true),
    ] {
        let config = serde_json::json!({"edges": [{
            "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"},
            "rules": [{"name": "r0", "rate_limit": rate_limit}],
        }]});
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "rule rate_limit {rate_limit} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "rule rate_limit {rate_limit} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_rate_limit_quota_and_profiles_match_loader() {
    // Loader (validate/rules/rate_limit.rs): quota.interval_secs is
    // 1..=999999999999999 (private MAX_STRUCTURED_INTEGER) and quota.amount
    // is required in the same range; traffic profiles wrap the same shape
    // with a required name.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let edge_with_quota = |quota: serde_json::Value| {
        serde_json::json!({"edges": [{
            "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"},
            "rate_limit": {"requests": {"rps": 1, "quota": quota}},
        }]})
    };
    let quota_with = |interval: serde_json::Value, amount: serde_json::Value| {
        let mut quota = serde_json::Map::new();
        quota.insert("interval_secs".to_string(), interval);
        if !amount.is_null() {
            quota.insert("amount".to_string(), amount);
        }
        serde_json::Value::Object(quota)
    };
    for (quota, valid, label) in [
        (
            quota_with(serde_json::json!(0), serde_json::json!(1)),
            false,
            "interval_secs=0",
        ),
        (
            quota_with(serde_json::json!(1), serde_json::json!(1)),
            true,
            "interval_secs=1",
        ),
        (
            quota_with(serde_json::json!(999999999999999_i64), serde_json::json!(1)),
            true,
            "interval_secs=max",
        ),
        (
            quota_with(
                serde_json::json!(1000000000000000_i64),
                serde_json::json!(1),
            ),
            false,
            "interval_secs=max+1",
        ),
        (
            quota_with(serde_json::json!(60), serde_json::json!(0)),
            false,
            "amount=0",
        ),
        (
            quota_with(
                serde_json::json!(60),
                serde_json::json!(999999999999999_i64),
            ),
            true,
            "amount=max",
        ),
        (
            quota_with(
                serde_json::json!(60),
                serde_json::json!(1000000000000000_i64),
            ),
            false,
            "amount=max+1",
        ),
        (
            quota_with(serde_json::json!(60), serde_json::Value::Null),
            false,
            "amount missing",
        ),
    ] {
        let config = edge_with_quota(quota);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
    for (profile, valid, label) in [
        (
            serde_json::json!({"name": "p", "requests": {"rps": 0}}),
            false,
            "profile rps=0",
        ),
        (
            serde_json::json!({"name": "p", "requests": {"rps": 1}}),
            true,
            "profile rps=1",
        ),
    ] {
        let config =
            serde_json::json!({"edges": [], "traffic": {"rate_limit_profiles": [profile]}});
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_resilience_retry_bounds_match_loader() {
    // Loader (validate/rules/resilience.rs validate_resilience_fields) on
    // reverse routes: attempts/threshold >= 1, budget percent 1..=100 and
    // burst_tokens 1..=u32::MAX/100. The threshold-vs-runtime-cap and the
    // upstream retry-budget ban are cross-field and stay loader-only.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config_with = |resilience: serde_json::Value| {
        serde_json::json!({"edges": [{
            "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
            "routes": [{
                "match": {},
                "target": {"type": "upstream", "upstreams": ["http://127.0.0.1:8080"]},
                "resilience": resilience,
            }],
        }]})
    };
    for (resilience, valid, label) in [
        (
            serde_json::json!({"retry": {"attempts": 0}}),
            false,
            "attempts=0",
        ),
        (
            serde_json::json!({"retry": {"attempts": 1}}),
            true,
            "attempts=1",
        ),
        (
            serde_json::json!({"retry": {"retry_body_threshold_bytes": 0}}),
            false,
            "threshold=0",
        ),
        (
            serde_json::json!({"retry": {"retry_body_threshold_bytes": 1}}),
            true,
            "threshold=1",
        ),
        (
            serde_json::json!({"retry": {"budget": {"retry_percent": 0, "burst_tokens": 1}}}),
            false,
            "retry_percent=0",
        ),
        (
            serde_json::json!({"retry": {"budget": {"retry_percent": 100, "burst_tokens": 1}}}),
            true,
            "retry_percent=100",
        ),
        (
            serde_json::json!({"retry": {"budget": {"retry_percent": 101, "burst_tokens": 1}}}),
            false,
            "retry_percent=101",
        ),
        (
            serde_json::json!({"retry": {"budget": {"retry_percent": 1, "burst_tokens": 0}}}),
            false,
            "burst_tokens=0",
        ),
        (
            serde_json::json!({"retry": {"budget": {"retry_percent": 1, "burst_tokens": 42949672}}}),
            true,
            "burst_tokens=max",
        ),
        (
            serde_json::json!({"retry": {"budget": {"retry_percent": 1, "burst_tokens": 42949673}}}),
            false,
            "burst_tokens=max+1",
        ),
        (
            serde_json::json!({"max_upstream_concurrency": 0}),
            false,
            "max_upstream_concurrency=0",
        ),
        (
            serde_json::json!({"max_upstream_concurrency": 1}),
            true,
            "max_upstream_concurrency=1",
        ),
    ] {
        let config = config_with(resilience);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
    let config = config_with(serde_json::json!({}));
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_outlier_ejection_bounds_match_loader() {
    // Loader (validate/rules/resilience.rs): each present
    // consecutive_failures/latency/ejection limit must be >= 1, as must
    // success_rate min_requests/stdev_factor_milli/interval_ms;
    // success_rate min_hosts must be >= 2 (one host has no peer). Absent
    // fields pass. ejection max_ms >= base_ms is cross-field and stays
    // loader-only.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config_with = |resilience: serde_json::Value| {
        serde_json::json!({"edges": [{
            "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
            "routes": [{
                "match": {},
                "target": {"type": "upstream", "upstreams": ["http://127.0.0.1:8080"]},
                "resilience": resilience,
            }],
        }]})
    };
    for (resilience, valid, label) in [
        (
            serde_json::json!({"outlier_detection": {"consecutive_failures": {"http_5xx": 0}}}),
            false,
            "http_5xx=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"consecutive_failures": {"timeouts": 0}}}),
            false,
            "timeouts=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"consecutive_failures": {"connect_errors": 0}}}),
            false,
            "connect_errors=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"consecutive_failures": {"resets": 1}}}),
            true,
            "resets=1",
        ),
        (
            serde_json::json!({"outlier_detection": {"latency": {"p95_ms": 0}}}),
            false,
            "p95_ms=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"latency": {"min_requests": 0}}}),
            false,
            "latency.min_requests=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"latency": {"p95_ms": 1, "min_requests": 1}}}),
            true,
            "latency valid",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {"min_requests": 0}}}),
            false,
            "success_rate.min_requests=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {"stdev_factor_milli": 0}}}),
            false,
            "success_rate.stdev_factor_milli=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {"min_hosts": 1}}}),
            false,
            "success_rate.min_hosts=1",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {"min_requests": 8, "stdev_factor_milli": 1900, "min_hosts": 5}}}),
            true,
            "success_rate valid",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {"interval_ms": 0}}}),
            false,
            "success_rate.interval_ms=0",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {"interval_ms": 10_000, "include_local_failures": false, "allow_probe_uneject": true}}}),
            true,
            "success_rate interval/flags valid",
        ),
        (
            serde_json::json!({"outlier_detection": {"success_rate": {}}}),
            true,
            "success_rate defaults",
        ),
        (
            serde_json::json!({"ejection": {"base_ms": 0}}),
            false,
            "base_ms=0",
        ),
        (
            serde_json::json!({"ejection": {"max_ms": 0}}),
            false,
            "max_ms=0",
        ),
        (
            serde_json::json!({"ejection": {"base_ms": 1, "max_ms": 2}}),
            true,
            "ejection valid",
        ),
    ] {
        let config = config_with(resilience);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_health_lifecycle_bounds_match_loader() {
    // Loader (validate/rules/resilience.rs validate_health_check_config and
    // validate_endpoint_lifecycle_config): the four health limits are >= 1,
    // expected_status entries are 100..=599 (non-empty when set), and each
    // lifecycle limit is >= 1 when set.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config_with = |health: serde_json::Value, lifecycle: serde_json::Value| {
        serde_json::json!({"edges": [{
            "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
            "routes": [{
                "match": {},
                "target": {"type": "upstream", "upstreams": ["http://127.0.0.1:8080"]},
                "health_check": health,
                "lifecycle": lifecycle,
            }],
        }]})
    };
    for (health, valid, label) in [
        (
            serde_json::json!({"interval_ms": 0}),
            false,
            "interval_ms=0",
        ),
        (serde_json::json!({"interval_ms": 1}), true, "interval_ms=1"),
        (serde_json::json!({"timeout_ms": 0}), false, "timeout_ms=0"),
        (
            serde_json::json!({"fail_threshold": 0}),
            false,
            "fail_threshold=0",
        ),
        (
            serde_json::json!({"cooldown_ms": 0}),
            false,
            "cooldown_ms=0",
        ),
        (
            serde_json::json!({"http": {"expected_status": [99]}}),
            false,
            "expected_status=99",
        ),
        (
            serde_json::json!({"http": {"expected_status": [100, 599]}}),
            true,
            "expected_status=100,599",
        ),
        (
            serde_json::json!({"http": {"expected_status": [600]}}),
            false,
            "expected_status=600",
        ),
        (
            serde_json::json!({"http": {"expected_status": []}}),
            false,
            "expected_status empty",
        ),
    ] {
        let config = config_with(health, serde_json::Value::Null);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
    for (lifecycle, valid, label) in [
        (
            serde_json::json!({"slow_start_ms": 0}),
            false,
            "slow_start_ms=0",
        ),
        (
            serde_json::json!({"slow_start_ms": 1}),
            true,
            "slow_start_ms=1",
        ),
        (serde_json::json!({"warmup_ms": 0}), false, "warmup_ms=0"),
        (
            serde_json::json!({"drain_timeout_ms": 0}),
            false,
            "drain_timeout_ms=0",
        ),
    ] {
        let config = config_with(serde_json::Value::Null, lifecycle);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_mirror_and_weight_bounds_match_loader() {
    // Loader (validate/reverse.rs): mirror percent is 1..=100,
    // max_mirror_body_bytes >= 1 when set, and weighted backend weight >= 1.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let upstream = "http://127.0.0.1:8080";
    for (mirror, valid, label) in [
        (
            serde_json::json!({"percent": 0, "upstreams": [upstream]}),
            false,
            "percent=0",
        ),
        (
            serde_json::json!({"percent": 1, "upstreams": [upstream]}),
            true,
            "percent=1",
        ),
        (
            serde_json::json!({"percent": 100, "upstreams": [upstream]}),
            true,
            "percent=100",
        ),
        (
            serde_json::json!({"percent": 101, "upstreams": [upstream]}),
            false,
            "percent=101",
        ),
        (
            serde_json::json!({"percent": 50, "upstreams": [upstream], "max_mirror_body_bytes": 0}),
            false,
            "max_mirror_body_bytes=0",
        ),
        (
            serde_json::json!({"percent": 50, "upstreams": [upstream], "max_mirror_body_bytes": 1}),
            true,
            "max_mirror_body_bytes=1",
        ),
    ] {
        let config = serde_json::json!({"edges": [{
            "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
            "routes": [{
                "match": {},
                "target": {"type": "upstream", "upstreams": [upstream]},
                "mirrors": [mirror],
            }],
        }]});
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
    for (weight, valid) in [(0_u64, false), (1_u64, true)] {
        let config = serde_json::json!({"edges": [{
            "kind": "reverse", "name": "back", "listen": "127.0.0.1:18081",
            "routes": [{
                "match": {},
                "target": {"type": "weighted", "backends": [
                    {"weight": weight, "upstreams": [upstream]},
                ]},
            }],
        }]});
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "weight={weight} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "weight={weight} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_http_module_settings_match_loader() {
    // Loader (validate/rules/http_modules.rs) bounds each module type's
    // parsed settings: compression levels/counts, subrequest timeout and
    // required max_response_bytes, and cache_purge response_status. Other
    // types and absent settings stay permissive on both sides.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    // cache_purge modules require cache.enabled on the edge
    // (validate/listeners.rs), so every case carries an enabled cache.
    let config_with = |module_type: &str, settings: serde_json::Value| {
        serde_json::json!({
            "caches": [{"name": "c1", "endpoint": "redis://127.0.0.1:6379"}],
            "edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "cache": {"enabled": true, "backend": "c1"},
                "http_modules": [{"type": module_type, "settings": settings}],
            }],
        })
    };
    for (settings, valid, label) in [
        (
            serde_json::json!({"min_body_bytes": 0}),
            false,
            "min_body_bytes=0",
        ),
        (
            serde_json::json!({"min_body_bytes": 1}),
            true,
            "min_body_bytes=1",
        ),
        (
            serde_json::json!({"max_body_bytes": 0}),
            false,
            "max_body_bytes=0",
        ),
        (
            serde_json::json!({"gzip_level": 10}),
            false,
            "gzip_level=10",
        ),
        (serde_json::json!({"gzip_level": 9}), true, "gzip_level=9"),
        (
            serde_json::json!({"brotli_level": 12}),
            false,
            "brotli_level=12",
        ),
        (
            serde_json::json!({"zstd_level": 23}),
            false,
            "zstd_level=23",
        ),
        (
            serde_json::json!({"zstd_level": -1}),
            false,
            "zstd_level=-1",
        ),
        (serde_json::json!({"zstd_level": 22}), true, "zstd_level=22"),
        (
            serde_json::json!({"worker_count": 0}),
            false,
            "worker_count=0",
        ),
        (
            serde_json::json!({"worker_count": 256}),
            true,
            "worker_count=256",
        ),
        (
            serde_json::json!({"worker_count": 257}),
            false,
            "worker_count=257",
        ),
        // Integral decimals satisfy the schema's integer type and must
        // load identically; range validation still applies.
        (
            serde_json::json!({"worker_count": 1.0}),
            true,
            "worker_count=1.0",
        ),
        (
            serde_json::json!({"worker_count": 256.0}),
            true,
            "worker_count=256.0",
        ),
        (
            serde_json::json!({"worker_count": 257.0}),
            false,
            "worker_count=257.0",
        ),
        (
            serde_json::json!({"worker_count": 0.0}),
            false,
            "worker_count=0.0",
        ),
    ] {
        let config = config_with("response_compression", settings);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
    // Integer type agreement: explicit null and fractional values cannot
    // deserialize as the loader's integer settings (usize/u32/i32) and must
    // fail the schema too; omitted fields take loader defaults and stay valid.
    for field in [
        "min_body_bytes",
        "max_body_bytes",
        "gzip_level",
        "brotli_level",
        "zstd_level",
        "worker_count",
    ] {
        for (value, label) in [
            (serde_json::Value::Null, format!("{field}=null")),
            (serde_json::json!(1.5), format!("{field}=1.5")),
        ] {
            let mut settings = serde_json::Map::new();
            settings.insert(field.to_string(), value);
            let config = config_with("response_compression", serde_json::Value::Object(settings));
            assert!(!validator.is_valid(&config), "{label} in {config}");
            let loaded = load_via_loader(&config);
            assert!(loaded.is_err(), "{label} loader agreement: {loaded:?}");
        }
    }
    // Omitted compression fields take defaults in both.
    for settings in [
        serde_json::json!({}),
        serde_json::json!({"min_body_bytes": 1, "worker_count": 1}),
    ] {
        let config = config_with("response_compression", settings.clone());
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(load_via_loader(&config).is_ok(), "loader rejected {config}");
    }
    let subrequest_base = serde_json::json!({
        "name": "auth",
        "phase": "request_headers",
        "url": "https://auth.example.test/check",
        "allowed_schemes": ["https"],
        "allowed_hosts": ["auth.example.test"],
        "max_response_bytes": 1024,
    });
    let subrequest_with = |key: &str, value: serde_json::Value| {
        let mut settings = subrequest_base.clone();
        settings[key] = value;
        settings
    };
    for (settings, valid, label) in [
        (
            subrequest_with("timeout_ms", serde_json::json!(0)),
            false,
            "timeout_ms=0",
        ),
        (
            subrequest_with("timeout_ms", serde_json::json!(1)),
            true,
            "timeout_ms=1",
        ),
        (
            subrequest_with("max_response_bytes", serde_json::json!(0)),
            false,
            "max_response_bytes=0",
        ),
        (
            subrequest_with("max_response_bytes", serde_json::Value::Null),
            false,
            "max_response_bytes=null",
        ),
        (
            {
                let mut settings = subrequest_base.clone();
                settings
                    .as_object_mut()
                    .expect("settings object")
                    .remove("max_response_bytes");
                settings
            },
            false,
            "max_response_bytes missing",
        ),
    ] {
        let config = config_with("subrequest", settings);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
    for (status, valid) in [
        (199_u64, false),
        (200_u64, true),
        (599_u64, true),
        (600_u64, false),
    ] {
        let config = config_with(
            "cache_purge",
            serde_json::json!({"response_status": status}),
        );
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "response_status={status} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "response_status={status} loader agreement: {loaded:?}"
        );
    }
    // cache_purge response_status is a non-optional u16: null and fractions
    // fail loader deserialization and must fail the schema too; omitted
    // takes the 204 default and stays valid.
    for value in [serde_json::Value::Null, serde_json::json!(200.5)] {
        let config = config_with("cache_purge", serde_json::json!({"response_status": value}));
        assert!(!validator.is_valid(&config), "schema accepted {config}");
        let loaded = load_via_loader(&config);
        assert!(loaded.is_err(), "loader accepted {config}: {loaded:?}");
    }
    // Integral decimals (200.0) satisfy the schema's integer type and
    // must load identically for the u16 status; fractions, negatives and
    // out-of-range values stay rejected on both sides.
    for (status, valid) in [
        (200.0_f64, true),
        (599.0_f64, true),
        (199.0_f64, false),
        (600.0_f64, false),
        (-200.0_f64, false),
    ] {
        let config = config_with(
            "cache_purge",
            serde_json::json!({"response_status": status}),
        );
        assert_eq!(
            validator.is_valid(&config),
            valid,
            "response_status={status} in {config}"
        );
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "response_status={status} loader agreement: {loaded:?}"
        );
    }
    for settings in [
        serde_json::json!({}),
        serde_json::json!({"response_status": 204}),
    ] {
        let config = config_with("cache_purge", settings.clone());
        assert!(validator.is_valid(&config), "schema rejected {config}");
        assert!(load_via_loader(&config).is_ok(), "loader rejected {config}");
    }
    // Unrelated module types ignore these settings bounds on both sides.
    let config = config_with("other_module", serde_json::json!({"gzip_level": 99}));
    assert!(validator.is_valid(&config), "schema rejected {config}");
    assert!(load_via_loader(&config).is_ok());
}

#[test]
fn canonical_schema_cache_backend_kind_bounds_match_loader() {
    // Loader (validate/upstreams.rs validate_cache_backends):
    // timeout_ms/max_object_bytes >= 1 for every kind; commit_lock_stripes,
    // max_bytes (>= 1048576, required) and sweep_interval_secs >= 1 only for
    // kind == "disk" (the default kind is redis, so absent kind is non-disk).
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config_with =
        |backend: serde_json::Value| serde_json::json!({"edges": [], "caches": [backend]});
    let disk_base = serde_json::json!({
        "name": "d",
        "kind": "disk",
        "path": "/var/cache/qpx",
        "max_bytes": 1048576,
    });
    let disk_with = |key: &str, value: serde_json::Value| {
        let mut backend = disk_base.clone();
        backend[key] = value;
        backend
    };
    for (backend, valid, label) in [
        (
            disk_with("max_bytes", serde_json::json!(1048575)),
            false,
            "disk max_bytes just under 1MiB",
        ),
        (
            disk_with("max_bytes", serde_json::json!(1048576)),
            true,
            "disk max_bytes=1MiB",
        ),
        (
            {
                let mut backend = disk_base.clone();
                backend
                    .as_object_mut()
                    .expect("backend object")
                    .remove("max_bytes");
                backend
            },
            false,
            "disk max_bytes missing",
        ),
        (
            disk_with("commit_lock_stripes", serde_json::json!(0)),
            false,
            "disk commit_lock_stripes=0",
        ),
        (
            disk_with("sweep_interval_secs", serde_json::json!(0)),
            false,
            "disk sweep_interval_secs=0",
        ),
        (
            disk_with("timeout_ms", serde_json::json!(0)),
            false,
            "disk timeout_ms=0",
        ),
        (
            disk_with("max_object_bytes", serde_json::json!(0)),
            false,
            "disk max_object_bytes=0",
        ),
        (disk_base.clone(), true, "disk valid"),
        (
            serde_json::json!({"name": "r", "endpoint": "redis://127.0.0.1:6379"}),
            true,
            "redis minimal",
        ),
        (
            serde_json::json!({
                "name": "r", "endpoint": "redis://127.0.0.1:6379",
                "commit_lock_stripes": 0, "sweep_interval_secs": 0,
            }),
            true,
            "redis zeros accepted",
        ),
        (
            serde_json::json!({
                "name": "r", "endpoint": "redis://127.0.0.1:6379", "timeout_ms": 0,
            }),
            false,
            "redis timeout_ms=0",
        ),
    ] {
        let config = config_with(backend);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
}

#[test]
fn canonical_schema_upstream_discovery_bounds_match_loader() {
    // Loader (validate/upstreams.rs): discovery interval/min_ttl/max_ttl are
    // >= 1 when discovery is present and port is >= 1 when set;
    // min_ttl <= max_ttl is cross-field and stays loader-only. Upstream
    // resilience shares the route-level rules.
    let validator =
        jsonschema::validator_for(&canonical_schema_value()).expect("canonical schema compiles");
    let config_with =
        |upstream: serde_json::Value| serde_json::json!({"edges": [], "upstreams": [upstream]});
    let base = serde_json::json!({"name": "u", "url": "http://127.0.0.1:8080"});
    let with_discovery = |discovery: serde_json::Value| {
        let mut upstream = base.clone();
        upstream["discovery"] = discovery;
        upstream
    };
    for (upstream, valid, label) in [
        (
            with_discovery(serde_json::json!({"interval_ms": 0})),
            false,
            "interval_ms=0",
        ),
        (
            with_discovery(serde_json::json!({"interval_ms": 1})),
            true,
            "interval_ms=1",
        ),
        (
            with_discovery(serde_json::json!({"min_ttl_ms": 0})),
            false,
            "min_ttl_ms=0",
        ),
        (
            with_discovery(serde_json::json!({"max_ttl_ms": 0})),
            false,
            "max_ttl_ms=0",
        ),
        (
            with_discovery(serde_json::json!({"port": 0})),
            false,
            "port=0",
        ),
        (
            with_discovery(serde_json::json!({"port": 1})),
            true,
            "port=1",
        ),
        (
            {
                let mut upstream = base.clone();
                upstream["resilience"] = serde_json::json!({"retry": {"attempts": 0}});
                upstream
            },
            false,
            "resilience retry attempts=0",
        ),
        (base.clone(), true, "upstream minimal"),
    ] {
        let config = config_with(upstream);
        assert_eq!(validator.is_valid(&config), valid, "{label} in {config}");
        let loaded = load_via_loader(&config);
        assert_eq!(
            loaded.is_ok(),
            valid,
            "{label} loader agreement: {loaded:?}"
        );
    }
}
