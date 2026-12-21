use super::*;

/// Follow a JSON pointer through the derived schema, resolving `$ref` links
/// and union branches when a token is not directly present: shared types are
/// referenced from `$defs` instead of being inlined.
fn ptr<'a>(schema: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    fn step<'a>(
        root: &'a serde_json::Value,
        node: &'a serde_json::Value,
        token: &str,
    ) -> Option<&'a serde_json::Value> {
        if let Some(next) = node.get(token) {
            return Some(next);
        }
        if let Some(index) = token.parse::<usize>().ok().and_then(|i| node.get(i)) {
            return Some(index);
        }
        if let Some(reference) = node.get("$ref").and_then(serde_json::Value::as_str)
            && let Some(target) = root.pointer(&reference[1..])
            && let Some(next) = step(root, target, token)
        {
            return Some(next);
        }
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(branches) = node.get(key).and_then(serde_json::Value::as_array) {
                for branch in branches {
                    if let Some(next) = step(root, branch, token) {
                        return Some(next);
                    }
                }
            }
        }
        None
    }
    let mut node = schema;
    for token in path.trim_start_matches('/').split('/') {
        node = step(schema, node, token)?;
    }
    Some(node)
}

fn validator() -> &'static jsonschema::Validator {
    static VALIDATOR: std::sync::OnceLock<jsonschema::Validator> = std::sync::OnceLock::new();
    VALIDATOR.get_or_init(|| {
        jsonschema::validator_for(&input_schema_value()).expect("canonical schema compiles")
    })
}

/// The schema node at `path`, which must exist.
fn field<'a>(schema: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    let path = path.join("/");
    ptr(schema, &path).unwrap_or_else(|| panic!("missing schema field {path}"))
}

/// The schema must accept or reject `config` exactly as expected.
fn assert_schema(config: &serde_json::Value, valid: bool) {
    assert_eq!(validator().is_valid(config), valid, "schema: {config}");
}

/// The loader must accept or reject `config` exactly as expected.
fn assert_loader(config: &serde_json::Value, valid: bool) {
    let loaded = load_via_loader(config);
    assert_eq!(loaded.is_ok(), valid, "loader: {config}: {loaded:?}");
}

/// Schema and loader must both agree with `valid`.
fn assert_bounds_agree(config: &serde_json::Value, valid: bool) {
    assert_schema(config, valid);
    assert_loader(config, valid);
}

/// Both the JSON Schema and the typed serde contract must agree with `valid`.
fn assert_schema_and_serde_agree(config: &serde_json::Value, valid: bool) {
    let validator = validator();
    assert_eq!(validator.is_valid(config), valid, "schema: {config}");
    assert_eq!(
        serde_json::from_value::<crate::config::Config>(config.clone()).is_ok(),
        valid,
        "serde: {config}"
    );
}

/// Both the JSON Schema and the typed loader must agree with `valid`.
fn assert_schema_and_loader_agree(config: &serde_json::Value, valid: bool, label: &str) {
    let loaded = load_via_loader(config);
    assert_eq!(loaded.is_ok(), valid, "{label} in {config}: {loaded:?}");
    if valid {
        assert!(
            validator().is_valid(config),
            "{label} schema rejected a valid config: {config}"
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
fn canonical_schema_bearer_bounds_match_loader() {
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
        assert_schema_and_serde_agree(&config, true);
    }
    let config = bearer(0);
    assert_schema(&config, false);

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
    assert_schema(&jwt, true);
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
        assert_schema_and_serde_agree(&config, true);
    }
    let mut zero_refresh = jwt.clone();
    zero_refresh["security"]["identity_sources"][0]["bearer"]["source"]["jwks_refresh_cooldown_seconds"] =
        serde_json::json!(0);
    assert_schema(&zero_refresh, false);

    // DPoP policy bounds; absent fields take defaults.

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
        assert_schema_and_loader_agree(&config, valid, label);
    }
}

#[test]
fn canonical_schema_tracks_transport_independent_connect_tcp_configuration() {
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
    assert_schema_and_serde_agree(&valid, true);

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
    assert_schema_and_serde_agree(&removed_h3_field, false);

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
        assert_schema(&explicit, true);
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
    assert_schema_and_serde_agree(&unknown_connect_tcp_field, false);
}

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

#[test]
fn canonical_schema_telemetry_matches_contract() {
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
    assert_schema_and_serde_agree(&valid, true);

    let unknown_root_field = serde_json::json!({
        "edges": [],
        "telemetry": {"typo": true}
    });
    assert_schema_and_serde_agree(&unknown_root_field, false);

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
    assert_schema_and_serde_agree(&removed_identity_match, false);

    let unknown_access_log_field = serde_json::json!({
        "edges": [],
        "telemetry": {"access_log": {"typo": true}}
    });
    assert_schema_and_serde_agree(&unknown_access_log_field, false);

    let missing_metrics_listener = serde_json::json!({
        "edges": [],
        "telemetry": {"metrics": {}}
    });
    assert_schema_and_serde_agree(&missing_metrics_listener, false);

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
        assert_schema_and_serde_agree(&malformed, false);
    }

    // otel.sample_percent is capped at 100 by the loader; the schema
    // previously had no maximum.

    // Loader (validate/observability.rs) rejects otel.sample_percent > 100
    // unconditionally; the schema previously had no maximum.
    for (value, valid) in [(0_u64, true), (100_u64, true), (101_u64, false)] {
        let config =
            serde_json::json!({"edges": [], "telemetry": {"otel": {"sample_percent": value}}});
        assert_bounds_agree(&config, valid);
    }

    // capture.plaintext bounds must match the loader: sample_percent is a
    // percentage and a stream sample keeps at most 1 MiB.
    let capture = |plaintext: serde_json::Value| {
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "capture": {"plaintext": plaintext},
            }]
        })
    };
    for (plaintext, valid) in [
        (serde_json::json!({"sample_percent": 0}), true),
        (serde_json::json!({"sample_percent": 100}), true),
        (serde_json::json!({"sample_percent": 101}), false),
        (
            serde_json::json!({"body": "stream_sample", "body_sample_bytes": 1}),
            true,
        ),
        (
            serde_json::json!({"body": "stream_sample", "body_sample_bytes": 1048576}),
            true,
        ),
        (
            serde_json::json!({"body": "stream_sample", "body_sample_bytes": 1048577}),
            false,
        ),
    ] {
        assert_bounds_agree(&capture(plaintext), valid);
    }

    // metrics.io_timeout_ms must reject 0 exactly like the loader
    // (>= 1 when set).

    // The schema must reject 0 exactly like the loader (>= 1 when set);
    // otherwise schema consumers accept a timeout the daemon refuses.
    for metrics in [
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": null}),
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": 1}),
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": 5000}),
    ] {
        let config = serde_json::json!({"edges": [], "telemetry": {"metrics": metrics}});
        assert_schema_and_serde_agree(&config, true);
        assert_loader(&config, true);
    }
    for metrics in [
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": 0}),
        serde_json::json!({"listen": "127.0.0.1:9090", "io_timeout_ms": -1}),
    ] {
        let config = serde_json::json!({"edges": [], "telemetry": {"metrics": metrics}});
        assert_bounds_agree(&config, false);
    }
}

#[test]
fn canonical_schema_security_matches_contract() {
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
    assert_schema_and_serde_agree(&valid, true);

    let unknown_root_field = serde_json::json!({
        "edges": [],
        "security": {"typo": true}
    });
    assert_schema_and_serde_agree(&unknown_root_field, false);

    let null_non_optional_field = serde_json::json!({
        "edges": [],
        "security": {"auth": null}
    });
    assert_schema_and_serde_agree(&null_non_optional_field, false);

    // auth is basic-only and strict about unknown fields.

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
        assert_loader(&config, valid);
    }
}

#[test]
fn canonical_schema_identity_sources_match_loader() {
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
    assert_schema(&valid, true);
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
        assert_schema_and_serde_agree(&invalid, false);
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
    assert_loader(&invalid_algorithm, false);
}

#[test]
fn canonical_schema_signed_assertion_matches_loader() {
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
    assert_bounds_agree(&valid, true);

    let mut zero_skew = valid.clone();
    zero_skew["security"]["identity_sources"][0]["assertion"]["clock_skew_seconds"] =
        serde_json::json!(0);
    assert_bounds_agree(&zero_skew, true);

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
        assert_loader(&invalid, false);
    }

    let invalid_algorithm = config(serde_json::json!({
        "header": "x-assertion",
        "secret_env": "SECRET",
        "algorithms": ["PS256"],
        "claims": {"user_from_sub": true}
    }));
    assert_loader(&invalid_algorithm, false);
}

#[test]
fn canonical_schema_exposes_acme_dns_hook_deadline() {
    let schema = input_schema_value();
    assert_eq!(
        field(&schema, &["properties", "acme", "anyOf", "0", "$ref"]).as_str(),
        Some("#/$defs/AcmeConfig")
    );
    assert_eq!(
        field(
            &schema,
            &[
                "$defs",
                "AcmeConfig",
                "properties",
                "dns_hook",
                "properties",
                "timeout_secs",
                "minimum"
            ]
        )
        .as_u64(),
        Some(1)
    );
    // Configurable ACME failure backoff bounds reject 0 like the loader.
    for field in ["failure_backoff_initial_secs", "failure_backoff_max_secs"] {
        assert_eq!(
            ptr(
                &schema,
                &format!("/$defs/AcmeConfig/properties/{field}/minimum")
            )
            .and_then(serde_json::Value::as_u64),
            Some(1),
            "schema minimum for {field}",
        );
    }
    for value in [serde_json::json!(0), serde_json::json!(-1)] {
        for field in ["failure_backoff_initial_secs", "failure_backoff_max_secs"] {
            let config = serde_json::json!({"edges": [], "acme": {(field): value}});
            assert_schema(&config, false);
        }
    }
    for field in ["failure_backoff_initial_secs", "failure_backoff_max_secs"] {
        let config = serde_json::json!({"edges": [], "acme": {(field): 1}});
        assert_schema(&config, true);
        let config = serde_json::json!({"edges": [], "acme": {(field): serde_json::Value::Null}});
        assert_schema(&config, true);
    }
}

#[test]
fn canonical_schema_accepts_null_for_optional_fields() {
    let validator = validator();
    let cases = [
        (
            "runtime upgrade drain deadline",
            serde_json::json!({"edges": [], "runtime": {"upgrade_drain_deadline_secs": null}}),
            true,
        ),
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
                    "default_action": {"type": "direct"},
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
                    "default_action": {"type": "direct"},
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
                        "default_action": {"type": "direct"},
                        "http": null
                    },
                    {
                        "kind": "forward",
                        "name": "front-null-settings",
                        "listen": "127.0.0.1:1",
                        "default_action": {"type": "direct"},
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
                    "default_action": {"type": "direct"},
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
                    "default_action": {"type": "direct"},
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
fn canonical_schema_http_modules_match_loader() {
    let schema = input_schema_value();
    assert_eq!(ptr(&schema, "/required"), None, "no root field is required");
    let http_module = ptr(&schema, "/$defs/HttpModuleConfig").expect("httpModule schema");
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

    // Loader (validate/rules/http_modules.rs) bounds each module type's
    // parsed settings: compression levels/counts, subrequest timeout and
    // required max_response_bytes, and cache_purge response_status. Other
    // types and absent settings stay permissive on both sides.

    // Loader (validate/rules/http_modules.rs) bounds each module type's
    // parsed settings: compression levels/counts, subrequest timeout and
    // required max_response_bytes, and cache_purge response_status. Other
    // types and absent settings stay permissive on both sides.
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
        assert_schema_and_loader_agree(&config, valid, label);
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
        for (value, _label) in [
            (serde_json::Value::Null, format!("{field}=null")),
            (serde_json::json!(1.5), format!("{field}=1.5")),
        ] {
            let mut settings = serde_json::Map::new();
            settings.insert(field.to_string(), value);
            let config = config_with("response_compression", serde_json::Value::Object(settings));
            assert_loader(&config, false);
        }
    }
    // Omitted compression fields take defaults in both.
    for settings in [
        serde_json::json!({}),
        serde_json::json!({"min_body_bytes": 1, "worker_count": 1}),
    ] {
        let config = config_with("response_compression", settings.clone());
        assert_bounds_agree(&config, true);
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
        assert_schema_and_loader_agree(&config, valid, label);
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
        assert_loader(&config, valid);
    }
    // cache_purge response_status is a non-optional u16: null and fractions
    // fail loader deserialization and must fail the schema too; omitted
    // takes the 204 default and stays valid.
    for value in [serde_json::Value::Null, serde_json::json!(200.5)] {
        let config = config_with("cache_purge", serde_json::json!({"response_status": value}));
        assert_loader(&config, false);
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
        assert_loader(&config, valid);
    }
    for settings in [
        serde_json::json!({}),
        serde_json::json!({"response_status": 204}),
    ] {
        let config = config_with("cache_purge", settings.clone());
        assert_bounds_agree(&config, true);
    }
    // Unrelated module types ignore these settings bounds on both sides.
    let config = config_with("other_module", serde_json::json!({"gzip_level": 99}));
    assert_schema(&config, true);
    assert_loader(&config, true);
}

#[test]
fn canonical_schema_exposes_streaming_grpc_and_sse_knobs() {
    let schema = input_schema_value();
    assert!(
        ptr(
            &schema,
            "/$defs/StreamingConfig/properties/body_channel_capacity"
        )
        .is_some()
    );
    assert!(
        ptr(
            &schema,
            "/$defs/GrpcConfig/properties/max_web_trailer_bytes"
        )
        .is_some()
    );
    assert_eq!(
        ptr(
            &schema,
            "/$defs/GrpcConfig/properties/max_web_trailer_bytes/maximum"
        )
        .and_then(serde_json::Value::as_u64),
        Some(MAX_GRPC_WEB_TRAILER_BYTES)
    );
    assert_eq!(
        ptr(
            &schema,
            "/$defs/GrpcConfig/properties/max_stream_duration_ms/maximum"
        )
        .and_then(serde_json::Value::as_u64),
        Some(MAX_GRPC_STREAM_DURATION_MS)
    );
    assert!(ptr(&schema, "/$defs/SseStreamingPolicy/properties/flush_policy").is_some());
    assert_eq!(
        ptr(
            &schema,
            "/$defs/SseStreamingPolicy/properties/max_stream_duration_ms/maximum"
        )
        .and_then(serde_json::Value::as_u64),
        Some(MAX_SSE_STREAM_DURATION_MS)
    );
    assert_eq!(
        ptr(
            &schema,
            "/$defs/SseStreamingPolicy/properties/max_line_bytes/maximum"
        )
        .and_then(serde_json::Value::as_u64),
        Some(MAX_SSE_LINE_BYTES as u64)
    );
    assert_eq!(
        ptr(
            &schema,
            "/$defs/SseStreamingPolicy/properties/max_event_id_bytes/maximum"
        )
        .and_then(serde_json::Value::as_u64),
        Some(MAX_SSE_EVENT_ID_BYTES as u64)
    );

    let edge = ptr(&schema, "/$defs/EdgeInputConfig/properties").expect("edge schema");
    assert!(edge.get("streaming").is_some());
    assert!(edge.get("grpc").is_some());
    assert!(edge.get("sse").is_some());
    let route = ptr(&schema, "/$defs/ReverseRouteInputConfig/properties").expect("route schema");
    assert!(route.get("streaming").is_some());
    assert!(route.get("grpc").is_some());
    assert!(route.get("sse").is_some());
    assert!(route.get("streaming_requirement").is_some());
}

#[test]
fn canonical_schema_http_policy_matches_loader() {
    let schema = input_schema_value();
    let properties = field(&schema, &["$defs", "HttpPolicyConfig", "properties"])
        .as_object()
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
        field(
            &schema,
            &[
                "$defs",
                "HttpPolicyConfig",
                "properties",
                "client_certificate",
                "properties",
                "max_certificate_bytes",
                "minimum"
            ]
        )
        .as_u64(),
        Some(1)
    );
    assert_eq!(
        field(
            &schema,
            &[
                "$defs",
                "HttpPolicyConfig",
                "properties",
                "reporting_collector",
                "properties",
                "max_reports",
                "minimum"
            ]
        )
        .as_u64(),
        Some(1)
    );

    // hsts max_age_seconds accepts 0 (clears the policy) in both.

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
    assert_schema(&config, true);

    // http3.response_priority_enabled is a boolean on both edge kinds.

    for mut edge in [
        serde_json::json!({"kind":"forward", "default_action":{"type":"direct"}}),
        serde_json::json!({"kind":"reverse"}),
    ] {
        edge["name"] = "local".into();
        edge["listen"] = "127.0.0.1:8443".into();
        edge["http3"] = serde_json::json!({"enabled":true, "response_priority_enabled":true});
        let mut config = serde_json::json!({"edges":[edge]});
        assert_schema(&config, true);
        config["edges"][0]["http3"]["response_priority_enabled"] = "true".into();
        assert_schema(&config, false);
    }
}

#[test]
fn canonical_schema_decision_service_bounds_match_loader() {
    // Loader (validate/security.rs validate_decision_service_configs):
    // timeout_ms/max_response_bytes >= 1 unconditionally;
    // capability.constraints.max_timeout_override_ms,
    // cache.max_entries and cache.ttl_ms >= 1 when set. The schema
    // previously left `decisions` fully permissive.
    fn set(value: &mut serde_json::Value, path: &[&str], new: serde_json::Value) {
        let (last, parents) = path.split_last().expect("non-empty path");
        let mut node = value;
        for key in parents {
            node = node
                .as_object_mut()
                .expect("object path")
                .entry(*key)
                .or_insert_with(|| serde_json::json!({}));
        }
        node[*last] = new;
    }
    let service_with = |service: serde_json::Value| serde_json::json!({"edges": [], "security": {"decisions": {"services": [service]}}});
    let base = serde_json::json!({
        "name": "d", "endpoint": "https://decider.example.test",
        "contract": {"driver": "authzen", "profile_id": "p", "schemas": {}},
    });
    let cases: &[(&[&str], serde_json::Value, bool)] = &[
        (&["timeout_ms"], serde_json::json!(0), false),
        (&["timeout_ms"], serde_json::json!(1), true),
        (&["max_response_bytes"], serde_json::json!(0), false),
        (&["max_response_bytes"], serde_json::json!(1), true),
        (
            &["capability", "constraints", "max_timeout_override_ms"],
            serde_json::json!(0),
            false,
        ),
        (
            &["capability", "constraints", "max_timeout_override_ms"],
            serde_json::json!(1),
            true,
        ),
        (&["cache", "max_entries"], serde_json::json!(0), false),
        (&["cache", "max_entries"], serde_json::json!(1), true),
        (&["cache", "ttl_ms"], serde_json::json!(0), false),
        (&["cache", "ttl_ms"], serde_json::json!(1), true),
    ];
    for (path, value, valid) in cases {
        let mut service = base.clone();
        set(&mut service, path, value.clone());
        assert_bounds_agree(&service_with(service), *valid);
    }
    // Absent fields (defaults / None) are accepted by both, including
    // explicit null for the Option cache/constraint fields.
    assert_bounds_agree(&service_with(base.clone()), true);
    let mut nulls = base;
    set(
        &mut nulls,
        &["capability", "constraints", "max_timeout_override_ms"],
        serde_json::Value::Null,
    );
    set(
        &mut nulls,
        &["cache", "max_entries"],
        serde_json::Value::Null,
    );
    set(&mut nulls, &["cache", "ttl_ms"], serde_json::Value::Null);
    assert_bounds_agree(&service_with(nulls), true);
}

#[test]
fn canonical_schema_destination_confidence_matches_loader() {
    // Loader (validate/security.rs) caps min_confidence.* at 100 for
    // destination defaults and for edge/route resolution overrides; each
    // field is optional.
    for field in ["category", "reputation", "application"] {
        for (value, valid) in [(100_u64, true), (101_u64, false)] {
            let mut confidence = serde_json::Map::new();
            confidence.insert(field.to_string(), serde_json::json!(value));
            let config = serde_json::json!({"edges": [], "security": {
                "destination": {"defaults": {"min_confidence": confidence}}}});
            assert_bounds_agree(&config, valid);
        }
    }
    let config = serde_json::json!({"edges": [], "security": {
        "destination": {"defaults": {"min_confidence": {}}}}});
    assert_bounds_agree(&config, true);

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
        assert_bounds_agree(&config, valid);
    }
}

#[test]
fn canonical_schema_http_guard_profile_limits_match_loader() {
    // Loader (validate/security.rs validate_http_guard_profiles) rejects
    // each limit == 0 when set; every limit is optional.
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
                assert_bounds_agree(&config, valid);
            }
        }
    }
    // Absent sections/fields and explicit nulls (Option) pass in both.
    for profile in [
        serde_json::json!({"name": "g"}),
        serde_json::json!({"name": "g", "limits": {"header_count": null}}),
    ] {
        let config = serde_json::json!({"edges": [], "http": {"guard_profiles": [profile]}});
        assert_schema(&config, true);
        assert_loader(&config, true);
    }
}

#[test]
fn canonical_schema_listener_bounds_match_loader() {
    // Loader (validate/listeners.rs) rejects each ftp limit == 0;
    // FtpConfig is always present, so the bounds are unconditional.
    for field in ["max_request_body_bytes", "max_download_bytes", "timeout_ms"] {
        for (value, valid) in [(0_u64, false), (1_u64, true)] {
            let config = serde_json::json!({"edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "ftp": {field: value},
            }]});
            assert_bounds_agree(&config, valid);
        }
    }
    let config = serde_json::json!({"edges": [{
        "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
        "default_action": {"type": "direct"},
    }]});
    assert_schema(&config, true);
    assert_loader(&config, true);

    // connect_udp limits must be >= 1 whenever the section is present,
    // regardless of http3.enabled.

    // Loader (validate/listeners.rs) rejects each connect_udp limit == 0
    // whenever connect_udp is present, regardless of http3.enabled.
    for field in ["idle_timeout_secs", "max_capsule_buffer_bytes"] {
        for (value, valid) in [(0_u64, false), (1_u64, true)] {
            let config = serde_json::json!({"edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "http3": {"connect_udp": {field: value}},
            }]});
            assert_bounds_agree(&config, valid);
        }
    }

    // connect_ip requires mtu >= 1280 and each limit > 0 whenever the
    // section is present. Template and CIDR shape checks stay loader-only;
    // only the numeric edges are mirrored.

    // Loader (validate/listeners.rs) requires connect_ip mtu >= 1280 and
    // each limit > 0 whenever connect_ip is present. The template and CIDR
    // shape checks stay loader-only; only the numeric edges are mirrored.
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
        assert_bounds_agree(&config, valid);
    }
}

#[test]
fn canonical_schema_cache_bounds_match_loader_gating() {
    // Loader (validate/rules/mod.rs validate_cache_policy, called from
    // validate/listeners.rs and validate/reverse.rs) only checks the policy
    // when cache.enabled is true; disabled or absent policies accept zeros.
    // The schema mirrors this with an if/then pattern on enabled.
    let caches = serde_json::json!([{
        "name": "c1", "endpoint": "redis://127.0.0.1:6379",
    }]);
    let forward_with = |cache: serde_json::Value| {
        serde_json::json!({
            "caches": caches.clone(),
            "edges": [{
                "kind": "forward", "name": "front", "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"},
                "cache": cache,
            }],
        })
    };
    // Local-response targets cannot enable cache, so the route uses an
    // upstream target with a direct URL ref.
    let route_with = |cache: serde_json::Value| {
        serde_json::json!({
            "caches": caches.clone(),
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
        assert_loader(&forward_with(cache), valid);
    }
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
        assert_loader(&route_with(cache), valid);
    }
}

#[test]
fn canonical_schema_rate_limit_bounds_match_loader() {
    // Loader (validate/rules/rate_limit.rs, via validate/listeners.rs for
    // edges and rules) rejects each present limit == 0 regardless of
    // `enabled`; absent fields pass. Cross-field presence rules
    // (burst requires rps, enabled requires a section) stay loader-only.

    // Loader (validate/rules/rate_limit.rs, via validate/listeners.rs for
    // edges and rules) rejects each present limit == 0 regardless of
    // `enabled`; absent fields pass. Cross-field presence rules
    // (burst requires rps, enabled requires a section) stay loader-only.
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
        assert_bounds_agree(&config, valid);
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
        assert_bounds_agree(&config, valid);
    }
    // quota.interval_secs is 1..=999999999999999 (shared
    // MAX_STRUCTURED_INTEGER) and quota.amount is required in the same
    // range; traffic profiles wrap the same shape with a required name.

    // Loader (validate/rules/rate_limit.rs): quota.interval_secs is
    // 1..=999999999999999 (MAX_STRUCTURED_INTEGER) and quota.amount
    // is required in the same range; traffic profiles wrap the same shape
    // with a required name.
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
        assert_schema_and_loader_agree(&config, valid, label);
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
        assert_schema_and_loader_agree(&config, valid, label);
    }
}

#[test]
fn canonical_schema_resilience_bounds_match_loader() {
    // Loader (validate/rules/resilience.rs validate_resilience_fields) on
    // reverse routes: attempts/threshold >= 1, budget percent 1..=100 and
    // burst_tokens 1..=u32::MAX/100. The threshold-vs-runtime-cap and the
    // upstream retry-budget ban are cross-field and stay loader-only.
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
        assert_schema_and_loader_agree(&config, valid, label);
    }
    let config = config_with(serde_json::json!({}));
    assert_bounds_agree(&config, true);
    // Outlier ejection: each present consecutive_failures/latency/ejection
    // limit must be >= 1, as must success_rate
    // min_requests/stdev_factor_milli/interval_ms; success_rate min_hosts
    // must be >= 2 (one host has no peer). Absent fields pass. ejection
    // max_ms >= base_ms is cross-field and stays loader-only.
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
        assert_schema_and_loader_agree(&config, valid, label);
    }
}

#[test]
fn canonical_schema_health_lifecycle_bounds_match_loader() {
    // Loader (validate/rules/resilience.rs validate_health_check_config and
    // validate_endpoint_lifecycle_config): the four health limits are >= 1,
    // expected_status entries are 100..=599 (non-empty when set), and each
    // lifecycle limit is >= 1 when set.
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
        assert_schema_and_loader_agree(&config, valid, label);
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
        assert_schema_and_loader_agree(&config, valid, label);
    }
    // expected_status is a non-empty list of real HTTP status codes; the
    // schema expresses both rules, so both sides must reject the same values.
    for statuses in [
        serde_json::json!([]),
        serde_json::json!([99]),
        serde_json::json!([600]),
        serde_json::json!(["200"]),
        serde_json::json!([200.5]),
    ] {
        assert_bounds_agree(
            &config_with(
                serde_json::json!({"http": {"expected_status": statuses}}),
                serde_json::Value::Null,
            ),
            false,
        );
    }
}

#[test]
fn canonical_schema_mirror_and_weight_bounds_match_loader() {
    // Loader (validate/reverse.rs): mirror percent is 1..=100,
    // max_mirror_body_bytes >= 1 when set, and weighted backend weight >= 1.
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
        assert_schema_and_loader_agree(&config, valid, label);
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
        assert_bounds_agree(&config, valid);
    }
}

#[test]
fn canonical_schema_cache_backend_kind_bounds_match_loader() {
    // Loader (validate/upstreams.rs validate_cache_backends):
    // timeout_ms/max_object_bytes >= 1 for every kind; commit_lock_stripes,
    // max_bytes (>= 1048576, required) and sweep_interval_secs >= 1 only for
    // kind == "disk" (the default kind is redis, so absent kind is non-disk).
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
        assert_schema_and_loader_agree(&config, valid, label);
    }
}

#[test]
fn canonical_schema_upstream_discovery_bounds_match_loader() {
    // Loader (validate/upstreams.rs): discovery interval/min_ttl/max_ttl are
    // >= 1 when discovery is present and port is >= 1 when set;
    // min_ttl <= max_ttl is cross-field and stays loader-only. Upstream
    // resilience shares the route-level rules.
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
        assert_schema_and_loader_agree(&config, valid, label);
    }
}

/// One numeric bound found in the schema, with the JSON pointer of the field
/// that exercises it in the example configuration.
struct BoundCase {
    pointer: String,
    minimum: Option<u64>,
    maximum: Option<u64>,
}

/// The documented example configuration: valid, and it fills most sections,
/// so a walk over it reaches most bounded fields.
fn example_config_value() -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/qpx.example.yaml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let yaml: serde_yaml::Value = serde_yaml::from_str(&text).expect("example config parses");
    serde_json::to_value(yaml).expect("example config is JSON-compatible")
}

fn resolve_schema<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
) -> &'a serde_json::Value {
    match schema.get("$ref").and_then(serde_json::Value::as_str) {
        Some(reference) => root
            .pointer(&reference[1..])
            .map_or(schema, |target| resolve_schema(root, target)),
        None => schema,
    }
}

fn schema_property<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
    key: &str,
) -> Option<&'a serde_json::Value> {
    let schema = resolve_schema(root, schema);
    if let Some(property) = schema
        .get("properties")
        .and_then(|properties| properties.get(key))
    {
        return Some(property);
    }
    if let Some(additional) = schema
        .get("additionalProperties")
        .filter(|extra| extra.is_object())
    {
        return Some(additional);
    }
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get(union).and_then(serde_json::Value::as_array) {
            for branch in branches {
                if let Some(found) = schema_property(root, branch, key) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn schema_items<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
) -> Option<&'a serde_json::Value> {
    let schema = resolve_schema(root, schema);
    if let Some(items) = schema.get("items") {
        return Some(items);
    }
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get(union).and_then(serde_json::Value::as_array) {
            for branch in branches {
                if let Some(found) = schema_items(root, branch) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn numeric_bounds(
    root: &serde_json::Value,
    schema: &serde_json::Value,
) -> (Option<u64>, Option<u64>) {
    let schema = resolve_schema(root, schema);
    let minimum = schema.get("minimum").and_then(serde_json::Value::as_u64);
    let maximum = schema.get("maximum").and_then(serde_json::Value::as_u64);
    if minimum.is_some() || maximum.is_some() {
        return (minimum, maximum);
    }
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get(union).and_then(serde_json::Value::as_array) {
            for branch in branches {
                let (minimum, maximum) = numeric_bounds(root, branch);
                if minimum.is_some() || maximum.is_some() {
                    return (minimum, maximum);
                }
            }
        }
    }
    (None, None)
}

fn collect_bound_cases(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    config: &serde_json::Value,
    pointer: &str,
    out: &mut Vec<BoundCase>,
) {
    match config {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if let Some(property) = schema_property(root, schema, key) {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    collect_bound_cases(
                        root,
                        property,
                        value,
                        &format!("{pointer}/{escaped}"),
                        out,
                    );
                }
            }
        }
        serde_json::Value::Array(items) => {
            if let Some(item_schema) = schema_items(root, schema) {
                for (index, value) in items.iter().enumerate() {
                    collect_bound_cases(
                        root,
                        item_schema,
                        value,
                        &format!("{pointer}/{index}"),
                        out,
                    );
                }
            }
        }
        serde_json::Value::Number(_) => {
            let (minimum, maximum) = numeric_bounds(root, schema);
            if minimum.is_some() || maximum.is_some() {
                out.push(BoundCase {
                    pointer: pointer.to_string(),
                    minimum,
                    maximum,
                });
            }
        }
        _ => {}
    }
}

/// Fields whose loader check depends on another setting, a relation the flat
/// schema cannot express: the retry-template cap is compared against other
/// fields, and the exporter limits are enforced only when the exporter is
/// enabled (the schema keeps 0 for the disabled case).
const CONDITIONAL_LOADER_CHECKS: &[&str] = &[
    "/runtime/max_reverse_retry_template_body_bytes",
    "/telemetry/exporter/shm_size_mb",
    "/telemetry/exporter/max_queue_events",
    "/telemetry/exporter/capture/max_chunk_bytes",
];

/// Every numeric bound reachable from the example configuration must mean the
/// same thing to the published schema and to the loader: at the boundary and
/// one step past it, both must accept or both reject.
#[test]
fn canonical_schema_numeric_bounds_match_loader_across_the_example_config() {
    let base = example_config_value();
    assert_bounds_agree(&base, true);

    let schema = input_schema_value();
    let mut cases = Vec::new();
    collect_bound_cases(&schema, &schema, &base, "", &mut cases);
    assert!(
        cases.len() >= 40,
        "walk reached only {} bounded fields",
        cases.len()
    );

    let mut disagreements = Vec::new();
    let mut accepted = 0;
    let mut checked = 0;
    for case in &cases {
        let mut values = Vec::new();
        if let Some(minimum) = case.minimum {
            values.extend(minimum.checked_sub(1));
            values.push(minimum);
        }
        if let Some(maximum) = case.maximum {
            values.push(maximum);
            values.extend(maximum.checked_add(1));
        }
        for value in values {
            let mut config = base.clone();
            let field = config
                .pointer_mut(&case.pointer)
                .unwrap_or_else(|| panic!("{} is not addressable", case.pointer));
            *field = serde_json::json!(value);
            let schema_ok = validator().is_valid(&config);
            let loaded = load_via_loader(&config);
            if schema_ok && loaded.is_err() {
                if CONDITIONAL_LOADER_CHECKS.contains(&case.pointer.as_str()) {
                    continue;
                }
                disagreements.push(format!(
                    "{} = {value}: schema accepts, loader {loaded:?}",
                    case.pointer
                ));
            } else if !schema_ok && loaded.is_ok() {
                disagreements.push(format!(
                    "{} = {value}: schema rejects, loader accepts",
                    case.pointer
                ));
            }
            checked += 1;
            if schema_ok {
                accepted += 1;
            }
        }
    }
    assert!(
        disagreements.is_empty(),
        "schema and loader disagree:\n{}",
        disagreements.join("\n")
    );
    assert!(
        accepted * 2 >= checked,
        "only {accepted} of {checked} boundary values are accepted; the walk proves little"
    );
}
