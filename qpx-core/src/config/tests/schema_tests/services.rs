use super::*;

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
