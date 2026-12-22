use super::*;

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
