use super::*;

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
