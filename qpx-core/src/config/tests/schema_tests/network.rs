use super::*;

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
            with_discovery(serde_json::json!({"nameservers": []})),
            false,
            "empty resolver set",
        ),
        (
            with_discovery(
                serde_json::json!({"nameservers": ["192.0.2.1:53", "[2001:db8::1]:5353"]}),
            ),
            true,
            "explicit resolver set",
        ),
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
