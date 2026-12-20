use crate::config::defaults::default_runtime_cache_writeback_concurrency;
use crate::config::{
    MAX_CACHE_WRITEBACK_CONCURRENCY, MAX_GRPC_STREAM_DURATION_MS, MAX_GRPC_WEB_TRAILER_BYTES,
    MAX_OBSERVED_BODY_BYTES, MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES, MAX_SSE_EVENT_ID_BYTES,
    MAX_SSE_LINE_BYTES, MAX_SSE_STREAM_DURATION_MS,
};
use serde_json::json;

fn nullable_schema(schema: serde_json::Value) -> serde_json::Value {
    json!({"anyOf": [schema, {"type": "null"}]})
}

pub fn canonical_schema_value() -> serde_json::Value {
    let rule_match_schema = json!({
        "type": "object",
        "properties": {"identity": false}
    });
    let rule_auth_schema = nullable_schema(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "require": {"type": "array", "items": {"const": "local"}}
        }
    }));
    let destination_min_confidence_properties = json!({
        "min_confidence": {
            "type": ["object", "null"],
            "properties": {
                "category": {"type": ["integer", "null"], "minimum": 0, "maximum": 100},
                "reputation": {"type": ["integer", "null"], "minimum": 0, "maximum": 100},
                "application": {"type": ["integer", "null"], "minimum": 0, "maximum": 100}
            }
        }
    });
    let identity_claims_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "user": {"type": ["string", "null"]},
            "groups": {"type": ["string", "null"]},
            "roles": {"type": ["string", "null"]},
            "entitlements": {"type": ["string", "null"]},
            "device_id": {"type": ["string", "null"]},
            "posture": {"type": ["string", "null"]},
            "tenant": {"type": ["string", "null"]},
            "auth_strength": {"type": ["string", "null"]},
            "idp": {"type": ["string", "null"]},
            "user_from_sub": {"type": "boolean"},
            "groups_separator": {"type": ["string", "null"]}
        }
    });
    let reverse_route_schema = json!({
        "type": "object",
        "required": ["match", "target"],
        "additionalProperties": false,
        "properties": {
            "name": nullable_schema(json!({"type": "string"})),
            "match": rule_match_schema.clone(),
            "target": {"$ref": "#/$defs/routeTarget"},
            "mirrors": {"type": "array", "items": {"$ref": "#/$defs/routeMirror"}},
            "headers": nullable_schema(json!({"type": "object"})),
            "timeout_ms": nullable_schema(json!({"type": "integer", "minimum": 1})),
            "health_check": nullable_schema(json!({"$ref": "#/$defs/healthCheckConfig"})),
            "resilience": nullable_schema(json!({"$ref": "#/$defs/resilienceConfig"})),
            "cache": nullable_schema(json!({"$ref": "#/$defs/cachePolicy"})),
            "capture": nullable_schema(json!({"$ref": "#/$defs/capturePolicy"})),
            "rate_limit": nullable_schema(json!({"type": "object"})),
            "path_rewrite": nullable_schema(json!({"type": "object"})),
            "upstream_trust_profile": nullable_schema(json!({"type": "string"})),
            "upstream_trust": nullable_schema(json!({"type": "object"})),
            "lifecycle": nullable_schema(json!({"$ref": "#/$defs/endpointLifecycleConfig"})),
            "affinity": nullable_schema(json!({"type": "object"})),
            "policy_context": {"$ref": "#/$defs/policyContext"},
            "destination_resolution": nullable_schema(json!({"type": "object", "properties": destination_min_confidence_properties})),
            "http": {"$ref": "#/$defs/httpPolicy"},
            "http_guard_profile": nullable_schema(json!({"type": "string"})),
            "modules": {"type": "array", "items": {"type": "string"}},
            "http_modules": {"type": "array", "items": {"$ref": "#/$defs/httpModule"}},
            "streaming": nullable_schema(json!({"$ref": "#/$defs/streamingConfig"})),
            "grpc": nullable_schema(json!({"$ref": "#/$defs/grpcConfig"})),
            "sse": nullable_schema(json!({"$ref": "#/$defs/sseStreamingPolicy"})),
            "streaming_requirement": nullable_schema(json!({"enum": ["preferred", "required"]}))
        }
    });
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "qpxd canonical configuration",
        "type": "object",
        "required": ["edges"],
        "additionalProperties": false,
        "$defs": {
            "policyContext": {
                "type": ["object", "null"],
                "additionalProperties": false,
                "properties": {
                    "identity_sources": {"type": "array", "items": {"type": "string"}},
                    "decision_service": {"type": ["string", "null"]}
                }
            },
            "runtimeConfig": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "worker_threads": {"type": ["integer", "null"], "minimum": 1, "maximum": usize::MAX},
                    "max_blocking_threads": {"type": ["integer", "null"], "minimum": 1, "maximum": usize::MAX},
                    "max_ftp_concurrency": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "max_concurrent_connections": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "max_h3_streams_per_connection": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "h3_max_uni_streams": {"type": "integer", "minimum": 3, "maximum": u32::MAX},
                    "h3_allow_connection_migration": {"type": "boolean"},
                    "h3_stream_receive_window_bytes": {"type": "integer", "minimum": 1, "maximum": (1_u64 << 62) - 1},
                    "h3_connection_receive_window_bytes": {"type": "integer", "minimum": 1, "maximum": (1_u64 << 62) - 1},
                    "h3_send_window_bytes": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "h3_origin_pool_max_connections_per_origin": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "h3_origin_pool_max_inflight_streams_per_connection": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "trace_enabled": {"type": "boolean"},
                    "trace_reflect_all_headers": {"type": "boolean"},
                    "acceptor_tasks_per_listener": {"type": ["integer", "null"], "minimum": 1, "maximum": usize::MAX},
                    "reuse_port": {"type": "boolean"},
                    "tcp_backlog": {"type": "integer", "minimum": 1, "maximum": i32::MAX},
                    "max_h3_request_body_bytes": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "max_h3_response_body_bytes": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "max_reverse_retry_template_body_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES},
                    "max_observed_request_body_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_OBSERVED_BODY_BYTES},
                    "max_observed_response_body_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_OBSERVED_BODY_BYTES},
                    "cache_writeback_concurrency": {
                        "type": "integer", "minimum": 1, "maximum": MAX_CACHE_WRITEBACK_CONCURRENCY,
                        "default": default_runtime_cache_writeback_concurrency(),
                        "description": "Concurrent cache writebacks per runtime. The upper bound is Tokio Semaphore::MAX_PERMITS."
                    },
                    "unknown_length_exact_size": {"enum": ["reject", "buffer"]},
                    "upstream_http_timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "upstream_proxy_max_concurrent_per_endpoint": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "upstream_max_idle_connections_per_origin": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "h2_server_max_header_list_size_bytes": {"type": "integer", "minimum": 1, "maximum": u32::MAX},
                    "h2_server_max_concurrent_streams": {"type": "integer", "minimum": 1, "maximum": u32::MAX},
                    "h2_initial_stream_window_size_bytes": {"type": "integer", "minimum": 1, "maximum": (1_u32 << 31) - 1},
                    "h2_initial_connection_window_size_bytes": {"type": "integer", "minimum": 1, "maximum": (1_u32 << 31) - 1},
                    "tls_peek_timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "http1_max_header_bytes": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "http_header_read_timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "upgrade_wait_timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "upgrade_drain_deadline_secs": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "tunnel_idle_timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "nameserver_cache_ttl_secs": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "dns_query_timeout_ms": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "dns_ttl_fallback_secs": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "connect_handshake_timeout_ms": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "idle_timeout_ms": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "rate_limit_entry_ttl_secs": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "max_connection_duration_ms": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "max_upstream_connection_duration_ms": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX},
                    "h3_read_timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "h3_request_body_drain": {"$ref": "#/$defs/h3RequestBodyDrain"},
                    "body_channel_capacity": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "datagram_channel_capacity": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "max_grpc_message_bytes": {"type": "integer", "minimum": 1, "maximum": u64::MAX},
                    "max_grpc_web_trailer_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_GRPC_WEB_TRAILER_BYTES},
                    "max_grpc_stream_duration_ms": {"type": "integer", "minimum": 1, "maximum": MAX_GRPC_STREAM_DURATION_MS},
                    "sse": {"$ref": "#/$defs/sseStreamingPolicy"}
                }
            },
            "h3RequestBodyDrain": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": {"enum": ["bounded", "abort", "best_effort"]},
                    "max_concurrent": {"type": "integer", "minimum": 1, "maximum": usize::MAX},
                    "timeout_ms": {"type": "integer", "minimum": 1, "maximum": u64::MAX}
                }
            },
            "acmeConfig": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "enabled": {"type": "boolean", "default": false},
                    "challenge": {"enum": ["http-01", "tls-alpn-01", "dns-01"], "default": "http-01"},
                    "directory_url": {"type": ["string", "null"]},
                    "email": {"type": ["string", "null"]},
                    "terms_of_service_agreed": {"type": "boolean", "default": false},
                    "http01_listen": {"type": ["string", "null"]},
                    "dns_hook": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "required": ["set_command", "clear_command"],
                        "properties": {
                            "set_command": {"type": "string"},
                            "clear_command": {"type": "string"},
                            "propagation_wait_secs": {"type": "integer", "minimum": 0, "default": 0},
                            "timeout_secs": {"type": "integer", "minimum": 1, "default": 60}
                        }
                    },
                    "renew_before_days": {"type": "integer", "minimum": 1, "default": 30},
                    "failure_backoff_initial_secs": {"type": ["integer", "null"], "minimum": 1, "default": 3600},
                    "failure_backoff_max_secs": {"type": ["integer", "null"], "minimum": 1, "default": 86400}
                }
            },
            "capturePolicy": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "encrypted": {"type": "boolean", "default": false},
                    "plaintext": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": {"type": "boolean", "default": false},
                            "headers": {"type": "boolean", "default": false},
                            "body": {"enum": ["disabled", "full", "stream_sample"], "default": "disabled"},
                            "body_sample_bytes": {"type": "integer", "minimum": 1, "maximum": 1048576},
                            "sample_percent": {"type": "integer", "minimum": 0, "maximum": 100},
                            "max_body_bytes": {"type": "integer", "minimum": 1},
                            "redact": {"$ref": "#/$defs/captureRedaction"}
                        }
                    }
                }
            },
            "captureRedaction": {
                "type": "object",
                "properties": {
                    "headers": {"type": "array", "items": {"type": "string"}},
                    "query_keys": {"type": "array", "items": {"type": "string"}},
                    "json_paths": {"type": "array", "items": {"type": "string"}}
                }
            },
            "exporterCapture": {
                "type": "object",
                "properties": {
                    "plaintext": {"type": "boolean"},
                    "encrypted": {"type": "boolean"},
                    "max_chunk_bytes": {"type": "integer", "minimum": 0},
                    "redact": {"$ref": "#/$defs/captureRedaction"}
                }
            },
            "routeTarget": {
                "oneOf": [
                    {"type": "object", "required": ["type", "upstreams"], "additionalProperties": false, "properties": {"type": {"const": "upstream"}, "upstreams": {"type": "array", "items": {"type": "string"}}, "lb": {"type": "string"}}},
                    {"type": "object", "required": ["type", "backends"], "additionalProperties": false, "properties": {"type": {"const": "weighted"}, "backends": {"type": "array", "items": {"type": "object", "properties": {"weight": {"type": "integer", "minimum": 1}}}}}},
                    {"type": "object", "required": ["type", "endpoint"], "additionalProperties": false, "properties": {"type": {"const": "ipc"}, "endpoint": {"type": "string"}, "mode": {"enum": ["shm", "tcp"]}, "timeout_ms": {"type": "integer", "minimum": 1}, "body": {"$ref": "#/$defs/ipcBodyLimit"}}},
                    {"type": "object", "required": ["type", "response"], "additionalProperties": false, "properties": {"type": {"const": "local_response"}, "response": {"type": "object"}}},
                    {"type": "object", "required": ["type", "origin"], "additionalProperties": false, "properties": {"type": {"const": "webdav"}, "origin": {"type": "string", "minLength": 1}}},
                    {"type": "object", "required": ["type", "upstreams"], "additionalProperties": false, "properties": {"type": {"const": "tls_passthrough"}, "upstreams": {"type": "array", "items": {"type": "string"}}, "lb": {"type": "string"}}}
                ]
            },
            "ipcBodyLimit": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "max_request_bytes": {"type": "integer", "minimum": 1},
                    "max_response_bytes": {"type": "integer", "minimum": 1}
                }
            },
            "originalDst": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "source": {"enum": ["linux_so_original_dst"], "default": "linux_so_original_dst"}
                }
            },
            "httpModule": {
                "type": "object",
                "required": ["type"],
                "additionalProperties": false,
                "properties": {
                    "type": {"type": "string"},
                    "id": {"type": ["string", "null"]},
                    "order": {"type": ["integer", "null"]},
                    "settings": true
                },
                // Loader (validate/rules/http_modules.rs) bounds each
                // module's parsed settings only for its own `type`; other
                // types (and absent settings) stay permissive.
                "allOf": [
                    {
                        "if": {"required": ["type"], "properties": {"type": {"const": "response_compression"}}},
                        "then": {"properties": {"settings": {"properties": {
                            "min_body_bytes": {"type": "integer", "minimum": 1},
                            "max_body_bytes": {"type": "integer", "minimum": 1},
                            "gzip_level": {"type": "integer", "maximum": 9},
                            "brotli_level": {"type": "integer", "maximum": 11},
                            "zstd_level": {"type": "integer", "minimum": 0, "maximum": 22},
                            "worker_count": {"type": "integer", "minimum": 1, "maximum": 256},
                            "dictionary": {"properties": {"id": {"maxLength": 1024}}}
                        }}}}
                    },
                    {
                        "if": {"required": ["type"], "properties": {"type": {"const": "subrequest"}}},
                        "then": {"properties": {"settings": {
                            "required": ["max_response_bytes"],
                            "properties": {
                                "timeout_ms": {"type": ["integer", "null"], "minimum": 1},
                                "max_response_bytes": {"type": "integer", "minimum": 1}
                            }
                        }}}
                    },
                    {
                        "if": {"required": ["type"], "properties": {"type": {"const": "cache_purge"}}},
                        "then": {"properties": {"settings": {"properties": {
                            "response_status": {"type": "integer", "minimum": 200, "maximum": 599}
                        }}}}
                    }
                ]
            },
            "httpPolicy": {
                "type": ["object", "null"],
                "additionalProperties": false,
                "properties": {
                    "response_rules": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone()}}},
                    "require_precondition": {"type": "boolean"},
                    "capport": {"type": "boolean"},
                    "forwarded": {
                        "type": ["object", "null"],
                        "required": ["trusted_peers", "by"],
                        "additionalProperties": false,
                        "properties": {
                            "trusted_peers": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                            "by": {"type": "string", "minLength": 1},
                            "untrusted_chain": {"enum": ["discard", "reject"]}
                        }
                    },
                    "api_metadata": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "deprecation_unix_seconds": {"type": ["integer", "null"]},
                            "sunset_unix_seconds": {"type": ["integer", "null"]},
                            "links": {"type": "array", "items": {
                                "type": "object",
                                "required": ["target", "relation"],
                                "additionalProperties": false,
                                "properties": {
                                    "target": {"type": "string", "minLength": 1},
                                    "relation": {"type": "string", "minLength": 1},
                                    "media_type": {"type": ["string", "null"], "minLength": 1}
                                }
                            }}
                        }
                    },
                    "hsts": {
                        "type": ["object", "null"],
                        "required": ["max_age_seconds"],
                        "additionalProperties": false,
                        "properties": {
                            "max_age_seconds": {"type": "integer", "minimum": 0},
                            "include_subdomains": {"type": "boolean"}
                        }
                    },
                    "cors": {
                        "type": ["object", "null"],
                        "required": ["allowed_origins", "allowed_methods"],
                        "additionalProperties": false,
                        "properties": {
                            "allowed_origins": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                            "allowed_methods": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                            "allowed_headers": {"type": "array", "items": {"type": "string", "minLength": 1}},
                            "expose_headers": {"type": "array", "items": {"type": "string", "minLength": 1}},
                            "allow_credentials": {"type": "boolean"},
                            "max_age_seconds": {"type": "integer", "minimum": 0},
                            "allow_private_network": {"type": "boolean"}
                        }
                    },
                    "client_certificate": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "include_chain": {"type": "boolean"},
                            "reject_inbound": {"type": "boolean"},
                            "max_certificate_bytes": {"type": "integer", "minimum": 1},
                            "max_chain_certificates": {"type": "integer", "minimum": 1},
                            "max_field_bytes": {"type": "integer", "minimum": 1},
                            "max_total_field_bytes": {"type": "integer", "minimum": 1}
                        }
                    },
                    "cookies": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "require_secure": {"type": "boolean"},
                            "require_http_only": {"type": "boolean"},
                            "same_site": {"enum": ["strict", "lax", "none", null]},
                            "require_partitioned": {"type": "boolean"},
                            "max_field_bytes": {"type": "integer", "minimum": 1}
                        }
                    },
                    "fetch_metadata": {
                        "type": ["object", "null"],
                        "required": ["allowed_sites"],
                        "additionalProperties": false,
                        "properties": {
                            "allowed_sites": {"type": "array", "minItems": 1, "items": {"enum": ["same-origin", "same-site", "cross-site", "none"]}},
                            "allowed_modes": {"type": "array", "items": {"enum": ["navigate", "same-origin", "cors", "no-cors", "websocket"]}},
                            "allowed_destinations": {"type": "array", "items": {"type": "string", "minLength": 1}},
                            "allow_missing": {"type": "boolean"},
                            "require_user_activation_for_navigation": {"type": "boolean"}
                        }
                    },
                    "browser_security": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "content_security_policy": {"type": ["string", "null"], "minLength": 1},
                            "content_security_policy_report_only": {"type": ["string", "null"], "minLength": 1},
                            "referrer_policy": {"type": ["string", "null"], "minLength": 1},
                            "permissions_policy": {"type": ["string", "null"], "minLength": 1},
                            "permissions_policy_report_only": {"type": ["string", "null"], "minLength": 1},
                            "cross_origin_opener_policy": {"type": ["string", "null"], "minLength": 1},
                            "cross_origin_opener_policy_report_only": {"type": ["string", "null"], "minLength": 1},
                            "cross_origin_embedder_policy": {"type": ["string", "null"], "minLength": 1},
                            "cross_origin_embedder_policy_report_only": {"type": ["string", "null"], "minLength": 1},
                            "cross_origin_resource_policy": {"type": ["string", "null"], "minLength": 1},
                            "x_content_type_options": {"type": ["string", "null"], "minLength": 1},
                            "origin_agent_cluster": {"type": ["string", "null"], "minLength": 1},
                            "clear_site_data": {"type": ["string", "null"], "minLength": 1},
                            "reporting_endpoints": {"type": ["string", "null"], "minLength": 1},
                            "timing_allow_origin": {"type": ["string", "null"], "minLength": 1},
                            "accept_ch": {"type": ["string", "null"], "minLength": 1},
                            "critical_ch": {"type": ["string", "null"], "minLength": 1}
                        }
                    },
                    "reporting_collector": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "max_body_bytes": {"type": "integer", "minimum": 1},
                            "max_reports": {"type": "integer", "minimum": 1},
                            "accept_legacy_csp_reports": {"type": "boolean"}
                        }
                    }
                }
            },
            "connectTcpConfig": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "enabled": {"type": "boolean"},
                    "idle_timeout_secs": {"type": "integer", "minimum": 1},
                    "uri_template": nullable_schema(json!({"type": "string"})),
                    "allowed_destination_cidrs": {"type": "array", "items": {"type": "string"}}
                }
            },
            "reverseHttp3Config": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "enabled": {"type": "boolean"},
                    "response_priority_enabled": {"type": "boolean", "default": false},
                    "listen": nullable_schema(json!({"type": "string"})),
                    "passthrough_upstreams": {"type": "array", "items": {"type": "string"}},
                    "passthrough_max_sessions": {"type": "integer", "minimum": 0},
                    "passthrough_idle_timeout_secs": {"type": "integer", "minimum": 0},
                    "passthrough_max_new_sessions_per_sec": {"type": "integer", "minimum": 0},
                    "passthrough_min_client_bytes": {"type": "integer", "minimum": 0},
                    "passthrough_max_amplification": {"type": "integer", "minimum": 0}
                },
                // Loader (validate/reverse.rs) enforces the passthrough limits
                // only when the section is enabled; absent `enabled` means
                // disabled, so the bounds must not apply then.
                "if": {
                    "required": ["enabled"],
                    "properties": {"enabled": {"const": true}}
                },
                "then": {
                    "properties": {
                        "passthrough_max_sessions": {"minimum": 1},
                        "passthrough_idle_timeout_secs": {"minimum": 1},
                        "passthrough_max_new_sessions_per_sec": {"minimum": 1},
                        "passthrough_min_client_bytes": {"minimum": 1},
                        "passthrough_max_amplification": {"minimum": 1}
                    }
                }
            },
            "ingressHttp3Config": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "enabled": {"type": "boolean"},
                    "listen": nullable_schema(json!({"type": "string"})),
                    "response_priority_enabled": {"type": "boolean", "default": false},
                    "connect_udp": nullable_schema(json!({"$ref": "#/$defs/connectUdpConfig"})),
                    "connect_ip": nullable_schema(json!({"$ref": "#/$defs/connectIpConfig"})),
                    "connect_tcp_enabled": nullable_schema(json!({"type": "boolean"}))
                }
            },
            "streamingConfig": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "body_channel_capacity": {"type": "integer", "minimum": 1},
                    "body_read_timeout_ms": {"type": "integer", "minimum": 1},
                    "body_send_timeout_ms": {"type": "integer", "minimum": 1},
                    "max_request_body_bytes": {"type": "integer", "minimum": 1},
                    "max_response_body_bytes": {"type": "integer", "minimum": 1}
                }
            },
            "grpcConfig": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "max_message_bytes": {"type": "integer", "minimum": 1},
                    "max_web_trailer_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_GRPC_WEB_TRAILER_BYTES},
                    "max_stream_duration_ms": {"type": "integer", "minimum": 1, "maximum": MAX_GRPC_STREAM_DURATION_MS},
                    "observe_messages": {"type": "boolean"}
                }
            },
            "sseStreamingPolicy": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "disable_compression": {"type": "boolean"},
                    "flush_policy": {"enum": ["low_latency", "batched"]},
                    "idle_timeout_ms": {"type": "integer", "minimum": 1},
                    "max_stream_duration_ms": {"type": "integer", "minimum": 1, "maximum": MAX_SSE_STREAM_DURATION_MS},
                    "max_line_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_SSE_LINE_BYTES},
                    "max_event_id_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_SSE_EVENT_ID_BYTES}
                }
            },
            "ftpConfig": {
                // Loader (validate/listeners.rs) rejects each limit == 0;
                // FtpConfig is always present (defaults), so plain minimums
                // mirror the loader exactly.
                "type": "object",
                "properties": {
                    "max_request_body_bytes": {"type": "integer", "minimum": 1},
                    "max_download_bytes": {"type": "integer", "minimum": 1},
                    "timeout_ms": {"type": "integer", "minimum": 1}
                }
            },
            "connectUdpConfig": {
                // Loader (validate/listeners.rs) rejects each limit == 0
                // whenever connect_udp is present; plain minimums mirror it.
                "type": "object",
                "properties": {
                    "idle_timeout_secs": {"type": "integer", "minimum": 1},
                    "max_capsule_buffer_bytes": {"type": "integer", "minimum": 1}
                }
            },
            "connectIpConfig": {
                // Loader (validate/listeners.rs) requires mtu >= 1280 and
                // each limit > 0 whenever connect_ip is present. mtu is u16,
                // hence the 65535 cap.
                "type": "object",
                "properties": {
                    "mtu": {"type": "integer", "minimum": 1280, "maximum": 65535},
                    "idle_timeout_secs": {"type": "integer", "minimum": 1},
                    "max_capsule_buffer_bytes": {"type": "integer", "minimum": 1}
                }
            },
            "cachePolicy": {
                "type": "object",
                "properties": {
                    "enabled": {"type": "boolean"},
                    "default_ttl_secs": {"type": ["integer", "null"], "minimum": 0},
                    "max_object_bytes": {"type": "integer", "minimum": 0}
                },
                // Loader (validate/rules/mod.rs validate_cache_policy, called
                // from validate/listeners.rs and validate/reverse.rs) only
                // validates the policy when cache.enabled is true; absent
                // `enabled` means disabled, so the >= 1 bounds must not apply
                // then (f00ad000 pattern).
                "if": {
                    "required": ["enabled"],
                    "properties": {"enabled": {"const": true}}
                },
                "then": {
                    "properties": {
                        "default_ttl_secs": {"minimum": 1},
                        "max_object_bytes": {"minimum": 1}
                    }
                }
            },
            "rateLimitQuotaConfig": {
                // Loader (validate/rules/rate_limit.rs): interval_secs is
                // 1..=MAX_STRUCTURED_INTEGER and amount is required and in the
                // same range. The const is private to the validate module, so
                // the bound is a literal citing validate/rules/rate_limit.rs.
                "type": "object",
                "required": ["amount"],
                "properties": {
                    "interval_secs": {"type": "integer", "minimum": 1, "maximum": 999999999999999_i64},
                    "amount": {"type": "integer", "minimum": 1, "maximum": 999999999999999_i64}
                }
            },
            "rateLimitConfig": {
                // Loader (validate/rules/rate_limit.rs) rejects each present
                // limit == 0 regardless of `enabled`; absent fields pass, so
                // plain minimums mirror the loader. Presence relations
                // (burst requires rps, enabled requires a section,
                // experimental flags require quota) are cross-field and stay
                // loader-only.
                "type": "object",
                "properties": {
                    "requests": {
                        "type": ["object", "null"],
                        "properties": {
                            "rps": {"type": ["integer", "null"], "minimum": 1},
                            "burst": {"type": ["integer", "null"], "minimum": 1},
                            "quota": {"anyOf": [{"$ref": "#/$defs/rateLimitQuotaConfig"}, {"type": "null"}]}
                        }
                    },
                    "traffic": {
                        "type": ["object", "null"],
                        "properties": {
                            "bytes_per_sec": {"type": ["integer", "null"], "minimum": 1},
                            "burst_bytes": {"type": ["integer", "null"], "minimum": 1},
                            "quota_bytes": {"anyOf": [{"$ref": "#/$defs/rateLimitQuotaConfig"}, {"type": "null"}]}
                        }
                    },
                    "sessions": {
                        "type": ["object", "null"],
                        "properties": {
                            "max_concurrency": {"type": ["integer", "null"], "minimum": 1},
                            "quota_sessions": {"anyOf": [{"$ref": "#/$defs/rateLimitQuotaConfig"}, {"type": "null"}]}
                        }
                    }
                }
            },
            "resilienceConfig": {
                // Loader (validate/rules/resilience.rs
                // validate_resilience_fields). Optional sub-objects/fields are
                // only checked when present, so nullable minimums mirror the
                // loader. Cross-field relatives (retry_body_threshold_bytes
                // vs runtime cap, ejection max_ms >= base_ms) cannot be
                // expressed locally and stay loader-only.
                "type": "object",
                "properties": {
                    "max_upstream_concurrency": {"type": ["integer", "null"], "minimum": 1},
                    "retry": {
                        "type": ["object", "null"],
                        "properties": {
                            "attempts": {"type": "integer", "minimum": 1},
                            "retry_body_threshold_bytes": {"type": "integer", "minimum": 1},
                            "budget": {
                                "type": ["object", "null"],
                                "properties": {
                                    "retry_percent": {"type": "integer", "minimum": 1, "maximum": 100},
                                    "burst_tokens": {"type": "integer", "minimum": 1, "maximum": 42949672}
                                }
                            }
                        }
                    },
                    "outlier_detection": {
                        "type": ["object", "null"],
                        "properties": {
                            "consecutive_failures": {
                                "type": ["object", "null"],
                                "properties": {
                                    "http_5xx": {"type": ["integer", "null"], "minimum": 1},
                                    "timeouts": {"type": ["integer", "null"], "minimum": 1},
                                    "connect_errors": {"type": ["integer", "null"], "minimum": 1},
                                    "resets": {"type": ["integer", "null"], "minimum": 1}
                                }
                            },
                            "latency": {
                                "type": ["object", "null"],
                                "properties": {
                                    "p95_ms": {"type": ["integer", "null"], "minimum": 1},
                                    "min_requests": {"type": ["integer", "null"], "minimum": 1}
                                }
                            },
                            "success_rate": {
                                "type": ["object", "null"],
                                "properties": {
                                    "min_requests": {"type": ["integer", "null"], "minimum": 1},
                                    "stdev_factor_milli": {"type": ["integer", "null"], "minimum": 1},
                                    "min_hosts": {"type": ["integer", "null"], "minimum": 2},
                                    "interval_ms": {"type": ["integer", "null"], "minimum": 1},
                                    "include_local_failures": {"type": ["boolean", "null"]},
                                    "allow_probe_uneject": {"type": ["boolean", "null"]}
                                }
                            }
                        }
                    },
                    "half_open": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "max_probes": {"type": ["integer", "null"], "minimum": 1},
                            "successes_to_close": {"type": ["integer", "null"], "minimum": 1, "maximum": u32::MAX},
                            "probe_timeout_ms": {"type": ["integer", "null"], "minimum": 1}
                        }
                    },
                    "ejection": {
                        "type": ["object", "null"],
                        "properties": {
                            "base_ms": {"type": ["integer", "null"], "minimum": 1},
                            "max_ms": {"type": ["integer", "null"], "minimum": 1}
                        }
                    }
                }
            },
            "healthCheckConfig": {
                // Loader (validate/rules/resilience.rs
                // validate_health_check_config): the four limits are >= 1
                // whenever health_check is present; expected_status entries
                // are 100..=599 and the list must not be empty when set.
                "type": "object",
                "properties": {
                    "interval_ms": {"type": "integer", "minimum": 1},
                    "timeout_ms": {"type": "integer", "minimum": 1},
                    "fail_threshold": {"type": "integer", "minimum": 1},
                    "cooldown_ms": {"type": "integer", "minimum": 1},
                    "http": {
                        "type": ["object", "null"],
                        "properties": {
                            "expected_status": {"type": ["array", "null"], "minItems": 1, "items": {"type": "integer", "minimum": 100, "maximum": 599}}
                        }
                    }
                }
            },
            "endpointLifecycleConfig": {
                // Loader (validate/rules/resilience.rs
                // validate_endpoint_lifecycle_config) rejects each present
                // limit == 0; the at-least-one-of rule is non-numeric and
                // stays loader-only.
                "type": "object",
                "properties": {
                    "slow_start_ms": {"type": ["integer", "null"], "minimum": 1},
                    "warmup_ms": {"type": ["integer", "null"], "minimum": 1},
                    "drain_timeout_ms": {"type": ["integer", "null"], "minimum": 1}
                }
            },
            "routeMirror": {
                // Loader (validate/reverse.rs): percent is 1..=100 and
                // max_mirror_body_bytes is >= 1 when set.
                "type": "object",
                "properties": {
                    "percent": {"type": "integer", "minimum": 1, "maximum": 100},
                    "max_mirror_body_bytes": {"type": ["integer", "null"], "minimum": 1}
                }
            },
            "upstreamConfig": {
                // Loader (validate/upstreams.rs): discovery limits are >= 1
                // whenever discovery is present (port is u16, hence 65535),
                // except stale_hold_ms which may be 0 to withdraw immediately;
                // refresh_timeout_ms is likewise >= 1.
                // min_ttl <= max_ttl is cross-field and stays loader-only.
                // resilience shares the route-level rules.
                "type": "object",
                "properties": {
                    "discovery": {
                        "type": ["object", "null"],
                        "properties": {
                            "interval_ms": {"type": "integer", "minimum": 1},
                            "min_ttl_ms": {"type": "integer", "minimum": 1},
                            "max_ttl_ms": {"type": "integer", "minimum": 1},
                            "stale_hold_ms": {"type": "integer", "minimum": 0},
                            "refresh_timeout_ms": {"type": "integer", "minimum": 1},
                            "port": {"type": ["integer", "null"], "minimum": 1, "maximum": 65535}
                        }
                    },
                    "resilience": {"anyOf": [{"$ref": "#/$defs/resilienceConfig"}, {"type": "null"}]}
                }
            },
            "cacheBackendConfig": {
                // Loader (validate/upstreams.rs validate_cache_backends):
                // timeout_ms/max_object_bytes are >= 1 for every kind; the
                // disk-only bounds apply only when kind == "disk" (the
                // default kind is redis, so absent kind means non-disk).
                "type": "object",
                "properties": {
                    "kind": {"type": "string"},
                    "commit_lock_stripes": {"type": "integer", "minimum": 0},
                    "max_bytes": {"type": ["integer", "null"], "minimum": 0},
                    "sweep_interval_secs": {"type": "integer", "minimum": 0},
                    "timeout_ms": {"type": "integer", "minimum": 1},
                    "max_object_bytes": {"type": "integer", "minimum": 1}
                },
                "if": {
                    "required": ["kind"],
                    "properties": {"kind": {"const": "disk"}}
                },
                "then": {
                    "required": ["max_bytes"],
                    "properties": {
                        "commit_lock_stripes": {"minimum": 1},
                        "max_bytes": {"type": "integer", "minimum": 1048576},
                        "sweep_interval_secs": {"minimum": 1}
                    }
                }
            },
            "commonEdgeFields": {
                "type": "object",
                "properties": {
                    "tls_inspection": {"type": ["object", "null"]},
                    "connection_filter": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone()}}},
                    "rules": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone(), "auth": rule_auth_schema.clone(), "rate_limit": {"anyOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "null"}]}}}},
                    "http3": nullable_schema(json!({"$ref": "#/$defs/ingressHttp3Config"})),
                    "connect_tcp": nullable_schema(json!({"$ref": "#/$defs/connectTcpConfig"})),
                    "ftp": {"$ref": "#/$defs/ftpConfig"},
                    "xdp": {"type": ["object", "null"]},
                    "cache": {"anyOf": [{"$ref": "#/$defs/cachePolicy"}, {"type": "null"}]},
                    "capture": {"anyOf": [{"$ref": "#/$defs/capturePolicy"}, {"type": "null"}]},
                    "rate_limit": {"anyOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "null"}]},
                    "policy_context": {"$ref": "#/$defs/policyContext"},
                    "destination_resolution": {"type": ["object", "null"], "properties": destination_min_confidence_properties},
                    "http": {"$ref": "#/$defs/httpPolicy"},
                    "http_guard_profile": {"type": ["string", "null"]},
                    "modules": {"type": "array", "items": {"type": "string"}},
                    "http_modules": {"type": "array", "items": {"$ref": "#/$defs/httpModule"}},
                    "streaming": {"anyOf": [{"$ref": "#/$defs/streamingConfig"}, {"type": "null"}]},
                    "grpc": {"anyOf": [{"$ref": "#/$defs/grpcConfig"}, {"type": "null"}]},
                    "sse": {"anyOf": [{"$ref": "#/$defs/sseStreamingPolicy"}, {"type": "null"}]}
                }
            }
        },
        "properties": {
            "state_dir": {"type": ["string", "null"]},
            "identity": {"properties":{"auth_realm":{"default":"qpx","type":"string"},"generated_user_agent":{"default":null,"type":["string","null"]},"metrics_prefix":{"default":"qpx","type":"string"},"proxy_name":{"default":"qpx","type":"string"}},"type":"object"},
            "messages": {"properties":{"blocked":{"default":"blocked","type":"string"},"cache_miss":{"default":"cache miss","type":"string"},"connect_udp_disabled":{"default":"connect-udp disabled","type":"string"},"forbidden":{"default":"forbidden","type":"string"},"ftp_disabled":{"default":"ftp over http disabled","type":"string"},"proxy_auth_required":{"default":"proxy auth required","type":"string"},"proxy_error":{"default":"proxy error","type":"string"},"reverse_error":{"default":"reverse_edge error","type":"string"},"trace_disabled":{"default":"trace disabled","type":"string"},"unsupported_ftp_method":{"default":"unsupported ftp method","type":"string"},"upstream_connect_udp_failed":{"default":"upstream connect-udp failed","type":"string"}},"type":"object"},
            "runtime": {"$ref": "#/$defs/runtimeConfig"},
            "telemetry": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "system_log": {
                        "type": "object",
                        "properties": {
                            "level": {"type": "string"},
                            "format": {"type": "string"}
                        }
                    },
                    "access_log": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": {"type": "boolean"},
                            "path": {"type": ["string", "null"]},
                            "format": {"type": "string"},
                            "rotation": {"type": "string"},
                            "rotation_count": {"type": "integer", "minimum": 1},
                            "exclude": {"type": "array", "items": {"type": "string"}},
                            "redact": {"$ref": "#/$defs/captureRedaction"}
                        }
                    },
                    "audit_log": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "enabled": {"type": "boolean"},
                            "path": {"type": ["string", "null"]},
                            "format": {"type": "string"},
                            "rotation": {"type": "string"},
                            "rotation_count": {"type": "integer", "minimum": 1},
                            "include": {
                                "type": "array",
                                "items": {"enum": ["subject", "groups", "device_id", "posture", "tenant", "auth_strength", "idp", "identity_source", "policy_tags", "decision_service_policy_id", "matched_rule", "matched_route"]}
                            }
                        }
                    },
                    "metrics": {
                        "type": ["object", "null"],
                        "required": ["listen"],
                        "properties": {
                            "listen": {"type": "string"},
                            "path": {"type": "string"},
                            "allow": {"type": "array", "items": {"type": "string"}},
                            "max_concurrent_connections": {"type": "integer", "minimum": 1},
                            "io_timeout_ms": {"type": ["integer", "null"], "minimum": 1, "maximum": u64::MAX}
                        }
                    },
                    "otel": {
                        "type": ["object", "null"],
                        "additionalProperties": false,
                        "properties": {
                            "enabled": {"type": "boolean"},
                            "endpoint": {"type": ["string", "null"]},
                            "protocol": {"type": "string"},
                            "level": {"type": "string"},
                            "sample_percent": {"type": "integer", "minimum": 0, "maximum": 100},
                            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                            "service_name": {"type": ["string", "null"]},
                            "redact": {"$ref": "#/$defs/captureRedaction"}
                        }
                    },
                    "exporter": {
                        "type": ["object", "null"],
                        "properties": {
                            "enabled": {"type": "boolean"},
                            "shm_path": {"type": "string"},
                            "shm_size_mb": {"type": "integer", "minimum": 0},
                            "lossy": {"type": "boolean"},
                            "max_queue_events": {"type": "integer", "minimum": 0},
                            "capture": {"$ref": "#/$defs/exporterCapture"}
                        },
                        // Loader (validate/observability.rs) enforces the
                        // exporter limits only when the section is enabled;
                        // absent `enabled` means disabled, so the bounds must
                        // not apply then. The capture bound stays at exporter
                        // level because a $ref'd subschema cannot see its
                        // siblings: the `then` fragment for `capture` is
                        // evaluated alongside the $ref target,
                        // so both must accept the value.
                        "if": {
                            "type": "object",
                            "required": ["enabled"],
                            "properties": {"enabled": {"const": true}}
                        },
                        "then": {
                            "properties": {
                                "shm_size_mb": {"minimum": 1},
                                "max_queue_events": {"minimum": 1},
                                "capture": {"properties": {"max_chunk_bytes": {"minimum": 1}}}
                            }
                        }
                    }
                }
            },
            "security": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "auth": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "users": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "required": ["username", "password"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "username": {"type": "string", "minLength": 1, "pattern": "\\S"},
                                        "password": {"type": "string", "minLength": 1, "pattern": "\\S"}
                                    }
                                }
                            }
                        }
                    },
                    // Loader (validate/security.rs validate_identity_sources)
                    // accepts trusted_headers, mtls_subject, bearer and
                    // signed_assertion sources and validates peers, headers,
                    // map outputs, bearer authority URLs, signed-assertion key
                    // env requirements/algorithm-key matching, claim mappings
                    // and type-specific configuration conflicts in the loader.
                    "identity_sources": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["name", "type"],
                            "properties": {
                                "name": {"type": "string"},
                                "type": {"enum": ["trusted_headers", "mtls_subject", "bearer", "signed_assertion"]},
                                "from": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "properties": {
                                        "trusted_peers": {"type": "array", "items": {"type": "string"}}
                                    }
                                },
                                "headers": {
                                    "type": ["object", "null"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "user": {"type": ["string", "null"]},
                                        "groups": {"type": ["string", "null"]},
                                        "roles": {"type": ["string", "null"]},
                                        "entitlements": {"type": ["string", "null"]},
                                        "device_id": {"type": ["string", "null"]},
                                        "posture": {"type": ["string", "null"]},
                                        "tenant": {"type": ["string", "null"]},
                                        "auth_strength": {"type": ["string", "null"]},
                                        "idp": {"type": ["string", "null"]}
                                    }
                                },
                                "map": {
                                    "type": ["object", "null"],
                                    "additionalProperties": false,
                                    "properties": {
                                        "user_from_san_uri_prefix": {"type": ["string", "null"]},
                                        "user_from_subject_cn": {"type": "boolean"},
                                        "auth_strength": {"type": ["string", "null"]},
                                        "idp": {"type": ["string", "null"]}
                                    }
                                },
                                "assertion": {
                                    "type": ["object", "null"],
                                    "additionalProperties": false,
                                    "required": ["header"],
                                    "properties": {
                                        "header": {"type": "string", "minLength": 1, "pattern": "\\S"},
                                        "prefix": {"type": ["string", "null"], "minLength": 1, "pattern": "\\S"},
                                        "algorithms": {
                                            "type": "array",
                                            "items": {"enum": ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"]}
                                        },
                                        "issuer": {"type": ["string", "null"], "minLength": 1, "pattern": "\\S"},
                                        "audience": {"type": ["string", "null"], "minLength": 1, "pattern": "\\S"},
                                        "secret_env": {"type": ["string", "null"]},
                                        "public_key_env": {"type": ["string", "null"]},
                                        "clock_skew_seconds": {"type": "integer", "minimum": 0, "default": 60},
                                        "claims": identity_claims_schema.clone()
                                    }
                                },
                                "bearer": {
                                    "type": ["object", "null"],
                                    "additionalProperties": false,
                                    "required": ["source"],
                                    "properties": {
                                        "authority_timeout_ms": {"type": "integer", "minimum": 1},
                                        "source": {
                                            "oneOf": [
                                                {
                                                    "type": "object",
                                                    "additionalProperties": false,
                                                    "required": ["mode", "issuer", "audience", "jwks_url"],
                                                    "properties": {
                                                        "mode": {"const": "jwt"},
                                                        "issuer": {"type": "string", "minLength": 1, "pattern": "\\S"},
                                                        "audience": {"type": "string", "minLength": 1, "pattern": "\\S"},
                                                        "algorithms": {
                                                            "type": "array",
                                                            "items": {"enum": ["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"]}
                                                        },
                                                        "jwks_url": {"type": "string", "minLength": 1},
                                                        "clock_skew_seconds": {"type": "integer", "minimum": 0},
                                                        "jwks_refresh_cooldown_seconds": {"type": "integer", "minimum": 1}
                                                    }
                                                },
                                                {
                                                    "type": "object",
                                                    "additionalProperties": false,
                                                    "required": ["mode", "endpoint", "client_id", "client_secret_env"],
                                                    "properties": {
                                                        "mode": {"const": "introspection"},
                                                        "endpoint": {"type": "string", "minLength": 1},
                                                        "client_id": {"type": "string", "minLength": 1, "pattern": "\\S"},
                                                        "client_secret_env": {"type": "string", "minLength": 1, "pattern": "\\S"},
                                                        "positive_cache_seconds": {"type": "integer", "minimum": 1},
                                                        "negative_cache_seconds": {"type": "integer", "minimum": 1},
                                                        "cache_max_entries": {"type": "integer", "minimum": 1}
                                                    }
                                                }
                                            ]
                                        },
                                        "dpop": {
                                            "type": ["object", "null"],
                                            "additionalProperties": false,
                                            "properties": {
                                                "required": {"type": "boolean"},
                                                "max_age_seconds": {"type": "integer", "minimum": 1},
                                                "clock_skew_seconds": {"type": "integer", "minimum": 0},
                                                "nonce": {"type": ["string", "null"], "minLength": 1, "maxLength": 512},
                                                "replay_cache_capacity": {"type": "integer", "minimum": 1},
                                                "algorithms": {
                                                    "type": "array",
                                                    "minItems": 1,
                                                    "items": {"enum": ["ES256", "ES384", "RS256", "RS384", "RS512", "EdDSA"]}
                                                }
                                            }
                                        },
                                        "claims": identity_claims_schema.clone()
                                    }
                                },
                                "strip_from_untrusted": {"type": ["boolean", "null"], "default": true}
                            }
                        }
                    },
                    // Loader (validate/security.rs
                    // validate_decision_service_configs) rejects
                    // timeout_ms/max_response_bytes == 0 unconditionally and
                    // the Option fields only when set (== 0); absent fields
                    // pass, so plain minimums mirror the loader exactly.
                    "decisions": {
                        "type": "object",
                        "properties": {
                            "services": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "timeout_ms": {"type": "integer", "minimum": 1},
                                        "max_response_bytes": {"type": "integer", "minimum": 1},
                                        "capability": {
                                            "type": "object",
                                            "properties": {
                                                "constraints": {
                                                    "type": "object",
                                                    "properties": {
                                                        "max_timeout_override_ms": {"type": ["integer", "null"], "minimum": 1}
                                                    }
                                                }
                                            }
                                        },
                                        "cache": {
                                            "type": "object",
                                            "properties": {
                                                "max_entries": {"type": ["integer", "null"], "minimum": 1},
                                                "ttl_ms": {"type": ["integer", "null"], "minimum": 1}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    // Loader (validate/security.rs
                    // validate_destination_min_confidence) rejects
                    // min_confidence.* > 100; each field is optional so the
                    // cap only applies when present.
                    "destination": {
                        "type": "object",
                        "properties": {
                            "defaults": {
                                "type": "object",
                                "properties": {
                                    "min_confidence": {
                                        "type": "object",
                                        "properties": {
                                            "category": {"type": ["integer", "null"], "minimum": 0, "maximum": 100},
                                            "reputation": {"type": ["integer", "null"], "minimum": 0, "maximum": 100},
                                            "application": {"type": ["integer", "null"], "minimum": 0, "maximum": 100}
                                        }
                                    },
                                    "conflict_mode": {"enum": ["prefer_precedence", "prefer_highest_confidence", "require_agreement"], "type": "string"},
                                    "merge_mode": {"enum": ["first_wins", "strongest_per_dimension"], "type": "string"},
                                    "precedence": {"items": {"enum": ["policy_context", "cert", "sni", "host", "ip", "tls_fingerprint", "heuristic"], "type": "string"}, "type": "array"}
                                }
                            }
                        }
                    },
                    "named_sets": {"type": "array", "items": {"type": "object"}},
                    "upstream_trust_profiles": {"type": "array", "items": {"type": "object"}}
                }
            },
            // Loader (validate/security.rs validate_http_guard_profiles)
            // rejects each limit == 0 when set; every limit is optional so
            // plain minimums mirror the loader exactly.
            "http": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "guard_profiles": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "limits": {
                                    "type": "object",
                                    "properties": {
                                        "header_count": {"type": ["integer", "null"], "minimum": 1},
                                        "header_bytes": {"type": ["integer", "null"], "minimum": 1},
                                        "path_bytes": {"type": ["integer", "null"], "minimum": 1},
                                        "query_pairs": {"type": ["integer", "null"], "minimum": 1},
                                        "query_key_bytes": {"type": ["integer", "null"], "minimum": 1},
                                        "query_value_bytes": {"type": ["integer", "null"], "minimum": 1},
                                        "body_bytes": {"type": ["integer", "null"], "minimum": 1}
                                    }
                                },
                                "json": {
                                    "type": "object",
                                    "properties": {
                                        "max_depth": {"type": ["integer", "null"], "minimum": 1},
                                        "max_fields": {"type": ["integer", "null"], "minimum": 1}
                                    }
                                },
                                "multipart": {
                                    "type": "object",
                                    "properties": {
                                        "max_parts": {"type": ["integer", "null"], "minimum": 1},
                                        "max_name_bytes": {"type": ["integer", "null"], "minimum": 1},
                                        "max_filename_bytes": {"type": ["integer", "null"], "minimum": 1}
                                    }
                                }
                            }
                        }
                    },
                    "module_chains": {"type": "array", "items": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}, "modules": {"type": "array", "items": {"$ref": "#/$defs/httpModule"}}}}}
                }
            },
            "origins": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "webdav": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["name", "root", "metadata"],
                            "properties": {
                                "name": {"type": "string", "minLength": 1},
                                "root": {"type": "string", "minLength": 1},
                                "metadata": {"type": "string", "minLength": 1},
                                "max_depth": {"type": "integer", "minimum": 1},
                                "max_multistatus_entries": {"type": "integer", "minimum": 1},
                                "max_lock_timeout_seconds": {"type": "integer", "minimum": 1}
                            }
                        }
                    }
                }
            },
            "traffic": {"type": "object", "properties": {"rate_limit_profiles": {"type": "array", "items": {"allOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}]}}}},
            "upstreams": {"type": "array", "items": {"$ref": "#/$defs/upstreamConfig"}},
            "caches": {"type": "array", "items": {"$ref": "#/$defs/cacheBackendConfig"}},
            "acme": {"anyOf": [{"$ref": "#/$defs/acmeConfig"}, {"type": "null"}]},
            "edges": {
                "type": "array",
                "items": {
                    "oneOf": [
                        {
                            "allOf": [
                                {"$ref": "#/$defs/commonEdgeFields"},
                                {"type": "object", "required": ["kind", "name", "listen", "default_action"], "additionalProperties": false, "properties": {"kind": {"const": "forward"}, "name": {"type": "string"}, "listen": {"type": "string"}, "default_action": {"type": "object"}, "upstream_proxy": {"type": ["string", "null"]}, "tls_inspection": {"type": ["object", "null"]}, "connection_filter": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone()}}}, "rules": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone(), "auth": rule_auth_schema.clone(), "rate_limit": {"anyOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "null"}]}}}}, "http3": nullable_schema(json!({"$ref": "#/$defs/ingressHttp3Config"})), "connect_tcp": nullable_schema(json!({"$ref": "#/$defs/connectTcpConfig"})), "ftp": {"$ref": "#/$defs/ftpConfig"}, "xdp": {"type": ["object", "null"]}, "cache": {"anyOf": [{"$ref": "#/$defs/cachePolicy"}, {"type": "null"}]}, "capture": {"anyOf": [{"$ref": "#/$defs/capturePolicy"}, {"type": "null"}]}, "rate_limit": {"anyOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "null"}]}, "policy_context": {"$ref": "#/$defs/policyContext"}, "destination_resolution": {"type": ["object", "null"], "properties": destination_min_confidence_properties}, "http": {"$ref": "#/$defs/httpPolicy"}, "http_guard_profile": {"type": ["string", "null"]}, "modules": {"type": "array", "items": {"type": "string"}}, "http_modules": {"type": "array", "items": {"$ref": "#/$defs/httpModule"}}, "streaming": {"anyOf": [{"$ref": "#/$defs/streamingConfig"}, {"type": "null"}]}, "grpc": {"anyOf": [{"$ref": "#/$defs/grpcConfig"}, {"type": "null"}]}, "sse": {"anyOf": [{"$ref": "#/$defs/sseStreamingPolicy"}, {"type": "null"}]}, "streaming_requirement": {"anyOf": [{"enum": ["preferred", "required"]}, {"type": "null"}]}}}
                            ]
                        },
                        {"type": "object", "required": ["kind", "name", "listen"], "additionalProperties": false, "properties": {"kind": {"const": "reverse"}, "name": {"type": "string"}, "listen": {"type": "string"}, "tls": {"type": ["object", "null"]}, "http3": nullable_schema(json!({"$ref": "#/$defs/reverseHttp3Config"})), "xdp": {"type": ["object", "null"]}, "enforce_sni_host_match": {"type": "boolean"}, "sni_host_exceptions": {"type": "array", "items": {"type": "string"}}, "policy_context": {"$ref": "#/$defs/policyContext"}, "destination_resolution": {"type": ["object", "null"], "properties": destination_min_confidence_properties}, "connection_filter": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone()}}}, "streaming": {"anyOf": [{"$ref": "#/$defs/streamingConfig"}, {"type": "null"}]}, "grpc": {"anyOf": [{"$ref": "#/$defs/grpcConfig"}, {"type": "null"}]}, "sse": {"anyOf": [{"$ref": "#/$defs/sseStreamingPolicy"}, {"type": "null"}]}, "routes": {"type": "array", "items": reverse_route_schema}, "tls_passthrough_routes": {"type": "array", "items": {"type": "object"}}}},
                        {
                            "allOf": [
                                {"$ref": "#/$defs/commonEdgeFields"},
                                {"type": "object", "required": ["kind", "name", "listen", "default_action"], "additionalProperties": false, "properties": {"kind": {"const": "transparent"}, "name": {"type": "string"}, "listen": {"type": "string"}, "default_action": {"type": "object"}, "original_dst": {"anyOf": [{"$ref": "#/$defs/originalDst"}, {"type": "null"}]}, "tls_inspection": {"type": ["object", "null"]}, "connection_filter": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone()}}}, "rules": {"type": "array", "items": {"type": "object", "properties": {"match": rule_match_schema.clone(), "auth": rule_auth_schema.clone(), "rate_limit": {"anyOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "null"}]}}}}, "http3": nullable_schema(json!({"$ref": "#/$defs/ingressHttp3Config"})), "connect_tcp": nullable_schema(json!({"$ref": "#/$defs/connectTcpConfig"})), "ftp": {"$ref": "#/$defs/ftpConfig"}, "xdp": {"type": ["object", "null"]}, "cache": {"anyOf": [{"$ref": "#/$defs/cachePolicy"}, {"type": "null"}]}, "capture": {"anyOf": [{"$ref": "#/$defs/capturePolicy"}, {"type": "null"}]}, "rate_limit": {"anyOf": [{"$ref": "#/$defs/rateLimitConfig"}, {"type": "null"}]}, "policy_context": {"$ref": "#/$defs/policyContext"}, "destination_resolution": {"type": ["object", "null"], "properties": destination_min_confidence_properties}, "http": {"$ref": "#/$defs/httpPolicy"}, "http_guard_profile": {"type": ["string", "null"]}, "modules": {"type": "array", "items": {"type": "string"}}, "http_modules": {"type": "array", "items": {"$ref": "#/$defs/httpModule"}}, "streaming": {"anyOf": [{"$ref": "#/$defs/streamingConfig"}, {"type": "null"}]}, "grpc": {"anyOf": [{"$ref": "#/$defs/grpcConfig"}, {"type": "null"}]}, "sse": {"anyOf": [{"$ref": "#/$defs/sseStreamingPolicy"}, {"type": "null"}]}, "streaming_requirement": {"anyOf": [{"enum": ["preferred", "required"]}, {"type": "null"}]}}}
                            ]
                        }
                    ]
                }
            }
        }
    });

    schema
}
