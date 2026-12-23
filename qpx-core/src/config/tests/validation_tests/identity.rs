use super::*;

#[test]
fn load_config_rejects_removed_identity_match_rules() {
    let config = serde_json::json!({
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
    let error = serde_json::from_value::<crate::config::Config>(config)
        .expect_err("qpx accepts only configured identity mappings, not local identity rules");
    assert!(
        error.to_string().contains("unknown field")
            || error.to_string().contains("unknown variant")
            || error.to_string().contains("did not match any variant"),
        "unexpected error: {error}"
    );
}

#[test]
fn load_config_validates_bearer_identity_sources() {
    let valid = [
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
                    "authority_timeout_ms": 500,
                    "source": {
                        "mode": "jwt",
                        "issuer": "https://issuer.example",
                        "audience": "api",
                        "algorithms": ["RS256", "ES256", "EdDSA"],
                        "jwks_url": "https://issuer.example/jwks",
                        "clock_skew_seconds": 30,
                        "jwks_refresh_cooldown_seconds": 12
                    },
                    "claims": {
                        "user_from_sub": true,
                        "groups": "groups",
                        "groups_separator": ","
                    }
                }
            }]}
        }),
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
            "security": {"identity_sources": [{
                "name": "jwt-long-timing-policy",
                "type": "bearer",
                "bearer": {
                    "source": {
                        "mode": "jwt",
                        "issuer": "https://issuer.example",
                        "audience": "api",
                        "jwks_url": "https://issuer.example/jwks",
                        "clock_skew_seconds": 3600,
                        "jwks_refresh_cooldown_seconds": 3600
                    },
                    "claims": {"user_from_sub": true}
                }
            }]}
        }),
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
            "security": {"identity_sources": [{
                "name": "opaque",
                "type": "bearer",
                "bearer": {
                    "source": {
                        "mode": "introspection",
                        "endpoint": "http://127.0.0.1:9000/introspect",
                        "client_id": "qpx",
                        "client_secret_env": "QPX_TEST_INTROSPECTION_SECRET",
                        "positive_cache_seconds": 30,
                        "negative_cache_seconds": 3,
                        "cache_max_entries": 8
                    },
                    "claims": {"user": "sub", "roles": "roles"}
                }
            }]}
        }),
    ];
    for case in valid {
        load_config_value(
            serde_yaml::to_value(case).expect("yaml"),
            "bearer validation",
        )
        .expect("valid bearer identity source");
    }

    let jwt = |source: serde_json::Value, claims: serde_json::Value| {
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
                "bearer": {"source": source, "claims": claims}
            }]}
        })
    };
    let jwt_source = serde_json::json!({
        "mode": "jwt",
        "issuer": "https://issuer.example",
        "audience": "api",
        "jwks_url": "https://issuer.example/jwks"
    });
    let introspection = |source: serde_json::Value| {
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
            "security": {"identity_sources": [{
                "name": "opaque",
                "type": "bearer",
                "bearer": {"source": source, "claims": {"user": "sub"}}
            }]}
        })
    };
    let cases = [
        (
            jwt(
                serde_json::json!({
                    "mode": "jwt", "issuer": "iss", "audience": "api",
                    "jwks_url": "https://issuer.example/jwks", "algorithms": ["HS256"]
                }),
                serde_json::json!({"user_from_sub": true}),
            ),
            "algorithm is unsupported",
        ),
        (
            jwt(
                serde_json::json!({
                    "mode": "jwt", "issuer": "iss", "audience": "api",
                    "jwks_url": "https://issuer.example/jwks", "algorithms": ["none"]
                }),
                serde_json::json!({"user_from_sub": true}),
            ),
            "algorithm is unsupported",
        ),
        (
            jwt(
                serde_json::json!({
                    "mode": "jwt", "issuer": "iss", "audience": "api",
                    "jwks_url": "http://issuer.example/jwks"
                }),
                serde_json::json!({"user_from_sub": true}),
            ),
            "must use https or loopback http",
        ),
        (
            jwt(
                serde_json::json!({
                    "mode": "jwt", "issuer": "iss", "audience": "api",
                    "jwks_url": "https://issuer.example/jwks", "public_key_env": "KEY"
                }),
                serde_json::json!({"user_from_sub": true}),
            ),
            "unknown field",
        ),
        (
            jwt(
                serde_json::json!({
                    "mode": "jwt", "issuer": "iss", "audience": "api",
                    "jwks_url": "https://issuer.example/jwks",
                    "jwks_refresh_cooldown_seconds": 0
                }),
                serde_json::json!({"user_from_sub": true}),
            ),
            "jwks_refresh_cooldown_seconds must be positive",
        ),
        (
            jwt(jwt_source.clone(), serde_json::json!({})),
            "requires at least one claim mapping",
        ),
        (
            introspection(serde_json::json!({
                "mode": "introspection", "endpoint": "http://auth.example/introspect",
                "client_id": "qpx", "client_secret_env": "SECRET"
            })),
            "must use https or loopback http",
        ),
        (
            introspection(serde_json::json!({
                "mode": "introspection", "endpoint": "https://auth.example/introspect",
                "client_id": "qpx", "client_secret_env": "SECRET",
                "positive_cache_seconds": 0
            })),
            "cache limits must be positive",
        ),
        (
            introspection(serde_json::json!({
                "mode": "introspection", "endpoint": "https://auth.example/introspect",
                "client_id": "qpx", "client_secret_env": "SECRET",
                "cache_max_entries": 0
            })),
            "cache limits must be positive",
        ),
        (
            serde_json::json!({
                "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
                "security": {"identity_sources": [{
                    "name": "opaque", "type": "introspection",
                    "bearer": {"source": jwt_source.clone(), "claims": {"user_from_sub": true}}
                }]}
            }),
            "unknown variant",
        ),
        (
            serde_json::json!({
                "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
                "security": {"identity_sources": [{
                    "name": "headers",
                    "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "x-user"},
                    "bearer": {"source": jwt_source.clone(), "claims": {"user_from_sub": true}}
                }]}
            }),
            "contains fields for another identity source type",
        ),
        (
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
                    "strip_from_untrusted": false,
                    "bearer": {"source": jwt_source, "claims": {"user_from_sub": true}}
                }]}
            }),
            "only supports bearer configuration",
        ),
    ];
    for (case, expected) in cases {
        let err = load_config_value(serde_yaml::to_value(case).expect("yaml"), "bearer")
            .expect_err("invalid bearer identity configuration must fail");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in {err}"
        );
    }
}

#[test]
fn load_config_validates_signed_assertion_identity_sources() {
    let config = |assertion: serde_json::Value| {
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
            "security": {"identity_sources": [{
                "name": "signed",
                "type": "signed_assertion",
                "assertion": assertion
            }]}
        })
    };
    let valid = [
        serde_json::json!({
            "header": "x-assertion",
            "secret_env": "QPX_TEST_ASSERTION_SECRET",
            "claims": {"user_from_sub": true}
        }),
        serde_json::json!({
            "header": "x-assertion",
            "prefix": "Bearer ",
            "public_key_env": "QPX_TEST_ASSERTION_PUBLIC_KEY",
            "algorithms": ["ES256", "EdDSA"],
            "issuer": "https://issuer.example",
            "audience": "api",
            "clock_skew_seconds": 3600,
            "claims": {"roles": "roles"}
        }),
        serde_json::json!({
            "header": "x-assertion",
            "secret_env": "QPX_TEST_ASSERTION_SECRET",
            "public_key_env": "QPX_TEST_ASSERTION_PUBLIC_KEY",
            "algorithms": ["HS512", "RS256"],
            "clock_skew_seconds": 0,
            "claims": {"entitlements": "entitlements"}
        }),
        serde_json::json!({
            "header": "x-assertion",
            "secret_env": "QPX_TEST_ASSERTION_SECRET",
            "public_key_env": "QPX_TEST_ASSERTION_PUBLIC_KEY",
            "claims": {"user_from_sub": true}
        }),
        serde_json::json!({
            "header": "x-assertion",
            "public_key_env": "QPX_TEST_ASSERTION_PUBLIC_KEY",
            "claims": {"groups": "groups", "groups_separator": ","}
        }),
    ];
    for assertion in valid {
        let case = config(assertion.clone());
        load_config_value(
            serde_yaml::to_value(case).expect("yaml"),
            "signed_assertion",
        )
        .unwrap_or_else(|error| panic!("valid signed_assertion rejected: {assertion}: {error}"));
    }

    let invalid = [
        (
            serde_json::json!({"header": "x-assertion"}),
            "requires assertion.secret_env or assertion.public_key_env",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "  ",
                "claims": {"user_from_sub": true}
            }),
            "requires assertion.secret_env or assertion.public_key_env",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "public_key_env": "KEY",
                "algorithms": ["HS256"],
                "claims": {"user_from_sub": true}
            }),
            "HMAC algorithms require assertion.secret_env",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "algorithms": ["ES256"],
                "claims": {"user_from_sub": true}
            }),
            "public-key algorithms require assertion.public_key_env",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "algorithms": ["none"],
                "claims": {"user_from_sub": true}
            }),
            "unsupported algorithm",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "algorithms": ["es256"],
                "claims": {"user_from_sub": true}
            }),
            "unsupported algorithm",
        ),
        (
            serde_json::json!({
                "header": "bad header",
                "secret_env": "SECRET",
                "claims": {"user_from_sub": true}
            }),
            "invalid header name",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "prefix": " ",
                "claims": {"user_from_sub": true}
            }),
            "assertion.prefix must not be empty",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "issuer": " ",
                "claims": {"user_from_sub": true}
            }),
            "assertion.issuer must not be empty",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "audience": " ",
                "claims": {"user_from_sub": true}
            }),
            "assertion.audience must not be empty",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "claims": {"groups_separator": ""}
            }),
            "groups_separator must not be empty",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "claims": {"roles": " "}
            }),
            "assertion.claims.roles must not be empty",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "claims": {"entitlements": " "}
            }),
            "assertion.claims.entitlements must not be empty",
        ),
        (
            serde_json::json!({
                "header": "x-assertion",
                "secret_env": "SECRET",
                "claims": {}
            }),
            "requires at least one claim mapping",
        ),
        (
            serde_json::json!({"header": "x-assertion", "secret_env": "SECRET"}),
            "requires at least one claim mapping",
        ),
    ];
    for (assertion, expected) in invalid {
        let err = load_config_value(
            serde_yaml::to_value(config(assertion)).expect("yaml"),
            "signed_assertion",
        )
        .expect_err("invalid signed_assertion configuration must fail");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in {err}"
        );
    }

    let missing_assertion = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"}
        }],
        "security": {"identity_sources": [{
            "name": "signed",
            "type": "signed_assertion"
        }]}
    });
    let err = load_config_value(
        serde_yaml::to_value(missing_assertion).expect("yaml"),
        "signed_assertion",
    )
    .expect_err("missing assertion configuration must fail");
    assert!(
        err.to_string().contains("requires assertion"),
        "unexpected error: {err}"
    );

    let conflict = |extra: serde_json::Value| {
        let mut source = serde_json::json!({
            "name": "signed",
            "type": "signed_assertion",
            "assertion": {
                "header": "x-assertion",
                "secret_env": "SECRET",
                "claims": {"user_from_sub": true}
            }
        });
        source
            .as_object_mut()
            .expect("source object")
            .extend(extra.as_object().expect("conflict object").clone());
        serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }],
            "security": {"identity_sources": [source]}
        })
    };
    let conflicts = [
        (
            serde_json::json!({"bearer": {
                "source": {
                    "mode": "jwt",
                    "issuer": "https://issuer.example",
                    "audience": "api",
                    "jwks_url": "https://issuer.example/jwks"
                },
                "claims": {"user_from_sub": true}
            }}),
            "does not support bearer configuration",
        ),
        (
            serde_json::json!({"headers": {"user": "x-user"}}),
            "must use assertion config instead of headers/map",
        ),
        (
            serde_json::json!({"map": {"user_from_subject_cn": true}}),
            "must use assertion config instead of headers/map",
        ),
        (
            serde_json::json!({"from": {"trusted_peers": ["10.0.0.0/8"]}}),
            "does not support from.trusted_peers",
        ),
        (
            serde_json::json!({"strip_from_untrusted": false}),
            "does not support strip_from_untrusted",
        ),
    ];
    for (extra, expected) in conflicts {
        let err = load_config_value(
            serde_yaml::to_value(conflict(extra)).expect("yaml"),
            "signed_assertion conflict",
        )
        .expect_err("conflicting signed_assertion configuration must fail");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in {err}"
        );
    }

    let bearer_with_assertion = serde_json::json!({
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
                    "audience": "api",
                    "jwks_url": "https://issuer.example/jwks"
                },
                "claims": {"user_from_sub": true}
            },
            "assertion": {
                "header": "x-assertion",
                "secret_env": "SECRET",
                "claims": {"user_from_sub": true}
            }
        }]}
    });
    let err = load_config_value(
        serde_yaml::to_value(bearer_with_assertion).expect("yaml"),
        "bearer conflict",
    )
    .expect_err("bearer source must reject assertion configuration");
    assert!(
        err.to_string()
            .contains("only supports bearer configuration"),
        "unexpected error: {err}"
    );
}

#[test]
fn load_config_validates_bearer_dpop_policy() {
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
                        "audience": "api",
                        "jwks_url": "https://issuer.example/jwks"
                    },
                    "claims": {"user_from_sub": true},
                    "dpop": dpop
                }
            }]}
        })
    };
    for dpop in [
        serde_json::json!({}),
        serde_json::json!({
            "required": false,
            "max_age_seconds": 60,
            "clock_skew_seconds": 0,
            "nonce": "server-nonce",
            "replay_cache_capacity": 4,
            "algorithms": ["ES256", "RS256", "EdDSA"]
        }),
        serde_json::json!({
            "max_age_seconds": 86_401,
            "clock_skew_seconds": 3_601,
            "replay_cache_capacity": 1_000_001
        }),
    ] {
        load_config_value(
            serde_yaml::to_value(config(dpop)).expect("yaml"),
            "dpop validation",
        )
        .expect("valid DPoP policy");
    }
    let cases = [
        (
            serde_json::json!({"max_age_seconds": 0}),
            "must be greater than zero",
        ),
        (
            serde_json::json!({"replay_cache_capacity": 0}),
            "must be greater than zero",
        ),
        (serde_json::json!({"nonce": ""}), "1..512 ASCII non-control"),
        (
            serde_json::json!({"nonce": "bad\nnonce"}),
            "1..512 ASCII non-control",
        ),
        (serde_json::json!({"algorithms": []}), "must not be empty"),
        (
            serde_json::json!({"algorithms": ["HS256"]}),
            "unsupported algorithm: HS256",
        ),
        (
            serde_json::json!({"algorithms": ["ES256", "ES256"]}),
            "contains duplicate ES256",
        ),
        (serde_json::json!({"unknown": true}), "unknown field"),
    ];
    for (dpop, expected) in cases {
        let err = load_config_value(
            serde_yaml::to_value(config(dpop)).expect("yaml"),
            "dpop validation",
        )
        .expect_err("invalid DPoP policy must fail");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in {err}"
        );
    }
}

#[cfg(feature = "tls-rustls")]
#[test]
fn load_config_validates_identity_sources_and_policy_context_refs() {
    let valid = serde_json::json!({
        "edges": [{
            "kind": "reverse",
            "name": "reverse",
            "listen": "127.0.0.1:18443",
            "tls": {
                "client_ca": "/etc/qpx/client-ca.pem",
                "certificates": [{
                    "sni": "example.com",
                    "cert": "/etc/qpx/cert.pem",
                    "key": "/etc/qpx/key.pem"
                }]
            },
            "policy_context": {"identity_sources": ["mtls"]},
            "routes": [{
                "match": {},
                "target": {"type": "local_response", "response": {"status": 204}},
                "policy_context": {"identity_sources": ["headers"]}
            }]
        }],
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
                }
            ]
        }
    });
    let loaded = load_config_value(
        serde_yaml::to_value(valid).expect("yaml value"),
        "identity validation test",
    )
    .expect("valid identity configuration");
    assert_eq!(loaded.security.identity_sources.len(), 2);

    let invalid_cases: &[(serde_json::Value, &str)] = &[
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "Authorization"}
                }]}
            }),
            "cannot map credential",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["not-a-cidr"]},
                    "headers": {"user": "x-user"}
                }]}
            }),
            "invalid trusted peer CIDR",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]}
                }]}
            }),
            "requires headers",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "invalid header"}
                }]}
            }),
            "invalid header name",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": " headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "x-user"}
                }]}
            }),
            "name must not have surrounding whitespace",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [
                    {
                        "name": "headers", "type": "trusted_headers",
                        "from": {"trusted_peers": ["10.0.0.0/8"]},
                        "headers": {"user": "x-user"}
                    },
                    {
                        "name": "headers", "type": "trusted_headers",
                        "from": {"trusted_peers": ["192.0.2.0/24"]},
                        "headers": {"user": "x-user"}
                    }
                ]}
            }),
            "duplicate identity_sources name",
        ),
        (
            serde_json::json!({
                "edges": [{
                    "kind": "forward", "name": "forward", "listen": "127.0.0.1:18080",
                    "default_action": {"type": "direct"},
                    "policy_context": {"identity_sources": [" headers "]}
                }],
                "security": {"identity_sources": [{
                    "name": "headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "x-user"}
                }]}
            }),
            "entries must not have surrounding whitespace",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "headers", "type": "trusted_headers",
                    "from": {"trusted_peers": ["10.0.0.0/8"]},
                    "headers": {"user": "x-user"},
                    "map": {"user_from_subject_cn": true}
                }]}
            }),
            "contains fields for another identity source type",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "mtls", "type": "mtls_subject",
                    "map": {}
                }]}
            }),
            "must configure at least one map output",
        ),
        (
            serde_json::json!({
                "edges": [],
                "security": {"identity_sources": [{
                    "name": "mtls", "type": "mtls_subject",
                    "map": {"user_from_subject_cn": true},
                    "strip_from_untrusted": true
                }]}
            }),
            "applies only to trusted_headers",
        ),
        (
            serde_json::json!({
                "edges": [{
                    "kind": "forward", "name": "forward", "listen": "127.0.0.1:18080",
                    "default_action": {"type": "direct"},
                    "policy_context": {"identity_sources": ["mtls"]}
                }],
                "security": {"identity_sources": [{
                    "name": "mtls", "type": "mtls_subject",
                    "map": {"user_from_subject_cn": true}
                }]}
            }),
            "has no verified client-certificate context",
        ),
        (
            serde_json::json!({
                "edges": [{
                    "kind": "forward", "name": "forward", "listen": "127.0.0.1:18080",
                    "default_action": {"type": "direct"},
                    "policy_context": {"identity_sources": ["missing"]}
                }],
                "security": {"identity_sources": []}
            }),
            "unknown identity source",
        ),
    ];
    for (config, expected) in invalid_cases {
        let mut config = config.clone();
        if config["edges"]
            .as_array()
            .is_some_and(|edges| edges.is_empty())
        {
            config["edges"] = serde_json::json!([{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:18080",
                "default_action": {"type": "direct"}
            }]);
        }
        let err = load_config_value(
            serde_yaml::to_value(config).expect("yaml value"),
            "identity validation test",
        )
        .expect_err("validation must fail");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?} in {err}"
        );
    }
}
