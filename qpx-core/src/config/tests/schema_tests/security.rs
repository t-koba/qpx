use super::*;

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
