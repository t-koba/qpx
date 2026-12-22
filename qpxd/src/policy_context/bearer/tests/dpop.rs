use super::*;

#[tokio::test]
async fn dpop_jwt_verifies_proof_and_rejects_replay_binding_and_policy_failures() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let other = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let source = json!({
        "mode": "jwt",
        "issuer": "https://issuer.example",
        "audience": "api",
        "algorithms": ["ES256"],
        "jwks_url": format!("http://{addr}/jwks"),
        "clock_skew_seconds": 30,
    });
    let identity = compile_bearer_with_dpop(
        source,
        full_claims(),
        300,
        json!({
            "required": true,
            "max_age_seconds": 30,
            "clock_skew_seconds": 0,
            "nonce": "server-nonce",
            "replay_cache_capacity": 2,
            "algorithms": ["ES256"],
        }),
    );

    let empty = identity
        .extract(&state, &Headers::new(), None)
        .await
        .expect("no credential");
    assert!(empty.user.is_none());

    let now = now();
    let mut token_payload = jwt_payload();
    token_payload["cnf"] = json!({"jkt": signer.dpop_jkt()});
    let token = signer.sign("k1", &token_payload);
    let request = IdentityRequestContext::new("GET", "https://api.example/resource?cache=1");
    let htu = "https://api.example/resource";
    let proof = signer.dpop_proof("GET", htu, &token, Some("server-nonce"), "proof-1", now);
    let headers = dpop_headers(&token, &proof);
    let resolved = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect("valid DPoP request");
    assert_eq!(resolved.user.as_deref(), Some("alice"));

    let error = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect_err("replayed proof must fail");
    assert_dpop_authentication(
        &error,
        "replayed",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let no_context_proof =
        signer.dpop_proof("GET", htu, &token, Some("server-nonce"), "proof-2", now);
    let error = identity
        .extract(&state, &dpop_headers(&token, &no_context_proof), None)
        .await
        .expect_err("missing request context must fail closed");
    assert_dpop_authentication(
        &error,
        "requires an HTTP request context",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let error = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            Some(&request),
        )
        .await
        .expect_err("required DPoP rejects Bearer");
    assert_dpop_authentication(
        &error,
        "DPoP authorization scheme is required",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let wrong_nonce = signer.dpop_proof("GET", htu, &token, Some("wrong"), "proof-3", now);
    let error = identity
        .extract(&state, &dpop_headers(&token, &wrong_nonce), Some(&request))
        .await
        .expect_err("wrong nonce must fail");
    assert_dpop_authentication(
        &error,
        "nonce",
        r#"DPoP error="use_dpop_nonce""#,
        Some("server-nonce"),
    );

    let payload = json!({
        "htm": "GET",
        "htu": htu,
        "iat": now,
        "jti": "bad-proof",
        "ath": qpx_core::dpop::access_token_hash(&token).expect("ath"),
        "nonce": "server-nonce",
    });
    let sign_proof = |header: Value, payload: &Value| signer.sign_with_header(header, payload);
    let dpop_header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": signer.dpop_jwk()});
    let bad_cases = [
        (
            "method mismatch",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["htm"] = json!("POST");
                payload
            }),
        ),
        (
            "htu query",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["htu"] = json!("https://api.example/resource?cache=1");
                payload
            }),
        ),
        (
            "ath mismatch",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["ath"] = json!(qpx_core::dpop::access_token_hash("other").expect("ath"));
                payload
            }),
        ),
        (
            "missing ath",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload.as_object_mut().unwrap().remove("ath");
                payload
            }),
        ),
        (
            "stale iat",
            sign_proof(dpop_header.clone(), &{
                let mut payload = payload.clone();
                payload["iat"] = json!(now - 120);
                payload
            }),
        ),
        (
            "wrong proof typ",
            sign_proof(
                json!({"typ": "JWT", "alg": "ES256", "jwk": signer.dpop_jwk()}),
                &payload,
            ),
        ),
        (
            "wrong signature",
            other.sign_with_header(dpop_header.clone(), &payload),
        ),
    ];
    for (label, proof) in bad_cases {
        let error = identity
            .extract(&state, &dpop_headers(&token, &proof), Some(&request))
            .await
            .expect_err(label);
        assert_dpop_authentication(
            &error,
            "DPoP validation failed",
            r#"DPoP error="invalid_dpop_proof""#,
            Some("server-nonce"),
        );
        assert!(!error.to_string().contains(&token), "{label}: {error}");
        assert!(!error.to_string().contains(&proof), "{label}: {error}");
    }

    let mut wrong_binding = jwt_payload();
    wrong_binding["cnf"] = json!({"jkt": other.dpop_jkt()});
    let bound_token = signer.sign("k1", &wrong_binding);
    let proof = signer.dpop_proof(
        "GET",
        htu,
        &bound_token,
        Some("server-nonce"),
        "binding-mismatch",
        now,
    );
    let error = identity
        .extract(&state, &dpop_headers(&bound_token, &proof), Some(&request))
        .await
        .expect_err("token cnf.jkt mismatch");
    assert_dpop_authentication(
        &error,
        "cnf.jkt",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("server-nonce"),
    );

    let unbound_token = signer.sign("k1", &jwt_payload());
    let proof = signer.dpop_proof(
        "GET",
        htu,
        &unbound_token,
        Some("server-nonce"),
        "unbound",
        now,
    );
    let error = identity
        .extract(
            &state,
            &dpop_headers(&unbound_token, &proof),
            Some(&request),
        )
        .await
        .expect_err("DPoP requires cnf.jkt");
    assert_dpop_authentication(
        &error,
        "binding claim",
        r#"DPoP error="invalid_token""#,
        Some("server-nonce"),
    );
}

#[tokio::test]
async fn dpop_optional_mode_preserves_unbound_bearer_and_rejects_downgrade() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let identity = compile_bearer_with_dpop(
        json!({
            "mode": "jwt",
            "issuer": "https://issuer.example",
            "audience": "api",
            "algorithms": ["ES256"],
            "jwks_url": format!("http://{addr}/jwks"),
            "clock_skew_seconds": 30,
        }),
        full_claims(),
        300,
        json!({
            "required": false,
            "max_age_seconds": 30,
            "clock_skew_seconds": 0,
            "algorithms": ["ES256"],
        }),
    );

    let unbound_token = signer.sign("k1", &jwt_payload());
    let unbound = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {unbound_token}")),
            None,
        )
        .await
        .expect("unbound Bearer stays accepted in optional mode");
    assert_eq!(unbound.user.as_deref(), Some("alice"));

    let mut bound_payload = jwt_payload();
    bound_payload["cnf"] = json!({"jkt": signer.dpop_jkt()});
    let bound_token = signer.sign("k1", &bound_payload);
    let bearer_headers = authorization_headers(&format!("Bearer {bound_token}"));
    let error = identity
        .extract(&state, &bearer_headers, None)
        .await
        .expect_err("bound Bearer downgrade must fail");
    assert_dpop_authentication(
        &error,
        "DPoP-bound",
        r#"DPoP error="invalid_dpop_proof""#,
        None,
    );

    let mut malformed_binding_payload = jwt_payload();
    malformed_binding_payload["cnf"] = json!({"jkt": "not-a-thumbprint"});
    let malformed_binding_token = signer.sign("k1", &malformed_binding_payload);
    let error = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {malformed_binding_token}")),
            None,
        )
        .await
        .expect_err("malformed DPoP binding must not downgrade to unbound Bearer");
    assert_dpop_authentication(&error, "invalid", r#"Bearer error="invalid_token""#, None);

    let request = IdentityRequestContext::new("GET", "https://api.example/resource");
    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/resource",
        &bound_token,
        None,
        "optional-proof",
        now(),
    );
    let mut bearer_with_proof = bearer_headers.clone();
    bearer_with_proof.append(
        dpop_header_name().expect("dpop header"),
        http::HeaderValue::from_str(&proof).expect("proof header"),
    );
    let error = identity
        .extract(&state, &bearer_with_proof, Some(&request))
        .await
        .expect_err("proof without DPoP scheme must fail");
    assert_dpop_authentication(
        &error,
        "proof requires the DPoP authorization scheme",
        r#"DPoP error="invalid_dpop_proof""#,
        None,
    );

    let resolved = identity
        .extract(&state, &dpop_headers(&bound_token, &proof), Some(&request))
        .await
        .expect("bound token with proof accepted in optional mode");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
}

#[tokio::test]
async fn dpop_introspection_verifies_cnf_jkt_with_proof() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let token = "opaque+dpop/token";
    let introspection = serde_json::to_string(&json!({
        "active": true,
        "sub": "alice",
        "groups": "eng, ops",
        "cnf": {"jkt": signer.dpop_jkt()},
        "exp": now() + 120,
    }))
    .unwrap();
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json(introspection)]).await;
    let (identity, _secret) = compile_introspection_with_dpop(
        &format!("http://{addr}/introspect"),
        json!({
            "user_from_sub": true,
            "groups": "groups",
            "groups_separator": ",",
        }),
        300,
        60,
        5,
        8,
        Some(json!({
            "required": true,
            "max_age_seconds": 30,
            "clock_skew_seconds": 0,
            "nonce": "intro-nonce",
            "replay_cache_capacity": 4,
            "algorithms": ["ES256"],
        })),
    );
    let request = IdentityRequestContext::new("GET", "https://api.example/opaque?x=1");
    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/opaque",
        token,
        Some("intro-nonce"),
        "intro-proof",
        now(),
    );
    let headers = dpop_headers(token, &proof);
    let resolved = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect("DPoP introspection");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
    assert_eq!(resolved.groups, ["eng", "ops"]);
    assert!(requests.try_recv().is_ok(), "one introspection request");
    let error = identity
        .extract(&state, &headers, Some(&request))
        .await
        .expect_err("introspection DPoP replay must fail");
    assert_dpop_authentication(
        &error,
        "replayed",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("intro-nonce"),
    );
    assert!(
        requests.try_recv().is_err(),
        "cached introspection payload reused"
    );
}

#[test]
fn dpop_runtime_preserves_large_operator_policy_values() {
    let identity = compile_bearer_with_dpop(
        json!({
            "mode": "jwt",
            "issuer": "https://issuer.example",
            "audience": "api",
            "algorithms": ["ES256"],
            "jwks_url": "https://issuer.example/jwks",
        }),
        full_claims(),
        300,
        json!({
            "max_age_seconds": u64::MAX,
            "clock_skew_seconds": u64::MAX,
            "replay_cache_capacity": 1_000_001,
            "algorithms": ["ES256"],
        }),
    );
    let dpop = identity.dpop.expect("configured DPoP runtime");
    assert_eq!(dpop.policy.max_age_seconds, u64::MAX);
    assert_eq!(dpop.policy.clock_skew_seconds, u64::MAX);
    let replay = dpop.replay.lock();
    assert_eq!(replay.capacity, 1_000_001);
    assert_eq!(replay.lifetime_seconds, 2 * i128::from(u64::MAX));
}

#[test]
fn dpop_replay_cache_is_bounded_and_expires_inclusively() {
    let now = now();
    let key = |jti: &str, iat: i64| DpopReplayKey {
        jkt: "jkt".to_string(),
        jti: jti.to_string(),
        iat,
    };
    let replay_id = |jti: &str| -> DpopReplayId { (Arc::from("jkt"), Arc::from(jti)) };
    let mut cache = DpopReplayCache {
        entries: HashMap::new(),
        expirations: BTreeMap::new(),
        capacity: 3,
        lifetime_seconds: 30,
    };
    cache
        .check_and_store(&key("one", now))
        .expect("first proof stored");
    assert_eq!(
        cache.check_and_store(&key("one", now + 1)),
        Err(DpopReplayError::Replay)
    );
    let expiring_id = replay_id("expiring");
    cache
        .expirations
        .insert(i128::from(now), vec![expiring_id.clone()]);
    cache.entries.insert(expiring_id, i128::from(now));
    assert_eq!(
        cache.check_and_store(&key("expiring", now - 30)),
        Err(DpopReplayError::Replay)
    );
    let lapsed_id = replay_id("lapsed");
    cache
        .expirations
        .insert(i128::from(now) - 1, vec![lapsed_id.clone()]);
    cache.entries.insert(lapsed_id, i128::from(now) - 1);
    cache
        .check_and_store(&key("lapsed", now))
        .expect("expired entry purged");
    assert_eq!(
        cache.entries.get(&replay_id("lapsed")),
        Some(&(i128::from(now) + 30))
    );
    assert!(!cache.expirations.contains_key(&(i128::from(now) - 1)));
    let mut full = DpopReplayCache {
        entries: HashMap::new(),
        expirations: BTreeMap::new(),
        capacity: 1,
        lifetime_seconds: 30,
    };
    full.check_and_store(&key("live", now)).expect("stored");
    assert_eq!(
        full.check_and_store(&key("other", now)),
        Err(DpopReplayError::Unavailable)
    );
}

#[test]
fn dpop_authentication_challenges_are_structured_401() {
    let cases = [
        (
            BearerAuthenticationError::new("proof was replayed", Some("nonce-1")),
            r#"DPoP error="invalid_dpop_proof""#,
            Some("nonce-1"),
        ),
        (
            BearerAuthenticationError::with_nonce_challenge("nonce is missing", Some("nonce-1")),
            r#"DPoP error="use_dpop_nonce""#,
            Some("nonce-1"),
        ),
        (
            BearerAuthenticationError::dpop_invalid_token("token rejected", Some("nonce-1")),
            r#"DPoP error="invalid_token""#,
            Some("nonce-1"),
        ),
        (
            BearerAuthenticationError::invalid_token("token rejected"),
            r#"Bearer error="invalid_token""#,
            None,
        ),
    ];
    for (error, challenge, nonce) in cases {
        let response =
            authentication_response(&http::Method::GET, http::Version::HTTP_2, "qpx", &error)
                .expect("response");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(header_value(&response, "content-type"), Some(PROBLEM_JSON));
        assert_eq!(header_value(&response, "www-authenticate"), Some(challenge));
        assert_eq!(header_value(&response, "dpop-nonce"), nonce);
    }
}

#[tokio::test]
async fn authentication_response_does_not_expose_proof_details() {
    use http_body_util::BodyExt as _;

    let secret_detail = "proof-jti-and-token-material";
    let error = BearerAuthenticationError::new(secret_detail, Some("nonce-1"));
    let response =
        authentication_response(&http::Method::GET, http::Version::HTTP_2, "qpx", &error)
            .expect("response");
    let (_, body) = response.into_head_and_body();
    let body = body.collect().await.expect("problem body").to_bytes();
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("The DPoP proof or bound token is invalid."));
    assert!(!body.contains(secret_detail));
}

#[tokio::test]
async fn resolve_identity_passes_request_facts_to_dpop_bearer_source() {
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let config: Config = serde_yaml::from_str(&format!(
        r#"
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  default_action:
    type: direct
security:
  identity_sources:
  - name: bearer
    type: bearer
    bearer:
      source:
        mode: jwt
        issuer: https://issuer.example
        audience: api
        algorithms: [ES256]
        jwks_url: http://{addr}/jwks
        clock_skew_seconds: 30
      claims:
        user_from_sub: true
        groups: groups
        groups_separator: ","
      dpop:
        required: true
        max_age_seconds: 30
        clock_skew_seconds: 0
        nonce: resolver-nonce
        replay_cache_capacity: 4
        algorithms: [ES256]
"#
    ))
    .expect("config");
    let state = Runtime::new(config).expect("runtime").state();
    let policy = EffectivePolicyContext {
        identity_sources: vec!["bearer".into()],
        decision_service: None,
    };
    let mut token_payload = jwt_payload();
    token_payload["cnf"] = json!({"jkt": signer.dpop_jkt()});
    let token = signer.sign("k1", &token_payload);
    let request = IdentityRequestContext::new("GET", "https://api.example/resource");
    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/resource",
        &token,
        Some("resolver-nonce"),
        "resolver-proof-1",
        now(),
    );
    let headers = dpop_headers(&token, &proof);
    let identity = crate::policy_context::resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&headers),
        None,
        Some(&request),
    )
    .await
    .expect("resolved through request context");
    assert_eq!(identity.user.as_deref(), Some("alice"));

    let proof = signer.dpop_proof(
        "GET",
        "https://api.example/resource",
        &token,
        Some("resolver-nonce"),
        "resolver-proof-2",
        now(),
    );
    let error = crate::policy_context::resolve_identity(
        &state,
        &policy,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&dpop_headers(&token, &proof)),
        None,
        None,
    )
    .await
    .expect_err("missing request facts must fail closed");
    assert_dpop_authentication(
        &error,
        "requires an HTTP request context",
        r#"DPoP error="invalid_dpop_proof""#,
        Some("resolver-nonce"),
    );
}
