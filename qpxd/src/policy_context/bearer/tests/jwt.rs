use super::*;

#[tokio::test]
async fn authorization_selection_preserves_non_bearer_and_rejects_malformed_bearer() {
    let state = test_runtime_state();
    let identity = jwt_identity("https://issuer.example/jwks", &["ES256"], 30);

    let empty = identity
        .extract(&state, &Headers::new(), None)
        .await
        .expect("no credential");
    assert!(empty.user.is_none());
    assert!(empty.identity_source.is_none());
    for value in ["Basic dXNlcjpwYXNz", "DPoP token", "Custom scheme"] {
        let extracted = identity
            .extract(&state, &authorization_headers(value), None)
            .await
            .expect("unclaimed authorization scheme");
        assert!(extracted.user.is_none(), "{value}");
        assert!(extracted.identity_source.is_none(), "{value}");
    }
    assert_eq!(
        authorization_token(&authorization_headers("Bearer    token"), false),
        Ok(Some(("token", false))),
        "multiple SP characters separate the scheme and credential"
    );
    for value in [
        "",
        "Bearer",
        "Bearer ",
        "Bearer\ttoken",
        "Bearer token extra",
    ] {
        let error = identity
            .extract(&state, &authorization_headers(value), None)
            .await
            .expect_err("malformed bearer must fail");
        assert_invalid_token(&error);
    }

    let mut non_ascii = Headers::new();
    non_ascii.append(
        OrdinaryHeaderName::try_from("authorization").expect("authorization"),
        http::HeaderValue::from_bytes(b"Bearer \xff").expect("opaque header"),
    );
    let error = identity
        .extract(&state, &non_ascii, None)
        .await
        .expect_err("non-ASCII bearer must fail");
    assert_invalid_token(&error);

    let mut duplicate = Headers::new();
    let name = OrdinaryHeaderName::try_from("authorization").expect("authorization");
    duplicate.append(name.clone(), http::HeaderValue::from_static("Bearer one"));
    duplicate.append(name, http::HeaderValue::from_static("Bearer two"));
    let error = identity
        .extract(&state, &duplicate, None)
        .await
        .expect_err("duplicate authorization must fail");
    assert_invalid_token(&error);
}

#[test]
fn bearer_timing_policy_accepts_values_above_five_minutes() {
    let _identity =
        jwt_identity_with_refresh_cooldown("https://issuer.example/jwks", &["ES256"], 3600, 3600);
    let expired_payload = json!({
        "iss": "https://issuer.example",
        "aud": "api",
        "exp": now() - 1800
    });
    assert!(
        validate_claims_with_skew(
            &expired_payload,
            Some("https://issuer.example"),
            Some("api"),
            3600,
        )
        .is_ok()
    );
}

#[tokio::test]
async fn jwt_verifies_claims_and_rejects_signature_algorithm_and_temporal_failures() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let other_signer = Es256Signer::generate();
    let (addr, _requests) = spawn_authority(vec![ServerAction::json(
        serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).expect("jwks"),
    )])
    .await;
    let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
    let token = signer.sign("k1", &jwt_payload());
    let resolved = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("valid JWT");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
    assert_eq!(resolved.groups, ["eng", "ops"]);
    assert_eq!(resolved.roles, ["admin", "auditor"]);
    assert_eq!(resolved.entitlements, ["repo:a", "repo:b"]);
    assert_eq!(resolved.device_id.as_deref(), Some("device-1"));
    assert_eq!(resolved.posture, ["managed", "compliant"]);
    assert_eq!(resolved.tenant.as_deref(), Some("tenant-a"));
    assert_eq!(resolved.auth_strength.as_deref(), Some("mfa"));
    assert_eq!(resolved.idp.as_deref(), Some("corp-idp"));
    assert_eq!(resolved.identity_source.as_deref(), Some("bearer"));

    let now = now();
    let base = jwt_payload();
    let mut claim_cases = Vec::new();
    for (label, mutate) in [
        ("issuer mismatch", 0usize),
        ("audience mismatch", 1),
        ("missing exp", 2),
        ("expired", 3),
        ("not yet valid", 4),
        ("missing issuer", 5),
        ("missing audience", 6),
        ("invalid nbf", 7),
    ] {
        let mut payload = base.clone();
        match mutate {
            0 => payload["iss"] = json!("https://other.example"),
            1 => payload["aud"] = json!(["other"]),
            2 => {
                payload.as_object_mut().unwrap().remove("exp");
            }
            3 => payload["exp"] = json!(now - 3600),
            4 => payload["nbf"] = json!(now + 3600),
            5 => {
                payload.as_object_mut().unwrap().remove("iss");
            }
            6 => {
                payload.as_object_mut().unwrap().remove("aud");
            }
            7 => payload["nbf"] = json!("not-a-number"),
            _ => unreachable!(),
        }
        claim_cases.push((label, signer.sign("k1", &payload)));
    }
    claim_cases.push((
        "wrong signature",
        other_signer.sign_with_header(json!({"alg": "ES256", "kid": "k1"}), &base),
    ));
    claim_cases.push((
        "disallowed algorithm",
        signer.sign_with_header(json!({"alg": "RS256", "kid": "k1"}), &base),
    ));
    claim_cases.push((
        "unsupported critical header",
        signer.sign_with_header(
            json!({"alg": "ES256", "kid": "k1", "crit": ["b64"], "b64": false}),
            &base,
        ),
    ));
    claim_cases.push((
        "none algorithm",
        signer.sign_with_header(json!({"alg": "none", "kid": "k1"}), &base),
    ));
    claim_cases.push((
        "hmac algorithm",
        signer.sign_with_header(json!({"alg": "HS256", "kid": "k1"}), &base),
    ));
    claim_cases.push(("malformed segments", "a.b".to_string()));
    claim_cases.push(("extra segment", "a.b.c.d".to_string()));
    for (label, token) in claim_cases {
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
            .await
            .expect_err(label);
        assert_invalid_token(&error);
    }

    // Expiry and not-before within the configured skew remain accepted.
    let mut within_skew = base.clone();
    within_skew["exp"] = json!(now - 10);
    within_skew["nbf"] = json!(now + 10);
    let token = signer.sign("k1", &within_skew);
    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("skew tolerance");

    for (raw, expected) in [
        ("RS256", true),
        ("RS384", true),
        ("RS512", true),
        ("ES256", true),
        ("ES384", true),
        ("EdDSA", true),
        ("eddsa", false),
        ("none", false),
        ("HS256", false),
        ("HS384", false),
        ("HS512", false),
        ("PS256", false),
        ("", false),
    ] {
        assert_eq!(
            JwtAlgorithm::parse_asymmetric(raw).is_ok(),
            expected,
            "{raw}"
        );
    }

    let config: BearerIdentityConfig = serde_json::from_value(json!({
        "source": {
            "mode": "jwt",
            "issuer": "issuer",
            "audience": "api",
            "jwks_url": "https://issuer.example/jwks"
        }
    }))
    .expect("default config");
    let identity = CompiledBearerIdentity::from_config("default", &config).expect("compile");
    let BearerSource::Jwt(source) = identity.source else {
        panic!("expected JWT source")
    };
    assert_eq!(
        source.algorithms,
        [JwtAlgorithm::Rs256, JwtAlgorithm::Es256]
    );
    assert_eq!(source.jwks.refresh_cooldown, Duration::from_secs(30));
}

#[test]
fn eddsa_jwks_key_verifies_and_unsupported_jwk_metadata_is_ignored() {
    let pair = signature::Ed25519KeyPair::from_seed_unchecked(&[42; 32]).expect("keypair");
    let public_key = pair.public_key().as_ref();
    let input = b"eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9";
    let signature_bytes = pair.sign(input);
    let jwk = json!({
        "kty": "OKP",
        "kid": "ed",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "x": URL_SAFE_NO_PAD.encode(public_key),
    });
    let document: JwksDocument = serde_json::from_value(json!({"keys": [jwk]})).expect("jwks");
    let keys = verification_keys(document).expect("verification keys");
    assert_eq!(keys.len(), 1);
    let cached = CachedJwks {
        keys,
        expires_at: Instant::now() + Duration::from_secs(60),
        cacheable: true,
    };
    let key = select_jwks_key(Some(&cached), Some("ed"), JwtAlgorithm::Ed25519)
        .expect("select")
        .expect("key");
    JwtAlgorithm::Ed25519
        .verify_asymmetric(&key, input, signature_bytes.as_ref())
        .expect("EdDSA verify");
    assert!(
        JwtAlgorithm::Ed25519
            .verify_asymmetric(&key, input, &[0; 64])
            .is_err()
    );

    let document: JwksDocument = serde_json::from_value(json!({"keys": [
            {"kty": "RSA", "kid": "enc", "use": "enc", "alg": "RSA-OAEP", "n": "AQ", "e": "AQAB"},
            {"kty": "RSA", "kid": "sign-only", "use": "sig", "key_ops": ["sign"], "alg": "RS256", "n": "AQ", "e": "AQAB"},
            {"kty": "RSA", "kid": "hmac", "alg": "HS256", "n": "AQ", "e": "AQAB"},
        ]}))
        .expect("jwks");
    assert!(verification_keys(document).expect("keys").is_empty());
}

#[tokio::test]
async fn bearer_identity_reaches_decision_service_and_auth_errors_become_responses() {
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let (jwks_addr, _) = spawn_authority(vec![ServerAction::json(jwks)]).await;
    let (decision_addr, mut decisions) =
        spawn_authority(vec![ServerAction::json(r#"{"decision":"allow"}"#)]).await;
    let runtime = forward_runtime(
        &format!("http://{jwks_addr}/jwks"),
        &format!("http://{decision_addr}"),
    );
    let upstream = crate::test_util::spawn_request_head_echo_server().await;
    let mut payload = jwt_payload();
    payload["sub"] = json!(" alice ");
    let token = signer.sign("k1", &payload);
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{upstream}/"))
        .header("host", upstream.to_string())
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let response = crate::forward::handle_request_inner(
        qpx_core::http_message::Request::from_http(request),
        runtime.clone(),
        "forward",
        "127.0.0.1:12345".parse().expect("remote"),
        "127.0.0.1:54321".parse().expect("direct"),
    )
    .await
    .expect("response");
    assert_eq!(response.status(), http::StatusCode::OK);
    let echoed = response
        .into_head_and_body()
        .1
        .collect()
        .await
        .expect("echo body")
        .to_bytes();
    let echoed = String::from_utf8_lossy(&echoed);
    assert!(
        echoed.contains(&token),
        "Authorization must not be stripped: {echoed}"
    );

    let captured = decisions.recv().await.expect("decision request");
    let body: Value = serde_json::from_str(&captured.body).expect("decision json");
    assert_eq!(body["subject"]["user"], " alice ");
    assert_eq!(body["subject"]["groups"], json!(["eng", "ops"]));
    assert_eq!(body["subject"]["source"], "jwt");

    let mut bad_request = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{upstream}/"))
        .header("host", upstream.to_string())
        .header("authorization", "Bearer malformed token")
        .body(Body::empty())
        .expect("request");
    let response = crate::forward::handle_request_inner(
        qpx_core::http_message::Request::from_http(bad_request),
        runtime,
        "forward",
        "127.0.0.1:12345".parse().expect("remote"),
        "127.0.0.1:54321".parse().expect("direct"),
    )
    .await
    .expect("401 response");
    assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        header_value(&response, "www-authenticate"),
        Some("Bearer error=\"invalid_token\"")
    );

    let (failed_jwks_addr, _) = spawn_authority(vec![ServerAction::Respond {
        status: "500 Internal Server Error",
        headers: Vec::new(),
        body: "down".to_string(),
    }])
    .await;
    let runtime = forward_runtime(
        &format!("http://{failed_jwks_addr}/jwks"),
        &format!("http://{decision_addr}"),
    );
    bad_request = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("http://{upstream}/"))
        .header("host", upstream.to_string())
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .expect("request");
    let response = crate::forward::handle_request_inner(
        qpx_core::http_message::Request::from_http(bad_request),
        runtime,
        "forward",
        "127.0.0.1:12345".parse().expect("remote"),
        "127.0.0.1:54321".parse().expect("direct"),
    )
    .await
    .expect("502 response");
    assert_eq!(response.status(), http::StatusCode::BAD_GATEWAY);
    assert_eq!(header_value(&response, "www-authenticate"), None);
}
