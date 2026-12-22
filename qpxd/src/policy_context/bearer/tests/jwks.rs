use super::*;

#[test]
fn jwks_cache_control_honors_shared_cache_directives_and_bounded_max_age() {
    let name = OrdinaryHeaderName::try_from("cache-control").expect("cache-control");
    let mut headers = Headers::new();
    headers.append(
        name.clone(),
        http::HeaderValue::from_static("max-age=120, must-revalidate"),
    );
    assert_eq!(cache_max_age(&headers), Some(120));

    let mut no_store = Headers::new();
    no_store.append(
        name.clone(),
        http::HeaderValue::from_static("max-age=120, No-Store"),
    );
    assert_eq!(cache_max_age(&no_store), None);

    let mut no_cache = Headers::new();
    no_cache.append(name.clone(), http::HeaderValue::from_static("no-cache"));
    assert_eq!(cache_max_age(&no_cache), None);

    let mut field_no_cache = Headers::new();
    field_no_cache.append(
        name.clone(),
        http::HeaderValue::from_static(r#"no-cache="Set-Cookie", max-age=600"#),
    );
    assert_eq!(cache_max_age(&field_no_cache), None);

    let mut private = Headers::new();
    private.append(
        name.clone(),
        http::HeaderValue::from_static("private, max-age=60"),
    );
    assert_eq!(cache_max_age(&private), None);

    let mut field_private = Headers::new();
    field_private.append(
        name.clone(),
        http::HeaderValue::from_static(r#"private="Set-Cookie", max-age=600"#),
    );
    assert_eq!(cache_max_age(&field_private), None);

    let mut shared_max_age = Headers::new();
    shared_max_age.append(
        name.clone(),
        http::HeaderValue::from_static("max-age=60, s-maxage=15"),
    );
    assert_eq!(cache_max_age(&shared_max_age), Some(15));

    let mut zero = Headers::new();
    zero.append(name.clone(), http::HeaderValue::from_static("max-age=0"));
    assert_eq!(cache_max_age(&zero), Some(0));

    let mut invalid = Headers::new();
    invalid.append(name, http::HeaderValue::from_static("max-age=nonsense"));
    assert_eq!(cache_max_age(&invalid), Some(DEFAULT_JWKS_MAX_AGE_SECONDS));
    assert_eq!(
        cache_max_age(&Headers::new()),
        Some(DEFAULT_JWKS_MAX_AGE_SECONDS)
    );
}

#[tokio::test]
async fn jwks_coalesces_load_and_bounds_unknown_kid_refreshes() {
    let state = test_runtime_state();
    let signer_a = Es256Signer::generate();
    let signer_b = Es256Signer::generate();
    let jwks_a = serde_json::to_string(&json!({"keys": [signer_a.jwk("old")]})).unwrap();
    let jwks_b = serde_json::to_string(&json!({"keys": [signer_b.jwk("new")]})).unwrap();
    let (addr, mut requests) = spawn_authority(vec![
        ServerAction::json_with_cache_control(jwks_a, Some("max-age=3600")),
        ServerAction::json_with_cache_control(jwks_b, Some("max-age=3600")),
    ])
    .await;
    let identity =
        jwt_identity_with_refresh_cooldown(&format!("http://{addr}/jwks"), &["ES256"], 30, 5);
    let old_token = signer_a.sign("old", &jwt_payload());
    let old_headers = authorization_headers(&format!("Bearer {old_token}"));
    let request = || identity.extract(&state, &old_headers, None);
    let (first, second) = tokio::join!(request(), request());
    first.expect("initial key accepted");
    second.expect("concurrent request uses coalesced JWKS");
    assert!(requests.try_recv().is_ok(), "one initial JWKS fetch");
    assert!(requests.try_recv().is_err(), "cold fetches are coalesced");

    let new_token = signer_b.sign("new", &jwt_payload());
    let error = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {new_token}")),
            None,
        )
        .await
        .expect_err("unknown key is rejected without an immediate refresh");
    assert_invalid_token(&error);
    assert!(
        requests.try_recv().is_err(),
        "initial load sets the refresh cooldown"
    );

    expire_jwks_refresh_cooldown(&identity);
    let resolved = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {new_token}")),
            None,
        )
        .await
        .expect("rotated key accepted after bounded refresh interval");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
    assert!(
        requests.try_recv().is_ok(),
        "one bounded key-rotation refresh"
    );
    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {new_token}")),
            None,
        )
        .await
        .expect("rotated key reused from cache");
    assert!(
        requests.try_recv().is_err(),
        "fresh key avoids another fetch"
    );

    let duplicate = serde_json::to_string(&json!({
        "keys": [signer_b.jwk("new"), signer_b.jwk("new")]
    }))
    .unwrap();
    let (addr, _) = spawn_authority(vec![ServerAction::json(duplicate)]).await;
    let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
    let error = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {new_token}")),
            None,
        )
        .await
        .expect_err("ambiguous key must be rejected");
    assert_invalid_token(&error);
}

#[tokio::test]
async fn ambiguous_jwks_selection_is_cached_without_refetch() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({
        "keys": [signer.jwk("new"), signer.jwk("new")]
    }))
    .unwrap();
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json_with_cache_control(
        jwks,
        Some("max-age=3600"),
    )])
    .await;
    let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
    let token = signer.sign("new", &jwt_payload());
    let headers = authorization_headers(&format!("Bearer {token}"));
    for _ in 0..2 {
        let error = identity
            .extract(&state, &headers, None)
            .await
            .expect_err("ambiguous key must be rejected");
        assert_invalid_token(&error);
    }
    assert!(requests.try_recv().is_ok(), "initial JWKS fetch");
    assert!(
        requests.try_recv().is_err(),
        "ambiguous selection must not refetch the authority"
    );
}

#[tokio::test]
async fn unknown_kid_refresh_failure_stays_an_invalid_token_and_is_rate_limited() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let unknown = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("known")]})).unwrap();
    let (addr, mut requests) = spawn_authority(vec![
        ServerAction::json_with_cache_control(jwks, Some("max-age=3600")),
        ServerAction::Respond {
            status: "503 Service Unavailable",
            headers: Vec::new(),
            body: "private upstream detail".to_string(),
        },
    ])
    .await;
    let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
    let known = signer.sign("known", &jwt_payload());
    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {known}")),
            None,
        )
        .await
        .expect("known key accepted");
    assert!(requests.try_recv().is_ok());

    expire_jwks_refresh_cooldown(&identity);
    let token = unknown.sign("attacker-selected-kid", &jwt_payload());
    for _ in 0..2 {
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
            .await
            .expect_err("unknown key remains invalid when refresh fails");
        assert_invalid_token(&error);
    }
    assert!(requests.try_recv().is_ok(), "at most one bounded refresh");
    assert!(
        requests.try_recv().is_err(),
        "failure cooldown prevents repeat fetch"
    );
}

#[tokio::test]
async fn jwks_uncacheable_responses_are_refetched_for_valid_tokens() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let token = signer.sign("k1", &jwt_payload());

    for cache_control in ["no-store", "no-cache", "private", "max-age=0"] {
        let (addr, mut requests) = spawn_authority(vec![
            ServerAction::json_with_cache_control(jwks.clone(), Some(cache_control)),
            ServerAction::json_with_cache_control(jwks.clone(), Some(cache_control)),
        ])
        .await;
        let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
        for _ in 0..2 {
            identity
                .extract(
                    &state,
                    &authorization_headers(&format!("Bearer {token}")),
                    None,
                )
                .await
                .expect("uncacheable key is usable after each authority fetch");
            assert!(requests.try_recv().is_ok(), "each request re-fetches JWKS");
        }
        assert!(requests.try_recv().is_err(), "key material was not cached");
    }
}

#[tokio::test]
async fn cached_jwks_key_verifies_while_unknown_kid_refresh_is_in_flight() {
    let state = test_runtime_state();
    let old_signer = Es256Signer::generate();
    let new_signer = Es256Signer::generate();
    let old_jwks = serde_json::to_string(&json!({"keys": [old_signer.jwk("old")]})).unwrap();
    let new_jwks = serde_json::to_string(&json!({"keys": [new_signer.jwk("new")]})).unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (addr, mut requests) = spawn_authority(vec![
        ServerAction::json_with_cache_control(old_jwks, Some("max-age=3600")),
        ServerAction::json_block_until(new_jwks, Some("max-age=3600"), Arc::clone(&gate)),
    ])
    .await;
    let identity = Arc::new(jwt_identity_with_refresh_cooldown(
        &format!("http://{addr}/jwks"),
        &["ES256"],
        30,
        1,
    ));
    let old_token = old_signer.sign("old", &jwt_payload());
    let new_token = new_signer.sign("new", &jwt_payload());
    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {old_token}")),
            None,
        )
        .await
        .expect("initial cached key accepted");
    assert!(requests.try_recv().is_ok(), "initial JWKS fetch");
    expire_jwks_refresh_cooldown(&identity);

    let refresh = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {new_token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    requests
        .recv()
        .await
        .expect("unknown-kid refresh request reached authority");
    tokio::time::timeout(
        Duration::from_secs(2),
        identity.extract(
            &state,
            &authorization_headers(&format!("Bearer {old_token}")),
            None,
        ),
    )
    .await
    .expect("cached JWKS key lookup must not wait for the refresh")
    .expect("cached JWKS key remains valid during refresh");
    assert!(
        !refresh.is_finished(),
        "refresh must still be blocked on the authority"
    );
    let waiting = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {new_token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    tokio::task::yield_now().await;
    assert!(
        !waiting.is_finished(),
        "unknown-kid waiter must join the in-flight refresh"
    );
    gate.notify_one();
    refresh
        .await
        .expect("refresh task")
        .expect("new key accepted after refresh");
    waiting
        .await
        .expect("waiter task")
        .expect("waiting unknown-kid token accepted after refresh");
    assert!(
        requests.try_recv().is_err(),
        "unknown-kid waiters share the in-flight authority call"
    );
}

#[tokio::test]
async fn concurrent_uncacheable_jwks_misses_share_one_flight() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let jwks = serde_json::to_string(&json!({"keys": [signer.jwk("k1")]})).unwrap();
    let token = signer.sign("k1", &jwt_payload());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (addr, mut requests) = spawn_authority(vec![
        ServerAction::json_block_until(jwks.clone(), Some("no-store"), Arc::clone(&gate)),
        ServerAction::json_with_cache_control(jwks, Some("no-store")),
    ])
    .await;
    let identity = Arc::new(jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30));
    let first = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    let second = {
        let identity = Arc::clone(&identity);
        let state = Arc::clone(&state);
        let headers = authorization_headers(&format!("Bearer {token}"));
        tokio::spawn(async move { identity.extract(&state, &headers, None).await })
    };
    requests.recv().await.expect("first JWKS request");
    tokio::task::yield_now().await;
    gate.notify_one();
    let first = first.await.expect("task").expect("first token accepted");
    let second = second.await.expect("task").expect("second token accepted");
    assert_eq!(first.user.as_deref(), Some("alice"));
    assert_eq!(second.user.as_deref(), Some("alice"));
    assert!(
        requests.try_recv().is_err(),
        "concurrent waiters share one authority call"
    );

    identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("later uncacheable fetch still succeeds");
    assert!(
        requests.try_recv().is_ok(),
        "non-cacheable response is not retained for later requests"
    );
    assert!(requests.try_recv().is_err());
}

#[tokio::test]
async fn jwks_authority_failures_are_502_not_invalid_credentials() {
    let state = test_runtime_state();
    let signer = Es256Signer::generate();
    let token = signer.sign("k1", &jwt_payload());
    let cases = [
        ServerAction::Respond {
            status: "500 Internal Server Error",
            headers: Vec::new(),
            body: "unavailable".to_string(),
        },
        ServerAction::json("not json"),
        ServerAction::json(r#"{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","e":"AQAB"}]}"#),
        ServerAction::json(r#"{"keys":[]}"#),
    ];
    for action in cases {
        let (addr, _) = spawn_authority(vec![action]).await;
        let identity = jwt_identity(&format!("http://{addr}/jwks"), &["ES256"], 30);
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
            .await
            .expect_err("bad JWKS authority response must fail");
        assert_authority_failure(&error);
    }

    let (addr, _) = spawn_authority(vec![ServerAction::StallBody {
        content_length: 100,
        delay: Duration::from_millis(500),
    }])
    .await;
    let identity = compile_bearer(
        json!({
            "mode": "jwt",
            "issuer": "https://issuer.example",
            "audience": "api",
            "algorithms": ["ES256"],
            "jwks_url": format!("http://{addr}/jwks"),
        }),
        full_claims(),
        50,
    );
    let error = tokio::time::timeout(
        Duration::from_millis(500),
        identity.extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        ),
    )
    .await
    .expect("authority timeout bounded")
    .expect_err("stalled JWKS body must fail closed");
    assert_authority_failure(&error);
}
