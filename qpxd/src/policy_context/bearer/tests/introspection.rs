use super::*;

#[tokio::test]
async fn concurrent_introspection_misses_share_one_flight() {
    let state = test_runtime_state();
    let token = "opaque-concurrent-token";
    let active = serde_json::to_string(&json!({
        "active": true,
        "sub": "alice",
        "groups": "eng, ops",
        "exp": now() + 120,
    }))
    .unwrap();
    let gate = Arc::new(tokio::sync::Notify::new());
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json_block_until(
        active,
        None,
        Arc::clone(&gate),
    )])
    .await;
    let claims = json!({
        "user_from_sub": true,
        "groups": "groups",
        "groups_separator": ",",
    });
    let (identity, _) =
        compile_introspection(&format!("http://{addr}/introspect"), claims, 5000, 60, 5);
    let identity = Arc::new(identity);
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
    requests.recv().await.expect("introspection request");
    tokio::task::yield_now().await;
    gate.notify_one();
    let first = first.await.expect("task").expect("first token accepted");
    let second = second.await.expect("task").expect("second token accepted");
    assert_eq!(first.user.as_deref(), Some("alice"));
    assert_eq!(second.user, first.user);
    assert_eq!(second.groups, first.groups);
    assert_eq!(first.groups, ["eng", "ops"]);
    assert!(
        requests.try_recv().is_err(),
        "concurrent misses share one authority call"
    );

    let cached = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token}")),
            None,
        )
        .await
        .expect("subsequent request uses cached introspection");
    assert_eq!(cached.user.as_deref(), Some("alice"));
    assert!(requests.try_recv().is_err());
}

#[tokio::test]
async fn introspection_requires_active_true_caches_and_sends_client_credentials() {
    let state = test_runtime_state();
    let token_one = "opaque+token/1=";
    let token_two = "opaque-token-2";
    let now = now();
    let first = serde_json::to_string(&json!({
        "active": true,
        "sub": "alice",
        "groups": "eng, ops",
        "exp": now + 120,
    }))
    .unwrap();
    let second = serde_json::to_string(&json!({
        "active": true,
        "sub": "bob",
        "exp": now + 120,
    }))
    .unwrap();
    let (addr, mut requests) =
        spawn_authority(vec![ServerAction::json(first), ServerAction::json(second)]).await;
    let claims = json!({
        "user_from_sub": true,
        "groups": "groups",
        "groups_separator": ",",
    });
    let (identity, secret) = compile_introspection(
        &format!("http://{addr}/introspect"),
        claims.clone(),
        300,
        60,
        5,
    );
    let resolved = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token_one}")),
            None,
        )
        .await
        .expect("active introspection");
    assert_eq!(resolved.user.as_deref(), Some("alice"));
    assert_eq!(resolved.groups, ["eng", "ops"]);
    assert_eq!(resolved.identity_source.as_deref(), Some("bearer"));

    let captured = requests.try_recv().expect("first introspection request");
    let expected_authorization =
        super::super::super::oauth::oauth_client_secret_basic_header("client-id", secret)
            .expect("basic header")
            .to_str()
            .expect("ascii")
            .to_string();
    assert_eq!(
        captured.header("authorization"),
        Some(expected_authorization.as_str())
    );
    assert_eq!(
        captured.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(captured.body, "token=opaque%2Btoken%2F1%3D");

    let cached = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token_one}")),
            None,
        )
        .await
        .expect("cached active introspection");
    assert_eq!(cached.user.as_deref(), Some("alice"));
    assert!(
        requests.try_recv().is_err(),
        "positive introspection cache must avoid a second authority call"
    );

    let second_identity = identity
        .extract(
            &state,
            &authorization_headers(&format!("Bearer {token_two}")),
            None,
        )
        .await
        .expect("second token");
    assert_eq!(second_identity.user.as_deref(), Some("bob"));
    let captured = requests.try_recv().expect("second token request");
    assert_eq!(captured.body, format!("token={token_two}"));

    let inactive = serde_json::to_string(&json!({"active": false, "sub": "mallory"})).unwrap();
    let (addr, mut requests) = spawn_authority(vec![ServerAction::json(inactive)]).await;
    let (identity, _) =
        compile_introspection(&format!("http://{addr}/introspect"), claims, 300, 60, 5);
    for _ in 0..2 {
        let error = identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token_two}")),
                None,
            )
            .await
            .expect_err("inactive token must fail");
        assert_invalid_token(&error);
    }
    assert!(requests.try_recv().is_ok(), "first inactive lookup");
    assert!(
        requests.try_recv().is_err(),
        "negative introspection cache must avoid a second authority call"
    );
}

#[tokio::test]
async fn introspection_cache_respects_configured_entry_capacity() {
    let state = test_runtime_state();
    let token_one = "opaque-one";
    let token_two = "opaque-two";
    let responses = ["alice", "bob", "alice"]
        .map(|sub| ServerAction::json(json!({"active": true, "sub": sub}).to_string()));
    let (addr, mut requests) = spawn_authority(responses.into()).await;
    let (identity, _) = compile_introspection_with_capacity(
        &format!("http://{addr}/introspect"),
        json!({"user_from_sub": true}),
        300,
        60,
        5,
        1,
    );
    for token in [token_one, token_two, token_one] {
        identity
            .extract(
                &state,
                &authorization_headers(&format!("Bearer {token}")),
                None,
            )
            .await
            .expect("active token");
        assert!(requests.try_recv().is_ok());
    }
    assert!(requests.try_recv().is_err());
}

#[tokio::test]
async fn introspection_authority_failures_are_502_not_invalid_credentials() {
    let state = test_runtime_state();
    let claims = json!({"user_from_sub": true});
    let cases = [
        ServerAction::Respond {
            status: "503 Service Unavailable",
            headers: Vec::new(),
            body: String::new(),
        },
        ServerAction::json("not json"),
        ServerAction::json("[]"),
        ServerAction::json(r#"{"sub":"missing-active"}"#),
        ServerAction::json(r#"{"active":"true"}"#),
    ];
    for action in cases {
        let (addr, _) = spawn_authority(vec![action]).await;
        let (identity, _) = compile_introspection(
            &format!("http://{addr}/introspect"),
            claims.clone(),
            300,
            60,
            5,
        );
        let error = identity
            .extract(&state, &authorization_headers("Bearer opaque-token"), None)
            .await
            .expect_err("bad introspection response must fail");
        assert_authority_failure(&error);
    }

    let (addr, _) = spawn_authority(vec![ServerAction::StallBody {
        content_length: 100,
        delay: Duration::from_millis(500),
    }])
    .await;
    let (identity, _) =
        compile_introspection(&format!("http://{addr}/introspect"), claims, 50, 60, 5);
    let error = tokio::time::timeout(
        Duration::from_millis(500),
        identity.extract(&state, &authorization_headers("Bearer opaque-token"), None),
    )
    .await
    .expect("authority timeout bounded")
    .expect_err("stalled introspection body must fail closed");
    assert_authority_failure(&error);
}
