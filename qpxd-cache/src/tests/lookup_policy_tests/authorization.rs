use super::*;

#[tokio::test]
async fn authorization_public_without_vary_is_not_shared_across_credentials() {
    let mut req_a = make_get_request("/auth-no-vary");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "private-a");
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let mut req_b = make_get_request("/auth-no-vary");
    req_b.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer B"),
    );
    let out = lookup(&req_b, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out, LookupOutcome::Hit(_)),
        "public Authorization response without Vary: Authorization must not be served across credentials"
    );
}

#[tokio::test]
async fn authorization_public_with_vary_authorization_is_partitioned() {
    let mut req_a = make_get_request("/auth-vary");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_same, LookupOutcome::Hit(_)));
    let mut req_b = make_get_request("/auth-vary");
    req_b.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer B"),
    );
    let out_other = lookup(&req_b, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_other, LookupOutcome::Miss));
}

#[tokio::test]
async fn authorization_without_vary_opt_out_restores_shared_storage() {
    let mut req_a = make_get_request("/auth-opt-out");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "shared");
    let backends = backend_map();
    let mut p = policy();
    p.allow_authorization_without_vary_store = true;
    let _ = store_and_drain(
        &req_a,
        &key,
        &p,
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let mut req_b = make_get_request("/auth-opt-out");
    req_b.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer B"),
    );
    let out = lookup(&req_b, &key, &p, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Hit(_)));
}

#[tokio::test]
async fn authorization_proxy_revalidate_alone_is_not_storable() {
    // RFC 9111 §3.5: proxy-revalidate alone does not grant shared storage
    // permission for Authorization-bearing requests. Even the identical
    // credential must miss.
    let mut req_a = make_get_request("/auth-proxy-revalidate");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "max-age=60, proxy-revalidate", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out_same, LookupOutcome::Hit(_)),
        "proxy-revalidate alone must not unlock Authorization shared storage"
    );
}

#[tokio::test]
async fn authorization_proxy_revalidate_alone_opt_out_still_misses() {
    // The no-Vary opt-out cannot bypass the RFC 9111 §3.5 storage gate.
    let mut req_a = make_get_request("/auth-proxy-revalidate-opt-out");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "max-age=60, proxy-revalidate", "private-a");
    let backends = backend_map();
    let mut p = policy();
    p.allow_authorization_without_vary_store = true;
    let _ = store_and_drain(
        &req_a,
        &key,
        &p,
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let out = lookup(&req_a, &key, &p, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out, LookupOutcome::Hit(_)),
        "opt-out must not bypass the RFC 9111 §3.5 Authorization storage gate"
    );
}

#[tokio::test]
async fn authorization_must_revalidate_with_argument_does_not_grant_storage() {
    let mut req_a = make_get_request("/auth-must-revalidate-argument");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(
        StatusCode::OK,
        "max-age=60, must-revalidate=invalid",
        "private-a",
    );
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let out = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out, LookupOutcome::Hit(_)),
        "a valued must-revalidate must not satisfy the Authorization storage exception"
    );
}

#[tokio::test]
async fn authorization_must_revalidate_with_vary_is_partitioned_hit() {
    // Positive control: bare must-revalidate grants §3.5 permission; Vary partitions.
    let mut req_a = make_get_request("/auth-must-revalidate");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "max-age=60, must-revalidate", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_same, LookupOutcome::Hit(_)));
}

#[tokio::test]
async fn authorization_s_maxage_with_vary_is_partitioned_hit() {
    // Positive control: s-maxage grants §3.5 permission; Vary partitions.
    let mut req_a = make_get_request("/auth-s-maxage");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "max-age=60, s-maxage=60", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_same, LookupOutcome::Hit(_)));
}
