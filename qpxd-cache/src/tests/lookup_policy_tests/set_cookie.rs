use super::*;

#[tokio::test]
async fn set_cookie_is_not_stored_by_default() {
    let req = make_get_request("/cookie-default-blocked");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello");
    response.headers_mut().insert(
        SET_COOKIE,
        http::HeaderValue::from_static("sid=abc; Path=/; HttpOnly"),
    );
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("cookie"));
    let backends = backend_map();
    let mut p = policy();
    p.allow_set_cookie_store = false;

    let _ = store_and_drain(
        &req,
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
    let out = lookup(&req, &key, &p, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Miss));
}

#[tokio::test]
async fn set_cookie_requires_explicit_opt_in_with_public_and_vary_cookie() {
    let req = make_get_request("/cookie-opt-in");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello");
    response.headers_mut().insert(
        SET_COOKIE,
        http::HeaderValue::from_static("sid=abc; Path=/; HttpOnly"),
    );
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("cookie"));
    let backends = backend_map();
    let mut p = policy();
    p.allow_set_cookie_store = true;

    let _ = store_and_drain(
        &req,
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
    let out = lookup(&req, &key, &p, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Hit(_)));
}

#[tokio::test]
async fn set_cookie_opt_in_still_requires_public_and_vary_cookie() {
    for (case, cache_control, vary_cookie) in [
        ("missing-public", "max-age=60", true),
        ("missing-vary-cookie", "public, max-age=60", false),
    ] {
        let req = make_get_request(&format!("/cookie-opt-in/{case}"));
        let key = CacheRequestKey::for_lookup(&req, "http")
            .expect("key")
            .expect("some key");
        let mut response = make_response(StatusCode::OK, cache_control, "hello");
        response.headers_mut().insert(
            SET_COOKIE,
            http::HeaderValue::from_static("sid=abc; Path=/; HttpOnly"),
        );
        if vary_cookie {
            response
                .headers_mut()
                .insert(VARY, http::HeaderValue::from_static("cookie"));
        }
        let backends = backend_map();
        let mut p = policy();
        p.allow_set_cookie_store = true;

        let _ = store_and_drain(
            &req,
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
        let out = lookup(&req, &key, &p, &backends, &test_revalidations())
            .await
            .expect("lookup");
        assert!(
            matches!(out, LookupOutcome::Miss),
            "Set-Cookie must not be stored when {case}"
        );
    }
}
