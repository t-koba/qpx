use super::*;

#[cfg(test)]
mod authorization;

#[cfg(test)]
mod cdn;

#[cfg(test)]
mod freshness;

#[cfg(test)]
mod set_cookie;

const CDN_POLICY_HEADER: &str = "cdn-cache-control";

#[tokio::test]
async fn unauthenticated_default_variant_is_not_served_to_authorized_request() {
    let req_public = make_get_request("/public-before-auth");
    let key = CacheRequestKey::for_lookup(&req_public, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "public-body");
    let backends = backend_map();
    let _ = store_and_drain(
        &req_public,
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

    let mut req_authorized = make_get_request("/public-before-auth");
    req_authorized.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer user-a"),
    );
    let outcome = lookup(
        &req_authorized,
        &key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(
        !matches!(outcome, LookupOutcome::Hit(_)),
        "a response cached without Authorization Vary must not satisfy an authenticated request"
    );
}

#[tokio::test]
async fn backend_error_degrades_to_miss_and_respects_only_if_cached() {
    let backend = Arc::new(MockBackend::new());
    let mut backends: HashMap<String, Arc<dyn CacheBackend>> = HashMap::new();
    backends.insert("b".to_string(), backend.clone());
    let req = make_get_request("/backend-error");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");

    backend.fail_next_get("");
    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("a backend error must not fail the request");
    assert!(matches!(out, LookupOutcome::Miss));

    let mut only_cached = make_get_request("/backend-error");
    only_cached.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
    backend.fail_next_get("");
    let out = lookup(
        &only_cached,
        &key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("a backend error must not fail the request");
    assert!(matches!(out, LookupOutcome::OnlyIfCachedMiss));
}
