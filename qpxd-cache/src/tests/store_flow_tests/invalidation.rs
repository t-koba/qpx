use super::*;

#[tokio::test]
async fn unsafe_method_invalidates_cached_target() {
    let req = make_get_request("/invalidate");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let response = make_response(StatusCode::OK, "max-age=60", "body-a");
    let _ = store_and_drain(
        &req,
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

    let target_key = CacheRequestKey::for_target(&req, "http")
        .expect("key")
        .expect("some key");
    maybe_invalidate(
        &Method::POST,
        StatusCode::OK,
        &crate::tests::owned_headers(&http::HeaderMap::new()),
        Some(&target_key),
        &policy(),
        &backends,
    )
    .await
    .expect("invalidate");

    let mut only_cached = make_get_request("/invalidate");
    only_cached.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
    let key = CacheRequestKey::for_lookup(&only_cached, "http")
        .expect("key")
        .expect("some key");
    let out = lookup(
        &only_cached,
        &key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(matches!(out, LookupOutcome::OnlyIfCachedMiss));
}

#[tokio::test]
async fn connection_nominated_content_location_does_not_invalidate_other_targets() {
    // RFC 9110 §7.6.1: Connection-nominated fields are hop-by-hop and must not
    // be interpreted as end-to-end invalidation targets.
    let cached_req = make_get_request("/hop-invalidation-target");
    let key = CacheRequestKey::for_lookup(&cached_req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    store_and_drain(
        &cached_req,
        &key,
        &policy(),
        make_response(StatusCode::OK, "max-age=60", "body-a"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    let mutation_req = make_get_request("/hop-invalidation-mutation");
    let target_key = CacheRequestKey::for_target(&mutation_req, "http")
        .expect("key")
        .expect("some key");
    let mut mutation_headers = http::HeaderMap::new();
    mutation_headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("Content-Location"),
    );
    mutation_headers.insert(
        CONTENT_LOCATION,
        http::HeaderValue::from_static("/hop-invalidation-target"),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::OK,
        &crate::tests::owned_headers(&mutation_headers),
        Some(&target_key),
        &policy(),
        &backends,
    )
    .await
    .expect("invalidate");

    let out = lookup(
        &cached_req,
        &key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Hit(_)),
        "hop-by-hop Content-Location must not invalidate another primary"
    );
}

#[tokio::test]
async fn ipv6_content_location_invalidates_only_same_authority_targets() {
    let backends = backend_map();
    let mut cached_request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri("/target")
            .header(HOST, "[2001:db8::1]:443")
            .body(())
            .unwrap(),
    );
    let cached_key = CacheRequestKey::for_lookup(&cached_request, "https")
        .unwrap()
        .unwrap();
    store_and_drain(
        &cached_request,
        &cached_key,
        &policy(),
        make_response(StatusCode::OK, "public, max-age=60", "cached"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .unwrap();

    let mutation_request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("/mutate")
            .header(HOST, "[2001:db8::1]:443")
            .body(())
            .unwrap(),
    );
    let mutation_key = CacheRequestKey::for_target(&mutation_request, "https")
        .unwrap()
        .unwrap();
    let mut response_headers = http::HeaderMap::new();
    response_headers.insert(
        CONTENT_LOCATION,
        http::HeaderValue::from_static("https://other.example/target"),
    );
    maybe_invalidate(
        mutation_request.method(),
        StatusCode::OK,
        &crate::tests::owned_headers(&response_headers),
        Some(&mutation_key),
        &policy(),
        &backends,
    )
    .await
    .unwrap();

    cached_request.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
    let cached_key = CacheRequestKey::for_lookup(&cached_request, "https")
        .unwrap()
        .unwrap();
    let outcome = lookup(
        &cached_request,
        &cached_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, LookupOutcome::Hit(_)));

    response_headers.insert(CONTENT_LOCATION, http::HeaderValue::from_static("/target"));
    maybe_invalidate(
        mutation_request.method(),
        StatusCode::OK,
        &crate::tests::owned_headers(&response_headers),
        Some(&mutation_key),
        &policy(),
        &backends,
    )
    .await
    .unwrap();
    let outcome = lookup(
        &cached_request,
        &cached_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, LookupOutcome::OnlyIfCachedMiss));
}

#[tokio::test]
async fn unsafe_method_invalidates_cached_query_variants() {
    // RFC 9111 §4.4: a successful unsafe request invalidates all stored
    // responses for the target URI, including QUERY primaries holding
    // content-digest variants.
    fn query_key(path: &str, digest: &str) -> CacheRequestKey {
        let req = qpx_core::http_message::Request::from_http(
            hyper::Request::builder()
                .method(Method::QUERY)
                .uri(path)
                .header(http::header::HOST, "example.com")
                .body(())
                .expect("request"),
        );
        CacheRequestKey::for_lookup(&req, "http")
            .expect("key")
            .expect("some key")
            .with_content_digest(digest)
    }

    fn query_request() -> qpx_core::http_message::Request<()> {
        qpx_core::http_message::Request::from_http(
            hyper::Request::builder()
                .method(Method::QUERY)
                .uri("http://example.com/invalidate-query")
                .header(http::header::HOST, "example.com")
                .body(())
                .expect("query request"),
        )
    }

    async fn lookup_hit(
        request: &qpx_core::http_message::Request<()>,
        key: &CacheRequestKey,
        backends: &HashMap<String, Arc<dyn CacheBackend>>,
    ) -> bool {
        matches!(
            lookup(request, key, &policy(), backends, &test_revalidations(),)
                .await
                .expect("lookup"),
            LookupOutcome::Hit(_)
        )
    }

    let backends = backend_map();
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    let query_req = query_request();

    let key_a = query_key("/invalidate-query", "sha-256:a");
    let key_b = query_key("/invalidate-query", "sha-256:b");
    for (key, body) in [(&key_a, "query-a"), (&key_b, "query-b")] {
        let response = make_response(StatusCode::OK, "public, max-age=60", body);
        let _ = store_and_drain(&query_req, key, &policy(), response, timing(), &backends)
            .await
            .expect("store query variant");
    }
    let get_req = make_get_request("/invalidate-query");
    let get_key = CacheRequestKey::for_lookup(&get_req, "http")
        .expect("key")
        .expect("some key");
    let _ = store_and_drain(
        &get_req,
        &get_key,
        &policy(),
        make_response(StatusCode::OK, "public, max-age=60", "get-body"),
        timing(),
        &backends,
    )
    .await
    .expect("store get");

    assert!(lookup_hit(&query_req, &key_a, &backends).await);
    assert!(lookup_hit(&query_req, &key_b, &backends).await);
    assert!(lookup_hit(&get_req, &get_key, &backends).await);

    let post_req = qpx_core::http_message::Request::from_http(
        hyper::Request::builder()
            .method(Method::POST)
            .uri("/invalidate-query")
            .header(http::header::HOST, "example.com")
            .body(())
            .expect("request"),
    );
    let target_key = CacheRequestKey::for_target(&post_req, "http")
        .expect("key")
        .expect("some key");
    maybe_invalidate(
        &Method::POST,
        StatusCode::OK,
        &crate::tests::owned_headers(&http::HeaderMap::new()),
        Some(&target_key),
        &policy(),
        &backends,
    )
    .await
    .expect("invalidate");

    // Error responses must not invalidate: re-store, then fail the mutation.
    for (key, body) in [(&key_a, "query-a"), (&key_b, "query-b")] {
        let response = make_response(StatusCode::OK, "public, max-age=60", body);
        let _ = store_and_drain(&query_req, key, &policy(), response, timing(), &backends)
            .await
            .expect("re-store query variant");
    }
    let _ = store_and_drain(
        &get_req,
        &get_key,
        &policy(),
        make_response(StatusCode::OK, "public, max-age=60", "get-body"),
        timing(),
        &backends,
    )
    .await
    .expect("re-store get");
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &crate::tests::owned_headers(&http::HeaderMap::new()),
        Some(&target_key),
        &policy(),
        &backends,
    )
    .await
    .expect("invalidate attempt");
    assert!(lookup_hit(&query_req, &key_a, &backends).await);
    assert!(lookup_hit(&query_req, &key_b, &backends).await);
    assert!(lookup_hit(&get_req, &get_key, &backends).await);

    // Successful mutation purges both QUERY digest variants and the GET entry.
    maybe_invalidate(
        &Method::POST,
        StatusCode::OK,
        &crate::tests::owned_headers(&http::HeaderMap::new()),
        Some(&target_key),
        &policy(),
        &backends,
    )
    .await
    .expect("invalidate");
    assert!(!lookup_hit(&query_req, &key_a, &backends).await);
    assert!(!lookup_hit(&query_req, &key_b, &backends).await);
    assert!(!lookup_hit(&get_req, &get_key, &backends).await);
}
