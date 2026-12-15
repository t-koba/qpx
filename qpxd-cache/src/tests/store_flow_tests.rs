use super::*;

#[tokio::test(start_paused = true)]
async fn saturated_writeback_admission_forwards_cacheable_response_as_miss() {
    let request = make_get_request("/while-writeback-saturated");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .unwrap()
        .unwrap();
    let backend = Arc::new(MockBackend::new());
    let backends = HashMap::from([("b".to_string(), backend.clone() as Arc<dyn CacheBackend>)]);
    let admission = crate::CacheWritebackAdmission::with_capacity(1).unwrap();
    let _reserved = admission.try_acquire().expect("single permit");
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        maybe_store(
            &request,
            &key,
            &policy(),
            qpx_core::http_message::Response::from_http(make_response(
                StatusCode::OK,
                "public, max-age=60",
                "origin body",
            )),
            CacheStoreContext {
                timing: CacheStoreTiming {
                    response_delay_secs: 0,
                    body_read_timeout: Duration::from_secs(1),
                    request_collapse_guard: None,
                },
                writeback_admission: &admission,
                backends: &backends,
            },
        ),
    )
    .await
    .expect("writeback saturation must not delay the response")
    .unwrap()
    .into_http_for_library();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_HEADER], "qpx; fwd=miss");
    assert_eq!(
        qpx_http::body::to_bytes(response.into_body())
            .await
            .unwrap(),
        "origin body"
    );
    assert!(backend.map.lock().unwrap().is_empty());
}

#[tokio::test]
async fn connection_nominated_cache_control_does_not_filter_stored_fields() {
    // RFC 9110 §7.6.1: fields nominated by Connection are hop-by-hop and must
    // not change how a cache processes the message. A qualified no-cache list
    // carried only as a hop-by-hop field must not strip that field from a hit.
    let req = make_get_request("/hop-cache-control");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "max-age=60, no-cache=\"X-Visible\"")
        .header(http::header::CONNECTION, "Cache-Control")
        .header("x-visible", "origin")
        .header(CONTENT_LENGTH, "4")
        .body(Body::from("body"))
        .expect("response");
    store_and_drain(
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

    let outcome = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let hit = match outcome {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("expected fresh hit, got {other:?}"),
    };
    let headers = crate::tests::wire_headers(hit.headers());
    assert_eq!(
        headers.get("x-visible").and_then(|v| v.to_str().ok()),
        Some("origin"),
        "hop-by-hop Cache-Control must not filter the stored field"
    );
}

#[tokio::test]
async fn qualified_private_field_is_stripped_from_shared_cache_hits() {
    // RFC 9111 §5.2.2.7: a shared cache may reuse the remainder of a response
    // after omitting fields named by a qualified private directive.
    let req = make_get_request("/qualified-private-field");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "private=\"X-User\", max-age=60")
        .header("x-user", "alice")
        .header("x-shared", "visible")
        .header(CONTENT_LENGTH, "4")
        .body(Body::from("body"))
        .expect("response");
    let origin_response = store_and_drain(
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
    assert_eq!(
        origin_response
            .headers()
            .get("x-user")
            .and_then(|value| value.to_str().ok()),
        Some("alice"),
        "the origin response to its original request is unchanged"
    );

    let hit = match lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup")
    {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("expected fresh cache hit, got {other:?}"),
    };
    let headers = crate::tests::wire_headers(hit.headers());
    assert!(headers.get("x-user").is_none());
    assert_eq!(
        headers
            .get("x-shared")
            .and_then(|value| value.to_str().ok()),
        Some("visible")
    );
    assert_eq!(
        qpx_http::body::to_bytes(hit.into_http_for_library().into_body())
            .await
            .expect("cached body"),
        "body"
    );
}

#[tokio::test]
async fn stale_revalidation_lookup_defers_body_fetch_until_stale_fallback() {
    let req = make_get_request("/revalidate-body-lazy");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backend = Arc::new(MockBackend::new());
    let namespace = cache_namespace(&policy(), "default");
    let mut backends = HashMap::new();
    backends.insert("b".to_string(), backend.clone() as Arc<dyn CacheBackend>);
    let response = make_response(
        StatusCode::OK,
        "no-cache, stale-if-error=60, max-age=60",
        "body-a",
    );
    store_and_drain(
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
    backend.clear_get_log();

    let outcome = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(outcome, LookupOutcome::Revalidate(_)));
    let variant_key = load_variant_index(backend.as_ref(), &namespace, &key.primary_hash())
        .await
        .unwrap()
        .variants
        .remove(0);
    let body_key = cache_body_storage_key(variant_key.as_str());
    let gets = backend.get_log();
    assert!(
        !gets.contains(&MockBackend::key(&namespace, body_key.as_str())),
        "revalidation lookup must not materialize stale body before origin result: {gets:?}"
    );
}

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
async fn connection_nominated_vary_cannot_authorize_credentialed_store() {
    // A hop-by-hop Vary cannot satisfy the shared-storage Vary gate for an
    // Authorization-bearing request; the credentialed representation must miss.
    let mut req = make_get_request("/hop-authorization");
    req.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer secret"),
    );
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(http::header::CONNECTION, "Vary")
        .header(VARY, "Authorization")
        .header(CONTENT_LENGTH, "4")
        .body(Body::from("body"))
        .expect("response");
    let backends = backend_map();
    store_and_drain(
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

    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "hop-by-hop Vary must not authorize credentialed storage"
    );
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
async fn maybe_store_does_not_block_downstream_on_idle_cacheable_body() {
    let req = make_get_request("/idle-cache-body");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let (sender, body) = Body::channel();
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .body(body)
        .expect("response");
    let backends = backend_map();
    let writeback_admission = test_writeback_admission();

    let stored = tokio::time::timeout(
        Duration::from_millis(25),
        super::maybe_store(
            &req,
            &key,
            &policy(),
            qpx_core::http_message::Response::from_http(response),
            CacheStoreContext {
                timing: CacheStoreTiming {
                    response_delay_secs: 0,
                    body_read_timeout: Duration::from_millis(10),
                    request_collapse_guard: None,
                },
                writeback_admission: &writeback_admission,
                backends: &backends,
            },
        ),
    )
    .await
    .expect("store must not wait for idle response body")
    .expect("store response");
    assert_eq!(
        crate::tests::wire_headers(stored.headers())
            .get(CACHE_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("qpx; fwd=miss")
    );
    drop(sender);

    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Miss));
}

#[tokio::test]
async fn vary_less_store_publishes_a_generation_in_the_variant_index() {
    let req = make_get_request("/vary-less");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backend = Arc::new(MockBackend::new());
    let namespace = cache_namespace(&policy(), "default");
    let mut backends = HashMap::new();
    backends.insert("b".to_string(), backend.clone() as Arc<dyn CacheBackend>);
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

    let primary = key.primary_hash();
    let index = load_variant_index(backend.as_ref(), &namespace, &primary)
        .await
        .unwrap();
    assert_eq!(index.variants.len(), 1);
    assert_ne!(index.variants[0], variant_storage_key(&primary, &[]));
    assert_eq!(
        super::super::vary::variant_identity(&index.variants[0]),
        variant_storage_key(&primary, &[])
    );

    let outcome = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(outcome, LookupOutcome::Hit(_)),
        "lookup must follow the published generation"
    );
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

#[tokio::test]
async fn revalidate_not_modified_merges_policy_headers_not_framing() {
    // RFC 9111 §3.2: a 304 refreshes stored metadata (CSP, extension fields)
    // while the unchanged body keeps its framing labels.
    let now = super::util::now_millis();
    let backend = Arc::new(MockBackend::new());
    let mut backends = HashMap::new();
    backends.insert("b".to_string(), backend.clone() as Arc<dyn CacheBackend>);
    backend
        .put("ns", "obj:reval:y:body", b"hello", 60)
        .await
        .expect("store representation");
    let state = RevalidationState {
        backend,
        namespace: "ns".to_string(),

        stored_key: key_for_test_revalidation(),
        same_uri: true,
        variant_key: "obj:reval:y".to_string(),
        request_method: Method::GET,
        request_directives: RequestDirectives::default(),
        stale_if_error_secs: None,
        envelope: CachedResponseEnvelope {
            status: 200,
            headers: crate::types::CachedHeaders::from_pairs(vec![
                (
                    "cache-control".to_string(),
                    "public, max-age=10".to_string(),
                ),
                ("etag".to_string(), "\"v1\"".to_string()),
                ("content-type".to_string(), "text/plain".to_string()),
                (
                    "content-digest".to_string(),
                    "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:".to_string(),
                ),
                (
                    "repr-digest".to_string(),
                    "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:".to_string(),
                ),
                (
                    "content-security-policy".to_string(),
                    "default-src *".to_string(),
                ),
                ("x-origin-policy".to_string(), "old".to_string()),
                ("content-length".to_string(), "5".to_string()),
            ]),
            body: CachedBody::default(),
            body_len: 5,
            stored_at_ms: now.saturating_sub(40_000),
            initial_age_secs: 0,
            response_delay_secs: 0,
            freshness_lifetime_secs: 10,
            vary_headers: Vec::new(),
            vary_values: Vec::new(),
            response_directives: Default::default(),
            date_is_origin: false,
            response_header_values: Default::default(),
        },
        revalidations: test_revalidations(),
    };
    let not_modified = hyper::Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(http::header::ETAG, "\"v1\"")
        .header(http::header::CACHE_CONTROL, "public, max-age=300")
        .header("content-security-policy", "default-src 'none'")
        .header("x-origin-policy", "new")
        .header("x-new-policy", "added")
        .header("x-repeated", "one")
        .header("x-repeated", "two")
        .header(
            "content-digest",
            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
        )
        .header(http::header::CONTENT_LENGTH, "99")
        .header(http::header::CONTENT_ENCODING, "br")
        .header(http::header::CONNECTION, "x-hop")
        .header("x-hop", "drop-me")
        .body(Body::empty())
        .expect("304 response");
    let response = revalidate_not_modified(
        &qpx_core::http_message::Request::from_http(
            hyper::Request::builder()
                .method(Method::GET)
                .uri("http://example.com/revalidate")
                .body(())
                .expect("revalidate request"),
        ),
        &policy(),
        qpx_core::http_message::Response::from_http(not_modified),
        state,
        0,
        Duration::from_secs(1),
        &backends,
    )
    .await
    .expect("revalidate");
    assert_eq!(response.status(), StatusCode::OK);
    let headers = crate::tests::wire_headers(response.headers());
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    // Policy metadata is replaced or added.
    assert_eq!(
        get("content-security-policy").as_deref(),
        Some("default-src 'none'")
    );
    assert_eq!(get("x-origin-policy").as_deref(), Some("new"));
    assert_eq!(get("x-new-policy").as_deref(), Some("added"));
    let repeated: Vec<_> = headers
        .get_all("x-repeated")
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    assert_eq!(repeated, vec!["one".to_string(), "two".to_string()]);
    assert_eq!(get("cache-control").as_deref(), Some("public, max-age=300"));
    // The 304's digest covers its empty content and cannot replace the stored
    // GET body's digest; representation integrity metadata remains applicable.
    assert!(get("content-digest").is_none());
    assert_eq!(
        get("repr-digest").as_deref(),
        Some("sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:")
    );
    // Framing of the unchanged body is preserved, not taken from the 304.
    assert_eq!(get("content-length").as_deref(), Some("5"));
    assert!(headers.get(http::header::CONTENT_ENCODING).is_none());
    assert!(headers.get("x-hop").is_none());
    // Unchanged body bytes are served.
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"hello");
}

#[tokio::test]
async fn replacement_without_cache_groups_removes_old_group_membership() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-replacement-without-groups");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        group_response("\"old\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("store grouped response");
    let ungrouped = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_LENGTH, "4")
        .body(Body::from("body"))
        .expect("ungrouped response");
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        ungrouped,
        timing(),
        &backends,
    )
    .await
    .expect("replace with ungrouped response");
    assert!(
        group_members(&backend, &cache_policy, "old")
            .await
            .expect("old group index after removal")
            .is_empty()
    );
    assert!(lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn primary_purge_removes_cache_group_membership() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-purge");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        group_response("\"purged\"", None),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store grouped response");
    let members = group_members(&backend, &cache_policy, "purged")
        .await
        .expect("group index before purge");
    assert_eq!(members.len(), 1);

    let purge_key = CacheRequestKey::for_target(&request, "http")
        .expect("purge key")
        .expect("some purge key");
    assert!(
        purge_cache_key(&purge_key, &cache_policy, &backends)
            .await
            .expect("purge")
    );
    assert!(
        group_members(&backend, &cache_policy, "purged")
            .await
            .expect("group index after purge")
            .is_empty()
    );
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn purged_generation_cannot_be_revalidated_back_into_group_indexes() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = language_request("/group-purged-revalidation", "en");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        Response::builder()
            .status(StatusCode::OK)
            .header(CACHE_CONTROL, "public, no-cache, max-age=60")
            .header("cache-groups", "\"old\"")
            .header(VARY, "accept-language")
            .header(CONTENT_LENGTH, "4")
            .header(http::header::ETAG, "\"v1\"")
            .body(Body::from("body"))
            .expect("response"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store stale response");
    let state = match lookup(
        &request,
        &key,
        &cache_policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup")
    {
        LookupOutcome::Revalidate(state) => state,
        other => panic!("expected revalidation, got {other:?}"),
    };
    let response = revalidate_not_modified(
        &request,
        &cache_policy,
        qpx_core::http_message::Response::from_http(
            Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(CACHE_CONTROL, "public, max-age=60")
                .header("cache-groups", "\"new\"")
                .body(Body::empty())
                .expect("304"),
        ),
        state,
        0,
        Duration::from_secs(1),
        &backends,
    )
    .await
    .expect("revalidate");
    assert_eq!(
        response.headers().get(&ord("cache-groups")).unwrap(),
        "\"new\""
    );
    assert_eq!(
        group_members(&backend, &cache_policy, "old")
            .await
            .expect("old group before purge")
            .len(),
        1
    );

    let purge_key = CacheRequestKey::for_target(&request, "http")
        .expect("purge key")
        .expect("some purge key");
    assert!(
        purge_cache_key(&purge_key, &cache_policy, &backends)
            .await
            .expect("purge")
    );
    assert!(
        group_members(&backend, &cache_policy, "old")
            .await
            .expect("old group after purge")
            .is_empty()
    );
    assert!(
        group_members(&backend, &cache_policy, "new")
            .await
            .expect("new group before body delivery")
            .is_empty()
    );

    let _ = qpx_http::body::to_bytes(response.into_http_for_library().into_body())
        .await
        .expect("read revalidated body");
    assert!(
        group_members(&backend, &cache_policy, "new")
            .await
            .expect("new group after body delivery")
            .is_empty()
    );
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn partial_group_invalidation_removes_memberships_from_all_response_groups() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-a-and-b");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let survivor_request = make_get_request("/group-b-survivor");
    let survivor_key = CacheRequestKey::for_lookup(&survivor_request, "http")
        .expect("survivor key")
        .expect("some survivor key");
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        group_response("\"group-a\", \"group-b\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("store response in both groups");
    store_and_drain(
        &survivor_request,
        &survivor_key,
        &cache_policy,
        group_response("\"group-b\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("store surviving group-b response");

    let group_a_before = group_members(&backend, &cache_policy, "group-a")
        .await
        .expect("group-a index");
    let group_b_before = group_members(&backend, &cache_policy, "group-b")
        .await
        .expect("group-b index");
    assert_eq!(group_a_before.len(), 1);
    assert_eq!(group_b_before.len(), 2);
    let retired_key = group_a_before
        .keys()
        .next()
        .expect("retired generation")
        .clone();
    let survivor_generation = group_b_before
        .keys()
        .find(|variant_key| *variant_key != &retired_key)
        .expect("surviving generation")
        .clone();

    let trigger = make_get_request("/group-invalidation-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("trigger key")
        .expect("some trigger key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"group-a\""),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned_headers(&headers),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("invalidate only group-a");

    assert!(
        group_members(&backend, &cache_policy, "group-a")
            .await
            .expect("group-a index after invalidation")
            .is_empty()
    );
    let group_b_after = group_members(&backend, &cache_policy, "group-b")
        .await
        .expect("group-b index after invalidation");
    assert_eq!(group_b_after.len(), 1);
    assert!(group_b_after.contains_key(&survivor_generation));
    assert!(!group_b_after.contains_key(&retired_key));
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
    assert!(lookup_is_hit(&survivor_request, &survivor_key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn partial_group_invalidation_removes_membership_without_response_metadata() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-missing-metadata");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        group_response("\"group-a\"", None),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store grouped response");
    let members = group_members(&backend, &cache_policy, "group-a")
        .await
        .expect("group-a index");
    let variant_key = members.keys().next().expect("grouped generation").clone();
    let namespace = super::util::cache_namespace(&cache_policy, "default");
    backend
        .delete(namespace.as_str(), &variant_key)
        .await
        .expect("remove expired response metadata");

    let trigger = make_get_request("/group-missing-metadata-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("trigger key")
        .expect("some trigger key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"group-a\""),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned_headers(&headers),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("invalidate group without metadata");

    assert!(
        group_members(&backend, &cache_policy, "group-a")
            .await
            .expect("group-a after invalidation")
            .is_empty()
    );
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

async fn group_members(
    backend: &MockBackend,
    policy: &CachePolicyConfig,
    label: &str,
) -> anyhow::Result<std::collections::HashMap<String, std::collections::HashSet<String>>> {
    let namespace = super::util::cache_namespace(policy, "default");
    let labels = std::collections::HashSet::from([label.to_string()]);
    let locks =
        super::groups::lock_groups(backend, namespace.as_str(), "http", "example.com", &labels)
            .await?;
    locks
        .members(
            backend,
            namespace.as_str(),
            &labels,
            super::util::now_millis(),
        )
        .await
}

fn group_response(group: &str, vary: Option<&str>) -> Response<Body> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header("cache-groups", group)
        .header(CONTENT_LENGTH, "4");
    if let Some(vary) = vary {
        builder = builder.header(VARY, vary);
    }
    builder.body(Body::from("body")).expect("group response")
}

fn language_request(path: &str, language: &str) -> OwnerRequest<()> {
    OwnerRequest::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri(format!("http://example.com{path}"))
            .header(HOST, "example.com")
            .header("accept-language", language)
            .body(())
            .expect("request"),
    )
}

async fn lookup_is_hit(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> bool {
    matches!(
        lookup(request, key, policy, backends, &test_revalidations())
            .await
            .expect("lookup"),
        LookupOutcome::Hit(_)
    )
}

#[tokio::test]
async fn opt_in_group_invalidation_targets_only_matching_vary_variants() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backends = backend_map();
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    let requests = [
        language_request("/grouped", "en"),
        language_request("/grouped", "fr"),
        language_request("/grouped", "es"),
    ];
    let keys: Vec<_> = requests
        .iter()
        .map(|request| {
            CacheRequestKey::for_lookup(request, "http")
                .expect("key")
                .expect("some key")
        })
        .collect();
    for ((request, key), group) in
        requests
            .iter()
            .zip(&keys)
            .zip(["\"catalog\"", "\"catalog\", \"offers\"", "\"offers\""])
    {
        store_and_drain(
            request,
            key,
            &cache_policy,
            group_response(group, Some("accept-language")),
            timing(),
            &backends,
        )
        .await
        .expect("store grouped response");
    }
    for (request, key) in requests.iter().zip(&keys) {
        assert!(lookup_is_hit(request, key, &cache_policy, &backends).await);
    }

    let trigger = make_get_request("/invalidate-group");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"catalog\""),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned_headers(&headers),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("group invalidation");

    assert!(!lookup_is_hit(&requests[0], &keys[0], &cache_policy, &backends).await);
    assert!(!lookup_is_hit(&requests[1], &keys[1], &cache_policy, &backends).await);
    assert!(lookup_is_hit(&requests[2], &keys[2], &cache_policy, &backends).await);
}

#[tokio::test]
async fn cache_group_invalidation_is_opt_in_and_origin_scoped() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backends = backend_map();
    let request = make_get_request("/group-origin");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let other = OwnerRequest::from_http(
        http::Request::builder()
            .method(Method::GET)
            .uri("http://other.example/group-origin")
            .header(HOST, "other.example")
            .body(())
            .expect("request"),
    );
    let other_key = CacheRequestKey::for_lookup(&other, "http")
        .expect("key")
        .expect("some key");
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    for (request, key) in [(&request, &key), (&other, &other_key)] {
        store_and_drain(
            request,
            key,
            &cache_policy,
            group_response("\"shared-label\"", None),
            timing(),
            &backends,
        )
        .await
        .expect("store response");
    }

    let trigger = make_get_request("/group-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"shared-label\""),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned_headers(&headers),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("group invalidation");
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
    assert!(lookup_is_hit(&other, &other_key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn cache_group_invalidation_ignores_safe_methods_and_disabled_policy() {
    let backends = backend_map();
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    let mut enabled = policy();
    enabled.enable_cache_groups = true;
    let safe_request = make_get_request("/group-safe-method");
    let safe_key = CacheRequestKey::for_lookup(&safe_request, "http")
        .expect("key")
        .expect("some key");
    store_and_drain(
        &safe_request,
        &safe_key,
        &enabled,
        group_response("\"g\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("store enabled group response");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"g\""),
    );
    let owned = owned_headers(&headers);
    let target_key = CacheRequestKey::for_target(&safe_request, "http")
        .expect("key")
        .expect("some key");
    maybe_invalidate(
        &Method::GET,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned,
        Some(&target_key),
        &enabled,
        &backends,
    )
    .await
    .expect("safe method ignored");
    assert!(lookup_is_hit(&safe_request, &safe_key, &enabled, &backends).await);

    let disabled = policy();
    let request = make_get_request("/group-disabled");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    store_and_drain(
        &request,
        &key,
        &disabled,
        group_response("\"g\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("store when feature disabled");
    let mut enabled = disabled.clone();
    enabled.enable_cache_groups = true;
    assert!(
        !lookup_is_hit(&request, &key, &enabled, &backends).await,
        "the versioned group namespace must not serve pre-existing unindexed entries"
    );
    let target_key = CacheRequestKey::for_target(&request, "http")
        .expect("key")
        .expect("some key");
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned,
        Some(&target_key),
        &disabled,
        &backends,
    )
    .await
    .expect("disabled policy ignores group invalidation");
    assert!(lookup_is_hit(&request, &key, &disabled, &backends).await);
}

#[tokio::test]
async fn not_modified_refresh_moves_group_membership_with_cached_metadata() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backends = backend_map();
    let request = language_request("/group-revalidation", "en");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        Response::builder()
            .status(StatusCode::OK)
            .header(CACHE_CONTROL, "public, no-cache, max-age=60")
            .header("cache-groups", "\"old\"")
            .header(VARY, "accept-language")
            .header(CONTENT_LENGTH, "4")
            .header(http::header::ETAG, "\"v1\"")
            .body(Body::from("body"))
            .expect("response"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store stale response");

    let state = match lookup(
        &request,
        &key,
        &cache_policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup")
    {
        LookupOutcome::Revalidate(state) => state,
        other => panic!("expected revalidation, got {other:?}"),
    };
    let response = revalidate_not_modified(
        &request,
        &cache_policy,
        qpx_core::http_message::Response::from_http(
            Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(CACHE_CONTROL, "public, max-age=60")
                .header("cache-groups", "\"new\"")
                .body(Body::empty())
                .expect("304"),
        ),
        state,
        0,
        Duration::from_secs(1),
        &backends,
    )
    .await
    .expect("revalidate");
    let _ = qpx_http::body::to_bytes(response.into_http_for_library().into_body())
        .await
        .expect("read revalidated body");
    tokio::time::sleep(Duration::from_millis(10)).await;

    let trigger = make_get_request("/group-revalidation-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let invalidate = |group: &'static str| {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "cache-group-invalidation",
            http::HeaderValue::from_static(group),
        );
        owned_headers(&headers)
    };
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &invalidate("\"old\""),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("old group invalidation");
    assert!(lookup_is_hit(&request, &key, &cache_policy, &backends).await);

    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &invalidate("\"new\""),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("new group invalidation");
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn failed_group_replacement_keeps_old_membership_for_invalidation() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-failed-replacement");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        group_response("\"same-group\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("store live grouped response");

    // Group membership is staged before loading/publishing the primary index.
    // This definite read failure must not detach the still-live old generation.
    backend.fail_next_get("idx:");
    store_and_drain(
        &request,
        &key,
        &cache_policy,
        group_response("\"same-group\"", None),
        timing(),
        &backends,
    )
    .await
    .expect("serve replacement response despite asynchronous cache writeback failure");
    let namespace = super::util::cache_namespace(&cache_policy, "default");
    let live_index = load_variant_index(
        backend.as_ref(),
        namespace.as_str(),
        key.primary_hash().as_str(),
    )
    .await
    .expect("live primary index after failed replacement");
    assert_eq!(live_index.variants.len(), 1);
    let live_generation = live_index.variants[0].clone();
    let labels = std::collections::HashSet::from(["same-group".to_string()]);
    let group_locks = super::groups::lock_groups(
        backend.as_ref(),
        namespace.as_str(),
        "http",
        "example.com",
        &labels,
    )
    .await
    .expect("group lock");
    let members = group_locks
        .members(
            backend.as_ref(),
            namespace.as_str(),
            &labels,
            super::util::now_millis(),
        )
        .await
        .expect("live group members after rollback");
    assert_eq!(
        members.len(),
        1,
        "unpublished generation membership is removed"
    );
    assert!(members.contains_key(&live_generation));
    assert!(lookup_is_hit(&request, &key, &cache_policy, &backends).await);
    drop(group_locks);

    let trigger = make_get_request("/group-failed-replacement-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"same-group\""),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned_headers(&headers),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("invalidate staged and live generations");
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn same_group_replacement_keeps_new_generation_indexed() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let request = make_get_request("/group-same-label-replacement");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    for _ in 0..8 {
        store_and_drain(
            &request,
            &key,
            &cache_policy,
            group_response("\"same-group\"", None),
            timing(),
            &backends,
        )
        .await
        .expect("replace same-group response");
    }
    let members = group_members(&backend, &cache_policy, "same-group")
        .await
        .expect("group members after repeated replacement");
    assert_eq!(
        members.len(),
        1,
        "only the current response generation remains indexed"
    );
    let trigger = make_get_request("/group-same-label-replacement-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"same-group\""),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &owned_headers(&headers),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("invalidate replacement group");
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn group_invalidation_waits_for_an_inflight_grouped_publication() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let (entered, release) = backend.pause_fenced_put("idx:");
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-race");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let writer_policy = cache_policy.clone();
    let writer_backends = backends.clone();
    let writer_key = key.clone();
    let writer = tokio::spawn(async move {
        store_and_drain(
            &request,
            &writer_key,
            &writer_policy,
            group_response("\"race\"", None),
            CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(1),
                request_collapse_guard: None,
            },
            &writer_backends,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("writer reached the primary index publication");

    let trigger = make_get_request("/group-race-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "cache-group-invalidation",
        http::HeaderValue::from_static("\"race\""),
    );
    let invalidation_headers = owned_headers(&headers);
    let invalidation_policy = cache_policy.clone();
    let invalidation_backends = backends.clone();
    let invalidator = tokio::spawn(async move {
        maybe_invalidate(
            &Method::POST,
            StatusCode::INTERNAL_SERVER_ERROR,
            &invalidation_headers,
            Some(&target_key),
            &invalidation_policy,
            &invalidation_backends,
        )
        .await
    });
    tokio::task::yield_now().await;
    assert!(
        !invalidator.is_finished(),
        "invalidation must wait for the publication's group lease"
    );
    release.add_permits(1);
    writer.await.expect("writer task").expect("store response");
    invalidator
        .await
        .expect("invalidation task")
        .expect("invalidation");
    assert!(
        !lookup_is_hit(
            &make_get_request("/group-race"),
            &key,
            &cache_policy,
            &backends
        )
        .await
    );
}

#[tokio::test]
async fn replacement_drops_old_group_membership_and_indexes_the_new_group() {
    let mut cache_policy = policy();
    cache_policy.enable_cache_groups = true;
    let backend = Arc::new(MockBackend::new());
    let backends: HashMap<String, Arc<dyn CacheBackend>> =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request("/group-replacement");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let timing = || CacheStoreTiming {
        response_delay_secs: 0,
        body_read_timeout: Duration::from_secs(1),
        request_collapse_guard: None,
    };
    for group in ["\"old\"", "\"new\""] {
        store_and_drain(
            &request,
            &key,
            &cache_policy,
            group_response(group, None),
            timing(),
            &backends,
        )
        .await
        .expect("store replacement");
    }
    assert!(
        group_members(&backend, &cache_policy, "old")
            .await
            .expect("old group index")
            .is_empty()
    );
    assert_eq!(
        group_members(&backend, &cache_policy, "new")
            .await
            .expect("new group index")
            .len(),
        1
    );
    let trigger = make_get_request("/group-replacement-trigger");
    let target_key = CacheRequestKey::for_target(&trigger, "http")
        .expect("key")
        .expect("some key");
    let invalidate = |group: &'static str| {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "cache-group-invalidation",
            http::HeaderValue::from_static(group),
        );
        owned_headers(&headers)
    };
    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &invalidate("\"old\""),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("stale old group is ignored");
    assert!(lookup_is_hit(&request, &key, &cache_policy, &backends).await);

    maybe_invalidate(
        &Method::POST,
        StatusCode::INTERNAL_SERVER_ERROR,
        &invalidate("\"new\""),
        Some(&target_key),
        &cache_policy,
        &backends,
    )
    .await
    .expect("new group invalidation");
    assert!(!lookup_is_hit(&request, &key, &cache_policy, &backends).await);
}

#[tokio::test]
async fn cache_storage_normalizes_date_before_metadata_age_and_freshness() {
    let received_at_ms = crate::util::now_millis();
    let received_at_secs = received_at_ms / 1000;
    let receipt_date = httpdate::fmt_http_date(
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(received_at_secs),
    );
    let expires = httpdate::fmt_http_date(
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(received_at_secs + 60),
    );
    let old_valid_date = httpdate::fmt_http_date(
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(received_at_secs - 120),
    );
    let cases = [
        ("missing", None, receipt_date.as_str(), 0, 60),
        ("invalid", Some("not a date"), receipt_date.as_str(), 0, 60),
        (
            "valid",
            Some(old_valid_date.as_str()),
            old_valid_date.as_str(),
            120,
            180,
        ),
    ];

    for (name, input_date, expected_date, expected_initial_age, expected_freshness) in cases {
        let request = make_get_request(&format!("/date-normalization-{name}"));
        let key = CacheRequestKey::for_lookup(&request, "http")
            .expect("key")
            .expect("some key");
        let backends = backend_map();
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(CACHE_CONTROL, "no-cache")
            .header(http::header::EXPIRES, expires.as_str())
            .header(CONTENT_LENGTH, "4")
            .header("x-visible", "origin");
        if let Some(date) = input_date {
            builder = builder.header(DATE, date);
        }
        let response = builder.body(Body::from("body")).expect("response");
        let stored = store_and_drain_at(
            &request,
            &key,
            &policy(),
            response,
            CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(1),
                request_collapse_guard: None,
            },
            &backends,
            received_at_ms,
        )
        .await
        .expect("store");
        assert_eq!(
            stored
                .headers()
                .get(DATE)
                .and_then(|value| value.to_str().ok()),
            Some(expected_date),
            "live response Date for {name}"
        );
        assert_eq!(
            stored
                .headers()
                .get("x-visible")
                .and_then(|value| value.to_str().ok()),
            Some("origin"),
            "unrelated response fields survive normalization"
        );

        let state = match lookup(&request, &key, &policy(), &backends, &test_revalidations())
            .await
            .expect("lookup")
        {
            LookupOutcome::Revalidate(state) => state,
            other => panic!("expected revalidation state for {name}, got {other:?}"),
        };
        assert_eq!(
            state.envelope.date(),
            Some(expected_date),
            "stored Date for {name}"
        );
        assert_eq!(
            state.envelope.stored_at_ms, received_at_ms,
            "stored receipt time for {name}"
        );
        assert_eq!(
            state.envelope.initial_age_secs, expected_initial_age,
            "initial age for {name}"
        );
        assert_eq!(
            state.envelope.freshness_lifetime_secs, expected_freshness,
            "Expires lifetime calculated from Date for {name}"
        );
    }
}

#[tokio::test]
async fn cache_storage_generated_date_is_present_on_immediate_hit() {
    let received_at_ms = crate::util::now_millis();
    let expected_date = httpdate::fmt_http_date(
        std::time::SystemTime::UNIX_EPOCH + Duration::from_millis(received_at_ms),
    );
    let request = make_get_request("/date-immediate-hit");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "max-age=60")
        .header(http::header::CONNECTION, "Date")
        .header(CONTENT_LENGTH, "4")
        .body(Body::from("body"))
        .expect("response");
    let stored = store_and_drain_at(
        &request,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
        received_at_ms,
    )
    .await
    .expect("store");
    assert_eq!(
        stored
            .headers()
            .get(DATE)
            .and_then(|value| value.to_str().ok()),
        Some(expected_date.as_str())
    );
    assert_eq!(
        stored
            .extensions()
            .get::<qpx_http::protocol::semantics::ReceiptDateHeader>()
            .map(|date| date.0.to_str().expect("Date value")),
        Some(expected_date.as_str()),
        "the same receipt Date is carried to downstream finalization"
    );

    let hit = match lookup(&request, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup")
    {
        LookupOutcome::Hit(response) => response,
        other => panic!("expected immediate cache hit, got {other:?}"),
    };
    assert_eq!(
        crate::tests::wire_headers(hit.headers())
            .get(DATE)
            .and_then(|value| value.to_str().ok()),
        Some(expected_date.as_str()),
        "cache hit retains the receipt Date"
    );
}

#[tokio::test]
async fn configured_max_object_bytes_above_16mib_is_honored() {
    // Deployment policy governs: a body just over the former 16MiB clamp must
    // store when the configured limit allows it.
    const SIXTEEN_MIB: usize = 16 * 1024 * 1024;
    const BODY_LEN: usize = SIXTEEN_MIB + 1;
    const CONFIGURED_MAX: usize = 17 * 1024 * 1024;
    let req = make_get_request("/configured-limit-above-16mib");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backend = Arc::new(MockBackend::new());
    let backends = HashMap::from([("b".to_string(), backend.clone() as Arc<dyn CacheBackend>)]);
    let mut configured = policy();
    configured.max_object_bytes = CONFIGURED_MAX;

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_LENGTH, BODY_LEN.to_string())
        .body(Body::from(bytes::Bytes::from(vec![b'x'; BODY_LEN])))
        .expect("response");
    let _ = store_and_drain(
        &req,
        &key,
        &configured,
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(10),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    // Cache writeback runs behind the response tee; poll until it publishes.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match lookup(&req, &key, &configured, &backends, &test_revalidations())
            .await
            .expect("lookup")
        {
            LookupOutcome::Hit(hit) => {
                let body = qpx_http::body::to_bytes(hit.into_http_for_library().into_body())
                    .await
                    .expect("hit body");
                assert_eq!(body.len(), BODY_LEN);
                break;
            }
            other => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "body within the configured limit must become a hit, got {other:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}
