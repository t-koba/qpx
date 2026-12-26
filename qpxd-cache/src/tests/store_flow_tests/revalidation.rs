use super::*;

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
async fn revalidate_not_modified_merges_policy_headers_not_framing() {
    // RFC 9111 §3.2: a 304 refreshes stored metadata (CSP, extension fields)
    // while the unchanged body keeps its framing labels.
    let now = super::super::util::now_millis();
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
                .header(http::header::ETAG, "\"v1\"")
                .header(CACHE_CONTROL, "public, max-age=60")
                .header("cache-groups", "\"new\"")
                .body(Body::empty())
                .expect("304"),
        ),
        state,
        0,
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
