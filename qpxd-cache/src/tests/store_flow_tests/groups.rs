use super::*;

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
        super::super::super::vary::variant_identity(&index.variants[0]),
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
    let namespace = super::super::util::cache_namespace(&cache_policy, "default");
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
    let namespace = super::super::util::cache_namespace(&cache_policy, "default");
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
    let group_locks = super::super::groups::lock_groups(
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
            super::super::util::now_millis(),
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
