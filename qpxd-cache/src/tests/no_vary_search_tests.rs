use super::*;
use crate::no_vary_search::{NAME, index_key};
use std::time::SystemTime;

fn key(req: &OwnerRequest<()>) -> CacheRequestKey {
    CacheRequestKey::for_lookup(req, "http").unwrap().unwrap()
}

type Backends = HashMap<String, Arc<dyn CacheBackend>>;

async fn store(
    req: &OwnerRequest<()>,
    policy: &CachePolicyConfig,
    response: Response<Body>,
    backends: &Backends,
) {
    store_key(req, &key(req), policy, response, backends).await;
}

async fn store_key(
    req: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    response: Response<Body>,
    backends: &Backends,
) {
    // The last permit is reserved for this writeback. It is returned only
    // after primary and secondary publication/cleanup finish.
    let admission = test_writeback_admission();
    let mut permits: Vec<_> = std::iter::from_fn(|| admission.try_acquire()).collect();
    drop(permits.pop());
    let response = maybe_store(
        req,
        key,
        policy,
        qpx_core::http_message::Response::from_http(response),
        CacheStoreContext {
            timing: CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(1),
                request_collapse_guard: None,
            },
            writeback_admission: &admission,
            backends,
        },
    )
    .await
    .unwrap();
    qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while admission.try_acquire().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("writeback completed");
}

fn response(body: &str, cache_control: &str, headers: &[(&str, &str)]) -> Response<Body> {
    let mut response = make_response(StatusCode::OK, cache_control, body);
    for (name, value) in headers {
        response.headers_mut().append(
            http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}

async fn find(
    req: &OwnerRequest<()>,
    policy: &CachePolicyConfig,
    backends: &Backends,
) -> LookupOutcome {
    lookup(req, &key(req), policy, backends, &test_revalidations())
        .await
        .unwrap()
}

async fn hit(outcome: LookupOutcome, body: &str) -> qpx_core::http_message::Headers {
    let LookupOutcome::Hit(response) = outcome else {
        panic!("expected hit, got {outcome:?}")
    };
    let headers = response.headers().clone();
    assert_eq!(
        qpx_http::body::to_bytes(response.into_head_and_body().1)
            .await
            .unwrap(),
        body
    );
    headers
}

#[tokio::test]
async fn equivalent_fresh_lookup_preserves_fields_vary_and_exact_precedence() {
    let backends = backend_map();
    let policy = policy();
    let mut original = make_get_request("/products?z=9&id=1&id=2&ref=old");
    original
        .headers_mut()
        .insert(ord("accept-language"), "en".parse().unwrap());
    let fields = [
        (NAME, r#"params=("ref")"#),
        (NAME, "key-order"),
        ("vary", "accept-language"),
    ];
    store(
        &original,
        &policy,
        response("original", "max-age=120", &fields),
        &backends,
    )
    .await;
    let mut equivalent = make_get_request("/products?ref=new&id=1&z=9&id=2");
    assert!(matches!(
        find(&equivalent, &policy, &backends).await,
        LookupOutcome::Miss
    ));
    equivalent
        .headers_mut()
        .insert(ord("accept-language"), "en".parse().unwrap());
    let headers = hit(find(&equivalent, &policy, &backends).await, "original").await;
    assert_eq!(
        headers
            .get_all(&ord(NAME))
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        [fields[0].1, fields[1].1]
    );
    for uri in [
        "http://example.com/products?id=2&z=9&id=1",
        "http://example.com/products?id=1&id=2&z=8",
        "http://other.example/products?z=9&id=1&id=2",
        "https://example.com/products?z=9&id=1&id=2",
        "http://example.com/elsewhere?z=9&id=1&id=2",
    ] {
        *equivalent.uri_mut() = uri.parse().unwrap();
        assert!(
            matches!(
                find(&equivalent, &policy, &backends).await,
                LookupOutcome::Miss
            ),
            "{uri}"
        );
    }
    *equivalent.uri_mut() = "http://example.com/products?ref=new&id=1&z=9&id=2"
        .parse()
        .unwrap();
    store(
        &equivalent,
        &policy,
        response("exact", "max-age=120", &[]),
        &backends,
    )
    .await;
    hit(find(&equivalent, &policy, &backends).await, "exact").await;
    let mut alternate_head = make_head_request("/products?id=1&id=2&z=9");
    alternate_head
        .headers_mut()
        .insert(ord("accept-language"), "en".parse().unwrap());
    let head = hit(find(&alternate_head, &policy, &backends).await, "").await;
    assert_eq!(head.declared_content_length().unwrap(), Some(8));
    equivalent.headers_mut().insert(
        ord("cache-control"),
        "no-store, only-if-cached".parse().unwrap(),
    );
    assert!(matches!(
        find(&equivalent, &policy, &backends).await,
        LookupOutcome::OnlyIfCachedMiss
    ));
}

#[tokio::test]
async fn draft_11_path_equivalence_normalizes_dot_segments_only() {
    let backends = backend_map();
    let policy = policy();

    let dot_segments = make_get_request("/prefix/../item?id=1&ref=old");
    store(
        &dot_segments,
        &policy,
        response(
            "dot-segments",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#)],
        ),
        &backends,
    )
    .await;
    hit(
        find(&make_get_request("/item?id=1&ref=new"), &policy, &backends).await,
        "dot-segments",
    )
    .await;

    let encoded_dot_segments = make_get_request("/prefix/%2e%2e/encoded?id=2&ref=old");
    store(
        &encoded_dot_segments,
        &policy,
        response(
            "encoded-dot-segments",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#)],
        ),
        &backends,
    )
    .await;
    hit(
        find(
            &make_get_request("/encoded?id=2&ref=new"),
            &policy,
            &backends,
        )
        .await,
        "encoded-dot-segments",
    )
    .await;

    let encoded_letter = make_get_request("/letter/%61?id=3&ref=old");
    store(
        &encoded_letter,
        &policy,
        response(
            "encoded-letter",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#)],
        ),
        &backends,
    )
    .await;
    assert!(matches!(
        find(
            &make_get_request("/letter/a?id=3&ref=new"),
            &policy,
            &backends
        )
        .await,
        LookupOutcome::Miss
    ));

    let duplicate_slash = make_get_request("/slash//child?id=4&ref=old");
    store(
        &duplicate_slash,
        &policy,
        response(
            "duplicate-slash",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#)],
        ),
        &backends,
    )
    .await;
    assert!(matches!(
        find(
            &make_get_request("/slash/child?id=4&ref=new"),
            &policy,
            &backends,
        )
        .await,
        LookupOutcome::Miss
    ));
}

#[tokio::test]
async fn default_equivalent_policy_keeps_raw_query_matching() {
    let backends = backend_map();
    let policy = policy();
    let encoded = make_get_request("/default?x=%61");
    store(
        &encoded,
        &policy,
        response("encoded", "max-age=120", &[(NAME, "params=()")]),
        &backends,
    )
    .await;
    assert!(matches!(
        find(&make_get_request("/default?x=a"), &policy, &backends).await,
        LookupOutcome::Miss
    ));
    assert!(matches!(
        find(&make_get_request("/default?x=%61&"), &policy, &backends).await,
        LookupOutcome::Miss
    ));

    let ordered = make_get_request("/default-order?x=1&y=2");
    store(
        &ordered,
        &policy,
        response("ordered", "max-age=120", &[(NAME, "key-order=?0")]),
        &backends,
    )
    .await;
    assert!(matches!(
        find(
            &make_get_request("/default-order?y=2&x=1"),
            &policy,
            &backends
        )
        .await,
        LookupOutcome::Miss
    ));
}

#[tokio::test]
async fn newer_conflicting_date_blocks_even_when_latest_policy_value_matches() {
    let backends = backend_map();
    let policy = policy();
    let oldest = SystemTime::now() - Duration::from_secs(30);
    let date = |seconds| httpdate::fmt_http_date(oldest + Duration::from_secs(seconds));
    let old = make_get_request("/date?id=old&ref=a");
    let absent = make_get_request("/date?id=absent");
    let alternate = make_get_request("/date?id=old&ref=b");
    store(
        &old,
        &policy,
        response(
            "old",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#), ("date", &date(0))],
        ),
        &backends,
    )
    .await;
    store(
        &absent,
        &policy,
        response("absent", "max-age=120", &[("date", &date(29))]),
        &backends,
    )
    .await;
    hit(find(&alternate, &policy, &backends).await, "old").await;
    assert!(matches!(
        find(
            &make_get_request("/date?id=absent&ref=b"),
            &policy,
            &backends
        )
        .await,
        LookupOutcome::Miss
    ));

    // An invalid, non-empty field remains an exact-only conflict. Include
    // obs-text to prove it survives metadata capture and exact replay.
    let invalid = make_get_request("/date?id=invalid");
    let mut malformed = response("invalid", "max-age=120", &[("date", &date(15))]);
    let opaque = http::HeaderValue::from_bytes(b"\xff").unwrap();
    malformed.headers_mut().insert(NAME, opaque.clone());
    store(&invalid, &policy, malformed, &backends).await;
    assert_eq!(
        hit(find(&invalid, &policy, &backends).await, "invalid")
            .await
            .get(&ord(NAME)),
        Some(&opaque)
    );
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::Miss
    ));
    let latest = make_get_request("/date?id=latest&ref=a");
    store(
        &latest,
        &policy,
        response(
            "latest",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#), ("date", &date(25))],
        ),
        &backends,
    )
    .await;
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::Miss
    ));
    hit(
        find(
            &make_get_request("/date?id=latest&ref=b"),
            &policy,
            &backends,
        )
        .await,
        "latest",
    )
    .await;
    assert!(
        purge_cache_key(&key(&invalid), &policy, &backends)
            .await
            .unwrap()
    );
    hit(find(&alternate, &policy, &backends).await, "old").await;
    for req in [&old, &latest] {
        purge_cache_key(&key(req), &policy, &backends)
            .await
            .unwrap();
    }
    assert!(
        backends["b"]
            .get("ns", &index_key(&key(&old)))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn alternate_uri_revalidation_does_not_send_or_merge_stored_validators() {
    let backends = backend_map();
    let policy = policy();
    let original = make_get_request("/stale?id=1&ref=a");
    let alternate = make_head_request("/stale?id=1&ref=b");
    store(
        &original,
        &policy,
        response(
            "body",
            "max-age=60, stale-while-revalidate=120",
            &[
                (NAME, r#"params=("ref")"#),
                ("age", "60"),
                ("etag", r#""body""#),
            ],
        ),
        &backends,
    )
    .await;
    let LookupOutcome::StaleWhileRevalidate(_, state) = find(&alternate, &policy, &backends).await
    else {
        panic!("expected stale-while-revalidate candidate")
    };
    assert!(!state.same_uri);
    let mut forwarded_headers = alternate.headers().clone();
    assert!(attach_revalidation_headers(&mut forwarded_headers, &state));
    assert!(!forwarded_headers.contains_key(&ord("if-none-match")));
    assert!(!forwarded_headers.contains_key(&ord("if-modified-since")));

    let mut response = qpx_core::http_message::Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    response
        .headers_mut()
        .insert(ord("age"), "0".parse().unwrap());
    response
        .headers_mut()
        .insert(ord(NAME), r#"except=("ref")"#.parse().unwrap());
    let ignored = revalidate_not_modified(&alternate, &policy, response, state, 0, &backends)
        .await
        .unwrap();
    assert_eq!(ignored.status(), StatusCode::BAD_GATEWAY);

    // The alternate URI's 304 cannot change the original candidate's policy.
    assert!(matches!(
        find(&make_head_request("/stale?id=2&ref=a"), &policy, &backends).await,
        LookupOutcome::Miss
    ));
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::StaleWhileRevalidate(..)
    ));
}

#[tokio::test]
async fn alternate_uri_revalidation_retains_newest_stale_if_error_fallback() {
    let backends = backend_map();
    let policy = policy();
    let alternate = make_get_request("/stale-if-error?id=1&ref=b");
    let now = SystemTime::now();
    for (reference, body, age) in [("a", "newer", 2), ("c", "older", 10)] {
        let original = make_get_request(&format!("/stale-if-error?id=1&ref={reference}"));
        let date = httpdate::fmt_http_date(now - Duration::from_secs(age));
        store(
            &original,
            &policy,
            response(
                body,
                "max-age=0, stale-if-error=60",
                &[
                    (NAME, r#"params=("ref")"#),
                    ("etag", &format!("\"{body}\"")),
                    ("date", &date),
                ],
            ),
            &backends,
        )
        .await;
    }

    let LookupOutcome::Revalidate(state) = find(&alternate, &policy, &backends).await else {
        panic!("expected equivalent stale candidate to revalidate")
    };
    assert!(!state.same_uri);
    let mut forwarded_headers = alternate.headers().clone();
    assert!(attach_revalidation_headers(&mut forwarded_headers, &state));
    assert!(!forwarded_headers.contains_key(&ord("if-none-match")));
    assert!(!forwarded_headers.contains_key(&ord("if-modified-since")));

    let fallback = maybe_build_stale_if_error_response(&state)
        .await
        .expect("eligible stale-if-error fallback");
    assert_eq!(
        qpx_http::body::to_bytes(fallback.into_head_and_body().1)
            .await
            .unwrap(),
        &b"newer"[..]
    );
}

#[tokio::test]
async fn exact_uri_304_can_disable_no_vary_search_equivalence() {
    let backends = backend_map();
    let policy = policy();
    let original = make_get_request("/stale?id=1&ref=a");
    let alternate = make_get_request("/stale?id=1&ref=b");
    store(
        &original,
        &policy,
        response(
            "body",
            "max-age=60",
            &[
                (NAME, r#"params=("ref")"#),
                ("age", "60"),
                ("etag", r#""body""#),
            ],
        ),
        &backends,
    )
    .await;
    let mut refresh = make_head_request("/stale?id=1&ref=a");
    refresh
        .headers_mut()
        .insert(ord("cache-control"), "no-cache".parse().unwrap());
    let LookupOutcome::Revalidate(state) = find(&refresh, &policy, &backends).await else {
        panic!("expected exact-URI revalidation")
    };
    assert!(state.same_uri);
    let mut forwarded_headers = refresh.headers().clone();
    assert!(attach_revalidation_headers(&mut forwarded_headers, &state));
    assert!(forwarded_headers.contains_key(&ord("if-none-match")));

    let mut response = qpx_core::http_message::Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    response
        .headers_mut()
        .insert(ord("etag"), "\"body\"".parse().unwrap());
    response
        .headers_mut()
        .insert(ord("age"), "0".parse().unwrap());
    response
        .headers_mut()
        .insert(ord(NAME), r#"params=()"#.parse().unwrap());
    revalidate_not_modified(&refresh, &policy, response, state, 0, &backends)
        .await
        .unwrap();
    let alternate_after = find(&alternate, &policy, &backends).await;
    assert!(
        matches!(alternate_after, LookupOutcome::Miss),
        "alternate remained reusable after exact URI cleared policy: {alternate_after:?}"
    );
    hit(find(&original, &policy, &backends).await, "body").await;
}

#[tokio::test]
async fn group_invalidation_cleans_path_membership() {
    let backends = backend_map();
    let policy = CachePolicyConfig {
        enable_cache_groups: true,
        enable_partial_responses: false,
        ..policy()
    };
    let original = make_get_request("/group?id=1&ref=a");
    let alternate = make_get_request("/group?id=1&ref=b");
    store(
        &original,
        &policy,
        response(
            "body",
            "max-age=120",
            &[
                (NAME, r#"params=("ref")"#),
                ("cache-groups", r#""catalog""#),
            ],
        ),
        &backends,
    )
    .await;
    hit(find(&alternate, &policy, &backends).await, "body").await;
    let mut invalidation = qpx_core::http_message::Headers::new();
    invalidation.insert(
        ord("cache-group-invalidation"),
        r#""catalog""#.parse().unwrap(),
    );
    maybe_invalidate(
        &Method::POST,
        StatusCode::OK,
        &invalidation,
        Some(&key(&make_get_request("/another-path"))),
        &policy,
        &backends,
    )
    .await
    .unwrap();
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::Miss
    ));
    assert!(
        backends["b"]
            .get("ns:cache-groups-v1", &index_key(&key(&original)))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn path_is_exact_only_while_a_different_primary_publishes_a_new_policy() {
    let backend = Arc::new(MockBackend::new());
    let backends: Backends =
        HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let policy = policy();
    let oldest = httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(10));
    let newer = httpdate::fmt_http_date(SystemTime::now());
    let old = make_get_request("/publish?id=old&ref=a");
    let alternate = make_get_request("/publish?id=old&ref=b");
    store(
        &old,
        &policy,
        response(
            "old",
            "max-age=120",
            &[(NAME, r#"params=("ref")"#), ("date", &oldest)],
        ),
        &backends,
    )
    .await;
    hit(find(&alternate, &policy, &backends).await, "old").await;
    let new = make_get_request("/publish?id=new");
    let (entered, release) =
        backend.pause_fenced_put(key(&new).primary_index_storage_key().as_ref());
    let writer = tokio::spawn({
        let policy = policy.clone();
        let backends = backends.clone();
        async move {
            store(
                &new,
                &policy,
                response(
                    "new",
                    "max-age=120",
                    &[(NAME, "params=()"), ("date", &newer)],
                ),
                &backends,
            )
            .await
        }
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::Miss
    ));
    hit(find(&old, &policy, &backends).await, "old").await;
    release.add_permits(1);
    writer.await.unwrap();
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::Miss
    ));
}

#[tokio::test]
async fn query_equivalence_does_not_merge_request_body_selectors() {
    let query = |uri| {
        OwnerRequest::from_http(
            http::Request::builder()
                .method(Method::QUERY)
                .uri(format!("http://example.com{uri}"))
                .body(())
                .unwrap(),
        )
    };
    let backends = backend_map();
    let policy = policy();
    let original = query("/query?id=1&ref=a");
    let alternate = query("/query?id=1&ref=b");
    store_key(
        &original,
        &key(&original).with_content_digest("sha-256:a"),
        &policy,
        response(
            "query",
            "public, max-age=120",
            &[(NAME, r#"params=("ref")"#)],
        ),
        &backends,
    )
    .await;
    for (digest, expected_hit) in [("sha-256:a", true), ("sha-256:b", false)] {
        let outcome = lookup(
            &alternate,
            &key(&alternate).with_content_digest(digest),
            &policy,
            &backends,
            &test_revalidations(),
        )
        .await
        .unwrap();
        assert_eq!(matches!(outcome, LookupOutcome::Hit(_)), expected_hit);
    }
    assert!(matches!(
        find(&make_get_request("/query?id=1&ref=b"), &policy, &backends).await,
        LookupOutcome::Miss
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn independent_shared_disk_stores_keep_both_same_path_memberships() {
    let root = canonical_temp_dir().join(format!("qpx-search-shared-{}", uuid::Uuid::new_v4()));
    let config =
        serde_json::from_value::<qpx_core::config::CacheBackendConfig>(serde_json::json!({
            "name": "shared", "kind": "disk", "path": root, "max_bytes": 8388608,
            "writer_mode": "shared", "commit_lock_stripes": 8, "timeout_ms": 2000
        }))
        .unwrap();
    let backends = || {
        HashMap::from([(
            "b".into(),
            Arc::new(crate::backend_disk::DiskCacheBackend::new(config.clone()).unwrap())
                as Arc<dyn CacheBackend>,
        )])
    };
    let first = backends();
    let second = backends();
    let policy = policy();
    let a = make_get_request("/shared?id=a&ref=old");
    let b = make_get_request("/shared?id=b&ref=old");
    let fields = [(NAME, r#"params=("ref")"#)];
    tokio::join!(
        store(&a, &policy, response("a", "max-age=120", &fields), &first),
        store(&b, &policy, response("b", "max-age=120", &fields), &second),
    );
    hit(
        find(&make_get_request("/shared?id=a&ref=new"), &policy, &second).await,
        "a",
    )
    .await;
    hit(
        find(&make_get_request("/shared?id=b&ref=new"), &policy, &first).await,
        "b",
    )
    .await;
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn simplified_bucket_does_not_override_a_candidates_own_policy() {
    let backends = backend_map();
    let policy = policy();
    let same_date = httpdate::fmt_http_date(SystemTime::now());
    let old = make_get_request("/own-policy?required=1");
    store(
        &old,
        &policy,
        response(
            "old",
            "max-age=120",
            &[(NAME, "params=()"), ("date", &same_date)],
        ),
        &backends,
    )
    .await;
    let mut latest = make_get_request("/own-policy?other=2");
    latest
        .headers_mut()
        .insert(ord("accept-language"), "en".parse().unwrap());
    store(
        &latest,
        &policy,
        response(
            "latest",
            "max-age=120",
            &[
                (NAME, "except=()"),
                ("date", &same_date),
                ("vary", "accept-language"),
            ],
        ),
        &backends,
    )
    .await;
    // The latest policy puts both representations in the empty bucket. The
    // first has the same Date but does not match under its own policy; the
    // second is ineligible because of Vary.
    let incoming = make_get_request("/own-policy?required=2");
    assert!(matches!(
        find(&incoming, &policy, &backends).await,
        LookupOutcome::Miss
    ));
}

#[tokio::test]
async fn primary_variant_eviction_removes_its_secondary_policy() {
    let backends = backend_map();
    let policy = policy();
    let namespace = cache_namespace(&policy, "default");
    let original = make_get_request("/eviction?id=1&ref=a");
    let alternate = make_get_request("/eviction?id=1&ref=b");
    store(
        &original,
        &policy,
        response("original", "max-age=120", &[(NAME, r#"params=("ref")"#)]),
        &backends,
    )
    .await;
    hit(find(&alternate, &policy, &backends).await, "original").await;
    let primary = key(&original);
    let backend = backends["b"].as_ref();
    let mut index = load_variant_index(backend, &namespace, &primary.primary_hash())
        .await
        .unwrap();
    index
        .variants
        .extend((1..MAX_VARIANTS_PER_PRIMARY).map(|i| format!("fixture-{i}")));
    backend
        .put(
            &namespace,
            &primary.primary_index_storage_key(),
            &serde_json::to_vec(&index).unwrap(),
            120,
        )
        .await
        .unwrap();
    // Keep a different Vary key so this uses the cap rather than exact
    // replacement. The original's live path membership must be retired.
    store(
        &original,
        &policy,
        response("other", "max-age=120", &[("vary", "accept-language")]),
        &backends,
    )
    .await;
    assert!(
        backend
            .get(&namespace, &index_key(&primary))
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        find(&alternate, &policy, &backends).await,
        LookupOutcome::Miss
    ));
}
