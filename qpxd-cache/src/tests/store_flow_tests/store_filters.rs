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
async fn response_excluding_its_cache_control_field_is_not_stored() {
    // The governing Cache-Control field must be retained in stored metadata;
    // otherwise a later lookup reparses the stored head and loses bare
    // no-cache (and every other reuse directive carried by that field).
    let req = make_get_request("/cache-control-excluded");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(
            CACHE_CONTROL,
            "no-cache, private=\"cache-control\", max-age=60",
        )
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
    assert!(
        matches!(outcome, LookupOutcome::Miss),
        "a response that excludes its governing Cache-Control must miss, got {outcome:?}"
    );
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
        super::super::maybe_store(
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
