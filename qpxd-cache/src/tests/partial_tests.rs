use super::*;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, DATE};

fn partial_policy() -> CachePolicyConfig {
    CachePolicyConfig {
        enable_partial_responses: true,
        ..policy()
    }
}

fn get_with_range(path: &str, range: &str, if_range: Option<&str>) -> OwnerRequest<()> {
    let mut req = make_get_request(path);
    req.headers_mut()
        .insert(ord("range"), http::HeaderValue::from_str(range).unwrap());
    if let Some(value) = if_range {
        req.headers_mut()
            .insert(ord("if-range"), http::HeaderValue::from_str(value).unwrap());
    }
    req
}

fn partial_response(body: &str, content_range: &str, cache_control: &str) -> Response<Body> {
    Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(CACHE_CONTROL, cache_control)
        .header(CONTENT_RANGE, content_range)
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Body::from(body.to_string()))
        .expect("206 response")
}

async fn store_partial(
    req: &OwnerRequest<()>,
    key: &CacheRequestKey,
    policy: &CachePolicyConfig,
    response: Response<Body>,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> Response<Body> {
    store_and_drain(
        req,
        key,
        policy,
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        backends,
    )
    .await
    .expect("store")
}

#[tokio::test]
async fn partial_is_disabled_by_default() {
    let req = get_with_range("/partial-default-off", "bytes=0-9", None);
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let body = "0123456789";
    let response = partial_response(body, "bytes 0-9/20", "public, max-age=60");
    let forwarded = store_partial(&req, &key, &policy(), response, &backends).await;
    assert_eq!(forwarded.headers()[CACHE_HEADER], "qpx; fwd=miss");
    let body_out = qpx_http::body::to_bytes(forwarded.into_body())
        .await
        .unwrap();
    assert_eq!(body_out.as_ref(), body.as_bytes());

    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "disabled 206 must not publish: {out:?}"
    );
}

#[tokio::test]
async fn enabled_exact_206_hit_for_closed_open_and_suffix() {
    for (range, content_range, complete_body_len) in [
        ("bytes=0-9", "bytes 0-9/20", 10usize),
        ("bytes=10-", "bytes 10-19/20", 10usize),
        ("bytes=-5", "bytes 15-19/20", 5usize),
    ] {
        let path = format!("/partial-exact-{range}");
        // Sanitize path: range contains '=' and '-' which are fine in path.
        let req = get_with_range(&path, range, None);
        let key = CacheRequestKey::for_lookup(&req, "http")
            .expect("key")
            .expect("some");
        let backends = backend_map();
        let policy = partial_policy();
        // Build a body of exactly the interval length.
        let body: String = (0..complete_body_len)
            .map(|i| (b'0' + (i as u8 % 10)) as char)
            .collect();
        let mut response = partial_response(&body, content_range, "public, max-age=60");
        response
            .headers_mut()
            .insert(VARY, http::HeaderValue::from_static("accept-language"));
        store_partial(&req, &key, &policy, response, &backends).await;

        let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
            .await
            .expect("lookup");
        let hit = match out {
            LookupOutcome::Hit(hit) => hit,
            other => panic!("expected exact 206 hit for {range}: {other:?}"),
        };
        assert_eq!(hit.status(), StatusCode::PARTIAL_CONTENT);
        let wire = crate::tests::wire_headers(hit.headers());
        assert_eq!(
            wire.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()),
            Some(content_range)
        );
        // Private selectors are never replayed as fields and never in Vary.
        assert!(wire.get("range").is_none());
        assert!(wire.get("if-range").is_none());
        assert_eq!(
            wire.get(VARY).and_then(|value| value.to_str().ok()),
            Some("accept-language")
        );
        assert!(wire.get("accept-ranges").is_none());
        let out_body = qpx_http::body::to_bytes(hit.into_head_and_body().1)
            .await
            .expect("body");
        assert_eq!(out_body.as_ref(), body.as_bytes());

        // Origin Vary selection remains in force alongside private selectors.
        let mut other_language = get_with_range(&path, range, None);
        other_language
            .headers_mut()
            .insert(ord("accept-language"), http::HeaderValue::from_static("fr"));
        let other = lookup(
            &other_language,
            &key,
            &policy,
            &backends,
            &test_revalidations(),
        )
        .await
        .expect("vary lookup");
        assert!(matches!(other, LookupOutcome::Miss));
    }
}

#[tokio::test]
async fn conditional_range_hit_reports_the_complete_representation_length() {
    let req = get_with_range("/partial-canonical", "bytes=0-9", None);
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let body = "0123456789";
    store_partial(
        &req,
        &key,
        &policy,
        partial_response(body, "bytes 0-9/20", "public, max-age=60"),
        &backends,
    )
    .await;

    // Same parsed range with extra OWS canonicalizes to the same selector.
    let mut spaced = get_with_range("/partial-canonical", "bytes= 0 - 9 ", None);
    spaced
        .headers_mut()
        .insert(ord("if-none-match"), http::HeaderValue::from_static("*"));
    let out = lookup(&spaced, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    let LookupOutcome::Hit(hit) = out else {
        panic!("canonical range must hit: {out:?}")
    };
    assert_eq!(hit.status(), StatusCode::NOT_MODIFIED);
    let headers = wire_headers(hit.headers());
    assert_eq!(headers[CONTENT_LENGTH], "20");
    assert!(!headers.contains_key(CONTENT_RANGE));
    assert!(
        qpx_http::body::to_bytes(hit.into_head_and_body().1)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn no_cross_range_or_if_range_reuse() {
    let base = get_with_range("/partial-noreuse", "bytes=0-9", Some("\"v1\""));
    let key = CacheRequestKey::for_lookup(&base, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let mut stored = partial_response("0123456789", "bytes 0-9/20", "public, max-age=60");
    stored
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    store_partial(&base, &key, &policy, stored, &backends).await;

    // Exact hit.
    let out = lookup(&base, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Hit(_)),
        "exact must hit: {out:?}"
    );

    // Other range.
    let other = get_with_range("/partial-noreuse", "bytes=10-19", Some("\"v1\""));
    let out = lookup(&other, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "other range must miss: {out:?}"
    );

    // Same range, different If-Range.
    let other_if = get_with_range("/partial-noreuse", "bytes=0-9", Some("\"v2\""));
    let out = lookup(&other_if, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "other If-Range must miss: {out:?}"
    );

    // Same range, no If-Range (absent vs present).
    let weak_if = get_with_range("/partial-noreuse", "bytes=0-9", Some("W/\"v1\""));
    let weak_out = lookup(&weak_if, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(weak_out, LookupOutcome::Miss));

    let no_if = get_with_range("/partial-noreuse", "bytes=0-9", None);
    let out = lookup(&no_if, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "absent If-Range must miss: {out:?}"
    );

    // A different query target does not reuse without origin-declared
    // No-Vary-Search.
    let other_uri = get_with_range("/partial-noreuse?ref=other", "bytes=0-9", Some("\"v1\""));
    let other_key = CacheRequestKey::for_lookup(&other_uri, "http")
        .expect("key")
        .expect("some");
    let out = lookup(
        &other_uri,
        &other_key,
        &policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "different URI without No-Vary-Search must miss: {out:?}"
    );

    // Full-body request never reuses a partial.
    let full = make_get_request("/partial-noreuse");
    let out = lookup(&full, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "full must miss: {out:?}"
    );
}

#[tokio::test]
async fn partials_obey_only_origin_declared_no_vary_search_equivalence() {
    let policy = partial_policy();
    let backends = backend_map();
    let original = get_with_range("/partial-nvs?x=1&ref=old", "bytes=0-4", None);
    let key = CacheRequestKey::for_lookup(&original, "http")
        .expect("key")
        .expect("some");
    let mut response = partial_response("01234", "bytes 0-4/10", "public, max-age=60");
    response.headers_mut().insert(
        "no-vary-search",
        http::HeaderValue::from_static(r#"params=("ref")"#),
    );
    store_partial(&original, &key, &policy, response, &backends).await;

    let equivalent = get_with_range("/partial-nvs?x=1&ref=new", "bytes=0-4", None);
    let equivalent_key = CacheRequestKey::for_lookup(&equivalent, "http")
        .expect("key")
        .expect("some");
    let out = lookup(
        &equivalent,
        &equivalent_key,
        &policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    let hit = match out {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("origin-declared query equivalence should hit: {other:?}"),
    };
    assert_eq!(hit.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        qpx_http::body::to_bytes(hit.into_head_and_body().1)
            .await
            .expect("body")
            .as_ref(),
        b"01234"
    );

    let not_equivalent = get_with_range("/partial-nvs?x=2&ref=new", "bytes=0-4", None);
    let not_equivalent_key = CacheRequestKey::for_lookup(&not_equivalent, "http")
        .expect("key")
        .expect("some");
    let out = lookup(
        &not_equivalent,
        &not_equivalent_key,
        &policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "unselected query differences must miss: {out:?}"
    );
}

#[tokio::test]
async fn invalid_content_range_never_publishes() {
    for (name, range, content_range) in [
        ("unknown-total", "bytes=0-9", "bytes 0-9/*"),
        ("mismatch", "bytes=0-9", "bytes 0-4/20"),
        ("malformed", "bytes=0-9", "bytes foo"),
        ("out-of-range", "bytes=0-9", "bytes 0-99/20"),
    ] {
        let path = format!("/partial-invalid-{name}");
        let req = get_with_range(&path, range, None);
        let key = CacheRequestKey::for_lookup(&req, "http")
            .expect("key")
            .expect("some");
        let backends = backend_map();
        let policy = partial_policy();
        let response = partial_response("0123456789", content_range, "public, max-age=60");
        let forwarded = store_partial(&req, &key, &policy, response, &backends).await;
        // Client stream is unchanged.
        let body = qpx_http::body::to_bytes(forwarded.into_body())
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"0123456789", "{name} must forward body");
        let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
            .await
            .expect("lookup");
        assert!(
            matches!(out, LookupOutcome::Miss),
            "{name} must not publish: {out:?}"
        );
    }

    // Multi-range request bypasses storage.
    let mut ranged = make_get_request("/partial-invalid-multi");
    ranged.headers_mut().insert(
        ord("range"),
        http::HeaderValue::from_static("bytes=0-4, 6-9"),
    );
    let key = CacheRequestKey::for_lookup(&ranged, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let response = partial_response("01234", "bytes 0-4/20", "public, max-age=60");
    let forwarded = store_partial(&ranged, &key, &policy, response, &backends).await;
    let body = qpx_http::body::to_bytes(forwarded.into_body())
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"01234");
    let out = lookup(&ranged, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "multi-range must not publish"
    );

    // Multiple Range/If-Range field lines are not silently reduced to the
    // first value, since that would cache a different request's partial.
    for (name, extra_name, extra_value) in [
        ("duplicate-range", "range", "bytes=10-19"),
        ("duplicate-if-range", "if-range", "\"v2\""),
    ] {
        let mut request = get_with_range(
            &format!("/partial-invalid-{name}"),
            "bytes=0-9",
            Some("\"v1\""),
        );
        request.headers_mut().append(
            ord(extra_name),
            http::HeaderValue::from_str(extra_value).unwrap(),
        );
        let key = CacheRequestKey::for_lookup(&request, "http")
            .expect("key")
            .expect("some");
        let response = partial_response("0123456789", "bytes 0-9/20", "public, max-age=60");
        let forwarded = store_partial(&request, &key, &policy, response, &backends).await;
        assert_eq!(
            qpx_http::body::to_bytes(forwarded.into_body())
                .await
                .unwrap()
                .as_ref(),
            b"0123456789"
        );
        let out = lookup(&request, &key, &policy, &backends, &test_revalidations())
            .await
            .expect("lookup");
        assert!(
            matches!(out, LookupOutcome::Miss),
            "{name} must not publish: {out:?}"
        );
    }

    // Non-GET 206 bypasses storage.
    let post = http::Request::builder()
        .method(Method::POST)
        .uri("http://example.com/partial-invalid-post")
        .header(HOST, "example.com")
        .header("range", "bytes=0-9")
        .body(())
        .unwrap();
    let post_req = OwnerRequest::from_http(post);
    let post_key = CacheRequestKey::for_lookup(&post_req, "http")
        .expect("key")
        .expect("some");
    let response = partial_response("0123456789", "bytes 0-9/20", "public, max-age=60");
    let forwarded = store_partial(&post_req, &post_key, &policy, response, &backends).await;
    let body = qpx_http::body::to_bytes(forwarded.into_body())
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"0123456789");
    let out = lookup(
        &post_req,
        &post_key,
        &policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "POST 206 must not publish"
    );
}

#[tokio::test]
async fn weak_if_range_206_never_publishes() {
    let req = get_with_range("/partial-weak-if-range", "bytes=0-9", Some("W/\"v1\""));
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let response = partial_response("0123456789", "bytes 0-9/20", "public, max-age=60");
    let forwarded = store_partial(&req, &key, &policy, response, &backends).await;
    assert_eq!(
        qpx_http::body::to_bytes(forwarded.into_body())
            .await
            .unwrap()
            .as_ref(),
        b"0123456789"
    );
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Miss));
}

#[tokio::test]
async fn multipart_partial_never_publishes() {
    let req = get_with_range("/partial-multipart", "bytes=0-9", None);
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let mut response = partial_response("0123456789", "bytes 0-9/20", "public, max-age=60");
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("Multipart/ByteRanges; boundary=abc"),
    );
    let forwarded = store_partial(&req, &key, &policy, response, &backends).await;
    assert_eq!(
        qpx_http::body::to_bytes(forwarded.into_body())
            .await
            .unwrap()
            .as_ref(),
        b"0123456789"
    );
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Miss));
}

#[tokio::test]
async fn body_size_mismatch_never_publishes() {
    // Declared Content-Length differs from the Content-Range interval.
    let req = get_with_range("/partial-declared-mismatch", "bytes=0-9", None);
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let response = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_RANGE, "bytes 0-9/20")
        .header(CONTENT_LENGTH, "5")
        .body(Body::from("01234"))
        .expect("response");
    let forwarded = store_partial(&req, &key, &policy, response, &backends).await;
    let body = qpx_http::body::to_bytes(forwarded.into_body())
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"01234");
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "declared mismatch must not publish: {out:?}"
    );

    // Declared matches the interval but the actual stream is short.
    let req2 = get_with_range("/partial-actual-mismatch", "bytes=0-9", None);
    let key2 = CacheRequestKey::for_lookup(&req2, "http")
        .expect("key")
        .expect("some");
    let backends2 = backend_map();
    // Content-Length says 10 but only 5 bytes flow; the mirror fails closed
    // while the client stream still forwards what arrived.
    let response2 = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_RANGE, "bytes 0-9/20")
        .header(CONTENT_LENGTH, "10")
        .body(Body::from("01234"))
        .expect("response");
    let forwarded2 = store_partial(&req2, &key2, &policy, response2, &backends2).await;
    let body2 = qpx_http::body::to_bytes(forwarded2.into_body())
        .await
        .unwrap();
    assert_eq!(body2.as_ref(), b"01234");
    // Give the failed writeback a moment to (not) publish.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let out2 = lookup(&req2, &key2, &policy, &backends2, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out2, LookupOutcome::Miss),
        "actual short body must not publish: {out2:?}"
    );
}

#[tokio::test]
async fn missing_content_length_uses_content_range_to_check_stream() {
    let policy = partial_policy();
    let backends = backend_map();
    let req = get_with_range("/partial-no-content-length", "bytes=0-9", None);
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let response = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_RANGE, "bytes 0-9/20")
        .body(Body::from("0123456789"))
        .expect("response without Content-Length");
    store_partial(&req, &key, &policy, response, &backends).await;
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    let hit = match out {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("valid lengthless partial should be stored: {other:?}"),
    };
    assert_eq!(hit.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        qpx_http::body::to_bytes(hit.into_head_and_body().1)
            .await
            .expect("hit body")
            .as_ref(),
        b"0123456789"
    );

    let req = get_with_range("/partial-no-content-length-short", "bytes=0-9", None);
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let response = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_RANGE, "bytes 0-9/20")
        .body(Body::from("01234"))
        .expect("short response without Content-Length");
    let forwarded = store_partial(&req, &key, &policy, response, &backends).await;
    assert_eq!(
        qpx_http::body::to_bytes(forwarded.into_body())
            .await
            .unwrap()
            .as_ref(),
        b"01234"
    );
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "short body without Content-Length must not publish: {out:?}"
    );
}

#[tokio::test]
async fn partial_content_range_exclusion_does_not_store_invalid_206() {
    for (path, cache_control) in [
        (
            "/partial-no-cache-content-range",
            "public, max-age=60, no-cache=\"Content-Range\"",
        ),
        (
            "/partial-private-content-range",
            "public, max-age=60, private=\"Content-Range\"",
        ),
    ] {
        let req = get_with_range(path, "bytes=0-9", None);
        let key = CacheRequestKey::for_lookup(&req, "http")
            .expect("key")
            .expect("some");
        let backends = backend_map();
        let policy = partial_policy();
        let response = partial_response("0123456789", "bytes 0-9/20", cache_control);
        let forwarded = store_partial(&req, &key, &policy, response, &backends).await;
        assert_eq!(forwarded.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(forwarded.headers()[CONTENT_RANGE], "bytes 0-9/20");
        assert_eq!(
            qpx_http::body::to_bytes(forwarded.into_body())
                .await
                .expect("forwarded body")
                .as_ref(),
            b"0123456789"
        );

        let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
            .await
            .expect("lookup");
        assert!(
            matches!(out, LookupOutcome::Miss),
            "a required Content-Range excluded by {cache_control} must not be cached: {out:?}"
        );
    }
}

#[tokio::test]
async fn partial_304_excluding_content_range_serves_once_then_evicts() {
    let req = get_with_range("/partial-304-private-range", "bytes=0-9", Some("\"v1\""));
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let mut stored = partial_response("0123456789", "bytes 0-9/20", "public, max-age=0");
    stored
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    store_partial(&req, &key, &policy, stored, &backends).await;

    let LookupOutcome::Revalidate(state) =
        lookup(&req, &key, &policy, &backends, &test_revalidations())
            .await
            .expect("lookup")
    else {
        panic!("stale partial must revalidate");
    };
    let not_modified = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(
            CACHE_CONTROL,
            "public, max-age=60, private=\"Content-Range\"",
        )
        .header(ETAG, "\"v1\"")
        .body(Body::empty())
        .expect("304");
    let refreshed = crate::store::revalidate_not_modified(
        &req,
        &policy,
        qpx_core::http_message::Response::from_http(not_modified),
        state,
        0,
        &backends,
    )
    .await
    .expect("304 refresh");
    assert_eq!(refreshed.status(), StatusCode::PARTIAL_CONTENT);
    let wire = crate::tests::wire_headers(refreshed.headers());
    assert_eq!(
        wire.get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok()),
        Some("bytes 0-9/20")
    );
    assert_eq!(
        qpx_http::body::to_bytes(refreshed.into_head_and_body().1)
            .await
            .expect("refreshed body")
            .as_ref(),
        b"0123456789"
    );
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup after revalidation");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "a private Content-Range must retire the shared partial after this response: {out:?}"
    );
}

#[tokio::test]
async fn partial_304_preserves_selectors() {
    let req = get_with_range("/partial-304", "bytes=0-9", Some("\"v1\""));
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let mut stored = partial_response("0123456789", "bytes 0-9/20", "public, max-age=0");
    stored
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    store_partial(&req, &key, &policy, stored, &backends).await;

    let revalidations = test_revalidations();
    let LookupOutcome::Revalidate(state) = lookup(&req, &key, &policy, &backends, &revalidations)
        .await
        .expect("lookup")
    else {
        panic!("stale partial must revalidate");
    };
    let not_modified = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(ETAG, "\"v1\"")
        .body(Body::empty())
        .expect("304");
    let refreshed = crate::store::revalidate_not_modified(
        &req,
        &policy,
        qpx_core::http_message::Response::from_http(not_modified),
        state,
        0,
        &backends,
    )
    .await
    .expect("304 refresh");
    assert_eq!(refreshed.status(), StatusCode::PARTIAL_CONTENT);
    // Revalidation with a body refreshes metadata only after delivery.
    let refreshed_body = qpx_http::body::to_bytes(refreshed.into_head_and_body().1)
        .await
        .expect("drain refreshed partial");
    assert_eq!(refreshed_body.as_ref(), b"0123456789");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Exact range still hits after the 304; other ranges still miss.
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    let hit = match out {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("304 must preserve exact partial: {other:?}"),
    };
    assert_eq!(hit.status(), StatusCode::PARTIAL_CONTENT);
    let wire = crate::tests::wire_headers(hit.headers());
    assert_eq!(
        wire.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()),
        Some("bytes 0-9/20")
    );
    let other = get_with_range("/partial-304", "bytes=10-19", Some("\"v1\""));
    let out = lookup(&other, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        matches!(out, LookupOutcome::Miss),
        "other range still miss: {out:?}"
    );
}

#[tokio::test]
async fn exact_range_prefers_newest_date_across_full_and_partial_entries() {
    let now = std::time::SystemTime::now();
    let newer_date = httpdate::fmt_http_date(now - Duration::from_secs(2));
    let older_date = httpdate::fmt_http_date(now - Duration::from_secs(3));

    for full_is_newer in [true, false] {
        for full_first in [true, false] {
            let path = format!("/partial-date-order-{full_is_newer}-{full_first}");
            let full_req = make_get_request(&path);
            let range_req = get_with_range(&path, "bytes=0-4", None);
            let key = CacheRequestKey::for_lookup(&full_req, "http")
                .expect("key")
                .expect("some");
            let backends = backend_map();
            let policy = partial_policy();

            let (full_date, partial_date) = if full_is_newer {
                (newer_date.as_str(), older_date.as_str())
            } else {
                (older_date.as_str(), newer_date.as_str())
            };
            let mut full = make_response(StatusCode::OK, "public, max-age=60", "abcdefghij");
            full.headers_mut().insert(
                DATE,
                http::HeaderValue::from_str(full_date).expect("full Date"),
            );
            let mut partial = partial_response("vwxyz", "bytes 0-4/10", "public, max-age=60");
            partial.headers_mut().insert(
                DATE,
                http::HeaderValue::from_str(partial_date).expect("partial Date"),
            );

            if full_first {
                store_partial(&full_req, &key, &policy, full, &backends).await;
                store_partial(&range_req, &key, &policy, partial, &backends).await;
            } else {
                store_partial(&range_req, &key, &policy, partial, &backends).await;
                store_partial(&full_req, &key, &policy, full, &backends).await;
            }

            let out = lookup(&range_req, &key, &policy, &backends, &test_revalidations())
                .await
                .expect("lookup");
            let hit = match out {
                LookupOutcome::Hit(hit) => hit,
                other => panic!("expected a suitable ranged hit: {other:?}"),
            };
            assert_eq!(hit.status(), StatusCode::PARTIAL_CONTENT);
            let expected_body: &[u8] = if full_is_newer { b"abcde" } else { b"vwxyz" };
            let wire = crate::tests::wire_headers(hit.headers());
            assert_eq!(
                wire.get(DATE).and_then(|value| value.to_str().ok()),
                Some(newer_date.as_str()),
                "full_is_newer={full_is_newer}, full_first={full_first}"
            );
            let body = qpx_http::body::to_bytes(hit.into_head_and_body().1)
                .await
                .expect("body");
            assert_eq!(
                body.as_ref(),
                expected_body,
                "full_is_newer={full_is_newer}, full_first={full_first}"
            );
        }
    }
}

#[tokio::test]
async fn full_200_range_service_is_unchanged() {
    let req = make_get_request("/partial-200-still-slices");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some");
    let backends = backend_map();
    let policy = partial_policy();
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello world");
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    store_partial(&req, &key, &policy, response, &backends).await;

    // Full-body request still hits the 200.
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    let hit = match out {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("expected full 200 hit: {other:?}"),
    };
    assert_eq!(hit.status(), StatusCode::OK);

    // Ranged request still slices the stored 200.
    let mut ranged = make_get_request("/partial-200-still-slices");
    ranged
        .headers_mut()
        .insert(ord("range"), http::HeaderValue::from_static("bytes=6-10"));
    let out = lookup(&ranged, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    let sliced = match out {
        LookupOutcome::Hit(hit) => hit,
        other => panic!("expected sliced 206 from 200: {other:?}"),
    };
    assert_eq!(sliced.status(), StatusCode::PARTIAL_CONTENT);
    let wire = crate::tests::wire_headers(sliced.headers());
    assert_eq!(
        wire.get(CONTENT_RANGE).and_then(|v| v.to_str().ok()),
        Some("bytes 6-10/11")
    );
    let body = qpx_http::body::to_bytes(sliced.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"world");
}
