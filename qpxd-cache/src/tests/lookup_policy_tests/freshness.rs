use super::*;

#[tokio::test]
async fn opaque_qpx_cache_control_on_304_cannot_refresh_a_stored_entry() {
    let request = make_get_request("/opaque-qpx-cache-control-revalidation");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .unwrap()
        .unwrap();
    let backends = backend_map();
    let mut response = make_response(StatusCode::OK, "max-age=0", "body");
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    store_and_drain(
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
    )
    .await
    .expect("store initial response");

    let head = OwnerRequest::from_http(
        http::Request::builder()
            .method(Method::HEAD)
            .uri("http://example.com/opaque-qpx-cache-control-revalidation")
            .header(HOST, "example.com")
            .body(())
            .unwrap(),
    );
    let head_key = CacheRequestKey::for_lookup(&head, "http").unwrap().unwrap();
    let outcome = lookup(
        &head,
        &head_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("stale HEAD lookup");
    let LookupOutcome::Revalidate(state) = outcome else {
        panic!("expected stale entry to revalidate: {outcome:?}");
    };
    let mut not_modified = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(CACHE_CONTROL, "max-age=60")
        .header(ETAG, "\"v1\"")
        .header("qpx-cache-control", "max-age=60")
        .body(Body::empty())
        .expect("304 response");
    not_modified.headers_mut().append(
        http::HeaderName::from_static("qpx-cache-control"),
        http::HeaderValue::from_bytes(b"\xff").expect("opaque targeted field"),
    );
    let refreshed = revalidate_not_modified(
        &head,
        &policy(),
        qpx_core::http_message::Response::from_http(not_modified),
        state,
        0,
        &backends,
    )
    .await
    .expect("revalidate response");
    assert!(
        qpx_http::body::to_bytes(refreshed.into_head_and_body().1)
            .await
            .expect("bodyless revalidation")
            .is_empty()
    );

    let after = lookup(&request, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup after malformed update");
    assert!(
        matches!(after, LookupOutcome::Miss),
        "unexpected outcome: {after:?}"
    );
}

#[tokio::test]
async fn age_header_controls_stored_response_freshness() {
    let cases: &[(Option<&[u8]>, bool)] = &[
        (Some(b"18446744073709551616"), false), // u64 overflow
        (Some(b"18446744073709551615"), false), // u64::MAX
        (Some(b"10"), true),
        (Some(b"10, 999"), true), // RFC 9111 §5.1: use the first list member
        (Some(b" 10 "), true),
        (Some(b"0"), true),
        (None, true),
        (Some(b"invalid"), false),
        (Some(b""), false),
        (Some(b"-1"), false),
        (Some(b"+1"), false),
        (Some(b"\xff"), false), // not representable by HeaderValue::to_str
    ];
    for &(age, fresh) in cases {
        let req = make_get_request("/age-freshness");
        let key = CacheRequestKey::for_lookup(&req, "http")
            .expect("key")
            .expect("some key");
        let mut response = make_response(StatusCode::OK, "public, max-age=60", "body");
        let now = std::time::UNIX_EPOCH + Duration::from_millis(crate::util::now_millis());
        response.headers_mut().insert(
            DATE,
            http::HeaderValue::from_str(&httpdate::fmt_http_date(now)).expect("date"),
        );
        if let Some(age) = age {
            response.headers_mut().insert(
                http::header::AGE,
                http::HeaderValue::from_bytes(age).expect("age header"),
            );
        }
        let backends = backend_map();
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

        let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
            .await
            .expect("lookup");
        if fresh {
            assert!(matches!(out, LookupOutcome::Hit(_)), "Age {age:?}: {out:?}");
        } else {
            assert!(
                matches!(out, LookupOutcome::Miss | LookupOutcome::Revalidate(_)),
                "Age {age:?} must not be served fresh: {out:?}"
            );
        }
    }
}

#[tokio::test]
async fn min_fresh_overflow_does_not_authorize_a_fresh_hit() {
    // A well-formed but overflowing `min-fresh` is a very large freshness
    // requirement (RFC 9111 §1.2.2), never an absent one. Dropping it let an
    // age-10/lifetime-60 entry be served fresh against an effectively infinite
    // remaining-freshness requirement.
    let cases: &[(&str, bool)] = &[
        ("18446744073709551615", false), // u64::MAX in range: still unsatisfiable
        ("18446744073709551616", false), // first overflow: saturates to MAX
        ("999999999999999999999999999999", false), // larger overflow
        ("10", true),                    // ordinary, satisfiable with lifetime 60
        ("100", false),                  // ordinary, unsatisfiable
        ("invalid", true),               // malformed stays absent (existing semantics)
    ];
    for &(min_fresh, fresh) in cases {
        let key_req = make_get_request("/min-fresh-overflow");
        let key = CacheRequestKey::for_lookup(&key_req, "http")
            .expect("key")
            .expect("some key");
        let mut response = make_response(StatusCode::OK, "public, max-age=60", "body");
        let now = std::time::UNIX_EPOCH + Duration::from_millis(crate::util::now_millis());
        response.headers_mut().insert(
            DATE,
            http::HeaderValue::from_str(&httpdate::fmt_http_date(now)).expect("date"),
        );
        let backends = backend_map();
        let _ = store_and_drain(
            &key_req,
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

        let mut req = make_get_request("/min-fresh-overflow");
        req.headers_mut().insert(
            ord("cache-control"),
            http::HeaderValue::from_str(&format!("min-fresh={min_fresh}"))
                .expect("min-fresh header"),
        );
        let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
            .await
            .expect("lookup");
        if fresh {
            assert!(
                matches!(out, LookupOutcome::Hit(_)),
                "min-fresh {min_fresh}: {out:?}"
            );
        } else {
            assert!(
                matches!(out, LookupOutcome::Miss | LookupOutcome::Revalidate(_)),
                "overflowing min-fresh {min_fresh} must not be served fresh: {out:?}"
            );
        }
    }
}

#[tokio::test]
async fn overflowing_cache_control_directives_saturate_across_callers() {
    let mut response_headers = http::HeaderMap::new();
    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static(
            "max-age=18446744073709551616, s-maxage=18446744073709551616, \
             stale-while-revalidate=18446744073709551616, stale-if-error=18446744073709551616",
        ),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(!parsed.invalid_freshness, "overflow is not malformed");
    assert_eq!(parsed.max_age, Some(u64::MAX));
    assert_eq!(parsed.s_maxage, Some(u64::MAX));
    assert_eq!(parsed.stale_while_revalidate, Some(u64::MAX));
    assert_eq!(parsed.stale_if_error, Some(u64::MAX));

    // Malformed values still fail closed / stay absent.
    let mut bad_headers = http::HeaderMap::new();
    bad_headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("max-age=abc"));
    let bad = parse_response_directives(&crate::tests::owned_headers(&bad_headers));
    assert!(bad.invalid_freshness);
    assert_eq!(bad.max_age, None);
}

#[tokio::test]
async fn only_if_cached_does_not_trigger_revalidation() {
    let req = make_get_request("/revalidate-only-if-cached");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "no-cache, max-age=60", "body-a");
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    let backends = backend_map();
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

    let mut only_cached = make_get_request("/revalidate-only-if-cached");
    only_cached.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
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
async fn only_if_cached_conditional_request_returns_miss_without_network() {
    let mut req = make_get_request("/conditional-only-if-cached");
    req.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
    req.headers_mut().insert(
        ord("if-none-match"),
        http::HeaderValue::from_static("\"etag\""),
    );
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::OnlyIfCachedMiss));
}

#[tokio::test]
async fn vary_controls_cache_hits() {
    let mut req = make_get_request("/vary");
    req.headers_mut()
        .insert(ord("accept-language"), http::HeaderValue::from_static("ja"));
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let default_req = make_get_request("/vary");
    let backends = backend_map();
    let now = std::time::SystemTime::now();
    for (request, body, negotiated) in [(&req, "ja", true), (&default_req, "default", false)] {
        let age = if negotiated { 10 } else { 0 };
        let mut response = make_response(StatusCode::OK, "max-age=60", body);
        response.headers_mut().insert(
            DATE,
            http::HeaderValue::from_str(&httpdate::fmt_http_date(now - Duration::from_secs(age)))
                .unwrap(),
        );
        if negotiated {
            response
                .headers_mut()
                .insert(VARY, http::HeaderValue::from_static("accept-language"));
        }
        let stored = store_and_drain(
            request,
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
        assert_eq!(stored.headers().get(CACHE_HEADER).unwrap(), "qpx; fwd=miss");
        if negotiated {
            let out = lookup(
                &default_req,
                &key,
                &policy(),
                &backends,
                &test_revalidations(),
            )
            .await
            .unwrap();
            assert!(matches!(out, LookupOutcome::Miss));
        }
    }
    // A newer default must not hide a matching negotiated representation.
    for (request, expected) in [(&req, "ja"), (&default_req, "default")] {
        let out = lookup(request, &key, &policy(), &backends, &test_revalidations())
            .await
            .unwrap();
        let LookupOutcome::Hit(response) = out else {
            panic!("expected hit: {out:?}")
        };
        assert_eq!(
            qpx_http::body::to_bytes(response.into_head_and_body().1)
                .await
                .unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn cache_control_obs_text_survives_storage_and_304_revalidation() {
    let path = "/cache-control-obs-text";
    let request = make_get_request(path);
    let key = CacheRequestKey::for_lookup(&request, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let policy = policy();
    let initial_policy = http::HeaderValue::from_bytes(b"no-cache, x-note=\"origin\x80\"")
        .expect("obs-text is permitted in a quoted field value");
    let updated_policy = http::HeaderValue::from_bytes(b"no-cache, x-note=\"updated\x80\"")
        .expect("obs-text is permitted in a quoted field value");
    let mut response = make_response(StatusCode::OK, "max-age=60", "body-a");
    response
        .headers_mut()
        .append(CACHE_CONTROL, initial_policy.clone());
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    store_and_drain(
        &request,
        &key,
        &policy,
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

    let state = match lookup(&request, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup")
    {
        LookupOutcome::Revalidate(state) => state,
        outcome => panic!("no-cache must survive cached-head capture: {outcome:?}"),
    };
    let mut revalidation_request = make_get_request(path);
    attach_revalidation_headers(revalidation_request.headers_mut(), &state);

    let mut not_modified = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(ETAG, "\"v1\"")
        .header(CACHE_CONTROL, "max-age=60")
        .body(Body::empty())
        .expect("304");
    not_modified
        .headers_mut()
        .append(CACHE_CONTROL, updated_policy.clone());
    let refreshed = revalidate_not_modified(
        &revalidation_request,
        &policy,
        qpx_core::http_message::Response::from_http(not_modified),
        state,
        0,
        &backends,
    )
    .await
    .expect("revalidate");
    let refreshed_headers = crate::tests::wire_headers(refreshed.headers());
    let refreshed_cache_control = refreshed_headers.get_all(CACHE_CONTROL);
    assert!(
        refreshed_cache_control
            .iter()
            .any(|value| value == updated_policy)
    );
    assert!(
        !refreshed_cache_control
            .iter()
            .any(|value| value == initial_policy)
    );

    let after = lookup(
        &make_get_request(path),
        &key,
        &policy,
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup after 304");
    assert!(
        matches!(after, LookupOutcome::Revalidate(_)),
        "304 Cache-Control no-cache must survive merge: {after:?}"
    );
}

#[tokio::test]
async fn stale_no_cache_entry_replays_weak_match_without_promoting_tag() {
    let mut req = make_get_request("/reval");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "no-cache, max-age=60", "body-a");
    let mut tag = http::HeaderValue::from_bytes(b"W/\"v\xff\"").unwrap();
    tag.set_sensitive(true);
    response.headers_mut().insert(ETAG, tag.clone());

    let backends = backend_map();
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

    let LookupOutcome::Revalidate(conflict) =
        lookup(&req, &key, &policy(), &backends, &test_revalidations())
            .await
            .unwrap()
    else {
        panic!("expected revalidation")
    };
    let wrong = Response::builder()
        .status(304)
        .header(ETAG, "\"other\"")
        .header(CACHE_CONTROL, "max-age=300")
        .body(Body::empty())
        .unwrap();
    let rejected = revalidate_not_modified(
        &req,
        &policy(),
        qpx_core::http_message::Response::from_http(wrong),
        conflict,
        0,
        &backends,
    )
    .await
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_GATEWAY);

    let outcome = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let state = match outcome {
        LookupOutcome::Revalidate(state) => state,
        _ => panic!("expected revalidation"),
    };
    attach_revalidation_headers(req.headers_mut(), &state);
    let validator = req.headers().get(&ord("if-none-match")).unwrap();
    assert_eq!(validator, &tag);
    assert!(validator.is_sensitive());

    let not_modified = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(ETAG, http::HeaderValue::from_bytes(b"\"v\xff\"").unwrap())
        .header(DATE, "Tue, 02 Jan 2024 00:00:00 GMT")
        .body(Body::empty())
        .expect("304");
    let refreshed = revalidate_not_modified(
        &req,
        &policy(),
        qpx_core::http_message::Response::from_http(not_modified),
        state,
        0,
        &backends,
    )
    .await
    .expect("revalidate");
    assert_eq!(refreshed.status(), StatusCode::OK);
    assert_eq!(refreshed.headers().get(&ord("etag")), Some(&tag));
    assert_eq!(
        crate::tests::wire_headers(refreshed.headers())
            .get(CACHE_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("qpx; fwd=stale; fwd-status=304")
    );
}

#[tokio::test]
async fn zero_max_age_entry_revalidates_on_immediate_lookup() {
    // RFC 9111 §4.2: a stored max-age=0 entry is stale at age zero, so even
    // an immediate lookup must revalidate rather than hit.
    let req = make_get_request("/zero");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "max-age=0", "body-a");

    let backends = backend_map();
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

    let outcome = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let LookupOutcome::Revalidate(state) = outcome else {
        panic!("expected revalidation")
    };
    // No validators were available. An unsolicited 304 must not resurrect body-a.
    let mut unsolicited = qpx_core::http_message::Response::new(Body::empty());
    *unsolicited.status_mut() = StatusCode::NOT_MODIFIED;
    let result = revalidate_not_modified(&req, &policy(), unsolicited, state, 0, &backends)
        .await
        .unwrap();
    assert_eq!(result.status(), StatusCode::BAD_GATEWAY);
}
