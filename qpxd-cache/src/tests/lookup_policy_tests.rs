use super::*;

const CDN_POLICY_HEADER: &str = "cdn-cache-control";

#[tokio::test]
async fn cdn_cache_control_targeting_controls_storage_and_lookup() {
    for (target_cdn, cache_control, cdn, hit) in [
        (false, "max-age=60", "no-store, no-cache", true),
        (true, "max-age=60", "no-store, no-cache", false),
        (true, "no-store, max-age=0", "max-age=60", true),
    ] {
        let request = make_get_request("/cdn-policy");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let policy = CachePolicyConfig {
            target_cdn_cache_control: target_cdn,
            ..policy()
        };
        let backends = backend_map();
        let mut response = make_response(StatusCode::OK, cache_control, "body");
        response
            .headers_mut()
            .insert(CDN_POLICY_HEADER, cdn.parse().unwrap());
        let forwarded = store_and_drain(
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
        .unwrap();
        assert_eq!(forwarded.headers()[CDN_POLICY_HEADER], cdn);

        let registry = test_revalidations();
        let outcome = lookup(&request, &key, &policy, &backends, &registry)
            .await
            .unwrap();
        if hit {
            let LookupOutcome::Hit(response) = outcome else {
                panic!("expected hit with CDN targeting {target_cdn}: {outcome:?}");
            };
            assert_eq!(
                response.headers().get(&ord(CDN_POLICY_HEADER)).unwrap(),
                cdn
            );
        } else {
            assert!(matches!(outcome, LookupOutcome::Miss), "{outcome:?}");
        }
        if target_cdn && hit {
            // Even if a configured name points at the other policy's exact
            // namespace, its stored freshness must not be used by this cache.
            let generic = CachePolicyConfig {
                target_cdn_cache_control: false,
                namespace: Some(cache_namespace(&policy, "default")),
                ..policy
            };
            assert!(matches!(
                lookup(&request, &key, &generic, &backends, &registry)
                    .await
                    .unwrap(),
                LookupOutcome::Miss
            ));
        }
    }
}

#[tokio::test]
async fn cdn_cache_control_targeting_is_retained_during_304_revalidation() {
    for target_cdn in [false, true] {
        let request = make_get_request("/cdn-revalidation");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let policy = CachePolicyConfig {
            target_cdn_cache_control: target_cdn,
            ..policy()
        };
        let backends = backend_map();
        let mut response = make_response(StatusCode::OK, "max-age=0", "body");
        response
            .headers_mut()
            .insert(ETAG, "\"v1\"".parse().unwrap());
        response
            .headers_mut()
            .insert(CDN_POLICY_HEADER, "no-cache, max-age=60".parse().unwrap());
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
        .unwrap();

        // HEAD revalidates the cached GET without asynchronous body delivery.
        let head = OwnerRequest::from_http(
            http::Request::builder()
                .method(Method::HEAD)
                .uri("http://example.com/cdn-revalidation")
                .header(HOST, "example.com")
                .body(())
                .unwrap(),
        );
        let head_key = CacheRequestKey::for_lookup(&head, "http").unwrap().unwrap();
        let registry = test_revalidations();
        let outcome = lookup(&head, &head_key, &policy, &backends, &registry)
            .await
            .unwrap();
        let LookupOutcome::Revalidate(state) = outcome else {
            panic!("expected revalidation with CDN targeting {target_cdn}: {outcome:?}");
        };

        let mut not_modified = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(CACHE_CONTROL, "max-age=60")
            .header(CDN_POLICY_HEADER, "no-store")
            .body(Body::empty())
            .unwrap();
        let opaque = http::HeaderValue::from_bytes(b"\xff").unwrap();
        if !target_cdn {
            not_modified
                .headers_mut()
                .append(CDN_POLICY_HEADER, opaque.clone());
        }
        let refreshed = revalidate_not_modified(
            &head,
            &policy,
            qpx_core::http_message::Response::from_http(not_modified),
            state,
            0,
            &backends,
        )
        .await
        .unwrap();
        assert_eq!(
            refreshed.headers().get(&ord(CDN_POLICY_HEADER)).unwrap(),
            "no-store"
        );
        let after = lookup(&request, &key, &policy, &backends, &registry)
            .await
            .unwrap();
        if target_cdn {
            assert!(matches!(after, LookupOutcome::Miss), "{after:?}");
        } else {
            let LookupOutcome::Hit(response) = after else {
                panic!("expected refreshed generic hit: {after:?}");
            };
            assert!(
                response
                    .headers()
                    .get_all(&ord(CDN_POLICY_HEADER))
                    .eq([&http::HeaderValue::from_static("no-store"), &opaque,])
            );
        }
    }
}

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
    let mut response = make_response(StatusCode::OK, "max-age=60", "hello");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("accept-language"));
    let backends = backend_map();

    let stored = store_and_drain(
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
        stored
            .headers()
            .get(CACHE_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("qpx; fwd=miss")
    );

    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    if !matches!(out, LookupOutcome::Hit(_)) {
        eprintln!("OUTCOME_DEBUG {:?}", out);
    }
    assert!(matches!(out, LookupOutcome::Hit(_)));

    let mut miss_req = make_get_request("/vary");
    miss_req
        .headers_mut()
        .insert(ord("accept-language"), http::HeaderValue::from_static("en"));
    let miss_key = CacheRequestKey::for_lookup(&miss_req, "http")
        .expect("key")
        .expect("some key");
    let out = lookup(
        &miss_req,
        &miss_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(matches!(out, LookupOutcome::Miss));
}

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
async fn stale_no_cache_entry_revalidates_and_updates() {
    let mut req = make_get_request("/reval");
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

    let outcome = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let state = match outcome {
        LookupOutcome::Revalidate(state) => state,
        _ => panic!("expected revalidation"),
    };
    attach_revalidation_headers(req.headers_mut(), &state);
    assert!(req.headers().contains_key(&ord("if-none-match")));

    let not_modified = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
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
    assert!(matches!(outcome, LookupOutcome::Revalidate(_)));
}

#[tokio::test]
async fn authorization_public_without_vary_is_not_shared_across_credentials() {
    let mut req_a = make_get_request("/auth-no-vary");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "private-a");
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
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
    let mut req_b = make_get_request("/auth-no-vary");
    req_b.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer B"),
    );
    let out = lookup(&req_b, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out, LookupOutcome::Hit(_)),
        "public Authorization response without Vary: Authorization must not be served across credentials"
    );
}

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
async fn authorization_public_with_vary_authorization_is_partitioned() {
    let mut req_a = make_get_request("/auth-vary");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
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
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_same, LookupOutcome::Hit(_)));
    let mut req_b = make_get_request("/auth-vary");
    req_b.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer B"),
    );
    let out_other = lookup(&req_b, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_other, LookupOutcome::Miss));
}

#[tokio::test]
async fn authorization_without_vary_opt_out_restores_shared_storage() {
    let mut req_a = make_get_request("/auth-opt-out");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "shared");
    let backends = backend_map();
    let mut p = policy();
    p.allow_authorization_without_vary_store = true;
    let _ = store_and_drain(
        &req_a,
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
    let mut req_b = make_get_request("/auth-opt-out");
    req_b.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer B"),
    );
    let out = lookup(&req_b, &key, &p, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::Hit(_)));
}

#[tokio::test]
async fn authorization_proxy_revalidate_alone_is_not_storable() {
    // RFC 9111 §3.5: proxy-revalidate alone does not grant shared storage
    // permission for Authorization-bearing requests. Even the identical
    // credential must miss.
    let mut req_a = make_get_request("/auth-proxy-revalidate");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "max-age=60, proxy-revalidate", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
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
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out_same, LookupOutcome::Hit(_)),
        "proxy-revalidate alone must not unlock Authorization shared storage"
    );
}

#[tokio::test]
async fn authorization_proxy_revalidate_alone_opt_out_still_misses() {
    // The no-Vary opt-out cannot bypass the RFC 9111 §3.5 storage gate.
    let mut req_a = make_get_request("/auth-proxy-revalidate-opt-out");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "max-age=60, proxy-revalidate", "private-a");
    let backends = backend_map();
    let mut p = policy();
    p.allow_authorization_without_vary_store = true;
    let _ = store_and_drain(
        &req_a,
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
    let out = lookup(&req_a, &key, &p, &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out, LookupOutcome::Hit(_)),
        "opt-out must not bypass the RFC 9111 §3.5 Authorization storage gate"
    );
}

#[tokio::test]
async fn authorization_must_revalidate_with_argument_does_not_grant_storage() {
    let mut req_a = make_get_request("/auth-must-revalidate-argument");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(
        StatusCode::OK,
        "max-age=60, must-revalidate=invalid",
        "private-a",
    );
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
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
    let out = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(
        !matches!(out, LookupOutcome::Hit(_)),
        "a valued must-revalidate must not satisfy the Authorization storage exception"
    );
}

#[tokio::test]
async fn authorization_must_revalidate_with_vary_is_partitioned_hit() {
    // Positive control: bare must-revalidate grants §3.5 permission; Vary partitions.
    let mut req_a = make_get_request("/auth-must-revalidate");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "max-age=60, must-revalidate", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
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
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_same, LookupOutcome::Hit(_)));
}

#[tokio::test]
async fn authorization_s_maxage_with_vary_is_partitioned_hit() {
    // Positive control: s-maxage grants §3.5 permission; Vary partitions.
    let mut req_a = make_get_request("/auth-s-maxage");
    req_a.headers_mut().insert(
        ord("authorization"),
        http::HeaderValue::from_static("Bearer A"),
    );
    let key = CacheRequestKey::for_lookup(&req_a, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "max-age=60, s-maxage=60", "private-a");
    response
        .headers_mut()
        .insert(VARY, http::HeaderValue::from_static("Authorization"));
    let backends = backend_map();
    let _ = store_and_drain(
        &req_a,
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
    let out_same = lookup(&req_a, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out_same, LookupOutcome::Hit(_)));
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
