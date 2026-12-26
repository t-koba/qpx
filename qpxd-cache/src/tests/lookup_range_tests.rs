use super::*;

#[tokio::test]
async fn lookup_serves_single_range_from_cache() {
    let req = make_get_request("/range-hit");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello world");
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_bytes(b"\"v\xff\"").unwrap());
    response.headers_mut().insert(
        LAST_MODIFIED,
        http::HeaderValue::from_static("Tue, 02 Jan 2024 00:00:00 GMT"),
    );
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

    let mut ranged = make_get_request("/range-hit");
    ranged
        .headers_mut()
        .insert(ord("range"), http::HeaderValue::from_static("bytes=6-10"));
    ranged.headers_mut().insert(
        ord("if-range"),
        http::HeaderValue::from_bytes(b"\"v\xff\"").unwrap(),
    );
    let out = lookup(&ranged, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok()),
        Some("bytes 6-10/11")
    );
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"world");
}

/// RFC 9110 §14.2: Range applies only when the response without Range would
/// be 200 OK. A cached 404 must stay a 404 with its full body, not become a
/// 206 carrying a slice of the error page.
#[tokio::test]
async fn lookup_ignores_range_for_cached_not_found() {
    let req = make_get_request("/cached-404-range");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::NOT_FOUND, "public, max-age=60", "missing");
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

    let mut ranged = make_get_request("/cached-404-range");
    ranged
        .headers_mut()
        .insert(ord("range"), http::HeaderValue::from_static("bytes=0-1"));
    let out = lookup(&ranged, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_RANGE)
            .is_none()
    );
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"missing");
}

#[tokio::test]
async fn lookup_ignores_range_for_head_requests() {
    let req = make_get_request("/head-range");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "hello world");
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

    let mut ranged = make_head_request("/head-range");
    ranged
        .headers_mut()
        .insert(ord("range"), http::HeaderValue::from_static("bytes=6-10"));
    let out = lookup(&ranged, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_RANGE)
            .is_none()
    );
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert!(body.is_empty());
}

#[tokio::test]
async fn lookup_returns_412_for_if_match_miss() {
    let req = make_get_request("/if-match");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello");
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

    let mut conditional = make_get_request("/if-match");
    conditional
        .headers_mut()
        .insert(ord("if-match"), http::HeaderValue::from_static("\"v2\""));
    let out = lookup(
        &conditional,
        &key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn lookup_if_match_takes_precedence_over_if_unmodified_since() {
    let req = make_get_request("/if-match-precedence");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello");
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_static("\"v1\""));
    response.headers_mut().insert(
        LAST_MODIFIED,
        http::HeaderValue::from_static("Tue, 02 Jan 2024 00:00:00 GMT"),
    );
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

    for (if_match, expected_status) in [
        (Some("\"v1\""), StatusCode::OK),
        (Some("*"), StatusCode::OK),
        (Some("\"v2\""), StatusCode::PRECONDITION_FAILED),
        (None, StatusCode::PRECONDITION_FAILED),
    ] {
        let mut conditional = make_get_request("/if-match-precedence");
        if let Some(if_match) = if_match {
            conditional
                .headers_mut()
                .insert(ord("if-match"), http::HeaderValue::from_static(if_match));
        }
        conditional.headers_mut().insert(
            ord("if-unmodified-since"),
            http::HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
        );
        let out = lookup(
            &conditional,
            &key,
            &policy(),
            &backends,
            &test_revalidations(),
        )
        .await
        .expect("lookup");
        let response = match out {
            LookupOutcome::Hit(response) => response,
            _ => panic!("expected cache hit"),
        };
        assert_eq!(response.status(), expected_status, "If-Match: {if_match:?}");
    }
}

#[tokio::test]
async fn lookup_parses_comma_containing_entity_tag_lists() {
    let req = make_get_request("/etag-comma");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello");
    response
        .headers_mut()
        .insert(ETAG, http::HeaderValue::from_bytes(b"\"a,\xff\"").unwrap());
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

    for (name, value, expected_status) in [
        ("if-match", b"\"a,\xff\"".as_slice(), StatusCode::OK),
        ("if-match", b"\"missing,tag\", \"a,\xff\"", StatusCode::OK),
        ("if-match", b"W/\"a,\xff\"", StatusCode::PRECONDITION_FAILED),
        ("if-match", b"*", StatusCode::OK),
        ("if-none-match", b"\"a,\xff\"", StatusCode::NOT_MODIFIED),
        ("if-none-match", b"W/\"a,\xff\"", StatusCode::NOT_MODIFIED),
        (
            "if-none-match",
            b"\"missing,tag\", W/\"a,\xff\"",
            StatusCode::NOT_MODIFIED,
        ),
        ("if-none-match", b"*", StatusCode::NOT_MODIFIED),
    ] {
        let mut conditional = make_get_request("/etag-comma");
        conditional
            .headers_mut()
            .insert(ord(name), http::HeaderValue::from_bytes(value).unwrap());
        let out = lookup(
            &conditional,
            &key,
            &policy(),
            &backends,
            &test_revalidations(),
        )
        .await
        .expect("lookup");
        let response = match out {
            LookupOutcome::Hit(response) => response,
            _ => panic!("expected cache hit"),
        };
        assert_eq!(response.status(), expected_status, "{name}: {value:?}");
    }

    let mut repeated = make_get_request("/etag-comma");
    repeated.headers_mut().append(
        ord("if-none-match"),
        http::HeaderValue::from_static("W/\"missing,tag\""),
    );
    repeated.headers_mut().append(
        ord("if-none-match"),
        http::HeaderValue::from_bytes(b"W/\"a,\xff\"").unwrap(),
    );
    let out = lookup(&repeated, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn lookup_returns_416_for_unsatisfiable_range() {
    let req = make_get_request("/range-miss");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let response = make_response(StatusCode::OK, "public, max-age=60", "hello");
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

    let mut ranged = make_get_request("/range-miss");
    ranged
        .headers_mut()
        .insert(ord("range"), http::HeaderValue::from_static("bytes=99-120"));
    let out = lookup(&ranged, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok()),
        Some("bytes */5")
    );
}

#[tokio::test]
async fn if_range_mismatch_falls_back_to_full_response() {
    let req = make_get_request("/if-range-date");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "hello");
    response.headers_mut().insert(
        LAST_MODIFIED,
        http::HeaderValue::from_static("Tue, 02 Jan 2024 00:00:00 GMT"),
    );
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

    let mut ranged = make_get_request("/if-range-date");
    ranged
        .headers_mut()
        .insert(ord("range"), http::HeaderValue::from_static("bytes=0-1"));
    ranged.headers_mut().insert(
        ord("if-range"),
        http::HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
    );
    ranged.headers_mut().insert(
        ord("if-unmodified-since"),
        http::HeaderValue::from_static("Tue, 02 Jan 2024 00:00:00 GMT"),
    );
    let out = lookup(&ranged, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::OK);
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"hello");
}

const DATE_TEST_PATH: &str = "/if-range-date";
const MODIFIED_DATE: &str = "Tue, 02 Jan 2024 00:00:00 GMT";
const ORIGIN_DATE: &str = "Tue, 02 Jan 2024 00:00:01 GMT";
const RECEIPT_DATE: &str = "Tue, 02 Jan 2024 00:00:02 GMT";
const REFRESHED_DATE: &str = "Tuesday, 02-Jan-24 00:00:03 GMT";
const DATE_TEST_CACHE_CONTROL: &str = "public, max-age=1000000000";

async fn store_dated_representation(
    dates: &[&str],
    connection: Option<&str>,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
) -> CacheRequestKey {
    let req = make_get_request(DATE_TEST_PATH);
    let key = CacheRequestKey::for_lookup(&req, "http").unwrap().unwrap();
    let mut response = make_response(StatusCode::OK, DATE_TEST_CACHE_CONTROL, "hello");
    response
        .headers_mut()
        .insert(LAST_MODIFIED, MODIFIED_DATE.parse().unwrap());
    for date in dates {
        response.headers_mut().append(DATE, date.parse().unwrap());
    }
    if let Some(connection) = connection {
        response
            .headers_mut()
            .insert("connection", connection.parse().unwrap());
    }
    let receipt_ms = crate::freshness::parse_http_date_secs(RECEIPT_DATE).unwrap() * 1000;
    store_and_drain_at(
        &req,
        &key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        backends,
        receipt_ms,
    )
    .await
    .expect("store");
    key
}

async fn assert_dated_range_hit(
    key: &CacheRequestKey,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    if_range: &str,
    expected_date: &str,
    partial: bool,
) {
    let mut ranged = make_get_request(DATE_TEST_PATH);
    ranged
        .headers_mut()
        .insert(ord("range"), "bytes=0-1".parse().unwrap());
    ranged
        .headers_mut()
        .insert(ord("if-range"), if_range.parse().unwrap());
    let LookupOutcome::Hit(hit) = lookup(&ranged, key, &policy(), backends, &test_revalidations())
        .await
        .expect("lookup")
    else {
        panic!("expected cache hit");
    };
    let (status, body): (_, &[u8]) = if partial {
        (StatusCode::PARTIAL_CONTENT, b"he")
    } else {
        (StatusCode::OK, b"hello")
    };
    assert_eq!(hit.status(), status);
    assert_eq!(wire_headers(hit.headers())[DATE], expected_date);
    assert_eq!(
        qpx_http::body::to_bytes(hit.into_head_and_body().1)
            .await
            .unwrap(),
        body
    );
}

#[tokio::test(start_paused = true)]
async fn if_range_later_date_falls_back_to_full_response() {
    let backends = backend_map();
    let key = store_dated_representation(&[ORIGIN_DATE], None, &backends).await;
    assert_dated_range_hit(&key, &backends, ORIGIN_DATE, ORIGIN_DATE, false).await;
}

#[tokio::test(start_paused = true)]
async fn if_range_equal_date_serves_partial_response() {
    let backends = backend_map();
    let key = store_dated_representation(&[ORIGIN_DATE], None, &backends).await;
    assert_dated_range_hit(&key, &backends, MODIFIED_DATE, ORIGIN_DATE, true).await;
}

#[tokio::test(start_paused = true)]
async fn if_range_equal_date_without_date_falls_back_to_full_response() {
    let backends = backend_map();
    let key = store_dated_representation(&[], None, &backends).await;
    assert_dated_range_hit(&key, &backends, MODIFIED_DATE, RECEIPT_DATE, false).await;
}

#[tokio::test(start_paused = true)]
async fn if_range_equal_date_with_unusable_date_falls_back_to_full_response() {
    for (dates, connection) in [
        (&["not a date"][..], None),
        (&[ORIGIN_DATE, ORIGIN_DATE][..], None),
        (&[ORIGIN_DATE][..], Some("keep-alive, DaTe")),
    ] {
        let backends = backend_map();
        let key = store_dated_representation(dates, connection, &backends).await;
        assert_dated_range_hit(&key, &backends, MODIFIED_DATE, RECEIPT_DATE, false).await;
    }
}

#[tokio::test(start_paused = true)]
async fn if_range_equal_date_with_same_date_falls_back_to_full_response() {
    let backends = backend_map();
    let key = store_dated_representation(&[MODIFIED_DATE], None, &backends).await;
    assert_dated_range_hit(&key, &backends, MODIFIED_DATE, MODIFIED_DATE, false).await;
}

#[tokio::test(start_paused = true)]
async fn if_range_equal_date_with_earlier_date_falls_back_to_full_response() {
    let earlier_date = "Mon, 01 Jan 2024 23:59:59 GMT";
    let backends = backend_map();
    let key = store_dated_representation(&[earlier_date], None, &backends).await;
    assert_dated_range_hit(&key, &backends, MODIFIED_DATE, earlier_date, false).await;
}

#[tokio::test(start_paused = true)]
async fn if_range_date_provenance_survives_304_revalidation() {
    const REVALIDATION_RECEIPT_DATE: &str = "Tue, 02 Jan 2024 00:00:04 GMT";
    let response_time_ms =
        crate::freshness::parse_http_date_secs(REVALIDATION_RECEIPT_DATE).unwrap() * 1000;
    for (updates, connection, expected_date, trusted) in [
        (&[][..], None, REVALIDATION_RECEIPT_DATE, false),
        // A valid non-canonical origin Date is preserved byte-for-byte.
        (&[REFRESHED_DATE][..], None, REFRESHED_DATE, true),
        // A nominated Date is discarded before supplying the receipt Date.
        (
            &[REFRESHED_DATE][..],
            Some("keep-alive, DaTe"),
            REVALIDATION_RECEIPT_DATE,
            false,
        ),
        (&["not a date"][..], None, REVALIDATION_RECEIPT_DATE, false),
        (
            &[REFRESHED_DATE, REFRESHED_DATE][..],
            None,
            REVALIDATION_RECEIPT_DATE,
            false,
        ),
    ] {
        let backends = backend_map();
        let key = store_dated_representation(&[ORIGIN_DATE], None, &backends).await;
        // HEAD forces revalidation with no body producer; the metadata update
        // completes before the subsequent ranged GET.
        let head = OwnerRequest::from_http(
            http::Request::builder()
                .method(Method::HEAD)
                .uri("http://example.com/if-range-date")
                .header(HOST, "example.com")
                .header(CACHE_CONTROL, "no-cache")
                .body(())
                .unwrap(),
        );
        let revalidations = test_revalidations();
        let get_state = || async {
            let LookupOutcome::Revalidate(state) =
                lookup(&head, &key, &policy(), &backends, &revalidations)
                    .await
                    .expect("lookup")
            else {
                panic!("expected forced revalidation");
            };
            state
        };
        let mut response = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(LAST_MODIFIED, MODIFIED_DATE);
        for date in updates {
            response = response.header(DATE, *date);
        }
        if let Some(connection) = connection {
            response = response.header("connection", connection);
        }
        revalidate_not_modified_at(
            &head,
            &policy(),
            qpx_core::http_message::Response::from_http(response.body(Body::empty()).unwrap()),
            get_state().await,
            CacheRevalidationTiming {
                response_time_ms,
                response_delay_secs: 0,
            },
            &backends,
        )
        .await
        .expect("refresh");
        let updated = get_state().await.envelope;
        assert_eq!(updated.date(), Some(expected_date));
        assert_eq!(updated.date_is_origin, trusted);
        assert_dated_range_hit(&key, &backends, MODIFIED_DATE, expected_date, trusted).await;
    }
}

#[tokio::test]
async fn lookup_ignores_if_none_match_for_cached_not_found() {
    let mut req = make_get_request("/cached-404-condition");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let _ = store_and_drain(
        &req,
        &key,
        &policy(),
        make_response(StatusCode::NOT_FOUND, "public, max-age=60", "missing"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    req.headers_mut()
        .insert(ord("if-none-match"), http::HeaderValue::from_static("*"));
    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let LookupOutcome::Hit(response) = out else {
        panic!("expected cache hit");
    };
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"missing");

    // The same status guard applies to state-changing preconditions: a
    // cached 404 must not be replaced by a synthetic 412 either.
    req.headers_mut().remove(&ord("if-none-match"));
    req.headers_mut()
        .insert(ord("if-match"), http::HeaderValue::from_static("\"nope\""));
    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    let LookupOutcome::Hit(response) = out else {
        panic!("expected cache hit");
    };
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
