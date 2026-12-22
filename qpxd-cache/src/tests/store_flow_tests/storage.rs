use super::*;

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
