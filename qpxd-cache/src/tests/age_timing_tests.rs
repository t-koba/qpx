use super::*;
use crate::util::TEST_WALL_CLOCK;
use http::header::AGE;
use tokio::time::Instant;

const RECEIPT_MS: u64 = 1_700_000_000_000;
const WAIT: Duration = Duration::from_secs(5);
const PATH: &str = "/delayed-cache";

async fn delayed_cache() -> (Arc<MockBackend>, HashMap<String, Arc<dyn CacheBackend>>) {
    let backend = Arc::new(MockBackend {
        stream_open_delay: WAIT,
        put_delay: WAIT,
        ..MockBackend::new()
    });
    let backends = HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
    let request = make_get_request(PATH);
    let namespace = cache_namespace(&policy(), "default");
    let key = CacheRequestKey::for_lookup(&request, "http")
        .unwrap()
        .unwrap();
    // Seed a current-generation object, not a legacy entry whose replay also
    // migrates its stored body. Fixture writes happen before the clock starts.
    let primary = key.primary_hash();
    let variant = crate::vary::representation_storage_key(&variant_storage_key(&primary, &[]));
    let envelope = CachedResponseEnvelope {
        status: 200,
        headers: crate::types::CachedHeaders::from_pairs(vec![(
            "cache-control".into(),
            "max-age=4".into(),
        )]),
        date_is_origin: false,
        body: CachedBody::default(),
        body_len: 4,
        stored_at_ms: RECEIPT_MS,
        initial_age_secs: 0,
        response_delay_secs: 0,
        freshness_lifetime_secs: 4,
        vary_headers: vec![],
        vary_values: vec![],
        response_directives: Default::default(),
        response_header_values: Default::default(),
    };
    let index = VariantIndex {
        variants: vec![variant.clone()],
        ..VariantIndex::default()
    };
    for (key, bytes) in [
        (
            index_storage_key(&primary),
            serde_json::to_vec(&index).unwrap(),
        ),
        (cache_body_storage_key(&variant), b"body".to_vec()),
        (variant, encode_cached_response_metadata(&envelope).unwrap()),
    ] {
        backend.put(&namespace, &key, &bytes, 60).await.unwrap();
    }
    (backend, backends)
}

#[tokio::test(start_paused = true)]
async fn streamed_hit_age_and_ttl_include_open_wait_without_reclassifying() {
    let (_, backends) = delayed_cache().await;
    let request = make_get_request(PATH);
    let key = CacheRequestKey::for_lookup(&request, "http")
        .unwrap()
        .unwrap();
    TEST_WALL_CLOCK
        .scope((RECEIPT_MS, Instant::now()), async {
            let LookupOutcome::Hit(response) =
                lookup(&request, &key, &policy(), &backends, &test_revalidations())
                    .await
                    .unwrap()
            else {
                panic!("should serve the hit selected before the stream open");
            };
            assert_eq!(response.headers().get(&ord(AGE.as_str())).unwrap(), "5");
            assert_eq!(
                response.headers().get(&ord(CACHE_HEADER)).unwrap(),
                "qpx; hit; ttl=0"
            );
            let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
                .await
                .unwrap();
            assert_eq!(body, "body");
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn revalidated_replay_age_includes_open_or_refresh_wait() {
    for (mut request, expected_status, expected_body) in [
        (make_get_request(PATH), StatusCode::OK, "body"),
        (make_head_request(PATH), StatusCode::OK, ""),
        (
            make_get_request(PATH),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "",
        ),
    ] {
        let (backend, backends) = delayed_cache().await;
        let policy = policy();
        request.headers_mut().insert(
            ord("cache-control"),
            http::HeaderValue::from_static("no-cache"),
        );
        if expected_status == StatusCode::RANGE_NOT_SATISFIABLE {
            request
                .headers_mut()
                .insert(ord("range"), http::HeaderValue::from_static("bytes=10-"));
        }
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        TEST_WALL_CLOCK
            .scope((RECEIPT_MS, Instant::now()), async {
                let LookupOutcome::Revalidate(state) =
                    lookup(&request, &key, &policy, &backends, &test_revalidations())
                        .await
                        .unwrap()
                else {
                    panic!("expected forced revalidation");
                };
                let body_key = MockBackend::key(
                    &cache_namespace(&policy, "default"),
                    &cache_body_storage_key(&state.variant_key),
                );
                let upstream = Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(AGE, "3")
                    .header(CACHE_CONTROL, "max-age=60")
                    .body(Body::empty())
                    .unwrap();
                let response = revalidate_not_modified_at(
                    &request,
                    &policy,
                    qpx_core::http_message::Response::from_http(upstream),
                    state,
                    CacheRevalidationTiming {
                        response_time_ms: RECEIPT_MS,
                        response_delay_secs: 2,
                        body_read_timeout: Duration::from_secs(1),
                    },
                    &backends,
                )
                .await
                .unwrap();
                assert_eq!(response.status(), expected_status);
                assert_eq!(
                    response.headers().get(&ord(AGE.as_str())).unwrap(),
                    "10",
                    "{} {expected_status}",
                    request.method()
                );
                assert_eq!(
                    response.headers().get(&ord(CACHE_HEADER)).unwrap(),
                    "qpx; fwd=stale; fwd-status=304"
                );
                assert_eq!(
                    backend.get_log().contains(&body_key),
                    !expected_body.is_empty()
                );
                let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
                    .await
                    .unwrap();
                assert_eq!(body, expected_body);
            })
            .await;
    }
}
