use super::*;
use bytes::Bytes;
use cache::{CacheWritebackAdmission, CachedBodyStream, InFlightLookups, RequestCollapseJoin};
use qpx_http::body::to_bytes;
use std::sync::Mutex;
use tokio::sync::mpsc;

// Use the default split-object put_response to observe its body write as well
// as each metadata/index write. One namespace is enough for this fixture.
struct RecordingBackend {
    objects: Mutex<HashMap<String, Bytes>>,
    writes: mpsc::UnboundedSender<String>,
}

#[async_trait::async_trait]
impl CacheBackend for RecordingBackend {
    async fn get(&self, _ns: &str, key: &str) -> Result<Option<Bytes>> {
        Ok(self.objects.lock().unwrap().get(key).cloned())
    }

    async fn get_many(&self, _ns: &str, keys: &[String]) -> Result<Vec<Option<Bytes>>> {
        let objects = self.objects.lock().unwrap();
        Ok(keys.iter().map(|key| objects.get(key).cloned()).collect())
    }

    async fn get_object_stream(
        &self,
        ns: &str,
        key: &str,
        expected_len: u64,
        range: Option<(u64, u64)>,
    ) -> Result<Option<CachedBodyStream>> {
        assert!(range.is_none());
        Ok(self.get(ns, key).await?.map(|bytes| {
            assert_eq!(bytes.len() as u64, expected_len);
            CachedBodyStream::from_body_for_backend(expected_len, Body::from(bytes))
        }))
    }

    async fn put(&self, _ns: &str, key: &str, bytes: &[u8], _ttl: u64) -> Result<()> {
        self.objects
            .lock()
            .unwrap()
            .insert(key.into(), Bytes::copy_from_slice(bytes));
        self.writes.send(key.into()).unwrap();
        Ok(())
    }

    async fn put_object_stream(
        &self,
        ns: &str,
        key: &str,
        body: Body,
        max_body_bytes: usize,
        timeout: Duration,
        ttl: u64,
    ) -> Result<u64> {
        let body = tokio::time::timeout(timeout, to_bytes(body)).await??;
        assert!(body.len() <= max_body_bytes);
        self.put(ns, key, &body, ttl).await?;
        Ok(body.len() as u64)
    }

    async fn delete(&self, _ns: &str, key: &str) -> Result<()> {
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn dateless_304_revalidates_at_response_receipt() {
    let (writes, mut written) = mpsc::unbounded_channel();
    let backend: Arc<dyn CacheBackend> = Arc::new(RecordingBackend {
        objects: Mutex::default(),
        writes,
    });
    let backends = HashMap::from([("test".into(), backend.clone())]);
    let policy: CachePolicyConfig =
        serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"})).unwrap();
    let request = OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .body(())
            .unwrap(),
    );
    let key = CacheRequestKey::for_lookup(&request, "http")
        .unwrap()
        .unwrap();
    let admission = CacheWritebackAdmission::with_default_capacity();
    let timeout = Duration::from_secs(5);
    let revalidations = Arc::new(cache::InFlightRevalidations::with_default_shards());

    // Fix the receipt in the recent past so a later wall-clock sample fails
    // the timestamp assertion while a normal lookup can still find it fresh.
    let response_time_ms = qpx_http::now_millis() - 120_000;
    let old_time_ms = response_time_ms - 3_600_000;
    let date_at = |ms| httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_millis(ms));
    let previous_date = date_at(old_time_ms);
    let stored = cache::maybe_store_at(
        &request,
        &key,
        &policy,
        Response::from_http(
            http::Response::builder()
                .header("cache-control", "public, max-age=1")
                .header("date", &previous_date)
                .header("last-modified", &previous_date)
                .header("etag", "\"asset\"")
                .header("age", "7")
                .body(Body::from("asset"))
                .unwrap(),
        ),
        old_time_ms,
        cache::CacheStoreContext {
            timing: cache::CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: timeout,
                request_collapse_guard: None,
            },
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    to_bytes(stored.into_head_and_body().1).await.unwrap();
    tokio::time::timeout(timeout, async {
        let index_key = format!("idx:{}", key.primary_hash());
        while written.recv().await.unwrap() != index_key {}
    })
    .await
    .expect("cache writeback published the stale entry");

    // HEAD can refresh the stored GET without starting an asynchronous body
    // producer to publish the update.
    let mut head = clone_request_head_for_revalidation(&request);
    *head.method_mut() = http::Method::HEAD;
    let LookupOutcome::Revalidate(state) =
        cache::lookup(&head, &key, &policy, &backends, &revalidations)
            .await
            .unwrap()
    else {
        panic!("expected the aged response to need revalidation");
    };
    let namespace = state.namespace.clone();
    let variant_key = state.variant_key.clone();
    let receipt = CacheResponseReceipt {
        response_time_ms,
        response_delay_secs: 3,
    };
    let response = process_upstream_response_for_cache(
        Response::from_http(
            http::Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header("etag", r#""asset""#)
                .header("cache-control", "public")
                .header("expires", date_at(response_time_ms + 1_800_000))
                .body(Body::empty())
                .unwrap(),
        ),
        CacheWritebackContext {
            request_snapshot: &head,
            response_receipt: Some(receipt),
            cache_target_key: Some(&key),
            cache_lookup_key: Some(&key),
            cache_policy: Some(&policy),
            revalidation_state: Some(state),
            request_collapse_guard: None,
            body_read_timeout: timeout,
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    let expected_date = date_at(response_time_ms);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(&ordinary("date")).unwrap(),
        expected_date.as_str()
    );
    let metadata = backend
        .get_decoded_response_metadata_many(&namespace, &[variant_key])
        .await
        .unwrap()
        .pop()
        .flatten()
        .expect("updated metadata");
    assert_eq!(metadata.date(), Some(expected_date.as_str()));
    assert_eq!(metadata.stored_at_ms, response_time_ms);
    assert_eq!(metadata.response_delay_secs, 3);
    assert_eq!(metadata.initial_age_secs, 3); // Missing 304 Age is zero, plus response delay.
    assert_eq!(metadata.freshness_lifetime_secs, 1800);

    // The later receipt Date measures age but cannot make Last-Modified
    // strong enough to honor an If-Range date.
    let mut ranged = request;
    ranged
        .headers_mut()
        .insert(ordinary("range"), "bytes=0-1".parse().unwrap());
    ranged
        .headers_mut()
        .insert(ordinary("if-range"), previous_date.parse().unwrap());
    let LookupOutcome::Hit(hit) = cache::lookup(&ranged, &key, &policy, &backends, &revalidations)
        .await
        .unwrap()
    else {
        panic!("expected the refreshed response to be fresh");
    };
    assert_eq!(hit.status(), StatusCode::OK);
    assert_eq!(to_bytes(hit.into_head_and_body().1).await.unwrap(), "asset");
}

#[tokio::test]
async fn cache_owned_304_after_relookup_refreshes_metadata_without_storing_again() {
    let timeout = Duration::from_secs(5);
    tokio::time::timeout(timeout, async {
        let (writes, mut written) = mpsc::unbounded_channel();
        let backend: Arc<dyn CacheBackend> = Arc::new(RecordingBackend {
            objects: Mutex::default(),
            writes,
        });
        let backends = HashMap::from([("test".into(), backend)]);
        let policy: CachePolicyConfig =
            serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"}))
                .unwrap();
        let mut request = OwnerRequest::from_http(
            http::Request::get("http://example.test/revalidated")
                .body(Body::empty())
                .unwrap(),
        );
        let snapshot = clone_request_head_for_revalidation(&request);
        let key = CacheRequestKey::for_lookup(&snapshot, "http")
            .unwrap()
            .unwrap();
        let collapse = Arc::new(InFlightLookups::with_default_shards());
        let writeback_admission = CacheWritebackAdmission::with_default_capacity();
        let process = async |upstream, state| {
            let RequestCollapseJoin::Leader(leader) = collapse.begin(&key) else {
                panic!("expected collapse leader");
            };
            let RequestCollapseJoin::Follower(mut waiter) = collapse.begin(&key) else {
                panic!("expected collapse follower");
            };
            let (settled, ()) = tokio::join!(waiter.wait(timeout), async {
                let response = process_upstream_response_for_cache(
                    Response::from_http(upstream),
                    CacheWritebackContext {
                        request_snapshot: &snapshot,
                        response_receipt: Some(CacheResponseReceipt::capture(Instant::now())),
                        cache_target_key: Some(&key),
                        cache_lookup_key: Some(&key),
                        cache_policy: Some(&policy),
                        revalidation_state: state,
                        request_collapse_guard: Some(leader),
                        body_read_timeout: timeout,
                        writeback_admission: &writeback_admission,
                        backends: &backends,
                    },
                )
                .await
                .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    to_bytes(response.into_head_and_body().1).await.unwrap(),
                    "cached body"
                );
            });
            // For a normal store the guard only drops once the writeback task
            // settles. No sleeps or yields are needed to detect a second store.
            let cache::RequestCollapseWaitResult::Completed {
                published_variant: Some(published_variant),
            } = settled
            else {
                panic!("successful publication was not reported");
            };
            published_variant
        };

        let initial = http::Response::builder()
            .header("cache-control", "public, no-cache, max-age=300")
            .header("etag", "\"cached\"")
            .body(Body::from("cached body"))
            .unwrap();
        process(initial, None).await;
        let _body_key = written.try_recv().expect("initial body write");
        let metadata_key = written.try_recv().expect("initial metadata write");
        let index_key = written.try_recv().expect("initial index publication");
        assert_eq!(index_key, format!("idx:{}", key.primary_hash()));

        let revalidations = Arc::new(cache::InFlightRevalidations::with_default_shards());
        let mut client_request = OwnerRequest::from_http(
            http::Request::get("http://example.test/revalidated")
                .header("if-none-match", "\"client\"")
                .body(Body::empty())
                .unwrap(),
        );
        let client_snapshot = clone_request_head_for_revalidation(&client_request);
        let (CacheLookupDecision::Miss, None) = lookup_with_revalidation(
            &mut client_request,
            &client_snapshot,
            Some(&key),
            Some(&policy),
            &backends,
            &revalidations,
            "cache miss",
        )
        .await
        .unwrap() else {
            panic!("a client condition must remain end-to-end");
        };
        assert_eq!(
            client_request
                .headers()
                .get(&ordinary("if-none-match"))
                .unwrap(),
            "\"client\""
        );
        let (CacheLookupDecision::Miss, Some(_first_state)) = lookup_with_revalidation(
            &mut request,
            &snapshot,
            Some(&key),
            Some(&policy),
            &backends,
            &revalidations,
            "cache miss",
        )
        .await
        .unwrap() else {
            panic!("expected initial cache-owned revalidation");
        };
        clear_cache_owned_revalidation_headers(&mut request);
        let (CacheLookupDecision::Miss, Some(state)) = lookup_with_revalidation(
            &mut request,
            &snapshot,
            Some(&key),
            Some(&policy),
            &backends,
            &revalidations,
            "cache miss",
        )
        .await
        .unwrap() else {
            panic!("expected cache-owned revalidation after collapse wake");
        };
        let not_modified = http::Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header("etag", r#""cached""#)
            .header("cache-control", "public, no-cache, max-age=300")
            .body(Body::empty())
            .unwrap();
        let published_variant_key = process(not_modified, Some(state)).await;
        let mut writes_after_304 = vec![written.recv().await.unwrap()];
        while let Ok(write) = written.try_recv() {
            writes_after_304.push(write);
        }
        assert_eq!(
            writes_after_304,
            [metadata_key],
            "a cache-owned 304 must not write a new body or publish a second index"
        );

        let mut follower = OwnerRequest::from_http(
            http::Request::get("http://example.test/revalidated")
                .body(Body::empty())
                .unwrap(),
        );
        let follower_snapshot = clone_request_head_for_revalidation(&follower);
        let (CacheLookupDecision::Hit(hit), None) = lookup_after_collapse_with_revalidation(
            &mut follower,
            &follower_snapshot,
            Some(&key),
            Some(&policy),
            &backends,
            &revalidations,
            CollapsedCacheLookup {
                cache_miss_message: "cache miss",
                published_variant_key: published_variant_key.as_ref(),
            },
        )
        .await
        .unwrap() else {
            panic!("the successful 304 revalidation is first-hand for followers");
        };
        assert_eq!(
            to_bytes(hit.into_head_and_body().1).await.unwrap(),
            "cached body"
        );
    })
    .await
    .expect("bounded cache-owned 304 test");
}

#[tokio::test]
async fn collapsed_stale_on_arrival_fill_is_first_hand_for_followers() {
    let (writes, mut written) = mpsc::unbounded_channel();
    let backend: Arc<dyn CacheBackend> = Arc::new(RecordingBackend {
        objects: Mutex::default(),
        writes,
    });
    let backends = HashMap::from([("test".into(), backend)]);
    let policy: CachePolicyConfig =
        serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"})).unwrap();
    let request = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "en")
            .body(Body::empty())
            .unwrap(),
    );
    let snapshot = clone_request_head_for_revalidation(&request);
    let key = CacheRequestKey::for_lookup(&snapshot, "http")
        .unwrap()
        .unwrap();
    let admission = CacheWritebackAdmission::with_default_capacity();
    let japanese_request = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "ja")
            .body(Body::empty())
            .unwrap(),
    );
    let japanese_snapshot = clone_request_head_for_revalidation(&japanese_request);
    let japanese_key = CacheRequestKey::for_lookup(&japanese_snapshot, "http")
        .unwrap()
        .unwrap();
    assert_eq!(key.primary_hash(), japanese_key.primary_hash());
    let stale_japanese = cache::maybe_store_at(
        &japanese_snapshot,
        &japanese_key,
        &policy,
        Response::from_http(
            http::Response::builder()
                .header("cache-control", "public, max-age=0, stale-if-error=60")
                .header("vary", "accept-language")
                .header("etag", r#""ja""#)
                .body(Body::from("japanese stale"))
                .unwrap(),
        ),
        qpx_http::now_millis(),
        cache::CacheStoreContext {
            timing: cache::CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(5),
                request_collapse_guard: None,
            },
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        to_bytes(stale_japanese.into_head_and_body().1)
            .await
            .unwrap(),
        "japanese stale"
    );
    let expected_index = format!("idx:{}", japanese_key.primary_hash());
    let published = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(key) = written.recv().await {
            if key == expected_index {
                return true;
            }
        }
        false
    })
    .await
    .expect("initial variant writeback timed out");
    assert!(published, "initial variant index was not published");

    let collapse = Arc::new(InFlightLookups::with_default_shards());
    let RequestCollapseJoin::Leader(leader) = collapse.begin(&key) else {
        panic!("expected collapse leader");
    };
    let RequestCollapseJoin::Follower(mut waiter) = collapse.begin(&key) else {
        panic!("expected collapse follower");
    };
    let response = process_upstream_response_for_cache(
        Response::from_http(
            http::Response::builder()
                .header("cache-control", "public, max-age=0, stale-if-error=60")
                .header("vary", "accept-language")
                .header("etag", r#""en""#)
                .body(Body::from("origin response"))
                .unwrap(),
        ),
        CacheWritebackContext {
            request_snapshot: &snapshot,
            response_receipt: Some(CacheResponseReceipt::capture(Instant::now())),
            cache_target_key: Some(&key),
            cache_lookup_key: Some(&key),
            cache_policy: Some(&policy),
            revalidation_state: None,
            request_collapse_guard: Some(leader),
            body_read_timeout: Duration::from_secs(5),
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    let (settled, body) = tokio::join!(
        waiter.wait(Duration::from_secs(5)),
        to_bytes(response.into_head_and_body().1),
    );
    let cache::RequestCollapseWaitResult::Completed {
        published_variant: Some(published_variant_key),
    } = settled
    else {
        panic!("leader did not publish the collapsed response");
    };
    assert_eq!(body.unwrap(), "origin response");

    let revalidations = Arc::new(cache::InFlightRevalidations::with_default_shards());
    let mut ordinary_request = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "en")
            .body(Body::empty())
            .unwrap(),
    );
    let (CacheLookupDecision::Miss, Some(_)) = lookup_with_revalidation(
        &mut ordinary_request,
        &snapshot,
        Some(&key),
        Some(&policy),
        &backends,
        &revalidations,
        "cache miss",
    )
    .await
    .unwrap() else {
        panic!("ordinary lookup must still revalidate a stale response");
    };

    let mut collapsed_request = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "en")
            .body(Body::empty())
            .unwrap(),
    );
    let (CacheLookupDecision::Hit(hit), None) = lookup_after_collapse_with_revalidation(
        &mut collapsed_request,
        &snapshot,
        Some(&key),
        Some(&policy),
        &backends,
        &revalidations,
        CollapsedCacheLookup {
            cache_miss_message: "cache miss",
            published_variant_key: published_variant_key.as_ref(),
        },
    )
    .await
    .unwrap() else {
        panic!("a successfully stored collapsed response is first-hand");
    };
    assert_eq!(
        to_bytes(hit.into_head_and_body().1).await.unwrap(),
        "origin response"
    );

    let mut japanese_follower = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "ja")
            .body(Body::empty())
            .unwrap(),
    );
    let (CacheLookupDecision::Miss, Some(_)) = lookup_after_collapse_with_revalidation(
        &mut japanese_follower,
        &japanese_snapshot,
        Some(&japanese_key),
        Some(&policy),
        &backends,
        &revalidations,
        CollapsedCacheLookup {
            cache_miss_message: "cache miss",
            published_variant_key: published_variant_key.as_ref(),
        },
    )
    .await
    .unwrap() else {
        panic!("a different Vary variant must retain ordinary freshness checks");
    };
    let mut constrained_request = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "en")
            .header("cache-control", "min-fresh=1")
            .body(Body::empty())
            .unwrap(),
    );
    let mut no_cache_request = OwnerRequest::from_http(
        http::Request::get("http://example.test/collapsed")
            .header("accept-language", "en")
            .header("cache-control", "no-cache")
            .body(Body::empty())
            .unwrap(),
    );
    let no_cache_snapshot = clone_request_head_for_revalidation(&no_cache_request);
    let (CacheLookupDecision::Miss, Some(_)) = lookup_after_collapse_with_revalidation(
        &mut no_cache_request,
        &no_cache_snapshot,
        Some(&key),
        Some(&policy),
        &backends,
        &revalidations,
        CollapsedCacheLookup {
            cache_miss_message: "cache miss",
            published_variant_key: published_variant_key.as_ref(),
        },
    )
    .await
    .unwrap() else {
        panic!("request no-cache still requires origin validation");
    };

    let constrained_snapshot = clone_request_head_for_revalidation(&constrained_request);
    let (CacheLookupDecision::Miss, Some(_)) = lookup_after_collapse_with_revalidation(
        &mut constrained_request,
        &constrained_snapshot,
        Some(&key),
        Some(&policy),
        &backends,
        &revalidations,
        CollapsedCacheLookup {
            cache_miss_message: "cache miss",
            published_variant_key: published_variant_key.as_ref(),
        },
    )
    .await
    .unwrap() else {
        panic!("request freshness constraints still require validation");
    };
}

fn ordinary(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).unwrap()
}

/// Store a stale entry with validators, then take the state a background
/// revalidation would receive. The receiver is kept alive for write events.
#[tokio::test]
async fn background_refresh_skips_uncacheable_streams() {
    let (state, _writes) = stale_revalidation_state().await;
    let backends = HashMap::from([("test".into(), state.backend.clone())]);
    let policy: CachePolicyConfig =
        serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"})).unwrap();
    let request = OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .body(())
            .unwrap(),
    );
    let key = CacheRequestKey::for_lookup(&request, "http")
        .unwrap()
        .unwrap();
    // The upstream sends a head and leaves the body open indefinitely.
    let (_sender, body) = Body::channel();
    let response = http::Response::builder()
        .header("cache-control", "no-store")
        .body(body)
        .unwrap();
    let admission = CacheWritebackAdmission::with_default_capacity();
    let refresh = cache::refresh_at(
        &request,
        &key,
        &policy,
        Response::from_http(response),
        qpx_http::now_millis(),
        state,
        cache::CacheStoreContext {
            timing: cache::CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(5),
                request_collapse_guard: None,
            },
            writeback_admission: &admission,
            backends: &backends,
        },
    );
    tokio::time::timeout(Duration::from_secs(1), refresh)
        .await
        .expect("bypass must not read the body")
        .unwrap();
}

async fn stale_revalidation_state() -> (RevalidationState, mpsc::UnboundedReceiver<String>) {
    let (writes, written) = mpsc::unbounded_channel();
    let backend: Arc<dyn CacheBackend> = Arc::new(RecordingBackend {
        objects: Mutex::default(),
        writes,
    });
    let backends = HashMap::from([("test".into(), backend)]);
    let policy: CachePolicyConfig =
        serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"})).unwrap();
    let seed = clone_request_head_for_revalidation(&OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .body(())
            .unwrap(),
    ));
    let key = CacheRequestKey::for_lookup(&seed, "http").unwrap().unwrap();
    let admission = CacheWritebackAdmission::with_default_capacity();
    let response = cache::maybe_store(
        &seed,
        &key,
        &policy,
        Response::from_http(
            http::Response::builder()
                .header("cache-control", "public, no-cache, max-age=300")
                .header("etag", "\"cached\"")
                .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                .body(Body::from("cached body"))
                .unwrap(),
        ),
        cache::CacheStoreContext {
            timing: cache::CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(5),
                request_collapse_guard: None,
            },
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    to_bytes(response.into_head_and_body().1).await.unwrap();

    let revalidations = Arc::new(cache::InFlightRevalidations::with_default_shards());
    let state = match cache::lookup(&seed, &key, &policy, &backends, &revalidations)
        .await
        .unwrap()
    {
        cache::LookupOutcome::Revalidate(state) => state,
        _ => panic!("expected a stale entry to require revalidation"),
    };
    (state, written)
}

#[tokio::test]
async fn prepared_revalidation_head_drops_stale_content_length() {
    let (state, _written) = stale_revalidation_state().await;
    let mut req = OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .header("content-length", "42")
            .body(())
            .unwrap(),
    );
    assert_eq!(req.headers().declared_content_length().unwrap(), Some(42));

    prepare_background_revalidation_request(&mut req, &state);

    assert_eq!(req.headers().declared_content_length().unwrap(), None);
}

#[tokio::test]
async fn prepared_revalidation_head_replaces_client_conditions_with_cached_validators() {
    let (state, _written) = stale_revalidation_state().await;
    let mut req = OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .header("content-length", "42")
            .header("if-match", "\"client-match\"")
            .header("if-none-match", "\"client-none-match\"")
            .header("if-modified-since", "Tue, 20 Oct 2015 07:28:00 GMT")
            .header("if-unmodified-since", "Tue, 20 Oct 2015 07:28:00 GMT")
            .header("if-range", "\"client-none-match\"")
            .header("range", "bytes=0-3")
            .header("x-client", "keep")
            .body(())
            .unwrap(),
    );

    prepare_background_revalidation_request(&mut req, &state);

    for name in ["if-match", "if-unmodified-since", "if-range", "range"] {
        assert!(
            !req.headers().contains_key(&ordinary(name)),
            "{name} must be gone"
        );
    }
    assert_eq!(
        req.headers().get(&ordinary("if-none-match")).unwrap(),
        "\"cached\"",
        "the cache's validator replaces the stripped client condition"
    );
    assert_eq!(
        req.headers().get(&ordinary("if-modified-since")).unwrap(),
        "Wed, 21 Oct 2015 07:28:00 GMT",
        "the cache's validator replaces the client's date"
    );
    assert_eq!(
        req.headers().get(&ordinary("x-client")).unwrap(),
        "keep",
        "unrelated client fields survive"
    );
    assert_eq!(req.headers().declared_content_length().unwrap(), None);
}

#[tokio::test]
async fn writeback_snapshot_keeps_original_head_when_preparing_revalidation() {
    let (state, _written) = stale_revalidation_state().await;
    let original = OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .header("content-length", "42")
            .header("if-none-match", "\"client-none-match\"")
            .header("range", "bytes=0-3")
            .header("x-client", "keep")
            .body(())
            .unwrap(),
    );

    let (outgoing, snapshot) = clone_revalidation_head_with_writeback_snapshot(&original, &state);

    assert_eq!(outgoing.headers().declared_content_length().unwrap(), None);
    assert_eq!(
        outgoing.headers().get(&ordinary("if-none-match")).unwrap(),
        "\"cached\""
    );
    assert_eq!(
        snapshot.headers().declared_content_length().unwrap(),
        Some(42)
    );
    assert_eq!(
        snapshot.headers().get(&ordinary("if-none-match")).unwrap(),
        "\"client-none-match\""
    );
    assert!(snapshot.headers().contains_key(&ordinary("range")));
    assert!(
        snapshot
            .headers()
            .get(&ordinary("if-modified-since"))
            .is_none()
    );
    assert_eq!(
        snapshot.headers().get(&ordinary("x-client")).unwrap(),
        "keep"
    );
    assert_eq!(
        original.headers().declared_content_length().unwrap(),
        Some(42),
        "preparing must not mutate the caller's request"
    );
}

/// End-to-end guard for the desync: encode the prepared bodyless head with
/// hyper's H1 client codec and inspect the bytes actually written to the wire.
/// A header-only assertion would miss a stale declaration the encoder could
/// reintroduce; this checks the property that matters to an upstream peer.
#[tokio::test]
async fn prepared_revalidation_head_sends_no_stale_cl_on_wire() {
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncReadExt;

    let (state, _written) = stale_revalidation_state().await;
    let mut req = OwnerRequest::from_http(
        http::Request::get("http://example.test/asset")
            .header("content-length", "42")
            .body(())
            .unwrap(),
    );
    prepare_background_revalidation_request(&mut req, &state);
    let hyper_req = req
        .map_body(|()| Body::empty())
        .into_http_for_codec()
        .unwrap();

    let (client_io, mut server_io) = tokio::io::duplex(16384);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    tokio::spawn(async move {
        let _ = sender.send_request(hyper_req).await;
    });

    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(5), server_io.read(&mut buf))
        .await
        .expect("read timeout")
        .expect("read error");
    let wire = String::from_utf8_lossy(&buf[..n]);
    assert!(
        wire.contains("\r\n\r\n"),
        "expected a complete request head on the wire: {wire:?}"
    );
    assert!(
        !wire.to_ascii_lowercase().contains("content-length: 42"),
        "stale Content-Length reached the wire: {wire:?}"
    );
}

// Distinct Vary selectors prove that the POST invalidates the old GET instead
// of merely replacing a cache entry that happens to share its selector.
#[tokio::test]
async fn successful_cacheable_post_invalidates_old_get_before_seeding_new_variant() {
    let timeout = Duration::from_secs(5);
    let (writes, mut written) = mpsc::unbounded_channel();
    let backend: Arc<dyn CacheBackend> = Arc::new(RecordingBackend {
        objects: Mutex::default(),
        writes,
    });
    let backends = HashMap::from([("test".into(), backend)]);
    let policy: CachePolicyConfig =
        serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"})).unwrap();
    let admission = CacheWritebackAdmission::with_default_capacity();
    let get_request = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/post-cache")
            .header("accept-language", "en")
            .body(())
            .unwrap(),
    );
    let get_key = CacheRequestKey::for_lookup(&get_request, "http")
        .unwrap()
        .unwrap();
    let old = cache::maybe_store_at(
        &get_request,
        &get_key,
        &policy,
        Response::from_http(
            http::Response::builder()
                .header("cache-control", "public, max-age=60")
                .header("vary", "accept-language")
                .body(Body::from("old"))
                .unwrap(),
        ),
        qpx_http::now_millis(),
        cache::CacheStoreContext {
            timing: cache::CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: timeout,
                request_collapse_guard: None,
            },
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    to_bytes(old.into_head_and_body().1).await.unwrap();
    let index_key = format!("idx:{}", get_key.primary_hash());
    tokio::time::timeout(timeout, async {
        while written.recv().await.as_deref() != Some(index_key.as_str()) {}
    })
    .await
    .expect("old GET response was published");

    let post_request = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::POST)
            .uri("http://example.test/post-cache")
            .header("accept-encoding", "gzip")
            .body(())
            .unwrap(),
    );
    let post_key = CacheRequestKey::for_target(&post_request, "http")
        .unwrap()
        .unwrap();
    let response = process_upstream_response_for_cache(
        Response::from_http(
            http::Response::builder()
                .header("cache-control", "public, max-age=60")
                .header("content-location", "/post-cache")
                .header("vary", "accept-encoding")
                .body(Body::from("new"))
                .unwrap(),
        ),
        CacheWritebackContext {
            request_snapshot: &post_request,
            response_receipt: Some(CacheResponseReceipt::capture(Instant::now())),
            cache_target_key: Some(&post_key),
            cache_lookup_key: Some(&post_key),
            cache_policy: Some(&policy),
            revalidation_state: None,
            request_collapse_guard: None,
            body_read_timeout: timeout,
            writeback_admission: &admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        to_bytes(response.into_head_and_body().1).await.unwrap(),
        "new"
    );
    tokio::time::timeout(timeout, async {
        while written.recv().await.as_deref() != Some(index_key.as_str()) {}
    })
    .await
    .expect("POST response seeded the GET cache");

    let revalidations = Arc::new(cache::InFlightRevalidations::with_default_shards());
    let stale_variant_request = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/post-cache")
            .header("accept-language", "en")
            .header("accept-encoding", "br")
            .header("cache-control", "only-if-cached")
            .body(())
            .unwrap(),
    );
    let stale_variant_key = CacheRequestKey::for_lookup(&stale_variant_request, "http")
        .unwrap()
        .unwrap();
    assert!(matches!(
        cache::lookup(
            &stale_variant_request,
            &stale_variant_key,
            &policy,
            &backends,
            &revalidations,
        )
        .await
        .unwrap(),
        LookupOutcome::OnlyIfCachedMiss
    ));

    let seeded_variant_request = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/post-cache")
            .header("accept-language", "en")
            .header("accept-encoding", "gzip")
            .header("cache-control", "only-if-cached")
            .body(())
            .unwrap(),
    );
    let seeded_variant_key = CacheRequestKey::for_lookup(&seeded_variant_request, "http")
        .unwrap()
        .unwrap();
    let LookupOutcome::Hit(hit) = cache::lookup(
        &seeded_variant_request,
        &seeded_variant_key,
        &policy,
        &backends,
        &revalidations,
    )
    .await
    .unwrap() else {
        panic!("expected the new POST representation to seed GET");
    };
    assert_eq!(to_bytes(hit.into_head_and_body().1).await.unwrap(), "new");
}
