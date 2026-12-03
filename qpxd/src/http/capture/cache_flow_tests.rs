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

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[tokio::test(start_paused = true)]
async fn cache_writeback_excludes_post_head_alt_svc_delay() {
    use crate::upstream::origin::{OriginEndpoint, complete_http_response};
    use crate::upstream::raw_http1::Http1ResponseWithInterim;
    use qpx_core::http_message::OrdinaryHeaderMut;

    fn https_proxied() -> Http1ResponseWithInterim {
        Http1ResponseWithInterim {
            interim: Vec::new(),
            response: Response::from_http(
                http::Response::builder()
                    .header("cache-control", "public, max-age=300")
                    .header("age", "7")
                    .header("alt-svc", "h3=\":443\"; ma=600")
                    .body(Body::from("asset"))
                    .unwrap(),
            ),
            upstream_cert: None,
            response_finalized: false,
        }
    }

    let started = Instant::now();
    tokio::time::advance(Duration::from_secs(3)).await;
    let head_time_ms = 1_600_000_000_123;
    let wall_clock = std::cell::Cell::new(head_time_ms);
    let origin_https = OriginEndpoint::direct("https://example.test");
    let invoked = std::cell::Cell::new(false);
    let observed_alt_svc = std::cell::RefCell::new(Vec::<String>::new());
    // Production passes the real Alt-Svc recorder here; the test injects only a
    // deterministic delayed recorder. The completion helper itself owns the
    // H3-only HTTPS without custom trust decision and the receipt-before-record
    // order.
    let (proxied, receipt) = complete_http_response(
        https_proxied(),
        &origin_https,
        None,
        Some(started),
        || wall_clock.get(),
        async |headers| {
            invoked.set(true);
            for value in headers.ordinary_values(&ordinary("alt-svc")) {
                observed_alt_svc
                    .borrow_mut()
                    .push(value.to_str().unwrap().to_owned());
            }
            tokio::time::advance(Duration::from_secs(120)).await;
            wall_clock.set(head_time_ms + 120_000);
        },
    )
    .await;
    assert_eq!(wall_clock.get(), head_time_ms + 120_000);
    assert!(
        invoked.get(),
        "HTTPS without custom trust must invoke the Alt-Svc recorder"
    );
    assert!(
        observed_alt_svc
            .borrow()
            .iter()
            .any(|value| value.contains("h3")),
        "recorder must observe the HTTPS response Alt-Svc headers"
    );
    let captured = receipt.expect("completion returned a cache receipt");
    assert_eq!(captured.response_time_ms, head_time_ms);
    assert_eq!(captured.response_delay_secs, 3);

    // Plain HTTP shares the completion path but must not record Alt-Svc. A
    // bypassed H3-only condition would invoke the delayed recorder here.
    {
        let origin_http = OriginEndpoint::direct("http://example.test");
        let http_invoked = std::cell::Cell::new(false);
        let http_wall = std::cell::Cell::new(head_time_ms);
        let (_, http_receipt) = complete_http_response(
            https_proxied(),
            &origin_http,
            None,
            Some(started),
            || http_wall.get(),
            async |_| {
                http_invoked.set(true);
                tokio::time::advance(Duration::from_secs(120)).await;
                http_wall.set(head_time_ms + 120_000);
            },
        )
        .await;
        assert!(
            !http_invoked.get(),
            "plain HTTP must not invoke the Alt-Svc recorder"
        );
        assert_eq!(
            http_wall.get(),
            head_time_ms,
            "plain HTTP must not run post-head recording work"
        );
        assert!(
            http_receipt.is_some(),
            "completion must still return a cache receipt when recording is skipped"
        );
    }

    // A custom upstream trust disables automatic H3 discovery. A bypassed
    // no-custom-trust condition would invoke the delayed recorder here.
    {
        let trust_config = qpx_core::config::UpstreamTlsTrustConfig {
            pin_sha256: vec!["deadbeef".to_owned()],
            ..Default::default()
        };
        let trust = qpx_core::tls::CompiledUpstreamTlsTrust::from_config(Some(&trust_config))
            .unwrap()
            .unwrap();
        let trust_invoked = std::cell::Cell::new(false);
        let trust_wall = std::cell::Cell::new(head_time_ms);
        let (_, trust_receipt) = complete_http_response(
            https_proxied(),
            &origin_https,
            Some(trust.as_ref()),
            Some(started),
            || trust_wall.get(),
            async |_| {
                trust_invoked.set(true);
                tokio::time::advance(Duration::from_secs(120)).await;
                trust_wall.set(head_time_ms + 120_000);
            },
        )
        .await;
        assert!(
            !trust_invoked.get(),
            "custom upstream trust must not invoke the Alt-Svc recorder"
        );
        assert_eq!(
            trust_wall.get(),
            head_time_ms,
            "custom trust must not run post-head recording work"
        );
        assert!(
            trust_receipt.is_some(),
            "completion must still return a cache receipt when recording is skipped"
        );
    }

    let (writes, mut written) = mpsc::unbounded_channel();
    let backend: Arc<dyn CacheBackend> = Arc::new(RecordingBackend {
        objects: Mutex::default(),
        writes,
    });
    let backends = HashMap::from([("test".into(), backend.clone())]);
    let policy: CachePolicyConfig =
        serde_json::from_value(serde_json::json!({"enabled": true, "backend": "test"})).unwrap();
    let request = OwnerRequest::from_http(
        http::Request::get("https://example.test/asset")
            .body(())
            .unwrap(),
    );
    let key = CacheRequestKey::for_lookup(&request, "https")
        .unwrap()
        .unwrap();
    let writeback_admission = CacheWritebackAdmission::with_default_capacity();
    let timeout = Duration::from_secs(5);
    let response = process_upstream_response_for_cache(
        proxied.response,
        CacheWritebackContext {
            request_snapshot: &request,
            response_receipt: receipt,
            cache_target_key: Some(&key),
            cache_lookup_key: Some(&key),
            cache_policy: Some(&policy),
            revalidation_state: None,
            request_collapse_guard: None,
            body_read_timeout: timeout,
            writeback_admission: &writeback_admission,
            backends: &backends,
        },
    )
    .await
    .unwrap();
    let expected_date = "Sun, 13 Sep 2020 12:26:40 GMT";
    assert_eq!(
        response.headers().get(&ordinary("date")).unwrap(),
        expected_date
    );
    assert_eq!(
        to_bytes(response.into_head_and_body().1).await.unwrap(),
        "asset"
    );

    let metadata_key = tokio::time::timeout(timeout, async {
        let _body_key = written.recv().await.unwrap();
        let metadata_key = written.recv().await.unwrap();
        assert_eq!(
            written.recv().await.unwrap(),
            format!("idx:{}", key.primary_hash())
        );
        metadata_key
    })
    .await
    .expect("cache writeback published the entry");
    let mut metadata = backend
        .get_decoded_response_metadata_many("test", &[metadata_key])
        .await
        .unwrap();
    let metadata = metadata.pop().flatten().expect("stored response metadata");
    assert_eq!(metadata.date(), Some(expected_date));
    assert_eq!(metadata.stored_at_ms, head_time_ms);
    assert_eq!(metadata.response_delay_secs, 3);
    assert_eq!(metadata.initial_age_secs, 10); // Age + the upstream delay only.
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
async fn cache_owned_304_refreshes_metadata_without_storing_again() {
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
            assert!(settled, "writeback did not settle");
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

        let (CacheLookupDecision::Miss, Some(state)) = lookup_with_revalidation(
            &mut request,
            &snapshot,
            Some(&key),
            Some(&policy),
            &backends,
            &Arc::new(cache::InFlightRevalidations::with_default_shards()),
            "cache miss",
        )
        .await
        .unwrap() else {
            panic!("expected cache-owned revalidation");
        };
        let not_modified = http::Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header("cache-control", "public, max-age=300")
            .body(Body::empty())
            .unwrap();
        process(not_modified, Some(state)).await;
        let mut writes_after_304 = vec![written.recv().await.unwrap()];
        while let Ok(write) = written.try_recv() {
            writes_after_304.push(write);
        }
        assert_eq!(
            writes_after_304,
            [metadata_key],
            "a cache-owned 304 must not write a new body or publish a second index"
        );
    })
    .await
    .expect("bounded cache-owned 304 test");
}

fn ordinary(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).unwrap()
}

/// Store a stale entry with validators, then take the state a background
/// revalidation would receive. The receiver is kept alive for write events.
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
