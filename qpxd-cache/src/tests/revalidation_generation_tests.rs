use super::*;
use crate::types::CommitLease;
use crate::types::{BodyStreamWriteOptions, MetadataEncoder};
use http::header::{AGE, CONNECTION};
use tokio::sync::mpsc;

struct FailingReleaseLease {
    token: String,
    fence_key: String,
}

#[async_trait]
impl CommitLease for FailingReleaseLease {
    async fn release(&self) -> Result<()> {
        anyhow::bail!("injected lease release failure")
    }

    fn fence_token(&self) -> Option<&str> {
        Some(&self.token)
    }

    fn fence_key(&self) -> Option<&str> {
        Some(&self.fence_key)
    }
}

/// Records a successful authoritative index write, then fails lease release.
struct PublishedIndexFailingReleaseBackend {
    inner: Arc<dyn CacheBackend>,
    publications: mpsc::UnboundedSender<String>,
}

#[async_trait]
impl CacheBackend for PublishedIndexFailingReleaseBackend {
    async fn lock_commit(&self, _ns: &str, primary: &str) -> Result<Option<Arc<dyn CommitLease>>> {
        Ok(Some(Arc::new(FailingReleaseLease {
            token: format!("writer-{primary}"),
            fence_key: format!("commit-{primary}"),
        })))
    }

    async fn get(&self, ns: &str, key: &str) -> Result<Option<Bytes>> {
        self.inner.get(ns, key).await
    }

    async fn get_many(&self, ns: &str, keys: &[String]) -> Result<Vec<Option<Bytes>>> {
        self.inner.get_many(ns, keys).await
    }

    async fn put(&self, ns: &str, key: &str, value: &[u8], ttl: u64) -> Result<()> {
        self.inner.put(ns, key, value, ttl).await
    }

    async fn put_object_stream(
        &self,
        ns: &str,
        key: &str,
        body: Body,
        max_body_bytes: usize,
        body_read_timeout: Duration,
        ttl_secs: u64,
    ) -> Result<u64> {
        self.inner
            .put_object_stream(ns, key, body, max_body_bytes, body_read_timeout, ttl_secs)
            .await
    }

    async fn put_fenced(
        &self,
        ns: &str,
        key: &str,
        value: &[u8],
        ttl: u64,
        token: Option<&str>,
        fence_key: Option<&str>,
    ) -> Result<()> {
        let result = self
            .inner
            .put_fenced(ns, key, value, ttl, token, fence_key)
            .await;
        if result.is_ok() && key.starts_with("idx:") {
            self.publications.send(key.to_owned()).unwrap();
        }
        result
    }

    async fn get_object_stream(
        &self,
        ns: &str,
        key: &str,
        expected: u64,
        range: Option<(u64, u64)>,
    ) -> Result<Option<CachedBodyStream>> {
        self.inner.get_object_stream(ns, key, expected, range).await
    }

    async fn delete(&self, ns: &str, key: &str) -> Result<()> {
        self.inner.delete(ns, key).await
    }
}

// Observe completed backend operations, not elapsed time or scheduler yields.
// Delegating put_response and decoded reads preserves disk's co-located format;
// MockBackend exercises the split body/metadata publication used by HTTP/Redis.
struct ObservedBackend {
    inner: Arc<dyn CacheBackend>,
    mutations: mpsc::UnboundedSender<String>,
}

#[async_trait]
impl CacheBackend for ObservedBackend {
    async fn lock_commit(&self, ns: &str, primary: &str) -> Result<Option<Arc<dyn CommitLease>>> {
        self.inner.lock_commit(ns, primary).await
    }

    async fn lock_index(&self, ns: &str, index: &str) -> Result<Option<Arc<dyn CommitLease>>> {
        self.inner.lock_index(ns, index).await
    }

    async fn get(&self, ns: &str, key: &str) -> Result<Option<Bytes>> {
        self.inner.get(ns, key).await
    }
    async fn get_many(&self, ns: &str, keys: &[String]) -> Result<Vec<Option<Bytes>>> {
        self.inner.get_many(ns, keys).await
    }
    async fn get_decoded_response_metadata_many(
        &self,
        ns: &str,
        keys: &[String],
    ) -> Result<Vec<Option<Arc<CachedResponseEnvelope>>>> {
        let values = self
            .inner
            .get_decoded_response_metadata_many(ns, keys)
            .await?;
        for key in keys {
            self.mutations.send(format!("read-meta:{key}")).unwrap();
        }
        Ok(values)
    }
    async fn put(&self, ns: &str, key: &str, value: &[u8], ttl: u64) -> Result<()> {
        self.inner.put(ns, key, value, ttl).await?;
        self.mutations.send(key.to_owned()).unwrap();
        Ok(())
    }
    async fn put_response(
        &self,
        ns: &str,
        key: &str,
        body: Body,
        options: BodyStreamWriteOptions,
        encode: MetadataEncoder,
    ) -> Result<u64> {
        self.inner
            .put_response(ns, key, body, options, encode)
            .await
    }
    async fn get_object_stream(
        &self,
        ns: &str,
        key: &str,
        expected: u64,
        range: Option<(u64, u64)>,
    ) -> Result<Option<CachedBodyStream>> {
        self.inner.get_object_stream(ns, key, expected, range).await
    }
    async fn delete(&self, ns: &str, key: &str) -> Result<()> {
        self.inner.delete(ns, key).await?;
        self.mutations.send(key.to_owned()).unwrap();
        Ok(())
    }
}

fn test_backend(disk: bool, root: &std::path::Path) -> Arc<dyn CacheBackend> {
    test_backend_mode(disk, root, false)
}

fn test_backend_mode(disk: bool, root: &std::path::Path, shared: bool) -> Arc<dyn CacheBackend> {
    if disk {
        Arc::new(
            crate::backend_disk::DiskCacheBackend::new(qpx_core::config::CacheBackendConfig {
                writer_mode: if shared {
                    qpx_core::config::CacheWriterMode::Shared
                } else {
                    Default::default()
                },
                commit_lock_stripes: 64,
                name: "b".into(),
                kind: "disk".into(),
                endpoint: String::new(),
                path: Some(root.display().to_string()),
                max_bytes: Some(8 * 1024 * 1024),
                sweep_interval_secs: 60,
                timeout_ms: 1000,
                writer_lease_ttl_ms: 5_000,
                allow_local_only_remote_coordination: false,
                max_object_bytes: 4 * 1024 * 1024,
                auth_header_env: None,
            })
            .unwrap(),
        )
    } else {
        Arc::new(MockBackend::new())
    }
}

async fn publish(
    request: &OwnerRequest<()>,
    key: &CacheRequestKey,
    backends: &HashMap<String, Arc<dyn CacheBackend>>,
    control: &str,
    body: &str,
    version: &str,
    vary: bool,
) {
    let collapse = test_request_collapse();
    let RequestCollapseJoin::Leader(leader) = collapse.begin(key) else {
        panic!("leader")
    };
    let RequestCollapseJoin::Follower(mut waiter) = collapse.begin(key) else {
        panic!("follower")
    };
    let mut response = make_response(StatusCode::OK, control, body);
    response
        .headers_mut()
        .insert(ETAG, format!("\"{version}\"").parse().unwrap());
    response
        .headers_mut()
        .insert("x-version", version.parse().unwrap());
    if vary {
        response
            .headers_mut()
            .insert(VARY, "accept-language".parse().unwrap());
    }
    let admission = test_writeback_admission();
    let store = async {
        let response = maybe_store(
            request,
            key,
            &policy(),
            qpx_core::http_message::Response::from_http(response),
            CacheStoreContext {
                timing: CacheStoreTiming {
                    response_delay_secs: 0,
                    body_read_timeout: Duration::from_secs(1),
                    request_collapse_guard: Some(leader),
                },
                writeback_admission: &admission,
                backends,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            qpx_http::body::to_bytes(response.into_head_and_body().1)
                .await
                .unwrap(),
            body
        );
    };
    let (settled, ()) = tokio::join!(waiter.wait(Duration::from_secs(1)), store);
    assert!(
        matches!(
            settled,
            RequestCollapseWaitResult::Completed {
                published_variant: Some(_)
            }
        ),
        "writeback did not publish the entry"
    );
}

#[tokio::test]
async fn writeback_keeps_published_generation_when_lease_release_fails() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let inner = Arc::new(MockBackend::new()) as Arc<dyn CacheBackend>;
        let (publications, mut published) = mpsc::unbounded_channel();
        let backend = Arc::new(PublishedIndexFailingReleaseBackend {
            inner: inner.clone(),
            publications,
        });
        let backends = HashMap::from([("b".to_owned(), backend.clone() as Arc<dyn CacheBackend>)]);
        let request = make_get_request("/published-release-failure");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let policy = policy();
        let namespace = super::util::cache_namespace(&policy, "default");
        let namespace = namespace.as_str();
        let collapse = test_request_collapse();
        let RequestCollapseJoin::Leader(leader) = collapse.begin(&key) else {
            panic!("leader")
        };
        let RequestCollapseJoin::Follower(mut waiter) = collapse.begin(&key) else {
            panic!("follower")
        };
        let admission = test_writeback_admission();
        let store = async {
            let response = maybe_store(
                &request,
                &key,
                &policy,
                qpx_core::http_message::Response::from_http(make_response(
                    StatusCode::OK,
                    "public, max-age=30",
                    "published body",
                )),
                CacheStoreContext {
                    timing: CacheStoreTiming {
                        response_delay_secs: 0,
                        body_read_timeout: Duration::from_secs(1),
                        request_collapse_guard: Some(leader),
                    },
                    writeback_admission: &admission,
                    backends: &backends,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                qpx_http::body::to_bytes(response.into_head_and_body().1)
                    .await
                    .unwrap(),
                "published body"
            );
        };
        let (settled, ()) = tokio::join!(waiter.wait(Duration::from_secs(2)), store);
        assert!(
            matches!(
                settled,
                RequestCollapseWaitResult::Completed {
                    published_variant: Some(_)
                }
            ),
            "writeback did not publish the entry"
        );
        assert_eq!(
            published.try_recv().unwrap(),
            index_storage_key(&key.primary_hash())
        );
        let index = load_variant_index(backend.as_ref(), namespace, &key.primary_hash())
            .await
            .unwrap();
        assert_eq!(index.variants.len(), 1);
        let generation = &index.variants[0];
        let metadata = backend
            .get_decoded_response_metadata_many(namespace, std::slice::from_ref(generation))
            .await
            .unwrap()
            .remove(0)
            .unwrap();
        let stream = backend
            .get_object_stream(
                namespace,
                &cache_body_storage_key(generation),
                metadata.body_len,
                None,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            qpx_http::body::to_bytes(stream.body).await.unwrap(),
            "published body"
        );
        let LookupOutcome::Hit(hit) =
            lookup(&request, &key, &policy, &backends, &test_revalidations())
                .await
                .unwrap()
        else {
            panic!("published generation must remain a fresh hit")
        };
        assert_eq!(
            qpx_http::body::to_bytes(hit.into_head_and_body().1)
                .await
                .unwrap(),
            "published body"
        );
    })
    .await
    .expect("bounded writeback publication check");
}

#[tokio::test]
async fn legacy_entries_are_misses() {
    for disk in [false, true] {
        let root =
            crate::tests::canonical_temp_dir().join(format!("qpx-old-{}", uuid::Uuid::new_v4()));
        let backend = test_backend(disk, &root);
        let backends = HashMap::from([("b".to_owned(), backend.clone())]);
        let request = make_get_request("/old");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let namespace = &cache_namespace(&policy(), "default");
        let canonical = variant_storage_key(&key.primary_hash(), &[]);
        for (variant, v1) in [
            (canonical.clone(), false),
            (crate::vary::representation_storage_key(&canonical), true),
        ] {
            let headers = crate::types::CachedHeaders::from_pairs(vec![(
                "cache-control".into(),
                "public, max-age=60".into(),
            )]);
            let envelope = CachedResponseEnvelope {
                status: StatusCode::OK.as_u16(),
                headers,
                body: CachedBody::default(),
                body_len: 0,
                stored_at_ms: super::util::now_millis(),
                initial_age_secs: 0,
                response_delay_secs: 0,
                freshness_lifetime_secs: 60,
                vary_headers: Vec::new(),
                vary_values: Vec::new(),
                response_directives: Default::default(),
                date_is_origin: false,
                response_header_values: Default::default(),
            };

            backend
                .put_response(
                    namespace,
                    &variant,
                    Body::from("cached"),
                    BodyStreamWriteOptions {
                        max_body_bytes: 1024,
                        body_read_timeout: Duration::from_secs(1),
                        ttl_secs: 60,
                    },
                    Box::new(move |len| {
                        let mut envelope = envelope;
                        envelope.body_len = len;
                        let mut bytes = crate::types::encode_cached_response_metadata(&envelope)?;
                        if v1 {
                            bytes[crate::types::CACHE_METADATA_MAGIC.len() - 1] = 1;
                        }
                        Ok(bytes)
                    }),
                )
                .await
                .unwrap();
            for indexed in [false, true] {
                if indexed {
                    let index = VariantIndex {
                        variants: vec![variant.clone()],
                        search_path: None,
                    };
                    backend
                        .put(
                            namespace,
                            &index_storage_key(&key.primary_hash()),
                            &serde_json::to_vec(&index).unwrap(),
                            60,
                        )
                        .await
                        .unwrap();
                }
                assert!(matches!(
                    lookup(&request, &key, &policy(), &backends, &test_revalidations())
                        .await
                        .unwrap(),
                    LookupOutcome::Miss
                ));
            }
        }
        if disk {
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
#[tokio::test(start_paused = true)]
async fn revalidated_age_uses_normalized_304_headers() {
    const OLD_DATE: &str = "Tue, 02 Jan 2024 00:00:00 GMT";
    const RECEIPT_DATE: &str = "Tue, 02 Jan 2024 00:02:00 GMT";
    const RESPONSE_DELAY: u64 = 2;
    let date_ms = |date| crate::freshness::parse_http_date_secs(date).unwrap() * 1000;
    let response_time_ms = date_ms(RECEIPT_DATE);
    let policy = policy();
    let get = make_get_request("/revalidated-age");
    let key = CacheRequestKey::for_lookup(&get, "http").unwrap().unwrap();
    // Force revalidation independently of wall-clock time. With HEAD, the 304
    // commits the update without waiting for body delivery.
    let mut head = make_head_request("/revalidated-age");
    head.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("no-cache"),
    );

    for (age, hop_by_hop, received_age) in [
        (None, false, 0),
        (Some("9"), false, 9),
        (Some("9"), true, 0),
    ] {
        let backends = backend_map();
        let revalidations = test_revalidations();
        let mut stored = make_response(StatusCode::OK, "max-age=60", "cached body");
        stored.headers_mut().insert(DATE, OLD_DATE.parse().unwrap());
        stored
            .headers_mut()
            .insert(LAST_MODIFIED, OLD_DATE.parse().unwrap());
        stored.headers_mut().insert(AGE, "120".parse().unwrap());
        store_and_drain_at(
            &get,
            &key,
            &policy,
            stored,
            CacheStoreTiming {
                response_delay_secs: 0,
                body_read_timeout: Duration::from_secs(1),
                request_collapse_guard: None,
            },
            &backends,
            date_ms(OLD_DATE),
        )
        .await
        .expect("store aged response");
        let get_state = || async {
            let LookupOutcome::Revalidate(state) =
                lookup(&head, &key, &policy, &backends, &revalidations)
                    .await
                    .expect("lookup metadata")
            else {
                panic!("expected forced revalidation");
            };
            state
        };
        let state = get_state().await;
        assert_eq!(state.envelope.initial_age_secs, 120);
        let mut response = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(LAST_MODIFIED, OLD_DATE)
            .header(DATE, RECEIPT_DATE)
            .header(CACHE_CONTROL, "max-age=60");
        if let Some(age) = age {
            response = response.header(AGE, age);
        }
        if hop_by_hop {
            response = response.header(CONNECTION, "Age");
        }
        revalidate_not_modified_at(
            &head,
            &policy,
            qpx_core::http_message::Response::from_http(response.body(Body::empty()).unwrap()),
            state,
            CacheRevalidationTiming {
                response_time_ms,
                response_delay_secs: RESPONSE_DELAY,
            },
            &backends,
            None,
        )
        .await
        .expect("refresh response");

        let updated = get_state().await.envelope;
        let initial_age = received_age + RESPONSE_DELAY;
        assert_eq!(updated.initial_age_secs, initial_age);
        // RFC 9111 §3.2 retains fields the 304 did not update, including Age.
        assert_eq!(
            updated.headers.get(AGE).unwrap(),
            age.filter(|_| !hop_by_hop).unwrap_or("120")
        );

        let req = RequestDirectives::default();
        let replay_time_ms = response_time_ms + 5_000;
        assert!(matches!(
            classify_for_request(&req, &updated, replay_time_ms),
            CacheEntryDisposition::ServeFresh
        ));
        let hit = crate::entry::response_from_envelope_for_request(
            &Method::HEAD,
            &req,
            &updated,
            replay_time_ms,
            "HIT",
        )
        .expect("replay cached response");
        assert_eq!(
            hit.headers().get(&ord("age")).unwrap(),
            (initial_age + 5).to_string().as_str()
        );
    }
}

#[tokio::test]
async fn delayed_304_finalizers_cannot_mutate_a_published_replacement() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for disk in [false, true] {
            let root = crate::tests::canonical_temp_dir()
                .join(format!("qpx-cache-generation-{}", uuid::Uuid::new_v4()));
            let inner = test_backend(disk, &root);
            let (mutations, mut completed) = mpsc::unbounded_channel();
            let backend = Arc::new(ObservedBackend { inner, mutations });
            let backends = HashMap::from([("b".into(), backend.clone() as Arc<dyn CacheBackend>)]);
            for controls in [
                vec!["public, max-age=300"],
                vec!["no-store"],
                vec!["public, max-age=300", "no-store", "public, max-age=300"],
            ] {
                let request = make_get_request("/generation");
                let key = CacheRequestKey::for_lookup(&request, "http")
                    .unwrap()
                    .unwrap();
                publish(
                    &request,
                    &key,
                    &backends,
                    "public, no-cache, max-age=300",
                    "old",
                    "old",
                    false,
                )
                .await;
                let LookupOutcome::Revalidate(state) =
                    lookup(&request, &key, &policy(), &backends, &test_revalidations())
                        .await
                        .unwrap()
                else {
                    panic!("old representation must require revalidation")
                };
                let old_key = state.variant_key.clone();
                let mut held = vec![];
                for control in &controls {
                    held.push(
                        revalidate_not_modified(
                            &request,
                            &policy(),
                            qpx_core::http_message::Response::from_http(
                                Response::builder()
                                    .status(304)
                                    .header(ETAG, r#""old""#)
                                    .header(CACHE_CONTROL, *control)
                                    .header("x-version", "old-refreshed")
                                    .body(Body::empty())
                                    .unwrap(),
                            ),
                            state.clone(),
                            0,
                            &backends,
                        )
                        .await
                        .unwrap(),
                    );
                }
                // No old response has been polled/dropped: all its completion
                // callbacks are still held, while the same selector is replaced.
                const NEW_BODY: &str = "a distinct longer representation";
                publish(
                    &request,
                    &key,
                    &backends,
                    "public, max-age=300",
                    NEW_BODY,
                    "new",
                    false,
                )
                .await;
                let index_before = backend
                    .get(
                        &cache_namespace(&policy(), "default"),
                        &index_storage_key(&key.primary_hash()),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let index: VariantIndex = serde_json::from_slice(&index_before).unwrap();
                assert_eq!(index.variants.len(), 1);
                assert_ne!(index.variants[0], old_key);
                assert_eq!(
                    crate::vary::variant_identity(&index.variants[0]),
                    crate::vary::variant_identity(&old_key)
                );
                while completed.try_recv().is_ok() {}
                let mut drains = tokio::task::JoinSet::new();
                for response in held {
                    drains.spawn(async move {
                        assert_eq!(
                            qpx_http::body::to_bytes(response.into_head_and_body().1)
                                .await
                                .unwrap(),
                            "old"
                        );
                    });
                }
                while let Some(result) = drains.join_next().await {
                    result.unwrap();
                }
                let operations = controls
                    .iter()
                    .map(|control| if *control == "no-store" { 2 } else { 1 })
                    .sum();
                for _ in 0..operations {
                    let mutated = completed.recv().await.unwrap();
                    assert!(
                        mutated == old_key || mutated == cache_body_storage_key(&old_key),
                        "stale finalizer mutated {mutated}"
                    );
                }
                assert_eq!(
                    backend
                        .get(
                            &cache_namespace(&policy(), "default"),
                            &index_storage_key(&key.primary_hash())
                        )
                        .await
                        .unwrap()
                        .unwrap(),
                    index_before
                );
                for request in [request, make_head_request("/generation")] {
                    let LookupOutcome::Hit(response) =
                        lookup(&request, &key, &policy(), &backends, &test_revalidations())
                            .await
                            .unwrap()
                    else {
                        panic!("new generation must remain a hit")
                    };
                    assert_eq!(response.headers().get(&ord("x-version")).unwrap(), "new");
                    assert_eq!(
                        response.headers().declared_content_length().unwrap(),
                        Some(NEW_BODY.len() as u64)
                    );
                    let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
                        .await
                        .unwrap();
                    assert_eq!(
                        bytes,
                        if request.method() == Method::HEAD {
                            ""
                        } else {
                            NEW_BODY
                        }
                    );
                }
            }
            drop(backends);
            drop(backend);
            if disk {
                std::fs::remove_dir_all(root).unwrap();
            }
        }
    })
    .await
    .expect("bounded generation regression");
}

#[cfg(unix)]
#[tokio::test]
async fn shared_disk_warm_readers_observe_independent_publication_and_invalidation() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let root = crate::tests::canonical_temp_dir()
            .join(format!("qpx-shared-reader-{}", uuid::Uuid::new_v4()));
        let writer = test_backend_mode(true, &root, true);
        let reader = test_backend_mode(true, &root, true);
        let writers = HashMap::from([("b".into(), writer.clone())]);
        let readers = HashMap::from([("b".into(), reader.clone())]);
        let request = make_get_request("/shared-reader");
        let key = CacheRequestKey::for_lookup(&request, "http")
            .unwrap()
            .unwrap();
        let namespace = super::util::cache_namespace(&policy(), "default").to_owned();
        let index_key = index_storage_key(key.primary_hash().as_str());
        // Repeated reads would populate every single-instance hot/decoded path.
        // A same-selector replacement changes only the generation in the index.
        for version in ["first", "replacement"] {
            publish(
                &request,
                &key,
                &writers,
                "public, max-age=300",
                version,
                version,
                true,
            )
            .await;
            for _ in 0..2 {
                let index = reader
                    .get_decoded_variant_index(&namespace, &index_key)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(index.variants.len(), 1);
                assert!(reader.get(&namespace, &index_key).await.unwrap().is_some());
                assert!(
                    reader
                        .get_many(&namespace, std::slice::from_ref(&index_key))
                        .await
                        .unwrap()[0]
                        .is_some()
                );
                let LookupOutcome::Hit(response) =
                    lookup(&request, &key, &policy(), &readers, &test_revalidations())
                        .await
                        .unwrap()
                else {
                    panic!("shared reader must see the latest generation")
                };
                assert_eq!(
                    qpx_http::body::to_bytes(response.into_head_and_body().1)
                        .await
                        .unwrap(),
                    version
                );
            }
        }
        crate::invalidate::invalidate_primary(
            writer.as_ref(),
            &namespace,
            "http",
            "example.com",
            key.primary_hash().as_str(),
            false,
        )
        .await
        .unwrap();
        assert!(
            reader
                .get_decoded_variant_index(&namespace, &index_key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(reader.get(&namespace, &index_key).await.unwrap().is_none());
        assert!(reader.get_many(&namespace, &[index_key]).await.unwrap()[0].is_none());
        assert!(matches!(
            lookup(&request, &key, &policy(), &readers, &test_revalidations())
                .await
                .unwrap(),
            LookupOutcome::Miss
        ));
        drop((writer, reader, writers, readers));
        tokio::fs::remove_dir_all(root).await.unwrap();
    })
    .await
    .expect("bounded shared-reader regression");
}
