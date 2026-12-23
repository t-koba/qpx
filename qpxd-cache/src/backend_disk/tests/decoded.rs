use super::*;

#[tokio::test]
async fn disk_backend_write_invalidates_decoded_records_after_hot_replacement() {
    let dir = temp_dir("decoded-invalidation-order");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let old = serde_json::to_vec(&variant_index(&["v1"])).expect("encode old index");
    let replacement =
        serde_json::to_vec(&variant_index(&["v2"])).expect("encode replacement index");
    backend
        .put("ns", "index", &old, 60)
        .await
        .expect("put old index");
    let old_raw = backend
        .get("ns", "index")
        .await
        .expect("get old index")
        .expect("old index");
    // Hold the state lock while the writer waits for it. The waiter
    // counter is incremented immediately before that wait, so decoding
    // after observing it cannot race ahead of the writer's bookkeeping.
    let state = backend.state.lock().await;
    let writer = tokio::spawn({
        let backend = backend.clone();
        let replacement = replacement.clone();
        async move { backend.put("ns", "index", &replacement, 60).await }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while backend.bookkeeping_waiters.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("writer reached the bookkeeping state lock");

    let decoded = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode old index while write is in flight")
        .expect("old index");
    assert_eq!(decoded.variants, vec!["v1"]);
    drop(decoded);
    drop(state);
    writer.await.expect("writer task").expect("replace index");

    let slot = qpx_http::sharding::modulo(&("ns", "index"), backend.decoded_variants.len());
    let retained = backend.decoded_variants[slot].load_full();
    assert!(
        retained
            .as_ref()
            .is_none_or(|entry| !same_bytes_allocation(&entry.raw, &old_raw)),
        "decoded slot still retains the superseded raw allocation"
    );
    let latest = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode replacement index")
        .expect("replacement index");
    assert_eq!(latest.variants, vec!["v2"]);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn disk_backend_replacement_releases_decoded_records() {
    let dir = temp_dir("decoded-record-release");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");

    let index = variant_index(&["v1"]);
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&index).expect("encode index"),
            60,
        )
        .await
        .expect("put index");
    let first = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode index")
        .expect("index");
    let old_index = std::sync::Arc::downgrade(&first);
    drop(first);

    let envelope = text_envelope(7);
    let encode_envelope = |value: &CachedResponseEnvelope| {
        super::super::super::types::encode_cached_response_metadata(value).expect("encode metadata")
    };
    backend
        .put("ns", "metadata", &encode_envelope(&envelope), 60)
        .await
        .expect("put metadata");
    let first = backend
        .get_decoded_response_metadata_many("ns", &["metadata".to_string()])
        .await
        .expect("decode metadata")
        .pop()
        .flatten()
        .expect("metadata");
    let old_metadata = std::sync::Arc::downgrade(&first);
    drop(first);

    let replacement = variant_index(&["v2"]);
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&replacement).expect("encode replacement index"),
            60,
        )
        .await
        .expect("replace index");
    let replacement_envelope = CachedResponseEnvelope {
        body_len: 8,
        ..envelope
    };
    backend
        .put(
            "ns",
            "metadata",
            &encode_envelope(&replacement_envelope),
            60,
        )
        .await
        .expect("replace metadata");

    assert!(old_index.upgrade().is_none(), "old index is still retained");
    assert!(
        old_metadata.upgrade().is_none(),
        "old metadata is still retained"
    );
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn disk_backend_put_response_replacement_releases_decoded_metadata() {
    let dir = temp_dir("response-decoded-record-release");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let options = || BodyStreamWriteOptions {
        max_body_bytes: 1024,
        body_read_timeout: Duration::from_secs(1),
        ttl_secs: 60,
    };
    let first = test_envelope(4);
    backend
        .put_response(
            "ns",
            "variant",
            Body::from("body"),
            options(),
            Box::new(move |_| super::super::super::types::encode_cached_response_metadata(&first)),
        )
        .await
        .expect("put response");
    let decoded = backend
        .get_decoded_response_metadata_many("ns", &["variant".to_string()])
        .await
        .expect("decode response metadata")
        .pop()
        .flatten()
        .expect("response metadata");
    let old = std::sync::Arc::downgrade(&decoded);
    drop(decoded);

    let replacement = test_envelope(5);
    backend
        .put_response(
            "ns",
            "variant",
            Body::from("body2"),
            options(),
            Box::new(move |_| {
                super::super::super::types::encode_cached_response_metadata(&replacement)
            }),
        )
        .await
        .expect("replace response");
    assert!(
        old.upgrade().is_none(),
        "old decoded metadata retained after put_response replacement"
    );

    let decoded = backend
        .get_decoded_response_metadata_many("ns", &["variant".to_string()])
        .await
        .expect("decode replacement metadata")
        .pop()
        .flatten()
        .expect("replacement metadata");
    let old = std::sync::Arc::downgrade(&decoded);
    drop(decoded);
    backend
        .retire_response_metadata("ns", "variant")
        .await
        .expect("retire metadata");
    assert!(
        old.upgrade().is_none(),
        "decoded metadata retained after retire_response_metadata"
    );

    let retired = test_envelope(6);
    backend
        .put_response(
            "ns",
            "variant",
            Body::from("body3"),
            options(),
            Box::new(move |_| {
                super::super::super::types::encode_cached_response_metadata(&retired)
            }),
        )
        .await
        .expect("replace retired response");
    let decoded = backend
        .get_decoded_response_metadata_many("ns", &["variant".to_string()])
        .await
        .expect("decode metadata before delete")
        .pop()
        .flatten()
        .expect("metadata before delete");
    let old = std::sync::Arc::downgrade(&decoded);
    drop(decoded);
    backend
        .delete("ns", "variant")
        .await
        .expect("delete response key");
    assert!(
        old.upgrade().is_none(),
        "decoded metadata retained after delete"
    );
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn disk_backend_hot_response_candidate_is_coherent_across_replacement_and_delete() {
    let dir = temp_dir("hot-response-candidate");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let variant_key = "obj:primary:cf:generation:129";
    let body_key = cache_body_storage_key(variant_key);
    assert_eq!(hot_slot("ns", "index"), hot_slot("ns", variant_key));
    assert_ne!(hot_slot("ns", "index"), hot_slot("ns", body_key.as_str()));
    let mut envelope = text_envelope(7);
    backend
        .put_object(
            "ns",
            body_key.as_str(),
            &CachedBody::from_bytes(Bytes::from_static(b"payload")),
            60,
        )
        .await
        .expect("put body");
    backend
        .put(
            "ns",
            variant_key,
            &super::super::super::types::encode_cached_response_metadata(&envelope)
                .expect("encode metadata"),
            60,
        )
        .await
        .expect("put metadata");
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&variant_index(&[variant_key])).expect("encode index"),
            60,
        )
        .await
        .expect("put index");

    let mut first = backend
        .get_response_candidate("ns", "index", now_ms())
        .expect("get candidate")
        .expect("candidate");
    assert_eq!(first.envelope.status, 200);
    assert_eq!(
        first.body.body.data().await.expect("body").expect("bytes"),
        Bytes::from_static(b"payload")
    );

    envelope.status = 201;
    let updated_metadata = Bytes::from(
        super::super::super::types::encode_cached_response_metadata(&envelope)
            .expect("encode concurrently replaced metadata"),
    );
    let mut updated_recent = (**backend.hot_recent.load()).clone();
    let updated_entry =
        recent_hot_bucket_mut(&mut updated_recent.shards, hot_slot("ns", variant_key))
            .iter_mut()
            .find_map(|way| {
                way.as_mut()
                    .filter(|entry| recent_hot_matches(entry, "ns", variant_key))
            })
            .expect("hot metadata");
    updated_entry.value = updated_metadata;
    {
        let _update = HotRecentUpdateGuard::acquire(
            &backend.hot_recent_update,
            &backend.hot_recent_generation,
        );
        backend
            .hot_recent
            .store(std::sync::Arc::new(updated_recent));
        assert!(
            backend
                .get_response_candidate("ns", "index", now_ms())
                .expect("get candidate during replacement")
                .is_none()
        );
    }
    let raced_replacement = backend
        .get_response_candidate("ns", "index", now_ms())
        .expect("get concurrently replaced candidate")
        .expect("concurrently replaced candidate");
    assert_eq!(raced_replacement.envelope.status, 201);

    envelope.status = 202;
    backend
        .put(
            "ns",
            variant_key,
            &super::super::super::types::encode_cached_response_metadata(&envelope)
                .expect("encode replacement metadata"),
            60,
        )
        .await
        .expect("replace metadata");
    let replaced = backend
        .get_response_candidate("ns", "index", now_ms())
        .expect("get replaced candidate")
        .expect("replaced candidate");
    assert_eq!(replaced.envelope.status, 202);

    backend
        .delete("ns", body_key.as_str())
        .await
        .expect("delete body");
    assert!(
        backend
            .get_response_candidate("ns", "index", now_ms())
            .expect("get deleted candidate")
            .is_none()
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn in_flight_decoded_reader_cannot_reinstall_invalidated_records() {
    let dir = temp_dir("decoded-slot-in-flight");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let variant_slot = qpx_http::sharding::modulo(&("ns", "index"), backend.decoded_variants.len());
    let metadata_slot = qpx_http::sharding::modulo(&("ns", "v1"), backend.decoded_metadata.len());

    backend
        .decode_variant_index("ns", "index", variant_raw(), backend.decoded_generation())
        .expect("decode index");
    backend
        .decode_response_metadata("ns", "v1", metadata_raw(4), backend.decoded_generation())
        .expect("decode metadata");
    let observed_variant = backend.decoded_variants[variant_slot].load_full().unwrap();
    let observed_metadata = backend.decoded_metadata[metadata_slot].load_full().unwrap();

    backend.release_decoded_records("ns", "index");
    backend.release_decoded_records("ns", "v1");
    backend.publish_decoded_variant(
        variant_slot,
        Some(observed_variant.clone()),
        observed_variant,
        backend.decoded_generation(),
    );
    backend.publish_decoded_metadata(
        metadata_slot,
        Some(observed_metadata.clone()),
        observed_metadata,
        backend.decoded_generation(),
    );

    assert!(backend.decoded_variants[variant_slot].load_full().is_none());
    assert!(
        backend.decoded_metadata[metadata_slot]
            .load_full()
            .is_none()
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn decoded_release_preserves_colliding_slot_entries() {
    let dir = temp_dir("decoded-slot-collision");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let variant_slot = qpx_http::sharding::modulo(&("ns", "index"), backend.decoded_variants.len());
    let metadata_slot = qpx_http::sharding::modulo(&("ns", "v1"), backend.decoded_metadata.len());
    let colliding_variant = Arc::new(DecodedVariantIndexEntry {
        namespace: Arc::from("other"),
        key: Arc::from("other-index"),
        raw: variant_raw(),
        value: Arc::new(variant_index(&[])),
    });
    let colliding_metadata = Arc::new(DecodedMetadataEntry {
        namespace: Arc::from("other"),
        key: Arc::from("other-v1"),
        raw: metadata_raw(9),
        value: Arc::new(CachedResponseEnvelope {
            status: 204,
            ..test_envelope(9)
        }),
    });
    backend.decoded_variants[variant_slot].store(Some(colliding_variant.clone()));
    backend.decoded_metadata[metadata_slot].store(Some(colliding_metadata.clone()));

    backend.release_decoded_records("ns", "index");
    backend.release_decoded_records("ns", "v1");

    assert!(Arc::ptr_eq(
        &backend.decoded_variants[variant_slot].load_full().unwrap(),
        &colliding_variant
    ));
    assert!(Arc::ptr_eq(
        &backend.decoded_metadata[metadata_slot].load_full().unwrap(),
        &colliding_metadata
    ));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn stale_decoded_reader_does_not_publish_after_replacement() {
    let dir = temp_dir("decoded-stale-reader-empty-slot");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let variant_slot = qpx_http::sharding::modulo(&("ns", "index"), backend.decoded_variants.len());
    let metadata_slot = qpx_http::sharding::modulo(&("ns", "v1"), backend.decoded_metadata.len());
    let source_generation = backend.decoded_generation();

    backend.release_decoded_records("ns", "index");
    backend.release_decoded_records("ns", "v1");
    backend
        .decode_variant_index("ns", "index", variant_raw(), source_generation)
        .expect("decode index");
    backend
        .decode_response_metadata("ns", "v1", metadata_raw(4), source_generation)
        .expect("decode metadata");

    assert!(backend.decoded_variants[variant_slot].load_full().is_none());
    assert!(
        backend.decoded_metadata[metadata_slot]
            .load_full()
            .is_none()
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn stale_decoded_publication_is_rejected_after_replacement() {
    let dir = temp_dir("decoded-stale-publication");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let variant_slot = qpx_http::sharding::modulo(&("ns", "index"), backend.decoded_variants.len());
    let metadata_slot = qpx_http::sharding::modulo(&("ns", "v1"), backend.decoded_metadata.len());
    let stale_generation = backend.decoded_generation();
    let variant = Arc::new(DecodedVariantIndexEntry {
        namespace: Arc::from("ns"),
        key: Arc::from("index"),
        raw: variant_raw(),
        value: Arc::new(variant_index(&[])),
    });
    let metadata = Arc::new(DecodedMetadataEntry {
        namespace: Arc::from("ns"),
        key: Arc::from("v1"),
        raw: metadata_raw(4),
        value: Arc::new(CachedResponseEnvelope {
            status: 204,
            ..test_envelope(4)
        }),
    });

    backend.release_decoded_records("ns", "index");
    backend.release_decoded_records("ns", "v1");
    backend.publish_decoded_variant(variant_slot, None, variant, stale_generation);
    backend.publish_decoded_metadata(metadata_slot, None, metadata, stale_generation);

    assert!(backend.decoded_variants[variant_slot].load_full().is_none());
    assert!(
        backend.decoded_metadata[metadata_slot]
            .load_full()
            .is_none()
    );
    let _ = fs::remove_dir_all(dir);
}
