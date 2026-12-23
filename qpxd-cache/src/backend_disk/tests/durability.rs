use super::*;

#[tokio::test]
async fn failed_response_writes_publish_no_object_or_metadata() {
    enum Failure {
        BodyOverLimit,
        BodyStreamError,
    }

    for failure in [Failure::BodyOverLimit, Failure::BodyStreamError] {
        let dir = temp_dir("response-write-failure");
        let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
        let (body, max_body_bytes, expected_error) = match failure {
            Failure::BodyOverLimit => (
                Body::from(Bytes::from_static(b"0123456789")),
                4,
                Some("exceeds configured limit"),
            ),
            Failure::BodyStreamError => {
                let (mut sender, body) = Body::channel();
                sender
                    .send_data(Bytes::from_static(b"partial"))
                    .await
                    .expect("send data");
                sender.abort();
                (body, 1024, None)
            }
        };
        let err = backend
            .put_response(
                "ns",
                "variant",
                body,
                BodyStreamWriteOptions {
                    max_body_bytes,
                    body_read_timeout: Duration::from_secs(1),
                    ttl_secs: 60,
                },
                Box::new(|_| panic!("metadata must not be encoded after a failed body write")),
            )
            .await
            .expect_err("reject failed body");
        if let Some(expected) = expected_error {
            assert!(
                err.to_string().contains(expected),
                "unexpected error: {err}"
            );
        }
        let body_key = cache_body_storage_key("variant");
        assert!(
            backend
                .get("ns", &body_key)
                .await
                .expect("get body")
                .is_none()
        );
        assert!(
            backend
                .read_response_metadata("ns", "variant")
                .await
                .expect("metadata")
                .is_none()
        );
        assert!(collect_cache_files(&dir).expect("cache files").is_empty());
        let _ = fs::remove_dir_all(dir);
    }
}

#[tokio::test]
async fn disk_backend_reads_after_restart() {
    let dir = temp_dir("restart");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    backend.put("ns", "key", b"value", 60).await.expect("put");
    drop(backend);

    let restarted = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("restart");
    let value = restarted
        .get("ns", "key")
        .await
        .expect("get")
        .expect("value");
    assert_eq!(value.as_ref(), b"value");
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn metadata_retirement_preserves_body_and_framing_across_restart() {
    let dir = temp_dir("retired-metadata");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).unwrap();
    let key = "obj:primary:default:generation:1";
    let envelope = CachedResponseEnvelope {
        stored_at_ms: now_ms(),
        freshness_lifetime_secs: 600,
        ..test_envelope(4)
    };
    backend
        .put_response(
            "ns",
            key,
            Body::from("body"),
            BodyStreamWriteOptions {
                max_body_bytes: 1024,
                body_read_timeout: Duration::from_secs(1),
                ttl_secs: 600,
            },
            Box::new(move |_| {
                super::super::super::types::encode_cached_response_metadata(&envelope)
            }),
        )
        .await
        .unwrap();
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&variant_index(&[key])).unwrap(),
            600,
        )
        .await
        .unwrap();
    let held = backend
        .get_response_candidate("ns", "index", now_ms())
        .unwrap()
        .expect("hot candidate");
    let path = backend.path_for("ns", &cache_body_storage_key(key));
    let before = fs::read(&path).unwrap();
    let header = read_disk_cache_header_sync(&path).unwrap();
    let payload_offset = (header.total_len - header.header.meta_len) as usize;
    backend.retire_response_metadata("ns", key).await.unwrap();
    backend.retire_response_metadata("ns", key).await.unwrap(); // idempotent
    let after = fs::read(&path).unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before[..payload_offset], after[..payload_offset]);
    assert!(after[payload_offset..].iter().all(|byte| *byte == 0));
    assert!(
        backend
            .get_response_candidate("ns", "index", now_ms())
            .unwrap()
            .is_none()
    );
    assert!(
        backend
            .read_response_metadata("ns", key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        qpx_http::body::to_bytes(held.body.body).await.unwrap(),
        "body"
    );
    let restarted = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).unwrap();
    assert!(
        restarted
            .read_response_metadata("ns", key)
            .await
            .unwrap()
            .is_none()
    );
    let body = restarted
        .get_object_stream("ns", &cache_body_storage_key(key), 4, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(qpx_http::body::to_bytes(body.body).await.unwrap(), "body");
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn disk_backend_put_response_serves_metadata_after_hot_expiry() {
    let dir = temp_dir("put-response-file-body");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 64 * 1024 * 1024)).expect("backend");
    let big = vec![7u8; 1024 * 1024];
    let body = Body::from(big.clone());
    let len = backend
        .put_response(
            "ns",
            "variant",
            body,
            BodyStreamWriteOptions {
                max_body_bytes: 2 * 1024 * 1024,
                body_read_timeout: Duration::from_secs(5),
                ttl_secs: 600,
            },
            Box::new(|body_len: u64| Ok(format!(r#"{{"body_len":{body_len}}}"#).into_bytes())),
        )
        .await
        .expect("put response");
    assert_eq!(len, big.len() as u64);
    // Verify the on-disk object directly first, so a failing metadata
    // read below can be told apart from a bad write.
    let stored_path = backend.path_for("ns", cache_body_storage_key("variant").as_str());
    let bytes = fs::read(&stored_path).expect("read stored object");
    let header_len = u32::from_be_bytes(bytes[16..20].try_into().expect("header length")) as usize;
    let header: DiskCacheHeader =
        serde_json::from_slice(&bytes[20..20 + header_len]).expect("parse header");
    assert_eq!(header.body_len, big.len() as u64, "stored body length");
    assert!(
        header.meta_len > 0,
        "stored object must carry a metadata trailer"
    );
    assert_eq!(
        bytes.len() as u64,
        20 + header_len as u64 + header.body_len + header.trailer_len(),
        "stored object length accounting"
    );
    let raw = backend
        .read_response_metadata("ns", "variant")
        .await
        .expect("read metadata")
        .unwrap_or_else(|| {
            panic!(
                "metadata present (stored {} bytes, header body_len {} meta_len {})",
                bytes.len(),
                header.body_len,
                header.meta_len
            )
        });
    assert!(String::from_utf8_lossy(&raw).contains(r#""body_len":1048576"#));
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn disk_backend_slices_hot_stream_objects_without_spawning_file_io() {
    let dir = temp_dir("hot-stream");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let body = CachedBody::from_bytes(Bytes::from_static(b"0123456789"));
    backend
        .put_object("ns", "body", &body, 60)
        .await
        .expect("put object");
    fs::remove_file(backend.path_for("ns", "body")).expect("remove persisted object");

    let mut stream = backend
        .get_object_stream("ns", "body", 10, Some((2, 5)))
        .await
        .expect("get stream")
        .expect("hot stream")
        .body;
    assert!(stream.take_file_region_without_trailers().is_none());
    let mut received = Vec::new();
    while let Some(chunk) = stream.data().await {
        received.extend_from_slice(&chunk.expect("chunk"));
    }
    assert_eq!(received, b"2345");
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn canonical_body_keys_receive_file_regions_only_for_zero_copy_bodies() {
    for (namespace, variant, len, expect_file_region) in [
        ("ns", "small-variant", 1024, false),
        (
            "ordinary-namespace",
            "ordinary-route-variant",
            64 * 1024,
            true,
        ),
    ] {
        let dir = temp_dir("canonical-body");
        let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
        let key = super::super::super::types::cache_body_storage_key(variant);
        let body = CachedBody::from_bytes(Bytes::from(vec![b'x'; len]));
        backend
            .put_object(namespace, &key, &body, 60)
            .await
            .expect("put object");

        if !expect_file_region {
            let recent = backend.hot_recent.load();
            let entry = recent_hot_entry(&recent, namespace, &key, now_ms()).expect("recent body");
            assert!(entry.file.is_none());
        }

        let mut stream = backend
            .get_object_stream(namespace, &key, len as u64, None)
            .await
            .expect("get stream")
            .expect("cached stream");
        match stream.body.take_file_region_without_trailers() {
            Some(region) => {
                assert!(expect_file_region, "small body must stay in memory");
                assert_eq!(region.len(), len as u64);
                assert!(region.offset() > 0);
            }
            None => {
                assert!(!expect_file_region, "large body must use a file region");
                assert_eq!(
                    stream.body.data().await.expect("body").expect("bytes"),
                    Bytes::from(vec![b'x'; len])
                );
            }
        }
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn disk_cache_file_ids_round_trip_only_canonical_paths() {
    let dir = temp_dir("file-id-round-trip");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let id = cache_file_id("ordinary-namespace", "ordinary-key");
    let path = backend.path_for_id(id);
    assert_eq!(cache_file_id_from_path(&dir, &path), Some(id));

    let encoded = cache_file_id_hex(id);
    let misplaced = dir
        .join("ff")
        .join(&encoded[2..4])
        .join(format!("{encoded}.{DISK_CACHE_FILE_EXT}"));
    assert_eq!(cache_file_id_from_path(&dir, &misplaced), None);
    let nested = dir
        .join("extra")
        .join(&encoded[0..2])
        .join(&encoded[2..4])
        .join(format!("{encoded}.{DISK_CACHE_FILE_EXT}"));
    assert_eq!(cache_file_id_from_path(&dir, &nested), None);
    let uppercase = dir
        .join(encoded[0..2].to_ascii_uppercase())
        .join(&encoded[2..4])
        .join(format!("{encoded}.{DISK_CACHE_FILE_EXT}"));
    assert_eq!(cache_file_id_from_path(&dir, &uppercase), None);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn disk_backend_purges_expired_on_read() {
    let dir = temp_dir("expired");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    backend.put("ns", "key", b"value", 0).await.expect("put");
    let value = backend.get("ns", "key").await.expect("get");
    assert!(value.is_none());
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn disk_backend_evicts_oldest_past_budget() {
    let dir = temp_dir("evict");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let first = vec![b'a'; 600 * 1024];
    let second = vec![b'b'; 600 * 1024];
    backend.put("ns", "a", &first, 60).await.expect("put first");
    tokio::time::sleep(Duration::from_millis(2)).await;
    backend
        .put("ns", "b", &second, 60)
        .await
        .expect("put second");
    assert!(backend.get("ns", "a").await.expect("get first").is_none());
    assert!(backend.get("ns", "b").await.expect("get second").is_some());
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[tokio::test]
async fn disk_backend_follows_trusted_symlink_root() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("symlink-target");
    let link = dir.with_extension("link");
    symlink(&dir, &link).expect("symlink");
    let backend = DiskCacheBackend::new(cfg(link.clone(), 1024 * 1024))
        .expect("trusted symlink root is followed");
    drop(backend);
    let _ = fs::remove_file(link);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn revalidated_metadata_object_wins_over_stale_trailer() {
    let dir = temp_dir("revalidated-metadata-object");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    backend
        .put_response(
            "ns",
            "variant",
            Body::from(Bytes::from_static(b"0123456789")),
            BodyStreamWriteOptions {
                max_body_bytes: 1024,
                body_read_timeout: Duration::from_secs(1),
                ttl_secs: 60,
            },
            Box::new(|_| Ok(metadata_raw(4).to_vec())),
        )
        .await
        .expect("store response with trailer metadata");
    backend
        .put("ns", "variant", &metadata_raw(9), 60)
        .await
        .expect("publish revalidated metadata");
    backend.hot_recent_remove(&backend.path_for("ns", "variant"));

    let raw = backend
        .read_response_metadata("ns", "variant")
        .await
        .expect("read metadata")
        .expect("revalidated metadata must remain readable");
    assert_eq!(
        decode_cached_response_metadata(raw)
            .expect("decode metadata")
            .body_len,
        9
    );
    let _ = fs::remove_dir_all(dir);
}
