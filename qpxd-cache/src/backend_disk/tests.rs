//! Disk cache backend behaviour tests.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let base = if Path::new("/private/tmp").is_dir() {
        PathBuf::from("/private/tmp")
    } else {
        std::env::temp_dir()
    };
    let path = base.join(format!(
        "qpx-disk-cache-{name}-{}-{}",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn cfg(path: PathBuf, max_bytes: u64) -> CacheBackendConfig {
    CacheBackendConfig {
        writer_mode: Default::default(),
        commit_lock_stripes: 64,
        name: "disk".to_string(),
        kind: "disk".to_string(),
        endpoint: String::new(),
        path: Some(path.display().to_string()),
        max_bytes: Some(max_bytes),
        sweep_interval_secs: 1,
        timeout_ms: 500,
        writer_lease_ttl_ms: 5_000,
        allow_local_only_remote_coordination: false,
        max_object_bytes: 1024 * 1024,
        auth_header_env: None,
    }
}

#[test]
fn private_directory_creation_is_concurrent_safe() {
    const WORKERS: usize = 16;
    let root = temp_dir("concurrent-directory");
    let target = root.join("objects").join("ab").join("cd");
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut workers = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let barrier = Arc::clone(&barrier);
        let target = target.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            ensure_private_dir(&target)
        }));
    }

    for worker in workers {
        worker
            .join()
            .expect("directory creation worker")
            .expect("create private directory");
    }
    assert!(target.is_dir());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn private_directory_creation_accepts_an_absolute_path_anchor() {
    let root = temp_dir("absolute-path-anchor");
    let target = root.join("objects");
    ensure_private_dir(&target).expect("create directory below absolute path anchor");
    assert!(target.is_dir());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn private_directory_creation_rejects_parent_traversal_before_mutation() {
    let root = temp_dir("parent-traversal");
    let child = root.join("untrusted");
    let target = child.join("..").join("objects");
    let error = ensure_private_dir(&target).expect_err("reject parent traversal");
    assert!(error.to_string().contains("parent-directory component"));
    assert!(!child.exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn private_directory_memo_skips_the_walk_until_invalidated() {
    let root = temp_dir("memo-encoded-bytes");
    let target = root.join("objects").join("ab");
    let key = target.as_os_str().as_encoded_bytes().to_vec();

    ensure_private_dir(&target).expect("create private directory");
    assert!(
        ENSURED_PRIVATE_DIRS
            .get()
            .expect("memo initialized")
            .lock()
            .expect("memo lock")
            .contains(&key),
        "ensured path must be memoized as encoded bytes"
    );

    // A memo hit skips the directory walk: removing the ensured directory
    // must not be silently repaired by a second ensure call.
    fs::remove_dir_all(&target).expect("remove ensured directory");
    ensure_private_dir(&target).expect("memoized path must be accepted");
    assert!(
        !target.exists(),
        "memo hit must not re-run the directory guard"
    );

    invalidate_ensured_dir(&target);
    assert!(
        !ENSURED_PRIVATE_DIRS
            .get()
            .expect("memo initialized")
            .lock()
            .expect("memo lock")
            .contains(&key),
        "invalidation must drop the memoized path bytes"
    );

    // With the entry gone, the next call must walk and rebuild the tree.
    ensure_private_dir(&target).expect("re-walk after invalidation");
    assert!(
        target.is_dir(),
        "fresh walk must recreate the removed directory"
    );
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn private_directory_creation_follows_trusted_symlink_and_rejects_traversal() {
    use std::os::unix::fs::symlink;

    let root = temp_dir("symlink-component");
    let real = root.join("real");
    fs::create_dir(&real).expect("create symlink target");
    let link = root.join("link");
    symlink(&real, &link).expect("create symlink component");
    let target = link.join("objects");

    ensure_private_dir(&target).expect("follow symlink owned by current user");
    assert!(real.join("objects").is_dir());
    assert!(
        ENSURED_PRIVATE_DIRS
            .get()
            .expect("memo initialized")
            .lock()
            .expect("memo lock")
            .contains(target.as_os_str().as_encoded_bytes()),
        "a validated path must be memoized"
    );

    let traversal = link.join("..").join("objects");
    let error = ensure_private_dir(&traversal).expect_err("reject parent traversal");
    assert!(error.to_string().contains("parent-directory component"));
    assert!(!root.join("objects").exists());
    let _ = fs::remove_dir_all(root);
}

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
            Box::new(move |_| super::super::types::encode_cached_response_metadata(&envelope)),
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

#[tokio::test]
async fn co_located_metadata_never_aliases_body_after_recent_slot_eviction() {
    let dir = temp_dir("generation-lru-identity");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).unwrap();
    let key = super::super::vary::representation_storage_key("obj:primary:default");
    backend
        .put_response(
            "ns",
            &key,
            Body::from("body"),
            BodyStreamWriteOptions {
                max_body_bytes: 1024,
                body_read_timeout: Duration::from_secs(1),
                ttl_secs: 60,
            },
            // Equal sizes deliberately defeat length-only identity checking.
            Box::new(|_| Ok(b"meta".to_vec())),
        )
        .await
        .unwrap();
    // A slot collision/eviction must fall back to the correct logical LRU
    // object, even though metadata and body share the same physical file.
    backend
        .hot_recent
        .store(std::sync::Arc::new(RecentHotCache::default()));
    let stream = backend
        .get_object_stream("ns", &cache_body_storage_key(&key), 4, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(qpx_http::body::to_bytes(stream.body).await.unwrap(), "body");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn disk_backend_serves_multiple_recent_keys_without_disk_io() {
    let dir = temp_dir("recent-keys");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let entries: [(&str, &[u8]); 4] = [
        ("key", b"hot-value"),
        ("index", b"i"),
        ("metadata", b"m"),
        ("body", b"b"),
    ];
    for (key, value) in entries {
        backend.put("ns", key, value, 60).await.expect("put");
        fs::remove_file(backend.path_for("ns", key)).expect("remove persisted object");
    }

    for (key, expected) in entries {
        let value = backend
            .get("ns", key)
            .await
            .expect("get")
            .expect("recent value");
        assert_eq!(value.as_ref(), expected);
    }

    backend.delete("ns", "key").await.expect("delete");
    assert!(
        backend
            .get("ns", "key")
            .await
            .expect("get deleted")
            .is_none()
    );
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn hot_lru_hits_by_file_id_without_recent_entry() {
    let dir = temp_dir("hot-lru-file-id");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let path = backend.path_for("ns", "body-key");
    backend
        .hot_insert(
            "ns",
            "body-key",
            path.clone(),
            Bytes::from_static(b"body"),
            now_ms() + 60_000,
            0,
        )
        .await;
    // Force the lookup through the LRU rather than the lock-free index.
    backend
        .hot_recent
        .store(std::sync::Arc::new(RecentHotCache::default()));
    {
        let state = backend.state.lock().await;
        let id = cache_file_id("ns", "body-key");
        assert_eq!(state.hot_entries.len(), 1);
        assert!(state.hot_entries.contains(&id));
    }
    match backend
        .hot_get_from_lru("ns", "body-key", path.clone(), now_ms())
        .await
    {
        HotCacheLookup::Hit { value, .. } => assert_eq!(value.as_ref(), b"body"),
        HotCacheLookup::Miss(_) => panic!("expected a hit keyed by the file id"),
    }

    // A non-canonical path cannot derive an id and must miss without
    // touching the stored entry.
    let misplaced = dir.join("wrong.qpxc");
    match backend
        .hot_get_from_lru("ns", "body-key", misplaced.clone(), now_ms())
        .await
    {
        HotCacheLookup::Miss(missed) => assert_eq!(missed, misplaced),
        HotCacheLookup::Hit { .. } => panic!("invalid path must miss"),
    }
    assert_eq!(backend.state.lock().await.hot_entries.len(), 1);

    backend.hot_remove(&path).await;
    assert_eq!(backend.state.lock().await.hot_bytes, 0);
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn co_located_metadata_replaces_body_in_one_file_id_slot() {
    let dir = temp_dir("hot-lru-co-located");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let path = backend.path_for("ns", "body-key");
    let expires_at_ms = now_ms() + 60_000;
    backend
        .hot_insert(
            "ns",
            "body-key",
            path.clone(),
            Bytes::from(vec![b'b'; 32]),
            expires_at_ms,
            0,
        )
        .await;
    backend
        .hot_insert(
            "ns",
            "meta-key",
            path.clone(),
            Bytes::from(vec![b'm'; 8]),
            expires_at_ms,
            0,
        )
        .await;
    {
        let state = backend.state.lock().await;
        assert_eq!(state.hot_entries.len(), 1);
        assert_eq!(state.hot_bytes, 8);
        let entry = state
            .hot_entries
            .peek(&cache_file_id("ns", "body-key"))
            .expect("single slot for the shared path");
        assert_eq!(entry.key.as_ref(), "meta-key");
        assert_eq!(entry.value.as_ref(), b"mmmmmmmm");
    }
    assert_eq!(
        recent_hot_entry_by_key(&backend.hot_recent.load(), "ns", "meta-key").map(|entry| entry.id),
        Some(cache_file_id("ns", "body-key"))
    );
    match backend
        .hot_get_from_lru("ns", "meta-key", path.clone(), now_ms())
        .await
    {
        HotCacheLookup::Hit { value, .. } => assert_eq!(value.len(), 8),
        HotCacheLookup::Miss(_) => panic!("metadata must remain hot"),
    }
    match backend
        .hot_get_from_lru("ns", "body-key", path, now_ms())
        .await
    {
        HotCacheLookup::Miss(_) => {}
        HotCacheLookup::Hit { .. } => panic!("body must not alias the metadata entry"),
    }
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn hot_lru_eviction_invalidates_recent_entry_by_file_id() {
    let dir = temp_dir("hot-lru-eviction");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let first = backend.path_for("ns", "first");
    let second = backend.path_for("ns", "second");
    let value = Bytes::from(vec![b'x'; 600 * 1024]);
    let expires_at_ms = now_ms() + 60_000;
    backend
        .hot_insert("ns", "first", first, value.clone(), expires_at_ms, 0)
        .await;
    backend
        .hot_insert("ns", "second", second.clone(), value, expires_at_ms, 0)
        .await;

    let now = now_ms();
    let recent = backend.hot_recent.load();
    assert!(recent_hot_entry(&recent, "ns", "first", now).is_none());
    assert!(recent_hot_entry(&recent, "ns", "second", now).is_some());
    {
        let state = backend.state.lock().await;
        assert_eq!(state.hot_entries.len(), 1);
        assert_eq!(state.hot_bytes, 600 * 1024);
        assert!(state.hot_entries.contains(&cache_file_id("ns", "second")));
        assert!(!state.hot_entries.contains(&cache_file_id("ns", "first")));
    }
    assert_eq!(
        recent_hot_entry(&recent, "ns", "second", now).map(|entry| entry.id),
        Some(cache_file_id("ns", "second"))
    );
    let _ = fs::remove_dir_all(dir);
}

#[tokio::test]
async fn hot_recent_remove_only_invalidates_the_target_file_id() {
    let dir = temp_dir("hot-recent-remove-by-id");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let first_key = "remove-target";
    let target_slot = hot_slot("ns", first_key);
    let neighbor_key = (0..4096)
        .map(|index| format!("remove-neighbor-{index}"))
        .find(|key| hot_slot("ns", key) == target_slot)
        .expect("two keys must share a recent-hot slot");
    let first_path = backend.path_for("ns", first_key);
    let neighbor_path = backend.path_for("ns", &neighbor_key);
    let first_id = cache_file_id("ns", first_key);
    let neighbor_id = cache_file_id("ns", &neighbor_key);
    assert_ne!(first_id, neighbor_id);
    let expires_at_ms = now_ms() + 60_000;
    for (key, path) in [
        (first_key, &first_path),
        (neighbor_key.as_str(), &neighbor_path),
    ] {
        backend
            .hot_insert(
                "ns",
                key,
                path.clone(),
                Bytes::from_static(b"value"),
                expires_at_ms,
                0,
            )
            .await;
    }
    let recent = backend.hot_recent.load();
    assert_eq!(
        recent_hot_entry(&recent, "ns", first_key, now_ms()).map(|entry| entry.id),
        Some(first_id)
    );
    assert_eq!(
        recent_hot_entry(&recent, "ns", &neighbor_key, now_ms()).map(|entry| entry.id),
        Some(neighbor_id)
    );
    drop(recent);

    backend.hot_recent_remove(&first_path);
    let recent = backend.hot_recent.load();
    assert!(recent_hot_entry(&recent, "ns", first_key, now_ms()).is_none());
    assert_eq!(
        recent_hot_entry(&recent, "ns", &neighbor_key, now_ms()).map(|entry| entry.id),
        Some(neighbor_id)
    );
    match backend
        .hot_get_from_lru("ns", &neighbor_key, neighbor_path, now_ms())
        .await
    {
        HotCacheLookup::Hit { value, .. } => assert_eq!(value.as_ref(), b"value"),
        HotCacheLookup::Miss(_) => panic!("neighbor must stay hot in the LRU"),
    }
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[tokio::test]
async fn shared_mode_keeps_hot_lru_empty() {
    let dir = temp_dir("hot-lru-shared");
    let mut config = cfg(dir.clone(), 1024 * 1024);
    config.writer_mode = qpx_core::config::CacheWriterMode::Shared;
    let backend = DiskCacheBackend::new(config).expect("shared backend");
    let path = backend.path_for("ns", "key");
    backend
        .hot_insert(
            "ns",
            "key",
            path.clone(),
            Bytes::from_static(b"shared"),
            now_ms() + 60_000,
            0,
        )
        .await;
    {
        let state = backend.state.lock().await;
        assert!(state.hot_entries.is_empty());
        assert_eq!(state.hot_bytes, 0);
    }
    assert!(
        !backend
            .hot_recent
            .load()
            .shards
            .iter()
            .flat_map(|shard| shard.entries.iter().flatten().flatten())
            .any(|entry| entry.id == cache_file_id("ns", "key"))
    );
    match backend.hot_get("ns", "key").await {
        HotCacheLookup::Miss(missed) => assert_eq!(missed, path),
        HotCacheLookup::Hit { .. } => panic!("shared mode must bypass hot caches"),
    }
    let _ = fs::remove_dir_all(dir);
}

// The streamed-file body path spills through qpx-core secure temp files,
// which only implement owner-only semantics on Unix today.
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
async fn disk_backend_reuses_decoded_cache_records_and_invalidates_on_write() {
    let dir = temp_dir("decoded-records");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).expect("backend");
    let first_index = variant_index(&["v1"]);
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&first_index).expect("encode index"),
            60,
        )
        .await
        .expect("put index");

    let first = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode first index")
        .expect("first index");
    let repeated = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode repeated index")
        .expect("repeated index");
    assert!(std::sync::Arc::ptr_eq(&first, &repeated));

    let second_index = variant_index(&["v2"]);
    backend
        .put(
            "ns",
            "index",
            &serde_json::to_vec(&second_index).expect("encode replacement index"),
            60,
        )
        .await
        .expect("replace index");
    let replaced = backend
        .get_decoded_variant_index("ns", "index")
        .await
        .expect("decode replacement index")
        .expect("replacement index");
    assert!(!std::sync::Arc::ptr_eq(&first, &replaced));
    assert_eq!(replaced.variants, vec!["v2"]);

    let envelope = text_envelope(7);
    backend
        .put(
            "ns",
            "metadata",
            &super::super::types::encode_cached_response_metadata(&envelope)
                .expect("encode metadata"),
            60,
        )
        .await
        .expect("put metadata");
    let keys = vec!["metadata".to_string()];
    let first = backend
        .get_decoded_response_metadata_many("ns", &keys)
        .await
        .expect("decode first metadata")
        .pop()
        .flatten()
        .expect("first metadata");
    let repeated = backend
        .get_decoded_response_metadata_many("ns", &keys)
        .await
        .expect("decode repeated metadata")
        .pop()
        .flatten()
        .expect("repeated metadata");
    assert!(std::sync::Arc::ptr_eq(&first, &repeated));
    let _ = fs::remove_dir_all(dir);
}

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
        super::super::types::encode_cached_response_metadata(value).expect("encode metadata")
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
            Box::new(move |_| super::super::types::encode_cached_response_metadata(&first)),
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
            Box::new(move |_| super::super::types::encode_cached_response_metadata(&replacement)),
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
            Box::new(move |_| super::super::types::encode_cached_response_metadata(&retired)),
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
            &super::super::types::encode_cached_response_metadata(&envelope)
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
        super::super::types::encode_cached_response_metadata(&envelope)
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
            &super::super::types::encode_cached_response_metadata(&envelope)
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
        let key = super::super::types::cache_body_storage_key(variant);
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

fn test_envelope(body_len: u64) -> CachedResponseEnvelope {
    CachedResponseEnvelope {
        status: 200,
        headers: crate::types::CachedHeaders::from_pairs(Vec::new()),
        body: CachedBody::default(),
        body_len,
        stored_at_ms: 1,
        initial_age_secs: 0,
        response_delay_secs: 0,
        freshness_lifetime_secs: 60,
        vary_headers: Vec::new(),
        vary_values: Vec::new(),
        response_directives: Default::default(),
        date_is_origin: false,
        response_header_values: Default::default(),
    }
}

fn text_envelope(body_len: u64) -> CachedResponseEnvelope {
    CachedResponseEnvelope {
        headers: crate::types::CachedHeaders::from_pairs(vec![(
            "content-type".to_string(),
            "text/plain".to_string(),
        )]),
        ..test_envelope(body_len)
    }
}

fn variant_index(variants: &[&str]) -> VariantIndex {
    VariantIndex {
        search_path: None,
        variants: variants.iter().map(|value| value.to_string()).collect(),
    }
}

fn variant_raw() -> Bytes {
    Bytes::from(serde_json::to_vec(&variant_index(&["v1"])).expect("encode index"))
}

fn metadata_raw(body_len: u64) -> Bytes {
    super::super::types::encode_cached_response_metadata(&test_envelope(body_len))
        .expect("encode metadata")
        .into()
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
