use super::*;

#[tokio::test]
async fn co_located_metadata_never_aliases_body_after_recent_slot_eviction() {
    let dir = temp_dir("generation-lru-identity");
    let backend = DiskCacheBackend::new(cfg(dir.clone(), 1024 * 1024)).unwrap();
    let key = super::super::super::vary::representation_storage_key("obj:primary:default");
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
