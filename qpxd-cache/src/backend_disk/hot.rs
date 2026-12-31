//! In-memory hot caches: LRU and the lock-free recent index.

use super::*;

pub(super) struct HotCacheEntry {
    // Co-located metadata and body share a path, but never logical identity.
    pub(super) key: std::sync::Arc<str>,
    pub(super) value: Bytes,
    pub(super) expires_at_ms: u64,
    pub(super) body_offset: u64,
}

#[derive(Clone)]
pub(super) struct RecentHotCacheEntry {
    pub(super) namespace: std::sync::Arc<str>,
    pub(super) key: std::sync::Arc<str>,
    // Co-located metadata and body entries share this canonical file id;
    // invalidation must remove every recent-hot entry with the same id.
    pub(super) id: DiskCacheFileId,
    pub(super) path: PathBuf,
    pub(super) value: Bytes,
    pub(super) expires_at_ms: u64,
    pub(super) body_offset: u64,
    pub(super) file: Option<std::sync::Arc<File>>,
}

#[derive(Clone)]
pub(super) struct RecentHotCache {
    pub(super) shards: Vec<std::sync::Arc<RecentHotCacheShard>>,
}

#[derive(Clone)]
pub(super) struct RecentHotCacheShard {
    // A shard clone shares buckets so writes copy only the bucket they update.
    pub(super) entries: Vec<std::sync::Arc<RecentHotBucket>>,
}

pub(super) struct HotResponseEntry {
    pub(super) namespace: std::sync::Arc<str>,
    pub(super) index_key: std::sync::Arc<str>,
    pub(super) envelope: std::sync::Arc<CachedResponseEnvelope>,
    pub(super) body: Bytes,
    pub(super) body_offset: u64,
    pub(super) file: Option<std::sync::Arc<File>>,
    pub(super) expires_at_ms: u64,
    pub(super) source_generation: u64,
}

pub(super) struct HotRecentUpdateGuard<'a> {
    pub(super) _writer: std::sync::MutexGuard<'a, ()>,
    pub(super) generation: &'a AtomicU64,
    pub(super) next_stable_generation: u64,
}

pub(super) enum HotCacheLookup {
    Hit {
        value: Bytes,
        body_offset: u64,
        file: Option<std::sync::Arc<File>>,
    },
    Miss(PathBuf),
}

pub(super) fn hot_body_stream(
    value: Bytes,
    expected_len: u64,
    range: Option<(u64, u64)>,
    file: Option<std::sync::Arc<File>>,
    body_offset: u64,
) -> Option<CachedBodyStream> {
    if value.len() as u64 != expected_len {
        return None;
    }
    let range_start = range.map(|(start, _)| start).unwrap_or(0);
    let value = match range {
        Some((start, end)) => {
            let start = usize::try_from(start).ok()?;
            let end = usize::try_from(end).ok()?.checked_add(1)?;
            if start >= end || end > value.len() {
                return None;
            }
            value.slice(start..end)
        }
        None => value,
    };
    let len = value.len() as u64;
    let mut body = Body::from(value).mark_trailers_sanitized();
    if len >= DISK_CACHE_ZERO_COPY_MIN_BYTES
        && let Some(file) = file
    {
        body = body.with_file_region(file, body_offset.saturating_add(range_start), len);
    }
    Some(CachedBodyStream::from_body_for_backend(len, body))
}

pub(super) fn recent_hot_matches(entry: &RecentHotCacheEntry, namespace: &str, key: &str) -> bool {
    entry.namespace.as_ref() == namespace && entry.key.as_ref() == key
}

pub(super) fn recent_hot_entry<'a>(
    recent: &'a RecentHotCache,
    namespace: &str,
    key: &str,
    now: u64,
) -> Option<&'a RecentHotCacheEntry> {
    recent_hot_entry_by_key(recent, namespace, key).filter(|entry| entry.expires_at_ms > now)
}

pub(super) fn recent_hot_entry_by_key<'a>(
    recent: &'a RecentHotCache,
    namespace: &str,
    key: &str,
) -> Option<&'a RecentHotCacheEntry> {
    recent_hot_bucket_at(recent, hot_slot(namespace, key))?
        .iter()
        .flatten()
        .find(|entry| recent_hot_matches(entry, namespace, key))
}

pub(super) fn recent_hot_bucket_at(
    recent: &RecentHotCache,
    slot: usize,
) -> Option<&RecentHotBucket> {
    let shard = recent
        .shards
        .get(slot / DISK_CACHE_RECENT_ENTRIES_PER_SHARD)?;
    shard
        .entries
        .get(slot % DISK_CACHE_RECENT_ENTRIES_PER_SHARD)
        .map(|bucket| bucket.as_ref())
}

pub(super) fn recent_hot_bucket_mut(
    shards: &mut [std::sync::Arc<RecentHotCacheShard>],
    slot: usize,
) -> &mut RecentHotBucket {
    let shard = std::sync::Arc::make_mut(&mut shards[slot / DISK_CACHE_RECENT_ENTRIES_PER_SHARD]);
    std::sync::Arc::make_mut(&mut shard.entries[slot % DISK_CACHE_RECENT_ENTRIES_PER_SHARD])
}

pub(super) fn recent_hot_upsert(bucket: &mut RecentHotBucket, entry: RecentHotCacheEntry) {
    if let Some(way) = bucket.iter().position(|candidate| {
        candidate
            .as_ref()
            .is_some_and(|candidate| recent_hot_matches(candidate, &entry.namespace, &entry.key))
    }) {
        bucket[way] = Some(entry);
        return;
    }
    if let Some(way) = bucket.iter().position(Option::is_none) {
        bucket[way] = Some(entry);
        return;
    }
    // Bucket full: distribute evictions with the upper hash bits instead of
    // keeping per-way state in the RCU snapshot.
    let hash = hot_hash(entry.namespace.as_ref(), entry.key.as_ref());
    bucket[(hash >> 32) as usize % DISK_CACHE_RECENT_WAYS] = Some(entry);
}

pub(super) fn hot_response_candidate(entry: &HotResponseEntry) -> Option<CachedResponseCandidate> {
    let body = hot_body_stream(
        entry.body.clone(),
        entry.envelope.body_len,
        None,
        entry.file.clone(),
        entry.body_offset,
    )?;
    Some(CachedResponseCandidate::new(entry.envelope.clone(), body))
}

pub(super) fn hot_hash(namespace: &str, key: &str) -> u64 {
    let mut hash = HOT_SLOT_OFFSET_BASIS;
    for byte in namespace
        .as_bytes()
        .iter()
        .copied()
        .chain(std::iter::once(0))
        .chain(key.as_bytes().iter().copied())
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(HOT_SLOT_PRIME);
    }
    hash
}

pub(super) fn hot_slot(namespace: &str, key: &str) -> usize {
    hot_hash(namespace, key) as usize % DISK_CACHE_RECENT_ENTRIES
}

impl Default for RecentHotCache {
    fn default() -> Self {
        Self {
            shards: (0..DISK_CACHE_RECENT_SHARDS)
                .map(|_| {
                    std::sync::Arc::new(RecentHotCacheShard {
                        entries: (0..DISK_CACHE_RECENT_ENTRIES_PER_SHARD)
                            .map(|_| std::sync::Arc::new(std::array::from_fn(|_| None)))
                            .collect(),
                    })
                })
                .collect(),
        }
    }
}

impl<'a> HotRecentUpdateGuard<'a> {
    pub(super) fn acquire(writer: &'a std::sync::Mutex<()>, generation: &'a AtomicU64) -> Self {
        let writer = writer.lock().expect("hot recent update lock poisoned");
        let stable_generation = generation.fetch_add(1, Ordering::AcqRel);
        debug_assert_eq!(stable_generation & 1, 0);
        Self {
            _writer: writer,
            generation,
            next_stable_generation: stable_generation.wrapping_add(2),
        }
    }
}

impl Drop for HotRecentUpdateGuard<'_> {
    fn drop(&mut self) {
        self.generation
            .store(self.next_stable_generation, Ordering::Release);
    }
}

impl DiskCacheBackend {
    pub(super) async fn hot_get(&self, namespace: &str, key: &str) -> HotCacheLookup {
        if self.shared {
            return HotCacheLookup::Miss(self.path_for(namespace, key));
        }
        let now = now_ms();
        if let Some(result) = self.hot_recent_lookup(namespace, key, now) {
            if let HotCacheLookup::Miss(path) = &result {
                self.hot_remove(path).await;
            }
            return result;
        }
        let path = self.path_for(namespace, key);
        self.hot_get_from_lru(namespace, key, path, now).await
    }
    pub(super) fn hot_recent_lookup(
        &self,
        namespace: &str,
        key: &str,
        now: u64,
    ) -> Option<HotCacheLookup> {
        if self.shared {
            return None;
        }
        let recent = self.hot_recent.load();
        let entry = recent_hot_entry_by_key(&recent, namespace, key)?;
        if entry.expires_at_ms <= now {
            return Some(HotCacheLookup::Miss(entry.path.clone()));
        }
        Some(HotCacheLookup::Hit {
            value: entry.value.clone(),
            body_offset: entry.body_offset,
            file: entry.file.clone(),
        })
    }
    pub(super) async fn hot_get_from_lru(
        &self,
        namespace: &str,
        key: &str,
        path: PathBuf,
        now: u64,
    ) -> HotCacheLookup {
        let Some(id) = cache_file_id_from_path(&self.root, &path) else {
            return HotCacheLookup::Miss(path);
        };
        let mut state = self.state.lock().await;
        let expired = state
            .hot_entries
            .peek(&id)
            .is_some_and(|entry| entry.expires_at_ms <= now);
        if expired {
            if let Some(entry) = state.hot_entries.pop(&id) {
                state.hot_bytes = state.hot_bytes.saturating_sub(entry.value.len() as u64);
            }
            return HotCacheLookup::Miss(path);
        }
        let value = state
            .hot_entries
            .get(&id)
            .filter(|entry| entry.key.as_ref() == key)
            .map(|entry| (entry.value.clone(), entry.expires_at_ms, entry.body_offset));
        drop(state);
        if let Some((value, expires_at_ms, body_offset)) = value {
            let file = open_zero_copy_source(key, &path, value.len() as u64);
            self.hot_recent_upsert(
                RecentHotCacheEntry {
                    namespace: std::sync::Arc::from(namespace),
                    key: std::sync::Arc::from(key),
                    id,
                    path,
                    value: value.clone(),
                    expires_at_ms,
                    body_offset,
                    file: file.clone(),
                },
                &[],
            );
            return HotCacheLookup::Hit {
                value,
                body_offset,
                file,
            };
        }
        HotCacheLookup::Miss(path)
    }
    pub(super) async fn hot_insert(
        &self,
        namespace: &str,
        key: &str,
        path: PathBuf,
        value: Bytes,
        expires_at_ms: u64,
        body_offset: u64,
    ) {
        let value_len = value.len() as u64;
        if self.shared
            || self.hot_max_bytes == 0
            || value_len > self.hot_max_object_bytes
            || value_len > self.hot_max_bytes
            || expires_at_ms <= now_ms()
        {
            return;
        }
        let Some(id) = cache_file_id_from_path(&self.root, &path) else {
            return;
        };
        let recent = RecentHotCacheEntry {
            namespace: std::sync::Arc::from(namespace),
            key: std::sync::Arc::from(key),
            id,
            path: path.clone(),
            value: value.clone(),
            expires_at_ms,
            body_offset,
            file: open_zero_copy_source(key, &path, value_len),
        };
        let mut state = self.state.lock().await;
        if let Some(previous) = state.hot_entries.pop(&id) {
            state.hot_bytes = state.hot_bytes.saturating_sub(previous.value.len() as u64);
        }
        state.hot_bytes = state.hot_bytes.saturating_add(value_len);
        state.hot_entries.put(
            id,
            HotCacheEntry {
                key: std::sync::Arc::from(key),
                value,
                expires_at_ms,
                body_offset,
            },
        );
        let mut evicted_ids = Vec::new();
        while state.hot_bytes > self.hot_max_bytes
            || state.hot_entries.len() > DISK_CACHE_HOT_MAX_ENTRIES
        {
            let Some((evicted_id, evicted)) = state.hot_entries.pop_lru() else {
                state.hot_bytes = 0;
                break;
            };
            evicted_ids.push(evicted_id);
            state.hot_bytes = state.hot_bytes.saturating_sub(evicted.value.len() as u64);
        }
        drop(state);
        self.hot_recent_upsert(recent, &evicted_ids);
    }
    pub(super) async fn hot_remove(&self, path: &Path) {
        self.hot_recent_remove(path);
        let Some(id) = cache_file_id_from_path(&self.root, path) else {
            return;
        };
        let mut state = self.state.lock().await;
        if let Some(entry) = state.hot_entries.pop(&id) {
            state.hot_bytes = state.hot_bytes.saturating_sub(entry.value.len() as u64);
        }
    }
    pub(super) fn hot_recent_upsert(
        &self,
        entry: RecentHotCacheEntry,
        removed: &[DiskCacheFileId],
    ) {
        let _update =
            HotRecentUpdateGuard::acquire(&self.hot_recent_update, &self.hot_recent_generation);
        self.hot_recent.rcu(|current| {
            let mut shards = current.shards.clone();
            if !removed.is_empty() {
                for slot in 0..DISK_CACHE_RECENT_ENTRIES {
                    let bucket_has_removed_id =
                        recent_hot_bucket_at(current, slot).is_some_and(|bucket| {
                            bucket
                                .iter()
                                .flatten()
                                .any(|candidate| removed.contains(&candidate.id))
                        });
                    if bucket_has_removed_id {
                        for way in recent_hot_bucket_mut(&mut shards, slot).iter_mut() {
                            if way
                                .as_ref()
                                .is_some_and(|candidate| removed.contains(&candidate.id))
                            {
                                *way = None;
                            }
                        }
                    }
                }
            }
            let slot = hot_slot(entry.namespace.as_ref(), entry.key.as_ref());
            recent_hot_upsert(recent_hot_bucket_mut(&mut shards, slot), entry.clone());
            RecentHotCache { shards }
        });
    }
    pub(super) fn hot_recent_remove(&self, path: &Path) {
        let Some(id) = cache_file_id_from_path(&self.root, path) else {
            return;
        };
        if !self.hot_recent.load().shards.iter().any(|shard| {
            shard
                .entries
                .iter()
                .any(|bucket| bucket.iter().flatten().any(|entry| entry.id == id))
        }) {
            return;
        }
        let _update =
            HotRecentUpdateGuard::acquire(&self.hot_recent_update, &self.hot_recent_generation);
        self.hot_recent.rcu(|current| {
            let mut shards = current.shards.clone();
            for slot in 0..DISK_CACHE_RECENT_ENTRIES {
                let bucket_has_id = recent_hot_bucket_at(current, slot)
                    .is_some_and(|bucket| bucket.iter().flatten().any(|entry| entry.id == id));
                if bucket_has_id {
                    for way in recent_hot_bucket_mut(&mut shards, slot).iter_mut() {
                        if way.as_ref().is_some_and(|entry| entry.id == id) {
                            *way = None;
                        }
                    }
                }
            }
            RecentHotCache { shards }
        });
    }
}
