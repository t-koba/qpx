mod backend;
#[cfg(unix)]
mod commit;
mod decoded;
mod file;
mod hot;

#[cfg(test)]
mod tests;

use super::types::{
    BodyStreamWriteOptions, CacheBackend, CachedBody, CachedBodyStream, CachedResponseCandidate,
    CachedResponseEnvelope, CommitLease, MetadataEncoder, VariantIndex, cache_body_storage_key,
    decode_cached_response_metadata, is_cache_body_storage_key,
};

use decoded::*;
use file::*;
use hot::*;

use anyhow::{Context, Result, anyhow};

use arc_swap::{ArcSwap, ArcSwapOption};

use async_trait::async_trait;

use bytes::{Bytes, BytesMut};

use lru::LruCache;

use qpx_core::config::CacheBackendConfig;

use qpx_http::body::Body;

use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};

use std::collections::HashMap;

use std::fs::{self, File, OpenOptions};

use std::io::{Read, Seek, Write};

use std::path::{Path, PathBuf};

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::fs::File as TokioFile;

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use tokio::sync::Mutex;

use tokio::time::timeout;

use tracing::warn;

const DISK_CACHE_MAGIC: &[u8] = b"QPX-DISK-CACHE\0\x01";

const DISK_CACHE_SCHEMA_VERSION: u16 = 2;

const DISK_CACHE_FILE_EXT: &str = "qpxc";

const DISK_CACHE_CHUNK_BYTES: usize = 64 * 1024;

const DISK_CACHE_HOT_MAX_BYTES: u64 = 64 * 1024 * 1024;

const DISK_CACHE_HOT_MAX_OBJECT_BYTES: u64 = 2 * 1024 * 1024;

const DISK_CACHE_HOT_MAX_ENTRIES: usize = 8 * 1024;

const DISK_CACHE_RECENT_ENTRIES: usize = 256;

const DISK_CACHE_RECENT_SHARDS: usize = 16;

const DISK_CACHE_RECENT_ENTRIES_PER_SHARD: usize =
    DISK_CACHE_RECENT_ENTRIES / DISK_CACHE_RECENT_SHARDS;

const DISK_CACHE_RECENT_WAYS: usize = 4;

const DISK_CACHE_DECODED_SLOTS: usize = 256;

const DISK_CACHE_ZERO_COPY_MIN_BYTES: u64 = 64 * 1024;

const HOT_SLOT_OFFSET_BASIS: u64 = 0xcbf29ce484222325;

const HOT_SLOT_PRIME: u64 = 0x100000001b3;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct DiskCacheBackend {
    root: PathBuf,
    shared: bool,
    #[cfg(unix)]
    commit_locks: Option<std::sync::Arc<commit::CommitLocks>>,
    max_bytes: u64,
    sweep_interval: Duration,
    hot_max_bytes: u64,
    hot_max_object_bytes: u64,
    hot_recent: std::sync::Arc<ArcSwap<RecentHotCache>>,
    hot_recent_update: std::sync::Arc<std::sync::Mutex<()>>,
    hot_recent_generation: std::sync::Arc<AtomicU64>,
    decoded_generation: std::sync::Arc<AtomicU64>,
    decoded_lifecycle: std::sync::Arc<std::sync::Mutex<()>>,
    decoded_variants: std::sync::Arc<Vec<ArcSwapOption<DecodedVariantIndexEntry>>>,
    decoded_metadata: std::sync::Arc<Vec<ArcSwapOption<DecodedMetadataEntry>>>,
    hot_responses: std::sync::Arc<Vec<ArcSwapOption<HotResponseEntry>>>,
    background_sweep_started: std::sync::Arc<AtomicBool>,
    indexed_flag: std::sync::Arc<AtomicBool>,
    state: std::sync::Arc<Mutex<DiskCacheState>>,
    #[cfg(test)]
    bookkeeping_waiters: std::sync::Arc<AtomicUsize>,
}

struct DiskCacheState {
    indexed: bool,
    total_bytes: u64,
    entries: HashMap<DiskCacheFileId, DiskCacheIndexEntry>,
    hot_bytes: u64,
    hot_entries: LruCache<DiskCacheFileId, HotCacheEntry>,
}

#[derive(Clone)]
struct DiskCacheIndexEntry {
    #[cfg(unix)]
    identity: Option<commit::FileIdentity>,
    total_len: u64,
    expires_at_ms: u64,
    touched_at_ms: u64,
}

type RecentHotBucket = [Option<RecentHotCacheEntry>; DISK_CACHE_RECENT_WAYS];

struct DiskCacheRead {
    file: File,
    path: PathBuf,
    header: DiskCacheHeader,
    body_offset: u64,
    total_len: u64,
}

struct DiskCacheWrite {
    body_offset: u64,
    expires_at_ms: u64,
    total_len: u64,
}

/// OS advisory lock fd: dropping the file is the release, including on cancel.
#[cfg(unix)]
struct DiskCommitLease {
    _file: std::fs::File,
}

async fn write_header_async(file: &mut TokioFile, header: &DiskCacheHeader) -> Result<u64> {
    let raw = serde_json::to_vec(header)?;
    file.write_all(DISK_CACHE_MAGIC).await?;
    file.write_all(&(raw.len() as u32).to_be_bytes()).await?;
    file.write_all(&raw).await?;
    Ok(DISK_CACHE_MAGIC.len() as u64 + 4 + raw.len() as u64)
}

/// Verified private disk-cache parents. The guard walks directories afresh on
/// first use, so entries are trusted for the lifetime of the process only.
static ENSURED_PRIVATE_DIRS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashSet<Vec<u8>>>,
> = std::sync::OnceLock::new();

const ENSURED_PRIVATE_DIR_LIMIT: usize = 4096;

impl Default for DiskCacheState {
    fn default() -> Self {
        Self {
            indexed: false,
            total_bytes: 0,
            entries: HashMap::new(),
            hot_bytes: 0,
            hot_entries: LruCache::unbounded(),
        }
    }
}

#[cfg(unix)]
#[async_trait]
impl CommitLease for DiskCommitLease {
    async fn release(&self) -> Result<()> {
        Ok(())
    }
}

impl DiskCacheBackend {
    pub fn new(cfg: CacheBackendConfig) -> Result<Self> {
        let shared = cfg.writer_mode == qpx_core::config::CacheWriterMode::Shared;
        if shared && !cfg!(unix) {
            return Err(anyhow!("writer_mode shared requires disk OS locks on Unix"));
        }
        if cfg.commit_lock_stripes == 0 || cfg.timeout_ms == 0 {
            return Err(anyhow!(
                "disk commit_lock_stripes and timeout_ms must be > 0"
            ));
        }
        let root = cfg
            .path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("disk cache backend {} path must be set", cfg.name))?;
        let max_bytes = cfg
            .max_bytes
            .ok_or_else(|| anyhow!("disk cache backend {} max_bytes must be set", cfg.name))?;
        if max_bytes < 1024 * 1024 {
            return Err(anyhow!(
                "disk cache backend {} max_bytes must be >= 1048576",
                cfg.name
            ));
        }
        ensure_private_dir(&root)?;
        #[cfg(unix)]
        let commit_locks = if shared {
            Some(std::sync::Arc::new(commit::CommitLocks::new(
                &root,
                cfg.commit_lock_stripes,
                Duration::from_millis(cfg.timeout_ms),
            )?))
        } else {
            None
        };
        let backend = Self {
            root,
            shared,
            #[cfg(unix)]
            commit_locks,
            max_bytes,
            sweep_interval: Duration::from_secs(cfg.sweep_interval_secs.max(1)),
            hot_max_bytes: max_bytes.min(DISK_CACHE_HOT_MAX_BYTES),
            hot_max_object_bytes: (cfg.max_object_bytes as u64)
                .min(DISK_CACHE_HOT_MAX_OBJECT_BYTES),
            hot_recent: std::sync::Arc::new(ArcSwap::from_pointee(RecentHotCache::default())),
            hot_recent_update: std::sync::Arc::new(std::sync::Mutex::new(())),
            hot_recent_generation: std::sync::Arc::new(AtomicU64::new(0)),
            decoded_generation: std::sync::Arc::new(AtomicU64::new(0)),
            decoded_lifecycle: std::sync::Arc::new(std::sync::Mutex::new(())),
            decoded_variants: std::sync::Arc::new(decoded_slots()),
            decoded_metadata: std::sync::Arc::new(decoded_slots()),
            hot_responses: std::sync::Arc::new(decoded_slots()),
            background_sweep_started: std::sync::Arc::new(AtomicBool::new(false)),
            indexed_flag: std::sync::Arc::new(AtomicBool::new(false)),
            state: std::sync::Arc::new(Mutex::new(DiskCacheState::default())),
            #[cfg(test)]
            bookkeeping_waiters: std::sync::Arc::new(AtomicUsize::new(0)),
        };
        backend.ensure_background_sweep();
        Ok(backend)
    }
    fn ensure_background_sweep(&self) {
        if self.background_sweep_started.load(Ordering::Relaxed) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .background_sweep_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let cloned = self.clone();
        handle.spawn(async move {
            // Index pre-existing files up front so the first sweep never
            // pays the directory scan while traffic is being served.
            let _ = cloned.ensure_indexed().await;
            cloned.background_sweep().await;
        });
    }
    async fn ensure_indexed(&self) -> Result<()> {
        // Fast path: after the first successful scan, lookups must not pay for
        // a state mutex acquisition just to observe the indexed marker.
        if self.indexed_flag.load(Ordering::Acquire) {
            return Ok(());
        }
        // Scan without the state lock: the per-file header reads dominate,
        // and holding the lock would stall every cache write for the whole
        // scan. Writes concurrent with the scan re-register themselves, so
        // the merge below only fills gaps.
        let mut entries = HashMap::new();
        let mut total_bytes = 0u64;
        for path in collect_cache_files(&self.root)? {
            let Some(id) = cache_file_id_from_path(&self.root, &path) else {
                if !self.shared {
                    let _ = fs::remove_file(&path);
                }
                continue;
            };
            // Re-read only after acquiring the object stripe: the directory
            // listing and all per-instance state may predate a replacement.
            let _object = self.lock_object(&path).await?;
            match read_disk_cache_header_sync(&path) {
                Ok(read) => {
                    if read.header.expires_at_ms <= now_ms() {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    let touched_at_ms = file_touched_at_ms(&path).unwrap_or(0);
                    total_bytes = total_bytes.saturating_add(read.total_len);
                    entries.insert(
                        id,
                        DiskCacheIndexEntry {
                            #[cfg(unix)]
                            identity: Some(commit::FileIdentity::of(&read.file.metadata()?)),
                            total_len: read.total_len,
                            expires_at_ms: read.header.expires_at_ms,
                            touched_at_ms,
                        },
                    );
                }
                Err(_) => {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        let mut state = self.state.lock().await;
        if state.indexed {
            return Ok(());
        }
        for (id, entry) in entries {
            let entry_len = entry.total_len;
            let inserted = match state.entries.entry(id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(entry);
                    true
                }
                std::collections::hash_map::Entry::Occupied(_) => false,
            };
            if inserted {
                state.total_bytes = state.total_bytes.saturating_add(entry_len);
            }
        }
        state.indexed = true;
        drop(state);
        self.indexed_flag.store(true, Ordering::Release);
        Ok(())
    }
    async fn open_valid(&self, path: PathBuf) -> Result<Option<DiskCacheRead>> {
        self.ensure_indexed().await?;
        let _object = self.lock_object(&path).await?;
        let read = match read_disk_cache_header_sync(&path) {
            Ok(read) => read,
            Err(_) => return Ok(None),
        };
        if read.header.expires_at_ms <= now_ms() {
            let _ = self.delete_path_locked(&path).await;
            return Ok(None);
        }
        let mut state = self.state.lock().await;
        if let Some(id) = cache_file_id_from_path(&self.root, &path)
            && let Some(entry) = state.entries.get_mut(&id)
        {
            entry.touched_at_ms = now_ms();
        }
        Ok(Some(read))
    }
    async fn lock_object(&self, path: &Path) -> Result<Option<File>> {
        #[cfg(unix)]
        if let Some(locks) = &self.commit_locks {
            let id = cache_file_id_from_path(&self.root, path)
                .ok_or_else(|| anyhow!("invalid shared disk object path"))?;
            return Ok(Some(locks.lock_object(id).await?));
        }
        let _ = path;
        Ok(None)
    }
    async fn delete_path(&self, path: &Path) -> Result<()> {
        let _object = self.lock_object(path).await?;
        self.delete_path_locked(path).await
    }
    async fn delete_path_locked(&self, path: &Path) -> Result<()> {
        let result = if self.shared {
            fs::remove_file(path)
        } else {
            tokio::fs::remove_file(path).await
        };
        if let Err(error) = result
            && self.shared
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
        self.hot_recent_remove(path);
        let mut state = self.state.lock().await;
        if let Some(id) = cache_file_id_from_path(&self.root, path) {
            if let Some(entry) = state.hot_entries.pop(&id) {
                state.hot_bytes = state.hot_bytes.saturating_sub(entry.value.len() as u64);
            }
            if let Some(entry) = state.entries.remove(&id) {
                state.total_bytes = state.total_bytes.saturating_sub(entry.total_len);
            }
        }
        Ok(())
    }
    async fn remember_write(
        &self,
        path: PathBuf,
        total_len: u64,
        expires_at_ms: u64,
    ) -> Result<()> {
        self.ensure_indexed().await?;
        let id = cache_file_id_from_path(&self.root, &path)
            .ok_or_else(|| anyhow!("invalid disk cache object path: {}", path.display()))?;
        let object = self.lock_object(&path).await?;
        let current = if self.shared {
            // Publication may have been replaced/deleted before bookkeeping.
            let Ok(read) = read_disk_cache_header_sync(&path) else {
                return Ok(());
            };
            Some(read)
        } else {
            None
        };
        let (total_len, expires_at_ms) =
            current.as_ref().map_or((total_len, expires_at_ms), |read| {
                (read.total_len, read.header.expires_at_ms)
            });
        #[cfg(test)]
        self.bookkeeping_waiters.fetch_add(1, Ordering::SeqCst);
        {
            let mut state = self.state.lock().await;
            #[cfg(test)]
            self.bookkeeping_waiters.fetch_sub(1, Ordering::SeqCst);
            if let Some(old) = state.entries.insert(
                id,
                DiskCacheIndexEntry {
                    #[cfg(unix)]
                    identity: current
                        .as_ref()
                        .map(|read| {
                            read.file
                                .metadata()
                                .map(|meta| commit::FileIdentity::of(&meta))
                        })
                        .transpose()?,
                    total_len,
                    expires_at_ms,
                    touched_at_ms: now_ms(),
                },
            ) {
                state.total_bytes = state.total_bytes.saturating_sub(old.total_len);
            }
            state.total_bytes = state.total_bytes.saturating_add(total_len);
        }
        drop(object);
        self.evict_if_needed().await
    }
    async fn sweep_expired(&self) {
        if self.ensure_indexed().await.is_err() {
            return;
        }
        let now = now_ms();
        let expired = {
            let state = self.state.lock().await;
            state
                .entries
                .iter()
                .filter(|(_, entry)| entry.expires_at_ms <= now)
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
        };
        for id in expired {
            let path = self.path_for_id(id);
            let _ = self.cleanup_expired(&path).await;
        }
    }
    async fn cleanup_expired(&self, path: &Path) -> Result<()> {
        let _object = self.lock_object(path).await?;
        if self.shared
            && read_disk_cache_header_sync(path)
                .is_ok_and(|read| read.header.expires_at_ms > now_ms())
        {
            return Ok(());
        }
        self.delete_path_locked(path).await
    }
    async fn evict_if_needed(&self) -> Result<()> {
        loop {
            let victim = {
                let state = self.state.lock().await;
                if state.total_bytes <= self.max_bytes {
                    return Ok(());
                }
                state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.touched_at_ms)
                    .map(|(id, entry)| (*id, entry.clone()))
            };
            let Some((id, candidate)) = victim else {
                return Ok(());
            };
            let path = self.path_for_id(id);
            let _object = self.lock_object(&path).await?;
            #[cfg(unix)]
            if self.shared {
                let identity = fs::symlink_metadata(&path)
                    .ok()
                    .map(|meta| commit::FileIdentity::of(&meta));
                if identity != candidate.identity {
                    // Forget stale capacity data, not the replacement. Capacity
                    // is per-instance best effort, not a shared-root quota.
                    let mut state = self.state.lock().await;
                    if let Some(old) = state.entries.remove(&id) {
                        state.total_bytes = state.total_bytes.saturating_sub(old.total_len);
                    }
                    continue;
                }
            }
            #[cfg(not(unix))]
            let _ = candidate;
            self.delete_path_locked(&path).await?;
        }
    }
    async fn write_body_stream(
        &self,
        namespace: &str,
        key: &str,
        path: &Path,
        body: Body,
        options: BodyStreamWriteOptions,
        metadata: Option<(String, MetadataEncoder)>,
    ) -> Result<u64> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("disk cache path missing parent: {}", path.display()))?;
        ensure_private_dir(parent)?;
        let cached =
            CachedBody::from_body_limited(body, options.max_body_bytes, options.body_read_timeout)
                .await?;
        let len = cached.len();
        let metadata = match metadata {
            Some((meta_key, encode)) => Some((meta_key, Bytes::from(encode(len)?))),
            None => None,
        };
        self.put_object_path(namespace, key, path, &cached, metadata, options.ttl_secs)
            .await?;
        Ok(len)
    }
    async fn read_response_metadata(&self, namespace: &str, key: &str) -> Result<Option<Bytes>> {
        let now = now_ms();
        let recent = self.hot_recent.load();
        if !self.shared
            && let Some(entry) = recent_hot_entry(&recent, namespace, key, now)
        {
            return Ok(Some(entry.value.clone()));
        }
        // Revalidated metadata is published as a standalone object. It must
        // win over the response trailer: the trailer still carries the
        // pre-revalidation envelope, and a missing hot-recent entry must not
        // resurrect it.
        if let Some(value) = self.get(namespace, key).await? {
            return Ok(Some(value));
        }
        let body_key = cache_body_storage_key(key);
        let path = self.path_for(namespace, body_key.as_str());
        // Inline like open_valid: the header and trailer reads are two small
        // preads, far cheaper than a blocking-pool dispatch per lookup.
        read_metadata_trailer_sync(&path)
    }
    async fn put_object_path(
        &self,
        namespace: &str,
        key: &str,
        path: &Path,
        body: &CachedBody,
        metadata: Option<(String, Bytes)>,
        ttl_secs: u64,
    ) -> Result<()> {
        if let CachedBody::Memory(value) = body {
            let write_path = path.to_path_buf();
            let value = value.clone();
            let meta_key = metadata.as_ref().map(|(meta_key, _)| meta_key.clone());
            let meta_bytes = metadata.as_ref().map(|(_, meta)| meta.clone());
            let object = self.lock_object(path).await?;
            let (write, value, written_meta) = tokio::task::spawn_blocking(move || {
                let _object = object;
                write_cached_object_sync(write_path.as_path(), value, meta_bytes, ttl_secs)
            })
            .await
            .context("disk cache body writer task failed")??;
            self.remember_write(path.to_path_buf(), write.total_len, write.expires_at_ms)
                .await?;
            self.hot_insert(
                namespace,
                key,
                path.to_path_buf(),
                value,
                write.expires_at_ms,
                write.body_offset,
            )
            .await;
            if let (Some(meta_key), Some(meta)) = (meta_key, written_meta) {
                self.hot_insert(
                    namespace,
                    meta_key.as_str(),
                    path.to_path_buf(),
                    meta,
                    write.expires_at_ms,
                    write.body_offset,
                )
                .await;
            }
            return Ok(());
        }

        let mut source = body.to_body();
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("disk cache path missing parent: {}", path.display()))?;
        ensure_private_dir(parent)?;
        let header = object_header(
            body.len(),
            metadata.as_ref().map_or(0, |(_, meta)| meta.len() as u64),
            ttl_secs,
        );
        let tmp_path = temp_path(parent);
        let streamed: std::result::Result<(u64, u64), anyhow::Error> = async {
            let mut file = TokioFile::from_std(
                qpx_core::secure_file::open_secure_new_file(&tmp_path).with_context(|| {
                    format!("failed to create disk cache file {}", tmp_path.display())
                })?,
            );
            let body_offset = write_header_async(&mut file, &header).await?;
            while let Some(chunk) = source.data().await {
                file.write_all(chunk?.as_ref()).await?;
            }
            if let Some((_, meta)) = metadata.as_ref() {
                file.write_all(&(meta.len() as u32).to_be_bytes()).await?;
                file.write_all(meta.as_ref()).await?;
            }
            // Await a real close before publishing: drop() only schedules the
            // close on the blocking pool, so rename could otherwise win over
            // the still-queued tail bytes and commit a truncated object.
            // Cache objects stay re-fetchable, so no fsync, but a short object
            // must fail closed here instead of being indexed as valid.
            file.flush().await?;
            tokio::io::AsyncWriteExt::shutdown(&mut file).await?;
            let expected_len = body_offset + header.body_len + header.trailer_len();
            let actual_len = file.metadata().await?.len();
            if actual_len != expected_len {
                return Err(anyhow!(
                    "disk cache object length mismatch: file {} expected {}",
                    actual_len,
                    expected_len
                ));
            }
            // Cache objects are re-fetchable, so commit to the page cache and
            // publish atomically via rename instead of paying for an fsync.
            drop(file);
            let _object = self.lock_object(path).await?;
            fs::rename(&tmp_path, path).with_context(|| {
                format!("failed to commit disk cache object {}", path.display())
            })?;
            Ok((header.body_len, expected_len))
        }
        .await;
        if streamed.is_err() {
            let _ = fs::remove_file(&tmp_path);
            invalidate_ensured_dir(parent);
        }
        let (_body_len, total_len) = streamed?;
        self.remember_write(path.to_path_buf(), total_len, header.expires_at_ms)
            .await?;
        self.hot_remove(path).await;
        Ok(())
    }
    async fn background_sweep(self) {
        let start = tokio::time::Instant::now() + self.sweep_interval;
        let mut interval = tokio::time::interval_at(start, self.sweep_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            self.sweep_expired().await;
            let _ = self.evict_if_needed().await;
        }
    }
}
