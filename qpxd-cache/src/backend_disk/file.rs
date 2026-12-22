//! Cache object files: naming, headers, private directories and sync I/O.

use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct DiskCacheFileId(pub(super) [u8; 32]);

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct DiskCacheHeader {
    pub(super) schema_version: u16,
    pub(super) expires_at_ms: u64,
    pub(super) body_len: u64,
    // Co-located envelope metadata trailer length; zero for plain values.
    pub(super) meta_len: u64,
}

pub(super) fn object_expiry_ms(ttl_secs: u64) -> u64 {
    now_ms().saturating_add(ttl_secs.saturating_mul(1000))
}

pub(super) fn object_header(body_len: u64, meta_len: u64, ttl_secs: u64) -> DiskCacheHeader {
    DiskCacheHeader {
        schema_version: DISK_CACHE_SCHEMA_VERSION,
        expires_at_ms: object_expiry_ms(ttl_secs),
        body_len,
        meta_len,
    }
}

pub(super) fn open_zero_copy_source(
    key: &str,
    path: &Path,
    body_len: u64,
) -> Option<std::sync::Arc<File>> {
    if !is_cache_body_storage_key(key) || body_len < DISK_CACHE_ZERO_COPY_MIN_BYTES {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    match options.open(path) {
        Ok(file) => Some(std::sync::Arc::new(file)),
        Err(err) => {
            warn!(
                error = ?err,
                path = %path.display(),
                "cache zero-copy source open failed; using the verified memory body"
            );
            None
        }
    }
}

pub(super) fn cache_file_id(namespace: &str, key: &str) -> DiskCacheFileId {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update([0]);
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    DiskCacheFileId(digest.into())
}

pub(super) fn cache_file_id_hex(id: DiskCacheFileId) -> String {
    crate::hash::hex_lower(id.0.as_slice())
}

pub(super) fn cache_file_id_from_path(root: &Path, path: &Path) -> Option<DiskCacheFileId> {
    if path.extension().and_then(|extension| extension.to_str()) != Some(DISK_CACHE_FILE_EXT) {
        return None;
    }
    let encoded = path.file_stem()?.to_str()?;
    if encoded.len() != 64 {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in encoded.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        digest[index] = (decode_hex_nibble(pair[0])? << 4) | decode_hex_nibble(pair[1])?;
    }
    let id = DiskCacheFileId(digest);
    // The stem is already the canonical lowercase hex of the id, so comparing
    // the two directory components and the root avoids re-encoding it into a
    // temporary string and rebuilding the whole path for every validation.
    let parent = path.parent()?;
    let grandparent = parent.parent()?;
    if parent.file_name().and_then(|name| name.to_str()) != Some(&encoded[2..4])
        || grandparent.file_name().and_then(|name| name.to_str()) != Some(&encoded[0..2])
        || grandparent.parent() != Some(root)
    {
        return None;
    }
    Some(id)
}

pub(super) fn decode_hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(super) fn file_touched_at_ms(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis() as u64)
}

pub(super) fn collect_cache_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    collect_cache_files_inner(root, &mut out)?;
    Ok(out)
}

pub(super) fn collect_cache_files_inner(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_cache_files_inner(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some(DISK_CACHE_FILE_EXT) {
            out.push(path);
        }
    }
    Ok(())
}

pub(super) fn read_disk_cache_header_sync(path: &Path) -> Result<DiskCacheRead> {
    qpx_core::secure_dir::reject_symlink(path, "disk cache path")?;
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let mut magic = vec![0; DISK_CACHE_MAGIC.len()];
    file.read_exact(&mut magic)?;
    if magic != DISK_CACHE_MAGIC {
        return Err(anyhow!("invalid disk cache object magic"));
    }
    let mut len = [0u8; 4];
    file.read_exact(&mut len)?;
    let header_len = u32::from_be_bytes(len) as usize;
    if header_len == 0 || header_len > 16 * 1024 {
        return Err(anyhow!("invalid disk cache header length"));
    }
    let mut raw = vec![0; header_len];
    file.read_exact(&mut raw)?;
    let header: DiskCacheHeader = serde_json::from_slice(&raw)?;
    if header.schema_version != DISK_CACHE_SCHEMA_VERSION {
        return Err(anyhow!("unsupported disk cache schema version"));
    }
    let body_offset = DISK_CACHE_MAGIC.len() as u64 + 4 + header_len as u64;
    if meta.len().saturating_sub(body_offset) != header.body_len + header.trailer_len() {
        return Err(anyhow!(
            "disk cache object length mismatch: file {} body_offset {} body_len {} meta_len {}",
            meta.len(),
            body_offset,
            header.body_len,
            header.meta_len
        ));
    }
    Ok(DiskCacheRead {
        path: path.to_path_buf(),
        header,
        body_offset,
        total_len: meta.len(),
        file,
    })
}

pub(super) fn read_metadata_trailer_sync(path: &Path) -> Result<Option<Bytes>> {
    // Same semantics as open_valid: an unreadable object is a miss, not a
    // lookup failure; the entry is re-fetchable from the origin.
    let Ok(read) = read_disk_cache_header_sync(path) else {
        return Ok(None);
    };
    if read.header.meta_len == 0 {
        return Ok(None);
    }
    if read.header.expires_at_ms <= now_ms() {
        return Ok(None);
    }
    let mut file = read.file;
    let trailer_start = read.total_len - 4 - read.header.meta_len;
    file.seek(std::io::SeekFrom::Start(trailer_start))?;
    let mut len = [0u8; 4];
    file.read_exact(&mut len)?;
    let meta_len = u32::from_be_bytes(len) as u64;
    if meta_len != read.header.meta_len {
        return Err(anyhow!("disk cache metadata trailer length mismatch"));
    }
    let mut meta = vec![0u8; meta_len as usize];
    file.read_exact(&mut meta)?;
    // NUL cannot begin a serialized JSON envelope. Retirement overwrites the
    // payload with NULs, retaining its length and all header/body framing.
    if meta.first() == Some(&0) {
        return Ok(None);
    }
    Ok(Some(Bytes::from(meta)))
}

pub(super) fn retire_metadata_trailer_sync(path: &Path) -> Result<()> {
    let read = match read_disk_cache_header_sync(path) {
        Ok(read) => read,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if read.header.meta_len == 0 {
        return Ok(());
    }
    qpx_core::secure_dir::reject_symlink(path, "disk cache path")?;
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(std::io::SeekFrom::Start(
        read.total_len - read.header.meta_len,
    ))?;
    let zeros = [0u8; DISK_CACHE_CHUNK_BYTES];
    let mut remaining = read.header.meta_len;
    while remaining > 0 {
        let len = remaining.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..len])?;
        remaining -= len as u64;
    }
    Ok(())
}

pub(super) fn write_header(file: &mut File, header: &DiskCacheHeader) -> Result<u64> {
    let raw = serde_json::to_vec(header)?;
    file.write_all(DISK_CACHE_MAGIC)?;
    file.write_all(&(raw.len() as u32).to_be_bytes())?;
    file.write_all(&raw)?;
    Ok(DISK_CACHE_MAGIC.len() as u64 + 4 + raw.len() as u64)
}

/// Writes one disk cache object: `[magic][header][body][meta trailer]`. The
/// optional envelope metadata trailer keeps a response to a single file so a
/// cache miss creates one file instead of two.
pub(super) fn write_cached_object_sync(
    path: &Path,
    value: Bytes,
    metadata: Option<Bytes>,
    ttl_secs: u64,
) -> Result<(DiskCacheWrite, Bytes, Option<Bytes>)> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("disk cache path missing parent: {}", path.display()))?;
    ensure_private_dir(parent)?;
    let header = object_header(
        value.len() as u64,
        metadata.as_ref().map_or(0, |meta| meta.len() as u64),
        ttl_secs,
    );
    let tmp_path = temp_path(parent);
    let result = (|| {
        let mut file = qpx_core::secure_file::open_secure_new_file(&tmp_path)
            .with_context(|| format!("failed to create disk cache file {}", tmp_path.display()))?;
        let body_offset = write_header(&mut file, &header)?;
        file.write_all(value.as_ref())?;
        if let Some(meta) = metadata.as_ref() {
            file.write_all(&(meta.len() as u32).to_be_bytes())?;
            file.write_all(meta.as_ref())?;
        }
        // Durability note: cache objects are re-fetchable from the origin, so
        // writes are committed to the page cache and published atomically via
        // rename without an fsync. This matches the behavior of other HTTP
        // caches and keeps write-heavy miss workloads off the disk sync path.
        let total_len = body_offset + header.body_len + header.trailer_len();
        drop(file);
        fs::rename(&tmp_path, path)
            .with_context(|| format!("failed to commit disk cache object {}", path.display()))?;
        Ok(DiskCacheWrite {
            body_offset,
            expires_at_ms: header.expires_at_ms,
            total_len,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
        invalidate_ensured_dir(parent);
    }
    result.map(|write| (write, value, metadata))
}

pub(super) fn temp_path(parent: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".qpx-cache-{}-{counter}-{}.tmp",
        std::process::id(),
        now_ms()
    ))
}

pub(super) fn ensure_private_dir(path: &Path) -> Result<()> {
    // Cache-miss writebacks rebuild the directory chain on every store; a
    // process-wide memo of verified parents keeps repeat writes off the
    // mkdir/stat path. The shared owner is the security boundary (symlink,
    // type, ownership and mode checks), so only successful calls are memoized.
    let ensured = ENSURED_PRIVATE_DIRS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if ensured
        .lock()
        .expect("ensured dir lock")
        .contains(path.as_os_str().as_encoded_bytes())
    {
        return Ok(());
    }
    qpx_core::secure_dir::ensure_private_dir(path, "disk cache")?;
    if let Ok(mut set) = ensured.lock()
        && set.len() < ENSURED_PRIVATE_DIR_LIMIT
    {
        set.insert(path.as_os_str().as_encoded_bytes().to_vec());
    }
    Ok(())
}

/// Drops the memoized entry for `dir` so the next write re-runs the directory
/// guard. Write paths call this when the parent stops accepting files.
pub(super) fn invalidate_ensured_dir(dir: &Path) {
    if let Some(ensured) = ENSURED_PRIVATE_DIRS.get()
        && let Ok(mut set) = ensured.lock()
    {
        set.remove(dir.as_os_str().as_encoded_bytes());
    }
}

impl DiskCacheHeader {
    pub(super) fn trailer_len(&self) -> u64 {
        if self.meta_len == 0 {
            0
        } else {
            4 + self.meta_len
        }
    }
}

impl DiskCacheBackend {
    pub(super) fn path_for(&self, namespace: &str, key: &str) -> PathBuf {
        self.path_for_id(cache_file_id(namespace, key))
    }
    pub(super) fn path_for_id(&self, id: DiskCacheFileId) -> PathBuf {
        let digest = cache_file_id_hex(id);
        self.root
            .join(&digest[0..2])
            .join(&digest[2..4])
            .join(format!("{digest}.{DISK_CACHE_FILE_EXT}"))
    }
}
