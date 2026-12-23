use super::*;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::time::Instant;

pub(super) fn open_shm_file(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let existed = parent.exists();
            ensure_secure_shm_dir_components(parent)?;
            let enforce = parent.starts_with(ShmRingBuffer::default_shm_dir());
            if !existed || enforce {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    anyhow!(
                        "failed to set private permissions on shared memory directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
        }
        #[cfg(not(unix))]
        {
            ensure_not_symlink_under_default_dir(parent, "shared memory directory")?;
            ensure_not_symlink(parent, "shared memory directory")?;
            fs::create_dir_all(parent).map_err(|e| {
                anyhow!(
                    "failed to create shared memory directory {}: {e}",
                    parent.display()
                )
            })?;
        }
    }

    // Best-effort protection: do not open through a symlink.
    // (On Unix we also use O_NOFOLLOW for the final path component.)
    ensure_not_symlink_under_default_dir(path, "shared memory file")?;
    ensure_not_symlink(path, "shared memory file")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        validate_secure_shm_file(&file, path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                anyhow!(
                    "failed to set private permissions on shared memory file {}: {e}",
                    path.display()
                )
            })?;
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        let _ = path;
        Err(anyhow!(
            "shared-memory ring files are not supported on this platform without owner-only file permissions"
        ))
    }
}

#[cfg(unix)]
pub(super) fn validate_secure_shm_file(file: &File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata().map_err(|e| {
        anyhow!(
            "failed to stat shared memory file {} after open: {e}",
            path.display()
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(anyhow!(
            "shared memory path {} is not a regular file",
            path.display()
        ));
    }
    if metadata.nlink() != 1 {
        return Err(anyhow!(
            "shared memory file {} must have exactly one hard link",
            path.display()
        ));
    }
    // SAFETY: geteuid has no preconditions and only reads the current process credentials.
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid {
        return Err(anyhow!(
            "shared memory file {} must be owned by the qpx process user",
            path.display()
        ));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(anyhow!(
            "shared memory file {} must not be accessible by group or others",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn init_or_validate_header(mmap: &mut MmapMut, capacity: usize) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match atomic_u32_at(mmap, INIT_STATE_OFFSET).load(Ordering::Acquire) {
            INIT_STATE_READY => {
                if validate_header(mmap, capacity).is_ok() {
                    return Ok(());
                }
                // Upgrade/recovery path: if the header does not match (e.g. binary upgraded),
                // re-initialize the ring buffer header and drop any existing data.
                if atomic_u32_at(mmap, INIT_STATE_OFFSET)
                    .compare_exchange(
                        INIT_STATE_READY,
                        INIT_STATE_INITING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    init_header(mmap, capacity)?;
                    atomic_u32_at(mmap, INIT_STATE_OFFSET)
                        .store(INIT_STATE_READY, Ordering::Release);
                    return Ok(());
                }
            }
            INIT_STATE_UNINIT => {
                if atomic_u32_at(mmap, INIT_STATE_OFFSET)
                    .compare_exchange(
                        INIT_STATE_UNINIT,
                        INIT_STATE_INITING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    init_header(mmap, capacity)?;
                    atomic_u32_at(mmap, INIT_STATE_OFFSET)
                        .store(INIT_STATE_READY, Ordering::Release);
                    return Ok(());
                }
            }
            INIT_STATE_INITING => {}
            other => return Err(anyhow!("invalid shared memory init state: {}", other)),
        }

        if Instant::now() >= deadline {
            // Crash recovery: if the initializer died while holding INITING, reset and retry.
            let _ = atomic_u32_at(mmap, INIT_STATE_OFFSET).compare_exchange(
                INIT_STATE_INITING,
                INIT_STATE_UNINIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            if atomic_u32_at(mmap, INIT_STATE_OFFSET).load(Ordering::Acquire) == INIT_STATE_UNINIT {
                continue;
            }
            return Err(anyhow!(
                "timeout waiting for shared memory ring initialization"
            ));
        }

        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(super) fn init_header(mmap: &mut MmapMut, capacity: usize) -> Result<()> {
    atomic_usize_at(mmap, READ_IDX_OFFSET).store(0, Ordering::Relaxed);
    atomic_usize_at(mmap, WRITE_IDX_OFFSET).store(0, Ordering::Relaxed);
    atomic_usize_at(mmap, QUEUE_SIZE_OFFSET).store(capacity, Ordering::Relaxed);
    atomic_usize_at(mmap, MAX_MSG_BYTES_OFFSET).store(
        MAX_MESSAGE_BYTES.min(capacity.saturating_sub(5)),
        Ordering::Relaxed,
    );
    atomic_u32_at(mmap, CONSUMER_WAITING_OFFSET).store(0, Ordering::Relaxed);
    atomic_u32_at(mmap, PRODUCER_WAITING_OFFSET).store(0, Ordering::Relaxed);
    atomic_usize_at(mmap, PRODUCER_NEED_BYTES_OFFSET).store(0, Ordering::Relaxed);

    mmap[MAGIC_OFFSET..MAGIC_OFFSET + SHM_MAGIC.len()].copy_from_slice(&SHM_MAGIC);
    mmap[VERSION_OFFSET..VERSION_OFFSET + 4].copy_from_slice(&SHM_VERSION.to_le_bytes());
    mmap[HEADER_LEN_OFFSET..HEADER_LEN_OFFSET + 4]
        .copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    Ok(())
}

pub(super) fn validate_header(mmap: &MmapMut, expected_capacity: usize) -> Result<()> {
    let stored_capacity = atomic_usize_at(mmap, QUEUE_SIZE_OFFSET).load(Ordering::Acquire);
    if stored_capacity != expected_capacity {
        return Err(anyhow!(
            "Shared memory capacity mismatch. Expected {}, found {}",
            expected_capacity,
            stored_capacity
        ));
    }

    if mmap[MAGIC_OFFSET..MAGIC_OFFSET + SHM_MAGIC.len()] != SHM_MAGIC {
        return Err(anyhow!("Shared memory ring magic mismatch"));
    }

    let mut version_bytes = [0u8; 4];
    version_bytes.copy_from_slice(&mmap[VERSION_OFFSET..VERSION_OFFSET + 4]);
    let version = u32::from_le_bytes(version_bytes);
    if version != SHM_VERSION {
        return Err(anyhow!(
            "Unsupported shared memory ring version {} (expected {})",
            version,
            SHM_VERSION
        ));
    }
    let mut header_len_bytes = [0u8; 4];
    header_len_bytes.copy_from_slice(&mmap[HEADER_LEN_OFFSET..HEADER_LEN_OFFSET + 4]);
    let header_len = u32::from_le_bytes(header_len_bytes) as usize;
    if header_len != HEADER_SIZE {
        return Err(anyhow!(
            "Unsupported shared memory ring header size {} (expected {})",
            header_len,
            HEADER_SIZE
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn ensure_secure_shm_dir_components(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    current = resolve_trusted_shm_symlink(&current, &meta)?;
                    continue;
                }
                if !meta.is_dir() {
                    return Err(anyhow!(
                        "shared memory path component is not a directory: {}",
                        current.display()
                    ));
                }
                crate::secure_dir::reject_untrusted_dir_component(&current, &meta, "shared memory")
                    .map_err(|error| ShmRingError::Backend(error.into()))?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| {
                    anyhow!(
                        "failed to create shared memory directory component {}: {e}",
                        current.display()
                    )
                })?;
                set_private_shm_dir_permissions(&current)?;
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn set_private_shm_dir_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
        anyhow!(
            "failed to set private permissions on shared memory directory {}: {e}",
            path.display()
        )
    })
}

#[cfg(unix)]
pub(super) fn resolve_trusted_shm_symlink(path: &Path, meta: &fs::Metadata) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: `geteuid` is side-effect free and has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(anyhow!(
            "shared memory path must not contain untrusted symlink component: {}",
            path.display()
        ));
    }
    let resolved = fs::canonicalize(path).map_err(|e| {
        anyhow!(
            "failed to resolve trusted shared memory symlink {}: {e}",
            path.display()
        )
    })?;
    let resolved_meta = fs::metadata(&resolved)?;
    if !resolved_meta.is_dir() {
        return Err(anyhow!(
            "shared memory symlink target is not a directory: {}",
            resolved.display()
        ));
    }
    crate::secure_dir::reject_untrusted_dir_component(&resolved, &resolved_meta, "shared memory")
        .map_err(|error| ShmRingError::Backend(error.into()))?;
    Ok(resolved)
}

pub(super) fn ensure_not_symlink(path: &Path, label: &str) -> Result<()> {
    crate::secure_dir::reject_symlink(path, label)
        .map_err(|error| ShmRingError::Backend(error.into()))
}

pub(super) fn ensure_not_symlink_under_default_dir(path: &Path, label: &str) -> Result<()> {
    let base = ShmRingBuffer::default_shm_dir();
    if !path.starts_with(&base) {
        return Ok(());
    }
    ensure_not_symlink(&base, "shared memory base directory")?;
    let rel = path.strip_prefix(&base).unwrap_or(path);
    let mut cur = base;
    for comp in rel.components() {
        cur.push(comp);
        ensure_not_symlink(&cur, label)?;
    }
    Ok(())
}

// Add simple tests
