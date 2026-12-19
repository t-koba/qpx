use crate::shm_ring::ShmRingBuffer;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

type Result<T> = std::result::Result<T, IpcShmError>;

#[derive(Debug, Error)]
pub enum IpcShmError {
    #[error(transparent)]
    SecureDir(#[from] crate::secure_dir::SecureDirError),
    #[error("IPC SHM token is too long")]
    TokenTooLong,
    #[error("IPC SHM token must be ASCII")]
    TokenNotAscii,
    #[error("IPC SHM token contains forbidden path characters")]
    TokenForbiddenPathChars,
    #[error("IPC SHM token has unexpected format")]
    TokenUnexpectedFormat,
    #[error("IPC SHM token contains invalid characters")]
    TokenInvalidChars,
    #[error("failed to create or open IPC SHM ring {path}")]
    Ring {
        path: PathBuf,
        #[source]
        source: anyhow::Error,
    },
}

static ACTIVE_IPC_SHM_TOKENS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn active_ipc_shm_tokens() -> &'static Mutex<HashSet<String>> {
    ACTIVE_IPC_SHM_TOKENS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn register_active_ipc_shm_token(token: &str) {
    if let Ok(mut active) = active_ipc_shm_tokens().lock() {
        active.insert(token.to_string());
    }
}

fn is_active_ipc_shm_token(token: &str) -> bool {
    active_ipc_shm_tokens()
        .lock()
        .map(|active| active.contains(token))
        .unwrap_or(false)
}

fn unregister_ipc_shm_token(token: &str) {
    if let Ok(mut active) = active_ipc_shm_tokens().lock() {
        active.remove(token);
    }
}

pub fn unregister_ipc_shm_path(path: &Path) {
    if let Some(token) = path.file_name().and_then(|value| value.to_str()) {
        unregister_ipc_shm_token(token);
    }
}

pub fn ensure_secure_dir(dir: &Path) -> Result<()> {
    crate::secure_dir::ensure_private_dir(dir, "IPC SHM").map_err(IpcShmError::from)
}

pub fn ipc_shm_dir() -> Result<PathBuf> {
    let base = ShmRingBuffer::default_shm_dir();
    crate::secure_dir::ensure_trusted_dir(&base, "IPC SHM base").map_err(IpcShmError::from)?;
    let ipc = base.join("ipc");
    ensure_secure_dir(&ipc)?;
    Ok(ipc)
}

pub fn validate_ipc_shm_token(token: &str, expected_prefix: &str) -> Result<()> {
    if token.len() > 255 {
        return Err(IpcShmError::TokenTooLong);
    }
    if !token.is_ascii() {
        return Err(IpcShmError::TokenNotAscii);
    }
    if token.contains('/') || token.contains('\\') || token.contains("..") {
        return Err(IpcShmError::TokenForbiddenPathChars);
    }
    if !token.starts_with(expected_prefix) || !token.ends_with(".shm") {
        return Err(IpcShmError::TokenUnexpectedFormat);
    }
    if !token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(IpcShmError::TokenInvalidChars);
    }
    Ok(())
}

fn ipc_shm_path(token: &str, expected_prefix: &str) -> Result<PathBuf> {
    validate_ipc_shm_token(token, expected_prefix)?;
    Ok(ipc_shm_dir()?.join(token))
}

pub fn create_or_open_ipc_ring(
    token: &str,
    expected_prefix: &str,
    size_bytes: usize,
) -> Result<(PathBuf, ShmRingBuffer)> {
    let path = ipc_shm_path(token, expected_prefix)?;
    let ring =
        ShmRingBuffer::create_or_open(&path, size_bytes).map_err(|source| IpcShmError::Ring {
            path: path.clone(),
            source: source.into(),
        })?;
    register_active_ipc_shm_token(token);
    Ok((path, ring))
}

pub fn maybe_cleanup_stale_ipc_shm_files(
    dir: &Path,
    last_cleanup_unix_secs: &AtomicU64,
    cleanup_interval_secs: u64,
    stale_after_secs: u64,
) {
    let now = SystemTime::now();
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let last = last_cleanup_unix_secs.load(Ordering::Relaxed);
    if now_secs.saturating_sub(last) < cleanup_interval_secs {
        return;
    }
    if last_cleanup_unix_secs
        .compare_exchange(last, now_secs, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !name.starts_with("ipc_req_") && !name.starts_with("ipc_res_") {
            continue;
        }
        if is_active_ipc_shm_token(name) {
            continue;
        }
        if path.extension().and_then(|value| value.to_str()) != Some("shm") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age.as_secs() < stale_after_secs {
            continue;
        }
        let _ = std::fs::remove_file(path);
    }
}
