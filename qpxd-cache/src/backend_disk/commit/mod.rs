//! Stable advisory locks, separate from evictable cache objects. Never unlink a
//! lock file: replacing its inode would split coordination between processes.
use super::*;
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Instant;

pub(super) struct CommitLocks {
    directory: File,
    stripes: usize,
    timeout: Duration,
}

impl CommitLocks {
    pub(super) fn new(root: &Path, stripes: usize, timeout: Duration) -> Result<Self> {
        let path = root.join(".qpx-commit-locks");
        ensure_private_dir(&path)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        check_private(&directory)?;
        let locks = Self {
            directory,
            stripes,
            timeout,
        };
        // Pin the stripe mapping for this root. A different count cannot silently
        // create an overlapping but incompatible locking domain. This small file
        // is lock state, not a cache-object format change.
        let (mut layout, fresh) = locks.open_stripes()?;
        // new() is sync: poll with a bounded deadline without blocking a runtime.
        let retry_delay = (timeout / 64).max(Duration::from_millis(1));
        let deadline = Instant::now() + timeout;
        let expected = format!("{:016x}\n", stripes);
        loop {
            match layout.try_lock() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(anyhow!("disk commit lock setup timed out"));
                    }
                    std::thread::sleep(retry_delay);
                    continue;
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
            }
            // Rewind before every read so a retry after yielding the lock
            // cannot misread from EOF.
            layout.rewind()?;
            let mut stored = Vec::new();
            layout.read_to_end(&mut stored)?;
            if fresh {
                // This inode is ours alone until the layout lock is released. A
                // record appearing before that point means another initializer
                // raced us; never overwrite it. Publish a complete record in one
                // write so no startup can observe a partial pin, and fail closed
                // on a short write instead of retrying into an ambiguous record.
                if !stored.is_empty() {
                    return Err(anyhow!(
                        "disk commit_lock_stripes record changed during first initialization; restore it or use a fresh cache root"
                    ));
                }
                let written = layout.write(expected.as_bytes())?;
                if written != expected.len() {
                    return Err(anyhow!(
                        "disk commit_lock_stripes pin write was short: {written} of {} bytes",
                        expected.len()
                    ));
                }
                layout.sync_all()?;
                return Ok(locks);
            } else if stored.is_empty() {
                // An established pin is immutable: an interrupted truncate may leave
                // an empty record while an older writer still uses its in-memory
                // stripe count. Recreating it would split the locking domain. A
                // simultaneous legitimate first initialization may still be
                // publishing its pin, so yield the lock and retry until the
                // deadline; a genuinely torn record still fails closed.
                layout.unlock()?;
                if Instant::now() >= deadline {
                    return Err(anyhow!(
                        "disk commit_lock_stripes record is empty; restore it or use a fresh cache root"
                    ));
                }
                std::thread::sleep(retry_delay);
                continue;
            } else {
                let count = stored
                    .strip_suffix(b"\n")
                    .filter(|digits| digits.len() == 16 && digits.iter().all(u8::is_ascii_hexdigit))
                    .and_then(|digits| std::str::from_utf8(digits).ok())
                    .and_then(|text| usize::from_str_radix(text, 16).ok())
                    .ok_or_else(|| anyhow!(
                        "disk commit_lock_stripes record is unreadable or unsupported (including legacy decimal pins); use a fresh cache root"
                    ))?;
                if count != stripes {
                    return Err(anyhow!(
                        "disk commit_lock_stripes mismatch: stored {count}, expected {stripes}; restore commit_lock_stripes to {count} or use a fresh cache root"
                    ));
                }
                return Ok(locks);
            }
        }
    }

    fn open(&self, name: &str) -> Result<File> {
        self.open_at(name, libc::O_CREAT)
    }

    /// O_EXCL tells first initialization apart from an established pin, so an
    /// empty established record cannot be mistaken for fresh setup.
    fn open_stripes(&self) -> Result<(File, bool)> {
        match self.open_at("stripes", libc::O_CREAT | libc::O_EXCL) {
            Ok(file) => Ok((file, true)),
            Err(error)
                if matches!(
                    error.downcast_ref::<std::io::Error>(),
                    Some(e) if e.kind() == std::io::ErrorKind::AlreadyExists
                ) =>
            {
                // No O_CREAT here: a pin that vanished after another writer
                // opened it fails closed instead of splitting the lock domain.
                Ok((self.open_at("stripes", 0)?, false))
            }
            Err(error) => Err(error),
        }
    }

    fn open_at(&self, name: &str, creation: libc::c_int) -> Result<File> {
        let name = std::ffi::CString::new(name)?;
        // SAFETY: directory is an owned directory fd and name is NUL-terminated.
        // openat anchors lookup to that fd even if the directory path is moved.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                creation | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a new descriptor, transferred exactly once.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(anyhow!(
                "disk commit lock must be a regular file with exactly one link"
            ));
        }
        check_private(&file)?;
        Ok(file)
    }

    pub(super) async fn lock(&self, namespace: &str, primary: &str) -> Result<File> {
        self.lock_key(namespace, primary, "lock").await
    }

    pub(super) async fn lock_index(&self, namespace: &str, index: &str) -> Result<File> {
        self.lock_key(namespace, index, "index.lock").await
    }

    async fn lock_key(&self, namespace: &str, key: &str, suffix: &str) -> Result<File> {
        // SHA-256 and this byte encoding are stable across processes/platforms;
        // never use the process-randomised Hash implementation for lock stripes.
        let mut hash = Sha256::new();
        hash.update((namespace.len() as u64).to_be_bytes());
        hash.update(namespace.as_bytes());
        hash.update(key.as_bytes());
        let digest = hash.finalize();
        let mut prefix = [0; 8];
        prefix.copy_from_slice(&digest[..8]);
        let stripe = u64::from_be_bytes(prefix) % self.stripes as u64;
        self.lock_stripe(&format!("{stripe}.{suffix}")).await
    }

    pub(super) async fn lock_object(&self, id: DiskCacheFileId) -> Result<File> {
        let mut prefix = [0; 8];
        prefix.copy_from_slice(&id.0[..8]);
        let stripe = u64::from_be_bytes(prefix) % self.stripes as u64;
        // Separate bounded lock domains: a primary may hash to the same stripe
        // as its object. Never acquire a primary while holding an object lock.
        self.lock_stripe(&format!("{stripe}.object.lock")).await
    }

    async fn lock_stripe(&self, name: &str) -> Result<File> {
        let file = self.open(name)?;
        // Only nonblocking OS calls: cancellation drops the fd immediately, not
        // a detached blocking lock waiter. Retry cadence scales with timeout.
        let retry_delay = (self.timeout / 64).max(Duration::from_millis(1));
        timeout(self.timeout, async {
            loop {
                match file.try_lock() {
                    Ok(()) => return Ok(file),
                    Err(std::fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(retry_delay).await;
                    }
                    Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
                }
            }
        })
        .await
        .map_err(|_| anyhow!("disk commit lock timed out"))?
    }
}

// Cache files are replaced by rename, never rewritten except for retirement.
// Include ctime at filesystem precision as well as device/inode so reuse of a
// deleted inode cannot make a stale per-instance eviction candidate current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileIdentity {
    device: u64,
    inode: u64,
    changed: (i64, i64),
}

impl FileIdentity {
    pub(super) fn of(meta: &fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

fn check_private(file: &File) -> Result<()> {
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(anyhow!(
            "disk commit lock state must be private to the current user"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
