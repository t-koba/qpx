use super::*;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, Debug)]
pub(super) enum DoorbellKind {
    Data,
    Space,
}

impl DoorbellKind {
    pub(super) fn suffix(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Space => "space",
        }
    }
}

pub(super) fn doorbell_name(path: &Path, kind: DoorbellKind) -> String {
    let mut h = DefaultHasher::new();
    path.to_string_lossy().hash(&mut h);
    kind.suffix().hash(&mut h);
    let hash = h.finish();

    #[cfg(unix)]
    {
        // sem_open names must start with '/' and must not contain other slashes.
        format!("/qpxshm_{hash:016x}_{}", kind.suffix())
    }

    #[cfg(windows)]
    {
        // Use the local namespace (session-scoped) to avoid requiring global object privileges.
        format!("Local\\qpxshm_{hash:016x}_{}", kind.suffix())
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (hash, kind);
        "qpxshm_unsupported".to_string()
    }
}

#[cfg(unix)]
pub(super) struct ShmDoorbell {
    // Store as an integer to keep the type `Send` (raw pointers are not `Send` on all platforms).
    sem: Option<usize>,
    name: std::ffi::CString,
}

#[cfg(unix)]
impl ShmDoorbell {
    pub(super) fn create_or_open(path: &Path, kind: DoorbellKind) -> Result<Self> {
        let name = std::ffi::CString::new(doorbell_name(path, kind))?;
        // SAFETY: `name` is a NUL-terminated CString whose pointer remains valid for the call.
        // The semaphore is created with private permissions and stored until `Drop` closes it.
        let sem = unsafe { libc::sem_open(name.as_ptr(), libc::O_CREAT, 0o600, 0) };
        if sem as isize == -1 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOSPC) {
                return Ok(Self { sem: None, name });
            }
            return Err(anyhow!(
                "failed to open shared memory doorbell semaphore: {}",
                err
            ));
        }
        Ok(Self {
            sem: Some(sem as usize),
            name,
        })
    }

    pub(super) fn signal(&self) -> Result<()> {
        let Some(sem) = self.sem else {
            return Ok(());
        };
        let sem = sem as *mut libc::sem_t;
        // SAFETY: `self.sem` is produced by a successful `sem_open` and is closed only in `Drop`.
        if unsafe { libc::sem_post(sem) } != 0 {
            return Err(anyhow!(
                "failed to signal shared memory doorbell semaphore: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub(super) async fn wait(&self) -> Result<()> {
        let Some(sem) = self.sem else {
            sleep(DOORBELL_POLL_MIN_INTERVAL).await;
            return Ok(());
        };
        let mut poll_interval = DOORBELL_POLL_MIN_INTERVAL;
        loop {
            let sem_ptr = sem as *mut libc::sem_t;
            // SAFETY: `sem` is a live named semaphore handle copied from `self.sem`.
            if unsafe { libc::sem_trywait(sem_ptr) } == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => {
                    sleep(poll_interval).await;
                    poll_interval =
                        (poll_interval.saturating_mul(2)).min(DOORBELL_POLL_MAX_INTERVAL);
                }
                _ => return Err(anyhow!("failed waiting on shared memory doorbell: {}", err)),
            }
        }
    }

    pub(super) fn unlink(&self) -> Result<()> {
        if self.sem.is_none() {
            return Ok(());
        }
        // SAFETY: `self.name` is the same valid CString used to open the named semaphore.
        if unsafe { libc::sem_unlink(self.name.as_ptr()) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        Err(anyhow!("failed to unlink shared memory doorbell: {}", err))
    }
}

#[cfg(unix)]
impl Drop for ShmDoorbell {
    fn drop(&mut self) {
        let Some(sem) = self.sem else {
            return;
        };
        let sem = sem as *mut libc::sem_t;
        // SAFETY: `sem` was returned by `sem_open`; double close is prevented by ownership of
        // `ShmDoorbell`.
        unsafe {
            libc::sem_close(sem);
        }
    }
}

#[cfg(windows)]
pub(super) struct ShmDoorbell {
    // Store as usize so ShmDoorbell/ShmRingBuffer remain Send+Sync on Windows.
    // (windows-sys defines HANDLE as *mut c_void, which is not Send/Sync.)
    handle: usize,
}

#[cfg(windows)]
impl ShmDoorbell {
    pub(super) fn create_or_open(path: &Path, kind: DoorbellKind) -> Result<Self> {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Threading::CreateEventW;

        let name: Vec<u16> = OsStr::new(doorbell_name(path, kind).as_str())
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // Auto-reset event (manual_reset = FALSE) with initial_state = FALSE.
        // SAFETY: `name` is a NUL-terminated UTF-16 buffer valid for the duration of the call.
        let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(anyhow!(
                "failed to create/open shared memory doorbell event: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            handle: handle as usize,
        })
    }

    pub(super) fn signal(&self) -> Result<()> {
        use windows_sys::Win32::System::Threading::SetEvent;
        let handle = self.handle as windows_sys::Win32::Foundation::HANDLE;
        // SAFETY: `handle` was returned by `CreateEventW` and is owned by this `ShmDoorbell`.
        if unsafe { SetEvent(handle) } == 0 {
            return Err(anyhow!(
                "failed to signal shared memory doorbell event: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub(super) async fn wait(&self) -> Result<()> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let handle = self.handle;
        let mut poll_interval = DOORBELL_POLL_MIN_INTERVAL;
        loop {
            let handle_ptr = handle as windows_sys::Win32::Foundation::HANDLE;
            // SAFETY: `handle` is a valid event handle owned by this doorbell while the wait task
            // is spawned from a borrowed `&self`. A zero timeout performs a nonblocking poll.
            match unsafe { WaitForSingleObject(handle_ptr, 0) } {
                WAIT_OBJECT_0 => return Ok(()),
                WAIT_TIMEOUT => {
                    sleep(poll_interval).await;
                    poll_interval =
                        (poll_interval.saturating_mul(2)).min(DOORBELL_POLL_MAX_INTERVAL);
                }
                _ => {
                    return Err(anyhow!(
                        "failed waiting on shared memory doorbell event: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }
    }

    pub(super) fn unlink(&self) -> Result<()> {
        // Windows named kernel objects are automatically released when all handles are closed.
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for ShmDoorbell {
    fn drop(&mut self) {
        let handle = self.handle as windows_sys::Win32::Foundation::HANDLE;
        // SAFETY: `handle` was returned by `CreateEventW`; ownership is unique to `ShmDoorbell`.
        unsafe {
            let _ = windows_sys::Win32::Foundation::CloseHandle(handle);
        }
    }
}

/// Doorbells are hints; periodically return to the ring predicate in case a
/// cross-process notification was missed during waiter registration.
pub(super) async fn wait_for_doorbell_or_recheck(doorbell: &ShmDoorbell) -> Result<()> {
    if let Ok(result) = timeout(DOORBELL_POLL_MAX_INTERVAL, doorbell.wait()).await {
        result?;
    }
    Ok(())
}
