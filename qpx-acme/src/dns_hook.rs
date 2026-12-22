//! Running the ACME DNS hook command under a supervised process tree.

use anyhow::{Context, Result, anyhow};
use std::time::Duration;
#[cfg(windows)]
use tokio::process::Command;

pub(crate) async fn run_dns_hook(
    command: &str,
    domain: &str,
    value: &str,
    deadline: Duration,
) -> Result<()> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("acme dns hook command must not be empty"));
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (trimmed, domain, value, deadline);
        Err(anyhow!(
            "acme dns hook commands are not supported on this platform"
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("sh");
        // setpgid runs in the child before exec, so even the shell's first
        // descendant belongs to the group supervised below.
        command.arg("-c").arg(trimmed);
        command.process_group(0);
        command
            .env("QPX_ACME_DOMAIN", domain)
            .env("QPX_ACME_TXT_VALUE", value);
        let mut child = command.spawn().context("failed to spawn acme dns hook")?;
        let mut tree = match dns_hook_process::ProcessTree::new(Some(child.id())) {
            Ok(tree) => tree,
            Err(error) => {
                // Construction happens after spawn: reap even without a tree guard.
                let _ = child.kill();
                tokio::task::spawn_blocking(move || child.wait())
                    .await
                    .with_context(|| format!("{error}; failed to reap dns hook child"))?
                    .with_context(|| format!("{error}; failed to reap dns hook child"))?;
                return Err(error);
            }
        };
        // The blocking waiter owns the std child; the JoinHandle survives a
        // timeout so the shell is always reaped. Group kill needs no child
        // handle: terminate() signals the whole process group.
        let mut waiter = tokio::task::spawn_blocking(move || child.wait());
        let outcome = tokio::time::timeout(deadline, &mut waiter).await;
        let error = match outcome {
            Ok(Ok(Ok(status))) => {
                // Normal shell completion preserves detached descendants, as before.
                tree.disarm()?;
                if status.success() {
                    return Ok(());
                }
                anyhow!("acme dns hook command failed with status {status}")
            }
            Ok(Ok(Err(error))) => Err::<std::process::ExitStatus, _>(error)
                .context("failed to wait for acme dns hook")
                .unwrap_err(),
            Ok(Err(error)) => Err::<std::process::ExitStatus, _>(error)
                .context("failed to wait for acme dns hook")
                .unwrap_err(),
            Err(_) => anyhow!("acme dns hook command timed out after {deadline:?}"),
        };
        tree.terminate();
        if !waiter.is_finished() {
            // Timeout: the waiter still owns the child; the group was SIGKILLed
            // above, so awaiting reaps the shell before reporting the timeout.
            // Cancelling this await drops the JoinHandle without aborting the
            // waiter, which then reaps detached; the tree Drop already killed
            // the group.
            let _ = waiter
                .await
                .with_context(|| format!("{error}; failed to reap dns hook child"))?
                .with_context(|| format!("{error}; failed to reap dns hook child"))?;
        }
        Err(error)
    }
    #[cfg(windows)]
    {
        let mut command = {
            let mut command = Command::new("cmd");
            command
                .arg("/C")
                .arg(trimmed)
                .creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
            command
        };
        command
            .env("QPX_ACME_DOMAIN", domain)
            .env("QPX_ACME_TXT_VALUE", value)
            .kill_on_drop(true);

        let mut tree = dns_hook_process::ProcessTree::new()?;
        let mut child = command.spawn().context("failed to spawn acme dns hook")?;

        let outcome = tokio::time::timeout(deadline, async {
            tree.assign_and_resume(&child).await?;
            child
                .wait()
                .await
                .context("failed to wait for acme dns hook")
        })
        .await;
        let error = match outcome {
            Ok(Ok(status)) => {
                // Normal shell completion preserves detached descendants, as before.
                tree.disarm()?;
                if status.success() {
                    return Ok(());
                }
                anyhow!("acme dns hook command failed with status {status}")
            }
            Ok(Err(error)) => error,
            Err(_) => anyhow!("acme dns hook command timed out after {deadline:?}"),
        };
        tree.terminate();
        // Always reap explicitly on timeout/setup failure. kill_on_drop remains
        // enabled if this wait itself is cancelled; it supplies Tokio's reaper.
        let _ = child.start_kill();
        child
            .wait()
            .await
            .with_context(|| format!("{error}; failed to reap dns hook child"))?;
        Err(error)
    }
}

#[cfg(unix)]
mod dns_hook_process {
    use anyhow::{Context, Result};

    pub(super) struct ProcessTree(Option<libc::pid_t>);

    impl ProcessTree {
        pub(super) fn new(pid: Option<u32>) -> Result<Self> {
            let pid = pid.context("dns hook process id missing")?;
            let group = libc::pid_t::try_from(pid).context("dns hook process id out of range")?;
            Ok(Self(Some(group)))
        }

        pub(super) fn disarm(&mut self) -> anyhow::Result<()> {
            self.0 = None;
            Ok(())
        }

        pub(super) fn terminate(&mut self) {
            if let Some(group) = self.0.take() {
                // SAFETY: the positive pid identifies the private process group
                // established before exec. A negative pid targets that whole group.
                if unsafe { libc::kill(-group, libc::SIGKILL) } != 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        tracing::warn!(%error, "failed to kill acme dns hook process group");
                    }
                }
            }
        }
    }

    impl Drop for ProcessTree {
        fn drop(&mut self) {
            self.terminate();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::ProcessTree;

        #[test]
        fn dns_hook_process_tree_rejects_missing_or_out_of_range_pid() {
            for (pid, message) in [
                (None, "dns hook process id missing"),
                (Some(u32::MAX), "dns hook process id out of range"),
            ] {
                let error = ProcessTree::new(pid).err().expect("invalid pid must fail");
                assert_eq!(error.to_string(), message);
            }
        }
    }
}

#[cfg(windows)]
mod dns_hook_process {
    use anyhow::{Context, Result, anyhow};
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};

    // OwnedHandle is Send; closing the last job handle kills all assigned
    // processes synchronously even when the supervising future is cancelled.
    pub(super) struct ProcessTree(Option<OwnedHandle>);

    impl ProcessTree {
        pub(super) fn new() -> Result<Self> {
            // SAFETY: null attributes/name create an unnamed, non-inheritable job.
            let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error()).context("create dns hook job");
            }
            // SAFETY: CreateJobObjectW returned a valid handle, now uniquely owned.
            let tree = Self(Some(unsafe { OwnedHandle::from_raw_handle(handle) }));
            tree.set_limits(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
            Ok(tree)
        }

        fn job_handle(&self) -> Result<&OwnedHandle> {
            self.0.as_ref().context("dns hook job handle missing")
        }

        fn set_limits(&self, flags: u32) -> Result<()> {
            let job = self.job_handle()?;
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = flags;
            // SAFETY: the job handle is live and the pointer/size describe the
            // required initialized structure, which remains valid for this call.
            let ok = unsafe {
                SetInformationJobObject(
                    job.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error()).context("set dns hook job limits");
            }
            Ok(())
        }

        pub(super) async fn assign_and_resume(&self, child: &tokio::process::Child) -> Result<()> {
            {
                let job = self.job_handle()?;
                let process = child
                    .raw_handle()
                    .context("dns hook process handle missing")?;
                // SAFETY: both handles remain owned and live throughout the call.
                // CREATE_SUSPENDED prevents the shell from running before assignment.
                if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } == 0 {
                    return Err(io::Error::last_os_error()).context("assign dns hook job");
                }
            }
            let pid = child.id().context("dns hook process id missing")?;
            // std/Tokio closes the initial thread handle. Enumerate on the shared
            // blocking pool, not the async executor. This task only opens a handle:
            // cancellation cannot cause a later, unsupervised ResumeThread.
            let thread = tokio::task::spawn_blocking(move || suspended_thread(pid))
                .await
                .context("find dns hook primary thread task")??;
            // SAFETY: the handle owns the suspended shell's primary thread. The
            // child/job are still alive, and assignment succeeded before this call.
            let previous = unsafe { ResumeThread(thread.as_raw_handle()) };
            if previous != 1 {
                if previous == u32::MAX {
                    return Err(io::Error::last_os_error()).context("resume dns hook thread");
                }
                return Err(anyhow!(
                    "unexpected dns hook thread suspend count {previous}"
                ));
            }
            Ok(())
        }

        pub(super) fn disarm(&mut self) -> Result<()> {
            // If this fails the guard stays armed: never leak unsupervised work.
            self.set_limits(0)
        }

        pub(super) fn terminate(&mut self) {
            drop(self.0.take());
        }
    }

    fn suspended_thread(pid: u32) -> Result<OwnedHandle> {
        // SAFETY: TH32CS_SNAPTHREAD takes a system-wide snapshot (pid ignored).
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error()).context("snapshot dns hook threads");
        }
        // SAFETY: snapshot is a valid, uniquely owned Toolhelp handle.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        // SAFETY: snapshot is live and entry has the required initialized size.
        let mut found = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
        while found != 0 {
            if entry.th32OwnerProcessID == pid {
                // A CREATE_SUSPENDED process has only its initial thread: no
                // application code has run yet to create any others.
                // SAFETY: OpenThread validates the snapshot's thread id; request
                // only resume access and a non-inheritable handle.
                let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if thread.is_null() {
                    return Err(io::Error::last_os_error()).context("open dns hook primary thread");
                }
                // SAFETY: OpenThread returned a valid, uniquely owned handle.
                return Ok(unsafe { OwnedHandle::from_raw_handle(thread) });
            }
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            // SAFETY: snapshot and writable, sized entry remain valid.
            found = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
            return Err(error).context("enumerate dns hook threads");
        }
        Err(anyhow!("dns hook primary thread not found"))
    }

    #[cfg(test)]
    mod tests {
        use super::ProcessTree;

        #[tokio::test]
        async fn dns_hook_process_tree_rejects_missing_job_handle() {
            let tree = ProcessTree(None);
            assert_eq!(
                tree.set_limits(0).unwrap_err().to_string(),
                "dns hook job handle missing"
            );
            let mut child = tokio::process::Command::new("cmd")
                .args(["/C", "exit 0"])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn hook child");
            child.wait().await.expect("reap hook child");
            assert_eq!(
                tree.assign_and_resume(&child)
                    .await
                    .unwrap_err()
                    .to_string(),
                "dns hook job handle missing"
            );
        }
    }
}
