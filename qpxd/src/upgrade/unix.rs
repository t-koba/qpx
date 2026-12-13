use crate::unix_fd::set_cloexec;
use anyhow::{Context, Result, anyhow};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const ENV_READY_FD: &str = "QPX_UPGRADE_READY_FD";
const READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

// Linux trigger is a single signalfd; other unix targets keep tokio's signal
// handling, which needs the signal to stay unblocked.
#[cfg(target_os = "linux")]
pub(crate) enum UpgradeTrigger {
    SignalFd(tokio::io::unix::AsyncFd<OwnedFd>),
}

#[cfg(not(target_os = "linux"))]
pub(crate) enum UpgradeTrigger {
    Signal(tokio::signal::unix::Signal),
}

pub(crate) struct ReadyNotifier {
    fd: OwnedFd,
}

/// Block SIGUSR2 process-wide so upgrade signals land in the signalfd instead
/// of taking the default disposition. Linux only.
///
/// Must run before the async runtime is built so every runtime thread inherits
/// the mask.
#[cfg(target_os = "linux")]
pub(crate) fn block_upgrade_signal() {
    // SAFETY: sigemptyset/sigaddset operate on a valid local sigset, and
    // pthread_sigmask with SIG_BLOCK and a valid set cannot fail.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR2);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn install_upgrade_trigger() -> Result<Option<UpgradeTrigger>> {
    // SAFETY: signalfd creates a fresh nonblocking close-on-exec descriptor
    // watching SIGUSR2; ownership moves into OwnedFd exactly once. The caller
    // blocked SIGUSR2 via block_upgrade_signal before runtime threads existed.
    let owned = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR2);
        let fd = libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(anyhow!(
                "failed to create upgrade signalfd: {}",
                std::io::Error::last_os_error()
            ));
        }
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: the signalfd is freshly created, owned, and never used elsewhere;
    // only the AsyncFd reads it, so reactor registration is I/O-safe.
    let registered =
        unsafe { tokio::io::unix::AsyncFd::register(owned) }.map_err(std::io::Error::from)?;
    Ok(Some(UpgradeTrigger::SignalFd(registered)))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn install_upgrade_trigger() -> Result<Option<UpgradeTrigger>> {
    let signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2())?;
    Ok(Some(UpgradeTrigger::Signal(signal)))
}

impl UpgradeTrigger {
    pub(crate) async fn recv(&mut self) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::SignalFd(registered) => loop {
                let mut ready = registered.readable().await?;
                match drain_available_siginfos(ready.get_inner().as_raw_fd()) {
                    Ok(0) => ready.clear_ready(),
                    Ok(_) => return Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        ready.clear_ready();
                    }
                    Err(err) => return Err(err.into()),
                }
            },
            #[cfg(not(target_os = "linux"))]
            Self::Signal(signal) => {
                signal.recv().await;
                Ok(())
            }
        }
    }

    pub(crate) fn acknowledge(&self) -> Result<()> {
        Ok(())
    }
}

/// Drain queued signalfd notifications, returning how many complete
/// `signalfd_siginfo` records were consumed.
#[cfg(target_os = "linux")]
fn drain_available_siginfos(fd: std::os::fd::RawFd) -> std::io::Result<usize> {
    const BATCH: usize = 8;
    let mut consumed = 0usize;
    let mut buf = [0u8; BATCH * std::mem::size_of::<libc::signalfd_siginfo>()];
    loop {
        // SAFETY: fd is the live nonblocking signalfd owned by the AsyncFd and
        // buf is a valid writable byte buffer for the read.
        let read = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if read < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock && consumed > 0 {
                return Ok(consumed);
            }
            return Err(err);
        }
        if read == 0 {
            return Ok(consumed);
        }
        // read is non-negative here, so the cast preserves the byte count.
        let read = read as usize;
        consumed += count_siginfos(&buf[..read]);
        if read < buf.len() {
            break;
        }
    }
    Ok(consumed)
}

/// Count complete `signalfd_siginfo` records in bytes just read. The kernel
/// always returns whole records; a trailing partial record stays uncounted.
#[cfg(target_os = "linux")]
fn count_siginfos(bytes: &[u8]) -> usize {
    bytes.len() / std::mem::size_of::<libc::signalfd_siginfo>()
}

pub(crate) fn request_upgrade(pid: u32) -> Result<()> {
    // SAFETY: kill is called with a pid supplied by the operator and a fixed signal.
    let rc = unsafe { libc::kill(pid as i32, libc::SIGUSR2) };
    if rc != 0 {
        return Err(anyhow!(
            "failed to signal process {} for binary upgrade: {}",
            pid,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

async fn spawn_ready_process<F>(
    mut command: std::process::Command,
    timeout: std::time::Duration,
    after_spawn: F,
) -> Result<()>
where
    F: FnOnce(u32) -> Result<()>,
{
    use std::io::Read;

    use std::os::unix::process::CommandExt;

    let (mut reader, writer) =
        std::io::pipe().context("failed to create upgrade readiness pipe")?;
    let fd = writer.as_raw_fd();
    command.env(ENV_READY_FD, fd.to_string());
    // Keep both ends close-on-exec in the parent. Only the upgrade child needs the writer.
    // SAFETY: writer lives through spawn; the hook uses only async-signal-safe fcntl
    // and captures errno without allocating on failure.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = command.spawn().context("failed to spawn upgraded child")?;
    // The child inherited its own write end. Keeping the parent's copy would
    // hide EOF when the child exits before writing the readiness byte.
    drop(writer);
    after_spawn(child.id())?;

    let readiness = tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || {
            let mut buf = [0u8; 1];
            let n = reader.read(&mut buf)?;
            if n == 1 && buf[0] == b'1' {
                Ok(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "upgrade child exited before signaling readiness",
                ))
            }
        }),
    )
    .await;
    readiness
        .context("upgrade child readiness timed out")?
        .context("upgrade child readiness failed")?
        .context("upgrade child readiness failed")?;
    Ok(())
}

pub(crate) async fn spawn_upgraded_child(
    tcp_bindings: &crate::tcp_bindings::TcpBindings,
    udp_bindings: &crate::udp_bindings::UdpBindings,
    udp_sessions: Option<&crate::udp_session_handoff::UdpSessionRestoreState>,
    #[cfg(feature = "http3")] quic_brokers: Option<
        &crate::http3::quinn_socket::QuinnBrokerPreparedHandoff,
    >,
    config: &qpx_core::config::Config,
) -> Result<()> {
    let tcp_handoff = tcp_bindings.prepare_handoff(config)?;
    let udp_handoff = udp_bindings.prepare_handoff(config)?;
    let crate::tcp_bindings::TcpBindingHandoff {
        env_value: tcp_env_value,
        mut kept_fds,
    } = tcp_handoff;
    let crate::udp_bindings::UdpBindingHandoff {
        env_value: udp_env_value,
        kept_fds: udp_kept_fds,
    } = udp_handoff;
    kept_fds.extend(udp_kept_fds);

    let mut udp_session_handoff = match udp_sessions {
        Some(sessions) => sessions.prepare_handoff(config)?,
        None => None,
    };
    if let Some(handoff) = udp_session_handoff.as_mut() {
        kept_fds.append(&mut handoff.kept_fds);
    }

    #[cfg(feature = "http3")]
    if let Some(brokers) = quic_brokers {
        kept_fds.extend(
            brokers
                .kept_fds
                .iter()
                .map(|fd| fd.try_clone())
                .collect::<std::io::Result<Vec<_>>>()
                .context("failed to clone QUIC broker handoff fds")?,
        );
    }

    let current_exe = std::env::current_exe().context("failed to resolve current executable")?;
    let mut child = std::process::Command::new(current_exe);
    child.args(std::env::args_os().skip(1));
    child.env(
        crate::tcp_bindings::TcpBindings::handoff_env_key(),
        tcp_env_value,
    );
    child.env(
        crate::udp_bindings::UdpBindings::handoff_env_key(),
        udp_env_value,
    );
    if let Some(handoff) = &udp_session_handoff {
        child.env(
            crate::udp_session_handoff::UdpSessionRestoreState::handoff_env_key(),
            &handoff.env_value,
        );
    }
    #[cfg(feature = "http3")]
    if let Some(quic_brokers) = quic_brokers {
        child.env(
            crate::http3::quinn_socket::QuinnBrokerRestoreSet::handoff_env_key(),
            &quic_brokers.env_value,
        );
    }

    let _keep_socket_fds = kept_fds;
    let result = spawn_ready_process(child, READY_TIMEOUT, |child_id| {
        if let Some(handoff) = &udp_session_handoff {
            crate::udp_session_handoff::UdpSessionRestoreState::finalize_handoff_for_child(
                handoff, child_id,
            )?;
        }
        Ok(())
    })
    .await;
    if let Some(handoff) = &udp_session_handoff {
        crate::udp_session_handoff::UdpSessionRestoreState::cleanup_handoff_file(handoff);
    }
    result
}

pub(crate) fn take_ready_notifier_from_env() -> Result<Option<ReadyNotifier>> {
    use std::os::fd::FromRawFd;

    let Some(raw) = std::env::var_os(ENV_READY_FD) else {
        return Ok(None);
    };
    // SAFETY: upgrade handoff env is consumed during startup before concurrent env access.
    unsafe {
        std::env::remove_var(ENV_READY_FD);
    }
    let fd: i32 = raw
        .to_string_lossy()
        .parse()
        .context("invalid upgrade ready fd")?;
    set_cloexec(fd, true)?;
    Ok(Some(ReadyNotifier {
        // SAFETY: fd came from our trusted handoff env and ownership is transferred here.
        fd: unsafe { OwnedFd::from_raw_fd(fd) },
    }))
}

impl ReadyNotifier {
    pub(crate) fn notify(self) -> Result<()> {
        use std::io::Write;

        let mut file = std::fs::File::from(self.fd);
        file.write_all(b"1")
            .context("failed to signal upgrade readiness")?;
        file.flush().ok();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_notifier_from_env_writes_readiness_byte() {
        use std::io::Read;
        use std::os::fd::IntoRawFd;

        let (mut reader, writer) = std::io::pipe().expect("pipe");
        let notifier = {
            let _guard = crate::test_env_lock().lock().expect("env lock");
            let write_raw = writer.into_raw_fd();
            // SAFETY: test holds the process-wide env lock while mutating the environment.
            unsafe {
                std::env::set_var(ENV_READY_FD, write_raw.to_string());
            }
            take_ready_notifier_from_env()
                .expect("take notifier")
                .expect("ready notifier")
        };
        notifier.notify().expect("notify");
        let mut buf = [0];
        reader.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"1");
    }

    #[tokio::test]
    async fn child_writing_readiness_byte_succeeds() {
        let mut command = std::process::Command::new("sh");
        // Where procfs is available, no other descriptor may refer to this pipe.
        command.args([
            "-c",
            r#"
            writer=/dev/fd/$QPX_UPGRADE_READY_FD
            for fd in /proc/self/fd/*; do
                if [ "$fd" -ef "$writer" ] && [ "${fd##*/}" != "$QPX_UPGRADE_READY_FD" ]; then
                    exit 1
                fi
            done
            printf 1 > "$writer"
        "#,
        ]);
        spawn_ready_process(command, std::time::Duration::from_millis(500), |_| Ok(()))
            .await
            .expect("readiness byte should be observed");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn siginfo_counter_ignores_trailing_partial_record() {
        let record = std::mem::size_of::<libc::signalfd_siginfo>();
        assert!(record > 0, "signalfd_siginfo must not be empty");
        assert_eq!(super::count_siginfos(&[]), 0);
        assert_eq!(super::count_siginfos(&vec![0u8; record - 1]), 0);
        assert_eq!(super::count_siginfos(&vec![0u8; record]), 1);
        assert_eq!(super::count_siginfos(&vec![0u8; 2 * record + 3]), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn signalfd_drain_counts_queued_records() {
        use std::io::Write;
        use std::os::fd::AsRawFd;

        let (reader, mut writer) = std::io::pipe().expect("pipe");
        // SAFETY: fd is borrowed from the live pipe reader; the change only
        // adds O_NONBLOCK so the drain loop sees WouldBlock instead of
        // blocking, matching the signalfd it stands in for.
        unsafe {
            let flags = libc::fcntl(reader.as_raw_fd(), libc::F_GETFL);
            assert!(flags >= 0, "failed to read pipe flags");
            assert!(
                libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0,
                "failed to set pipe nonblocking"
            );
        }
        let record = std::mem::size_of::<libc::signalfd_siginfo>();
        writer
            .write_all(&vec![0u8; 3 * record])
            .expect("write siginfo records");
        // A pipe offers the same read contract the drain loop relies on.
        assert_eq!(
            super::drain_available_siginfos(reader.as_raw_fd()).expect("drain"),
            3
        );
        let err = super::drain_available_siginfos(reader.as_raw_fd()).expect_err("drained pipe");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn child_exiting_before_readiness_reports_eof() {
        let mut command = std::process::Command::new("sh");
        command.args(["-c", "exit 1"]);
        let err = spawn_ready_process(command, std::time::Duration::from_millis(500), |_| Ok(()))
            .await
            .expect_err("child should fail before writing readiness");
        assert!(
            err.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof)
            }),
            "expected UnexpectedEof, got {err:#}"
        );
    }
}
