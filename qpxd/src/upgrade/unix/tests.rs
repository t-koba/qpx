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
    // The byte is written immediately; the bound only catches a hang, so it must not
    // race a loaded CI runner starting `sh`.
    spawn_ready_process(command, std::time::Duration::from_secs(10), |_| Ok(()))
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

#[cfg(target_os = "linux")]
#[test]
fn self_pipe_drain_counts_bytes_without_signal_delivery() {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    let (reader, mut writer) = std::io::pipe().expect("pipe");
    // SAFETY: fd is borrowed from the live pipe reader; the change only
    // adds O_NONBLOCK so the drain loop sees WouldBlock instead of
    // blocking, matching the self-pipe read end.
    unsafe {
        let flags = libc::fcntl(reader.as_raw_fd(), libc::F_GETFL);
        assert!(flags >= 0, "failed to read pipe flags");
        assert!(
            libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0,
            "failed to set pipe nonblocking"
        );
    }
    writer.write_all(&[1u8; 5]).expect("write pipe bytes");
    // No signal is delivered here; the fabricated pipe exercises the same
    // nonblocking drain the SelfPipe trigger uses in `recv`.
    assert_eq!(
        super::drain_available_pipe_bytes(reader.as_raw_fd()).expect("drain"),
        5
    );
    let err = super::drain_available_pipe_bytes(reader.as_raw_fd()).expect_err("drained pipe");
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn self_pipe_trigger_drop_restores_and_frees_slot() {
    // Fabricate a trigger over a real pipe (no signal is ever sent):
    // dropping it must clear the static write fd so the slot is reusable
    // for a later install in this process. Run the cycle twice to prove
    // re-installation after teardown works.
    for _ in 0..2 {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two fresh fds into the valid stack array.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2: {}", std::io::Error::last_os_error());
        SELF_PIPE_WRITE_FD.store(fds[1], std::sync::atomic::Ordering::SeqCst);
        // SAFETY: fds[0] is a fresh pipe read end owned exactly once.
        let registered =
            unsafe { tokio::io::unix::AsyncFd::register(OwnedFd::from_raw_fd(fds[0])) }
                .expect("register pipe read end");
        let trigger = UpgradeTrigger::SelfPipe(SelfPipeTrigger {
            registered,
            // SAFETY: zeroed sigaction is the default-disposition template.
            previous: unsafe { std::mem::zeroed() },
        });
        drop(trigger);
        assert_eq!(
            SELF_PIPE_WRITE_FD.load(std::sync::atomic::Ordering::SeqCst),
            -1,
            "drop must free the installed slot"
        );
    }
    // Real delivery cycle in this same test (serialized with the
    // fabricated cycles above): install captures the current
    // disposition, raise() must reach recv(), drop must free the slot
    // for a second install.
    let mut trigger = install_upgrade_trigger()
        .expect("install self-pipe trigger")
        .expect("some trigger");
    // SAFETY: raise sends SIGUSR2 to this process; our handler is installed.
    unsafe {
        libc::raise(libc::SIGUSR2);
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), trigger.recv())
        .await
        .expect("upgrade signal delivered")
        .expect("recv ok");
    drop(trigger);
    let trigger2 = install_upgrade_trigger()
        .expect("reinstall after drop")
        .expect("some trigger");
    drop(trigger2);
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
