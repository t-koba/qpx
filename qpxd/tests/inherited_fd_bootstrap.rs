//! Linux regression: the stock binary's startup fd sweep must run only for
//! the `run` subcommand. `check` (and friends) launched with a config on an
//! inherited descriptor (`--config /proc/self/fd/N`) must keep that
//! descriptor, while `run` must close unlisted inherited descriptors.

#![cfg(target_os = "linux")]

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn qpxd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_qpxd"))
}

fn write_config(dir: &Path, port: u16) -> PathBuf {
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let path = dir.join("qpxd.yaml");
    let yaml = format!(
        "state_dir: \"{}\"\n\
         telemetry:\n  system_log:\n    level: warn\n    format: json\n\
         runtime:\n  worker_threads: 1\n  acceptor_tasks_per_listener: 1\n  reuse_port: false\n\
         edges:\n  - kind: reverse\n    name: inherited-fd-test\n    listen: 127.0.0.1:{port}\n    routes:\n      - name: stream\n        match: {{}}\n        target:\n          type: upstream\n          upstreams: [http://127.0.0.1:1]\n",
        state_dir.display()
    );
    fs::write(&path, yaml).unwrap();
    path
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Dup `fd` onto `target` in the child before exec (dup2 clears CLOEXEC on
/// the target, making it a deliberate inherited descriptor).
/// SAFETY: only async-signal-safe dup2 runs between fork and exec.
fn inherit_fd_as(
    fd: std::os::fd::RawFd,
    target: std::os::fd::RawFd,
) -> impl FnMut() -> std::io::Result<()> {
    move || {
        // SAFETY: dup2/fcntl are async-signal-safe; both fds are valid here.
        unsafe {
            if libc::dup2(fd, target) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // dup2(fd == target) is a no-op that keeps FD_CLOEXEC; clear it
            // explicitly so the descriptor survives exec in every layout.
            let flags = libc::fcntl(target, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(target, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[test]
fn check_loads_config_from_inherited_fd() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let config_file = fs::File::open(&config_path).unwrap();
    let mut command = Command::new(qpxd_bin());
    command.args(["check", "--config", "/proc/self/fd/3"]);
    // SAFETY: pre_exec closure only calls dup2 (see inherit_fd_as).
    unsafe {
        command.pre_exec(inherit_fd_as(
            std::os::fd::AsRawFd::as_raw_fd(&config_file),
            3,
        ));
    }
    let output = command.output().expect("spawn qpxd check");
    assert!(
        output.status.success(),
        "check via inherited fd failed: status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("config ok"),
        "expected config ok, got: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn run_sweeps_unlisted_inherited_fds() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let junk_path = dir.path().join("junk.txt");
    fs::write(&junk_path, b"junk").unwrap();
    let junk_file = fs::File::open(&junk_path).unwrap();

    let mut command = Command::new(qpxd_bin());
    command
        .args(["run", "--config", config_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: pre_exec closure only calls dup2 (see inherit_fd_as).
    unsafe {
        command.pre_exec(inherit_fd_as(
            std::os::fd::AsRawFd::as_raw_fd(&junk_file),
            4,
        ));
    }
    let mut child = command.spawn().expect("spawn qpxd run");

    // Wait until the listener accepts, then inspect the daemon's fd table.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut inspected = None;
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            let fd_dir = format!("/proc/{}/fd", child.id());
            if let Ok(entries) = fs::read_dir(&fd_dir) {
                let targets: Vec<String> = entries
                    .filter_map(|e| e.ok())
                    .filter_map(|e| fs::read_link(e.path()).ok())
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                inspected = Some(targets);
                break;
            }
        }
        if Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();

    let targets = inspected.expect("qpxd run did not become ready in time");
    assert!(
        !targets
            .iter()
            .any(|t| t.as_str() == junk_path.to_string_lossy()),
        "run must sweep the unlisted inherited descriptor; fds: {targets:?}"
    );
}
