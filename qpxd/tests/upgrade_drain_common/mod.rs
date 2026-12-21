//! Shared harness for the Linux-only binary-upgrade drain e2e tests in
//! `upgrade_drain_e2e.rs` and `upgrade_reload_drain_e2e.rs`.
//!
//! Each test binary keeps its own config YAML, timings and scenarios; this
//! module owns the process lifecycle (spawn, discovery, reaping), the raw
//! HTTP/1.1 client and the `/proc` helpers both files need.
#![allow(
    dead_code,
    reason = "a shared harness: each including test binary uses a subset of these helpers"
)]

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::timeout;

/// Upper bound for one proxy round trip in these tests.
pub(crate) const OP_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const READY_TIMEOUT: Duration = Duration::from_secs(20);
/// Upper bound while the draining parent is expected to exit.
pub(crate) const DRAIN_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const SPAWN_ATTEMPTS: usize = 5;

pub(crate) async fn run_backend(
    listener: TcpListener,
    slow_seen: Arc<Notify>,
    slow_delay: Duration,
) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => continue,
        };
        let slow_seen = slow_seen.clone();
        tokio::spawn(async move {
            serve_backend_conn(stream, slow_seen, slow_delay).await;
        });
    }
}

pub(crate) async fn serve_backend_conn(
    stream: TcpStream,
    slow_seen: Arc<Notify>,
    slow_delay: Duration,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut request_line = String::new();
        match reader.read_line(&mut request_line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if request_line.trim().is_empty() {
            continue;
        }
        let path = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .to_owned();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line).await {
                Ok(_) => {}
                Err(_) => return,
            }
            if line.trim().is_empty() {
                break;
            }
        }
        let body = if path == "/slow" {
            slow_seen.notify_one();
            tokio::time::sleep(slow_delay).await;
            "slow-done"
        } else {
            "ok"
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\n\r\n{body}",
            body.len()
        );
        let stream = reader.get_mut();
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        if stream.flush().await.is_err() {
            return;
        }
    }
}

/// One pinned keep-alive HTTP/1.1 connection; buffering survives across
/// sequential responses on the same socket.
pub(crate) struct HttpConn {
    reader: BufReader<TcpStream>,
}

impl HttpConn {
    pub(crate) async fn connect(port: u16) -> std::io::Result<Self> {
        let stream = TcpStream::connect(("127.0.0.1", port)).await?;
        Ok(Self {
            reader: BufReader::new(stream),
        })
    }

    pub(crate) async fn get(&mut self, path: &str) -> std::io::Result<()> {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        self.reader.get_mut().write_all(request.as_bytes()).await?;
        self.reader.get_mut().flush().await
    }

    pub(crate) async fn read_response(&mut self) -> std::io::Result<(u16, Vec<u8>)> {
        let mut status_line = String::new();
        self.reader.read_line(&mut status_line).await?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).await?;
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                match name.trim().to_ascii_lowercase().as_str() {
                    "content-length" => content_length = value.trim().parse().ok(),
                    "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                        chunked = true;
                    }
                    _ => {}
                }
            }
        }
        if chunked {
            return self.read_chunked_body(status).await;
        }
        match content_length {
            Some(len) => {
                let mut body = vec![0u8; len];
                self.reader.read_exact(&mut body).await?;
                Ok((status, body))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response without content-length",
            )),
        }
    }

    pub(crate) async fn read_chunked_body(
        &mut self,
        status: u16,
    ) -> std::io::Result<(u16, Vec<u8>)> {
        let mut body = Vec::new();
        loop {
            let mut size_line = String::new();
            self.reader.read_line(&mut size_line).await?;
            let size =
                usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("").trim(), 16)
                    .unwrap_or(0);
            if size == 0 {
                loop {
                    let mut trailer = String::new();
                    self.reader.read_line(&mut trailer).await?;
                    if trailer.trim().is_empty() {
                        break;
                    }
                }
                break;
            }
            let mut chunk = vec![0u8; size];
            self.reader.read_exact(&mut chunk).await?;
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            self.reader.read_exact(&mut crlf).await?;
        }
        Ok((status, body))
    }
}

/// Owns the parent `qpxd` process plus any discovered child pid so every
/// failure path still terminates both daemons. `pgid` is the test-private
/// process group created by `spawn_drain_qpxd` (`pgid == parent pid`); the upgrade
/// replacement inherits it, so group kill reaches it even after it is
/// reparented to init.
pub(crate) struct ChildGuard {
    pub(crate) child: Child,
    extra: Vec<i32>,
    pgid: i32,
}

impl ChildGuard {
    pub(crate) fn new(child: Child) -> Self {
        let pgid = child.id() as i32;
        Self {
            child,
            extra: Vec::new(),
            pgid,
        }
    }

    pub(crate) fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    pub(crate) fn track(&mut self, pid: i32) {
        self.extra.push(pid);
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Kill the whole test-private process group FIRST: if a regressed
        // parent exits immediately after handoff before discovery, the
        // replacement is reparented to init and PPid scans (including the
        // one below) miss it, leaking the daemon on exactly the failure
        // path this test exists to catch. The group holds only this test's
        // parent plus its upgrade replacement (the harness runs in a
        // different group), so nothing else is affected.
        // SAFETY: negative pid selects process group `-pgid`; SIGKILL to the
        // test-private group needs no handling of ESRCH (already exited).
        unsafe {
            libc::kill(-self.pgid, libc::SIGKILL);
        }
        // Belt-and-suspenders for the non-reparented path: stop the parent
        // before discovering its children, so a live parent cannot fork the
        // replacement after the /proc scan has passed its pid. Signal
        // delivery is asynchronous, so wait until the parent is actually
        // observed in stopped state before scanning; recorded pids are
        // killed too (harmless if the group kill above already got them).
        // SAFETY: SIGSTOP to this test's own spawned parent; ESRCH (already
        // exited) needs no handling.
        unsafe {
            libc::kill(self.pid(), libc::SIGSTOP);
        }
        wait_parent_stopped(self.pid());
        let mut victims = std::mem::take(&mut self.extra);
        victims.extend(children_of(self.pid()));
        victims.dedup();
        for pid in &victims {
            // SAFETY: best-effort SIGKILL of a qpxd child of this test's
            // parent; ESRCH (already gone) needs no handling here.
            unsafe {
                libc::kill(*pid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Poll `/proc/<pid>/stat` until the parent reaches stopped state (`T`), is
/// gone, or a bounded deadline passes. Observing `T` establishes that no
/// further fork can occur before the caller's child scan. A zombie (`Z`) or
/// dead (`X`) parent is equally terminal -- it can no longer fork -- so it
/// also returns immediately instead of burning the deadline; this matters
/// because `ChildGuard::drop` group-kills before stopping, leaving an
/// already-dead parent behind on the fast path.
pub(crate) fn wait_parent_stopped(pid: i32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return;
        };
        // comm is parenthesized and may contain spaces/parens; state is the
        // first field after the closing paren.
        let Some(after_comm) = stat.rsplit(')').next() else {
            return;
        };
        let state = after_comm.trim_start().chars().next();
        if matches!(state, Some('T') | Some('t') | Some('Z') | Some('X') | None) {
            return;
        }
        if std::time::Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

pub(crate) fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve free port")
        .local_addr()
        .expect("free port addr")
        .port()
}

pub(crate) fn spawn_drain_qpxd(config: &Path, stdout_log: &Path, stderr_log: &Path) -> Child {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_qpxd"));
    let out = fs::File::create(stdout_log).expect("create stdout log");
    let err = fs::File::create(stderr_log).expect("create stderr log");
    let mut command = Command::new(bin);
    command
        .args(["run", "--config"])
        .arg(config)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    // Make the parent a process-group leader so `ChildGuard::drop` can reap
    // the whole group (parent plus upgrade replacement, which inherits the
    // pgid because qpxd spawns it with a plain `std::process::Command` and
    // never calls `setsid`/`setpgid` on children -- verified in
    // `qpxd/src/upgrade/unix.rs::spawn_ready_process`, whose only `pre_exec`
    // clears CLOEXEC on the readiness fd, and by workspace-wide search: no
    // other `setpgid`/`setsid` call exists outside tests).
    // SAFETY: `pre_exec` runs the closure in the child between fork and exec
    // while single-threaded; the closure performs only the async-signal-safe
    // `setpgid(0, 0)` (covered by this unsafe block) and propagates errno
    // without allocating on the failure path.
    unsafe {
        command.pre_exec(|| {
            // Async-signal-safe libc call joining the child to its own new
            // process group (`pgid == child pid`); the return value is
            // checked and errno becomes the spawn error. No inner unsafe
            // block: this closure already sits inside the outer one.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().expect("spawn qpxd")
}

/// Best-effort process-group id of `pid` via `/proc/<pid>/stat` (fields
/// after `(comm)`: state, ppid, pgrp, ...). Returns `None` if the process is
/// already gone or the line does not parse.
pub(crate) fn pgid_of(pid: i32) -> Option<i32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit(')').next()?;
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse::<i32>().ok()
}

pub(crate) fn log_tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines().rev().take(30).collect::<Vec<_>>().join("\n")
}

pub(crate) async fn wait_ready(port: u16) -> bool {
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

pub(crate) async fn connect_retry(port: u16, what: &str) -> HttpConn {
    let deadline = Instant::now() + OP_TIMEOUT;
    loop {
        match timeout(Duration::from_secs(2), HttpConn::connect(port)).await {
            Ok(Ok(conn)) => return conn,
            _ => {
                assert!(
                    Instant::now() < deadline,
                    "{what}: no connection within {OP_TIMEOUT:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

pub(crate) async fn get_ok(conn: &mut HttpConn, path: &str, what: &str) -> Vec<u8> {
    timeout(OP_TIMEOUT, conn.get(path))
        .await
        .unwrap_or_else(|_| panic!("{what}: send timed out"))
        .unwrap_or_else(|e| panic!("{what}: send failed: {e}"));
    let (status, body) = timeout(OP_TIMEOUT, conn.read_response())
        .await
        .unwrap_or_else(|_| panic!("{what}: response timed out"))
        .unwrap_or_else(|e| panic!("{what}: read failed: {e}"));
    assert_eq!(status, 200, "{what}: unexpected status");
    body
}

/// Pids (filtered to qpxd processes) whose parent is `parent`.
pub(crate) fn children_of(parent: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<i32>() else {
            continue;
        };
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let ppid = status.lines().find_map(|line| {
            line.strip_prefix("PPid:")
                .and_then(|value| value.trim().parse::<i32>().ok())
        });
        if ppid != Some(parent) {
            continue;
        }
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if String::from_utf8_lossy(&cmdline).contains("qpxd") {
            out.push(pid);
        }
    }
    out
}

pub(crate) async fn wait_for_child(parent: i32) -> Option<i32> {
    let deadline = Instant::now() + OP_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(pid) = children_of(parent).into_iter().next() {
            return Some(pid);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

pub(crate) async fn wait_parent_exit(guard: &mut ChildGuard) -> bool {
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    while Instant::now() < deadline {
        match guard.child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(_) => return false,
        }
    }
    false
}

pub(crate) fn pid_alive(pid: i32) -> bool {
    // SAFETY: signal 0 performs no action; used only to probe existence.
    unsafe { libc::kill(pid, 0) == 0 }
}

pub(crate) async fn terminate_pid(pid: i32) {
    // SAFETY: SIGTERM/SIGKILL to a recorded qpxd child pid; ESRCH (already
    // gone) is observed via pid_alive polling below.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while pid_alive(pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if pid_alive(pid) {
        // SAFETY: same recorded pid; last-resort SIGKILL for cleanup.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}
