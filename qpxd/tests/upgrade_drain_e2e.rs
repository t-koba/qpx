//! Linux-only e2e regression for qpxd binary-upgrade drain semantics.
//!
//! Scenario:
//! 1. A request (`GET /slow`, backend sleeps ~1.5s) is in flight on the old
//!    process when `SIGUSR2` triggers the upgrade handoff; it must complete
//!    fully (`slow-done` body) across the handoff.
//! 2. The held keep-alive connection keeps the draining parent alive and stays
//!    usable for a second request.
//! 3. While the parent drains, a fresh connection is served (by the upgraded
//!    child), proving old/new overlap.
//! 4. Closing the held connection lets the parent exit; new connections keep
//!    working afterwards (the child owns the listener now).
//!
//! Design notes:
//! - Raw `TcpStream` HTTP/1.1 clients pin each connection to one process (no
//!   pooling surprises); keep-alive reuse proves the parent stayed alive.
//! - The backend notifies the test the moment `/slow` arrives, so `SIGUSR2`
//!   is guaranteed to land mid-flight without relying on sleep timing.
//! - The parent is spawned as a process-group leader (`setpgid(0, 0)`) and
//!   the upgraded child inherits that group (qpxd never calls
//!   `setsid`/`setpgid` on upgrade children), so cleanup kills the whole
//!   group: it reaches the replacement even if a regressed parent exits
//!   before discovery and the child is reparented to init, where `PPid`
//!   scans would miss it.
//! - The upgraded child is additionally discovered by scanning `/proc` for
//!   `PPid == parent` while the parent is still alive (the held connection
//!   prevents drain completion), proving the parent spawned a replacement
//!   and serving the mid-test overlap assertions; cleanup does not depend
//!   on that discovery.
//! - Coverage only: no product code is touched by this test.

#![cfg(target_os = "linux")]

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

const SLOW_DELAY: Duration = Duration::from_millis(1500);
const OP_TIMEOUT: Duration = Duration::from_secs(10);
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const SPAWN_ATTEMPTS: usize = 5;

/// Minimal HTTP/1.1 backend: `/slow` sleeps before replying `slow-done`,
/// anything else replies `ok` immediately. Every response carries
/// `Content-Length` with keep-alive so one connection serves many requests.
async fn run_backend(listener: TcpListener, slow_seen: Arc<Notify>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => continue,
        };
        let slow_seen = slow_seen.clone();
        tokio::spawn(async move {
            serve_backend_conn(stream, slow_seen).await;
        });
    }
}

async fn serve_backend_conn(stream: TcpStream, slow_seen: Arc<Notify>) {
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
            tokio::time::sleep(SLOW_DELAY).await;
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
struct HttpConn {
    reader: BufReader<TcpStream>,
}

impl HttpConn {
    async fn connect(port: u16) -> std::io::Result<Self> {
        let stream = TcpStream::connect(("127.0.0.1", port)).await?;
        Ok(Self {
            reader: BufReader::new(stream),
        })
    }

    async fn get(&mut self, path: &str) -> std::io::Result<()> {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        self.reader.get_mut().write_all(request.as_bytes()).await?;
        self.reader.get_mut().flush().await
    }

    async fn read_response(&mut self) -> std::io::Result<(u16, Vec<u8>)> {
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

    async fn read_chunked_body(&mut self, status: u16) -> std::io::Result<(u16, Vec<u8>)> {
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
struct ChildGuard {
    child: Child,
    extra: Vec<i32>,
    pgid: i32,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        let pgid = child.id() as i32;
        Self {
            child,
            extra: Vec::new(),
            pgid,
        }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn track(&mut self, pid: i32) {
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
fn wait_parent_stopped(pid: i32) {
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

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve free port")
        .local_addr()
        .expect("free port addr")
        .port()
}

fn write_config(path: &Path, state_dir: &Path, edge_port: u16, backend_port: u16) {
    write_config_with_deadline(path, state_dir, edge_port, backend_port, None);
}

fn write_config_with_deadline(
    path: &Path,
    state_dir: &Path,
    edge_port: u16,
    backend_port: u16,
    drain_deadline_secs: Option<u64>,
) {
    let deadline_yaml = match drain_deadline_secs {
        Some(secs) => format!("  upgrade_drain_deadline_secs: {secs}\n"),
        None => String::new(),
    };
    let yaml = format!(
        "state_dir: \"{}\"\n\
         telemetry:\n  system_log:\n    level: warn\n    format: json\n\
         runtime:\n  worker_threads: 1\n  acceptor_tasks_per_listener: 1\n  reuse_port: false\n{deadline_yaml}\
         edges:\n  - kind: reverse\n    name: upgrade-drain-test\n    listen: 127.0.0.1:{edge_port}\n    routes:\n      - name: all\n        match: {{}}\n        target:\n          type: upstream\n          upstreams: [http://127.0.0.1:{backend_port}]\n",
        state_dir.display()
    );
    fs::write(path, yaml).expect("write qpxd config");
}

fn spawn_drain_qpxd(config: &Path, stdout_log: &Path, stderr_log: &Path) -> Child {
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
fn pgid_of(pid: i32) -> Option<i32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit(')').next()?;
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    fields.next()?.parse::<i32>().ok()
}

fn log_tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines().rev().take(30).collect::<Vec<_>>().join("\n")
}

async fn wait_ready(port: u16) -> bool {
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn connect_retry(port: u16, what: &str) -> HttpConn {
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

async fn get_ok(conn: &mut HttpConn, path: &str, what: &str) -> Vec<u8> {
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
fn children_of(parent: i32) -> Vec<i32> {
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

async fn wait_for_child(parent: i32) -> Option<i32> {
    let deadline = Instant::now() + OP_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(pid) = children_of(parent).into_iter().next() {
            return Some(pid);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

async fn wait_parent_exit(guard: &mut ChildGuard) -> bool {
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

fn pid_alive(pid: i32) -> bool {
    // SAFETY: signal 0 performs no action; used only to probe existence.
    unsafe { libc::kill(pid, 0) == 0 }
}

async fn terminate_pid(pid: i32) {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_upgrade_drains_inflight_request_and_keepalive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stdout_log = dir.path().join("qpxd.stdout.log");
    let stderr_log = dir.path().join("qpxd.stderr.log");

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = backend.local_addr().expect("backend addr").port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_backend(backend, slow_seen.clone()));

    let config_path = dir.path().join("qpxd.yaml");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).expect("state dir");
    let mut guard: Option<ChildGuard> = None;
    let mut edge_port = 0;
    for _ in 0..SPAWN_ATTEMPTS {
        edge_port = free_port();
        write_config(&config_path, &state_dir, edge_port, backend_port);
        let child = spawn_drain_qpxd(&config_path, &stdout_log, &stderr_log);
        if wait_ready(edge_port).await {
            guard = Some(ChildGuard::new(child));
            break;
        }
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut guard = guard.unwrap_or_else(|| {
        panic!(
            "qpxd did not become ready; stdout:\n{}\nstderr:\n{}",
            log_tail(&stdout_log),
            log_tail(&stderr_log)
        )
    });
    let parent_pid = guard.pid();

    // 1. In-flight request across SIGUSR2: wait until the backend actually
    //    holds `/slow`, then trigger the handoff mid-flight.
    let mut conn_a = connect_retry(edge_port, "conn A pre-upgrade").await;
    let slow_arrived = slow_seen.notified();
    timeout(OP_TIMEOUT, conn_a.get("/slow"))
        .await
        .expect("send /slow timed out")
        .expect("send /slow failed");
    timeout(OP_TIMEOUT, slow_arrived)
        .await
        .expect("backend never saw /slow");
    // SAFETY: SIGUSR2 is qpxd's documented binary-upgrade trigger; the pid is
    // the spawned parent daemon owned by this test's guard.
    let kill_rc = unsafe { libc::kill(parent_pid, libc::SIGUSR2) };
    assert_eq!(kill_rc, 0, "SIGUSR2 to parent failed");
    // Own the replacement process before any post-signal assertion: if
    // the in-flight response or a later step fails, the guard kills the
    // child too (its Drop also rescans /proc as a backstop).
    let discovered_child = wait_for_child(parent_pid).await;
    if let Some(pid) = discovered_child {
        guard.track(pid);
    }
    let (status, body) = timeout(DRAIN_TIMEOUT, conn_a.read_response())
        .await
        .expect("in-flight /slow response timed out")
        .expect("read in-flight /slow response failed");
    assert_eq!(status, 200, "in-flight request status");
    assert_eq!(body, b"slow-done", "in-flight request body");

    // 2. The held keep-alive connection stays usable after the handoff.
    let second = get_ok(&mut conn_a, "/", "second GET on draining conn").await;
    assert_eq!(second, b"ok", "second response body");

    // 3. While the parent drains (held open by conn A), the upgraded child
    //    must already serve fresh connections: old/new overlap.
    let child_pid = discovered_child.unwrap_or_else(|| {
        panic!(
            "upgraded child never appeared; stdout:\n{}\nstderr:\n{}",
            log_tail(&stdout_log),
            log_tail(&stderr_log)
        )
    });
    // Best-effort evidence that the replacement inherited the test-private
    // process group (`pgid == parent pid`), which `ChildGuard::drop`'s group
    // kill depends on. Deliberately soft: reading `/proc/<child>/stat` can
    // race child exit, and failing the test on that observability race would
    // add a new flake source, while the functional assertions below (fresh
    // conn served, parent exit, post-drain serving) already prove the upgrade
    // itself. The note is included in later failure messages instead.
    let pgid_note = match pgid_of(child_pid) {
        Some(pgid) if pgid == parent_pid => {
            format!("child pgid {pgid} == parent pid {parent_pid} (group shared)")
        }
        Some(pgid) => {
            format!("child pgid {pgid} != parent pid {parent_pid} (group NOT shared!)")
        }
        None => format!("child {child_pid} pgid unreadable (exited before stat read)"),
    };
    eprintln!("upgrade pgid check: {pgid_note}");
    let mut conn_c = connect_retry(edge_port, "fresh conn while draining").await;
    let fresh = get_ok(&mut conn_c, "/", "fresh GET while draining").await;
    assert_eq!(
        fresh, b"ok",
        "fresh response body while draining; {pgid_note}"
    );

    // 4. Closing the held connection lets the parent exit; the child keeps
    //    serving afterwards.
    drop(conn_a);
    assert!(
        wait_parent_exit(&mut guard).await,
        "parent did not exit within {DRAIN_TIMEOUT:?} after held conn closed; {pgid_note}"
    );
    drop(conn_c);
    let mut conn_d = connect_retry(edge_port, "fresh conn after drain").await;
    let after = get_ok(&mut conn_d, "/", "GET after parent exit").await;
    assert_eq!(after, b"ok", "response body after parent exit; {pgid_note}");

    terminate_pid(child_pid).await;
    backend_task.abort();
}

/// Drain-deadline variant: with `runtime.upgrade_drain_deadline_secs: 2` the
/// draining parent must exit within a bound even while a keep-alive connection
/// is still held open, and that held connection is dropped by the exit.
///
/// Scenario:
/// 1. An idle keep-alive connection is held open, then `SIGUSR2` triggers the
///    upgrade handoff (the deadline starts only after the handoff succeeds).
/// 2. While the parent drains, a fresh connection is served (by the upgraded
///    child), proving old/new overlap.
/// 3. The parent exits within `DRAIN_TIMEOUT` (10s) although the held
///    connection never closed -- impossible under the default unbounded drain.
/// 4. The held connection no longer serves requests: the parent's exit dropped
///    it, and the child keeps serving fresh connections afterwards.
///
/// Cleanup reuses `ChildGuard` (process-group kill first), exactly like the
/// unbounded test above.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binary_upgrade_drain_deadline_exits_parent_with_held_conn() {
    const DRAIN_DEADLINE_SECS: u64 = 2;
    let dir = tempfile::tempdir().expect("tempdir");
    let stdout_log = dir.path().join("qpxd-deadline.stdout.log");
    let stderr_log = dir.path().join("qpxd-deadline.stderr.log");

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = backend.local_addr().expect("backend addr").port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_backend(backend, slow_seen.clone()));

    let config_path = dir.path().join("qpxd.yaml");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).expect("state dir");
    let mut guard: Option<ChildGuard> = None;
    let mut edge_port = 0;
    for _ in 0..SPAWN_ATTEMPTS {
        edge_port = free_port();
        write_config_with_deadline(
            &config_path,
            &state_dir,
            edge_port,
            backend_port,
            Some(DRAIN_DEADLINE_SECS),
        );
        let child = spawn_drain_qpxd(&config_path, &stdout_log, &stderr_log);
        if wait_ready(edge_port).await {
            guard = Some(ChildGuard::new(child));
            break;
        }
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut guard = guard.unwrap_or_else(|| {
        panic!(
            "qpxd did not become ready; stdout:\n{}\nstderr:\n{}",
            log_tail(&stdout_log),
            log_tail(&stderr_log)
        )
    });
    let parent_pid = guard.pid();

    // 1. Hold one keep-alive connection open, then trigger the handoff. The
    //    2s deadline starts only after the handoff succeeds and listener
    //    sockets have moved to the child.
    let mut held = connect_retry(edge_port, "held conn pre-upgrade").await;
    let probe = get_ok(&mut held, "/", "probe held conn").await;
    assert_eq!(probe, b"ok", "probe response body");
    // SAFETY: SIGUSR2 is qpxd's documented binary-upgrade trigger; the pid is
    // the spawned parent daemon owned by this test's guard.
    let kill_rc = unsafe { libc::kill(parent_pid, libc::SIGUSR2) };
    assert_eq!(kill_rc, 0, "SIGUSR2 to parent failed");
    let discovered_child = wait_for_child(parent_pid).await;
    if let Some(pid) = discovered_child {
        guard.track(pid);
    }

    // 2. While the parent drains (held open by `held`), the upgraded child
    //    must already serve fresh connections: old/new overlap.
    let child_pid = discovered_child.unwrap_or_else(|| {
        panic!(
            "upgraded child never appeared; stdout:\n{}\nstderr:\n{}",
            log_tail(&stdout_log),
            log_tail(&stderr_log)
        )
    });
    let mut fresh = connect_retry(edge_port, "fresh conn while draining").await;
    let fresh_body = get_ok(&mut fresh, "/", "fresh GET while draining").await;
    assert_eq!(fresh_body, b"ok", "fresh response body while draining");
    drop(fresh);

    // 3. The parent must exit within the bound although `held` never closed.
    //    Under the default unbounded drain this wait would never succeed.
    let drain_started = Instant::now();
    assert!(
        wait_parent_exit(&mut guard).await,
        "parent did not exit within {DRAIN_TIMEOUT:?} despite {DRAIN_DEADLINE_SECS}s drain deadline"
    );
    eprintln!(
        "deadline drain: parent exited after {:?} with held conn still open",
        drain_started.elapsed()
    );
    assert!(
        drain_started.elapsed() < DRAIN_TIMEOUT,
        "parent exit exceeded the {:?} bound",
        DRAIN_TIMEOUT
    );

    // 4. The held connection was dropped by the parent's exit: a further
    //    request on it must not succeed, while fresh connections keep working
    //    on the child that now owns the listener.
    let reused = timeout(OP_TIMEOUT, async {
        if held.get("/").await.is_err() {
            return false;
        }
        matches!(held.read_response().await, Ok((200, body)) if body == b"ok")
    })
    .await
    .unwrap_or(false);
    assert!(
        !reused,
        "held connection survived the parent's deadline exit; expected it to be dropped"
    );
    drop(held);
    let mut after = connect_retry(edge_port, "fresh conn after deadline exit").await;
    let after_body = get_ok(&mut after, "/", "GET after parent exit").await;
    assert_eq!(after_body, b"ok", "response body after parent exit");

    terminate_pid(child_pid).await;
    backend_task.abort();
}
