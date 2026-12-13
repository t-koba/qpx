//! Linux-only e2e regression: the binary-upgrade drain must wait for
//! connections accepted *before* an in-place config reload, not just the
//! current generation's connection semaphore.
//!
//! Scenario (unbounded drain):
//! 1. A request (`GET /slow`, backend sleeps ~6s) is in flight on a
//!    persistent connection; the config file is rewritten (same semantics,
//!    still in-place) to force `Runtime::swap` to install a fresh full
//!    connection semaphore while the old permit is held.
//! 2. `SIGUSR2` triggers the upgrade handoff; the in-flight response must
//!    still complete fully (`slow-done`) before the parent exits, and the
//!    parent must stay alive while the pre-reload keep-alive connection is
//!    held (before the fix it exited immediately: the new semaphore looked
//!    full).
//! 3. While the parent drains, a fresh connection is served (by the upgraded
//!    child), proving old/new overlap.
//! 4. Closing the held connection lets the parent exit; new connections keep
//!    working afterwards (the child owns the listener now).
//!
//! Deadline variant: with `runtime.upgrade_drain_deadline_secs: 2` the
//! draining parent must exit *around* the deadline (not immediately) while a
//! pre-reload keep-alive connection is still held, proving the deadline also
//! accounts for old-generation permits expiring the wait.
//!
//! Idle-reload variant (`idle_reload_then_upgrade_drain_waits_for_post_reload_connection`):
//! the in-place reload happens while IDLE (no held connection), so the old
//! semaphore generation looks fully idle at swap time; only afterwards is a
//! slow request accepted (on the still-running listener, which retains its
//! generation's semaphore clone), and only then does `SIGUSR2` trigger the
//! handoff. The parent must stay alive while that post-reload slow response
//! is in flight and only exit once the connection is dropped. Before the
//! strong-count prune fix, the idle swap pruned the old generation and the
//! parent exited immediately with a truncated response.
//!
//! Design notes (mirroring `upgrade_drain_e2e.rs` with distinct names):
//! - Raw `TcpStream` HTTP/1.1 clients pin each connection to one process.
//! - The backend notifies the test the moment `/slow` arrives, so `SIGUSR2`
//!   lands mid-flight without relying on sleep timing.
//! - The parent is spawned as a process-group leader and the upgraded child
//!   inherits that group, so cleanup kills the whole group even if a
//!   regressed parent exits before discovery.
//! - The in-place reload is triggered through the real file-watch path used
//!   in production (config file rewritten on disk); the test waits for the
//!   `config reloaded` log line before signalling the upgrade.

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

const RELOADRAIN_SLOW_DELAY: Duration = Duration::from_millis(6000);
const RELOADRAIN_OP_TIMEOUT: Duration = Duration::from_secs(15);
const RELOADRAIN_READY_TIMEOUT: Duration = Duration::from_secs(20);
const RELOADRAIN_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);
const RELOADRAIN_RELOAD_TIMEOUT: Duration = Duration::from_secs(15);
const RELOADRAIN_SPAWN_ATTEMPTS: usize = 5;

/// Minimal HTTP/1.1 backend: `/slow` sleeps before replying `slow-done`,
/// anything else replies `ok` immediately. Every response carries
/// `Content-Length` with keep-alive so one connection serves many requests.
async fn run_reloadrain_backend(listener: TcpListener, slow_seen: Arc<Notify>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => continue,
        };
        let slow_seen = slow_seen.clone();
        tokio::spawn(async move {
            serve_reloadrain_backend_conn(stream, slow_seen).await;
        });
    }
}

async fn serve_reloadrain_backend_conn(stream: TcpStream, slow_seen: Arc<Notify>) {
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
            tokio::time::sleep(RELOADRAIN_SLOW_DELAY).await;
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
struct ReloadDrainConn {
    reader: BufReader<TcpStream>,
}

impl ReloadDrainConn {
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
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).await?;
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().ok();
            }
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
}

/// Owns the parent `qpxd` process plus any discovered child pid so every
/// failure path still terminates both daemons.
struct ReloadDrainGuard {
    child: Child,
    extra: Vec<i32>,
    pgid: i32,
}

impl ReloadDrainGuard {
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

impl Drop for ReloadDrainGuard {
    fn drop(&mut self) {
        // Kill the whole test-private process group FIRST: if a regressed
        // parent exits immediately after handoff before discovery, the
        // replacement is reparented to init and PPid scans (including the
        // one below) miss it, leaking the daemon on exactly the failure
        // path this test exists to catch.
        // SAFETY: negative pid selects process group `-pgid`; SIGKILL to the
        // test-private group needs no handling of ESRCH (already exited).
        unsafe {
            libc::kill(-self.pgid, libc::SIGKILL);
        }
        // SAFETY: SIGSTOP to this test's own spawned parent; ESRCH (already
        // exited) needs no handling.
        unsafe {
            libc::kill(self.pid(), libc::SIGSTOP);
        }
        wait_reloadrain_parent_stopped(self.pid());
        let mut victims = std::mem::take(&mut self.extra);
        victims.extend(children_of_reloadrain(self.pid()));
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

fn wait_reloadrain_parent_stopped(pid: i32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return;
        };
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

fn free_reloadrain_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve free port")
        .local_addr()
        .expect("free port addr")
        .port()
}

fn reloadrain_config_yaml(
    state_dir: &Path,
    edge_port: u16,
    backend_port: u16,
    drain_deadline_secs: Option<u64>,
    marker: u64,
) -> String {
    let deadline_yaml = match drain_deadline_secs {
        Some(secs) => format!("  upgrade_drain_deadline_secs: {secs}\n"),
        None => String::new(),
    };
    format!(
        "state_dir: \"{}\"\n\
         telemetry:\n  system_log:\n    level: info\n    format: json\n\
         runtime:\n  worker_threads: 1\n  acceptor_tasks_per_listener: 1\n  reuse_port: false\n{deadline_yaml}\
         edges:\n  - kind: reverse\n    name: reload-drain-test\n    listen: 127.0.0.1:{edge_port}\n    routes:\n      - name: all\n        match: {{}}\n        target:\n          type: upstream\n          upstreams: [http://127.0.0.1:{backend_port}]\n# reload marker: {marker}\n",
        state_dir.display()
    )
}

fn write_reloadrain_config(
    path: &Path,
    state_dir: &Path,
    edge_port: u16,
    backend_port: u16,
    drain_deadline_secs: Option<u64>,
    marker: u64,
) {
    // Atomic temp-file rename: the file watcher must never observe a
    // half-written config (which would fail parsing and skip the reload).
    let tmp = path.with_extension("yaml.tmp");
    fs::write(
        &tmp,
        reloadrain_config_yaml(
            state_dir,
            edge_port,
            backend_port,
            drain_deadline_secs,
            marker,
        ),
    )
    .expect("write temp qpxd config");
    fs::rename(&tmp, path).expect("install qpxd config");
}

fn spawn_reloadrain_qpxd(config: &Path, stdout_log: &Path, stderr_log: &Path) -> Child {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_qpxd"));
    let out = fs::File::create(stdout_log).expect("create stdout log");
    let err = fs::File::create(stderr_log).expect("create stderr log");
    let mut command = Command::new(bin);
    command
        .args(["run", "--config"])
        .arg(config)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    // SAFETY: `pre_exec` runs the closure in the child between fork and exec
    // while single-threaded; the closure performs only the async-signal-safe
    // `setpgid(0, 0)` (covered by this unsafe block) and propagates errno
    // without allocating on the failure path.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().expect("spawn qpxd")
}

fn reloadrain_log_tail(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines().rev().take(30).collect::<Vec<_>>().join("\n")
}

async fn wait_reloadrain_ready(port: u16) -> bool {
    let deadline = Instant::now() + RELOADRAIN_READY_TIMEOUT;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn connect_reloadrain_retry(port: u16, what: &str) -> ReloadDrainConn {
    let deadline = Instant::now() + RELOADRAIN_OP_TIMEOUT;
    loop {
        match timeout(Duration::from_secs(2), ReloadDrainConn::connect(port)).await {
            Ok(Ok(conn)) => return conn,
            _ => {
                assert!(
                    Instant::now() < deadline,
                    "{what}: no connection within {RELOADRAIN_OP_TIMEOUT:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn get_reloadrain_ok(conn: &mut ReloadDrainConn, path: &str, what: &str) -> Vec<u8> {
    timeout(RELOADRAIN_OP_TIMEOUT, conn.get(path))
        .await
        .unwrap_or_else(|_| panic!("{what}: send timed out"))
        .unwrap_or_else(|e| panic!("{what}: send failed: {e}"));
    let (status, body) = timeout(RELOADRAIN_OP_TIMEOUT, conn.read_response())
        .await
        .unwrap_or_else(|_| panic!("{what}: response timed out"))
        .unwrap_or_else(|e| panic!("{what}: read failed: {e}"));
    assert_eq!(status, 200, "{what}: unexpected status");
    body
}

/// Pids (filtered to qpxd processes) whose parent is `parent`.
fn children_of_reloadrain(parent: i32) -> Vec<i32> {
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

async fn wait_reloadrain_child(parent: i32) -> Option<i32> {
    let deadline = Instant::now() + RELOADRAIN_OP_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(pid) = children_of_reloadrain(parent).into_iter().next() {
            return Some(pid);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

async fn wait_reloadrain_parent_exit(guard: &mut ReloadDrainGuard) -> bool {
    let deadline = Instant::now() + RELOADRAIN_DRAIN_TIMEOUT;
    while Instant::now() < deadline {
        match guard.child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(_) => return false,
        }
    }
    false
}

fn reloadrain_pid_alive(pid: i32) -> bool {
    // SAFETY: signal 0 performs no action; used only to probe existence.
    unsafe { libc::kill(pid, 0) == 0 }
}

async fn terminate_reloadrain_pid(pid: i32) {
    // SAFETY: SIGTERM/SIGKILL to a recorded qpxd child pid; ESRCH (already
    // gone) is observed via pid-alive polling below.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while reloadrain_pid_alive(pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if reloadrain_pid_alive(pid) {
        // SAFETY: same recorded pid; last-resort SIGKILL for cleanup.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

fn count_reloadrain_applied(logs: &[&Path]) -> usize {
    logs.iter()
        .map(|path| {
            fs::read_to_string(path)
                .unwrap_or_default()
                .matches("config reloaded")
                .count()
        })
        .sum()
}

/// Rewrite the config through the real file-watch path and wait until the
/// parent logs `config reloaded`, i.e. `Runtime::swap` installed a fresh
/// connection-semaphore generation. Retries the rewrite if the watcher
/// misses an event.
async fn trigger_reloadrain_reload(
    config_path: &Path,
    logs: &[&Path],
    state_dir: &Path,
    edge_port: u16,
    backend_port: u16,
    drain_deadline_secs: Option<u64>,
    marker: &mut u64,
) {
    let before = count_reloadrain_applied(logs);
    let deadline = Instant::now() + RELOADRAIN_RELOAD_TIMEOUT;
    while count_reloadrain_applied(logs) <= before {
        *marker += 1;
        write_reloadrain_config(
            config_path,
            state_dir,
            edge_port,
            backend_port,
            drain_deadline_secs,
            *marker,
        );
        let attempt = Instant::now() + Duration::from_secs(5);
        while Instant::now() < attempt.min(deadline) {
            if count_reloadrain_applied(logs) > before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            Instant::now() < deadline,
            "config reload never applied; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(logs[0]),
            reloadrain_log_tail(logs[1])
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_then_upgrade_drain_waits_for_pre_reload_connection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stdout_log = dir.path().join("qpxd.stdout.log");
    let stderr_log = dir.path().join("qpxd.stderr.log");
    let logs = [stdout_log.as_path(), stderr_log.as_path()];

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = backend.local_addr().expect("backend addr").port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_reloadrain_backend(backend, slow_seen.clone()));

    let config_path = dir.path().join("qpxd.yaml");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).expect("state dir");
    let mut marker = 0;
    let mut guard: Option<ReloadDrainGuard> = None;
    let mut edge_port = 0;
    for _ in 0..RELOADRAIN_SPAWN_ATTEMPTS {
        edge_port = free_reloadrain_port();
        write_reloadrain_config(
            &config_path,
            &state_dir,
            edge_port,
            backend_port,
            None,
            marker,
        );
        let child = spawn_reloadrain_qpxd(&config_path, &stdout_log, &stderr_log);
        if wait_reloadrain_ready(edge_port).await {
            guard = Some(ReloadDrainGuard::new(child));
            break;
        }
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut guard = guard.unwrap_or_else(|| {
        panic!(
            "qpxd did not become ready; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(&stdout_log),
            reloadrain_log_tail(&stderr_log)
        )
    });
    let parent_pid = guard.pid();

    // 1. Hold a persistent connection and start an in-flight slow request.
    let mut conn_a = connect_reloadrain_retry(edge_port, "conn A pre-reload").await;
    let slow_arrived = slow_seen.notified();
    timeout(RELOADRAIN_OP_TIMEOUT, conn_a.get("/slow"))
        .await
        .expect("send /slow timed out")
        .expect("send /slow failed");
    timeout(RELOADRAIN_OP_TIMEOUT, slow_arrived)
        .await
        .expect("backend never saw /slow");

    // 2. In-place reload through the file-watch path: installs a fresh
    //    connection semaphore while conn A holds an old-generation permit.
    trigger_reloadrain_reload(
        &config_path,
        &logs,
        &state_dir,
        edge_port,
        backend_port,
        None,
        &mut marker,
    )
    .await;

    // 3. Upgrade handoff mid-flight; the old response must still complete.
    // SAFETY: SIGUSR2 is qpxd's documented binary-upgrade trigger; the pid is
    // the spawned parent daemon owned by this test's guard.
    let kill_rc = unsafe { libc::kill(parent_pid, libc::SIGUSR2) };
    assert_eq!(kill_rc, 0, "SIGUSR2 to parent failed");
    let discovered_child = wait_reloadrain_child(parent_pid).await;
    if let Some(pid) = discovered_child {
        guard.track(pid);
    }
    let (status, body) = timeout(RELOADRAIN_OP_TIMEOUT, conn_a.read_response())
        .await
        .expect("in-flight /slow response timed out")
        .expect("read in-flight /slow response failed");
    assert_eq!(status, 200, "in-flight request status");
    assert_eq!(body, b"slow-done", "in-flight request body");

    // 4. The parent must still be draining (conn A holds an old permit), and
    //    the held connection stays usable for a second request.
    assert!(
        guard.child.try_wait().expect("poll parent").is_none(),
        "parent exited while the pre-reload connection was still held"
    );
    let second = get_reloadrain_ok(&mut conn_a, "/", "second GET on draining conn").await;
    assert_eq!(second, b"ok", "second response body");

    // 5. While the parent drains, the upgraded child serves fresh connections.
    let child_pid = discovered_child.unwrap_or_else(|| {
        panic!(
            "upgraded child never appeared; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(&stdout_log),
            reloadrain_log_tail(&stderr_log)
        )
    });
    let mut conn_c = connect_reloadrain_retry(edge_port, "fresh conn while draining").await;
    let fresh = get_reloadrain_ok(&mut conn_c, "/", "fresh GET while draining").await;
    assert_eq!(fresh, b"ok", "fresh response body while draining");

    // 6. Closing the held connection lets the parent exit; the child keeps
    //    serving afterwards.
    drop(conn_a);
    assert!(
        wait_reloadrain_parent_exit(&mut guard).await,
        "parent did not exit within {RELOADRAIN_DRAIN_TIMEOUT:?} after held conn closed"
    );
    drop(conn_c);
    let mut conn_d = connect_reloadrain_retry(edge_port, "fresh conn after drain").await;
    let after = get_reloadrain_ok(&mut conn_d, "/", "GET after parent exit").await;
    assert_eq!(after, b"ok", "response body after parent exit");

    terminate_reloadrain_pid(child_pid).await;
    backend_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_then_upgrade_drain_deadline_covers_pre_reload_connection() {
    const DRAIN_DEADLINE_SECS: u64 = 2;
    let dir = tempfile::tempdir().expect("tempdir");
    let stdout_log = dir.path().join("qpxd-deadline.stdout.log");
    let stderr_log = dir.path().join("qpxd-deadline.stderr.log");
    let logs = [stdout_log.as_path(), stderr_log.as_path()];

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = backend.local_addr().expect("backend addr").port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_reloadrain_backend(backend, slow_seen.clone()));

    let config_path = dir.path().join("qpxd.yaml");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).expect("state dir");
    let mut marker = 0;
    let mut guard: Option<ReloadDrainGuard> = None;
    let mut edge_port = 0;
    for _ in 0..RELOADRAIN_SPAWN_ATTEMPTS {
        edge_port = free_reloadrain_port();
        write_reloadrain_config(
            &config_path,
            &state_dir,
            edge_port,
            backend_port,
            Some(DRAIN_DEADLINE_SECS),
            marker,
        );
        let child = spawn_reloadrain_qpxd(&config_path, &stdout_log, &stderr_log);
        if wait_reloadrain_ready(edge_port).await {
            guard = Some(ReloadDrainGuard::new(child));
            break;
        }
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut guard = guard.unwrap_or_else(|| {
        panic!(
            "qpxd did not become ready; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(&stdout_log),
            reloadrain_log_tail(&stderr_log)
        )
    });
    let parent_pid = guard.pid();

    // 1. Hold one keep-alive connection, then reload in place so its permit
    //    belongs to the old semaphore generation.
    let mut held = connect_reloadrain_retry(edge_port, "held conn pre-reload").await;
    let probe = get_reloadrain_ok(&mut held, "/", "probe held conn").await;
    assert_eq!(probe, b"ok", "probe response body");
    trigger_reloadrain_reload(
        &config_path,
        &logs,
        &state_dir,
        edge_port,
        backend_port,
        Some(DRAIN_DEADLINE_SECS),
        &mut marker,
    )
    .await;

    // 2. Trigger the handoff; the deadline starts only after it succeeds.
    let upgrade_at = Instant::now();
    // SAFETY: SIGUSR2 is qpxd's documented binary-upgrade trigger; the pid is
    // the spawned parent daemon owned by this test's guard.
    let kill_rc = unsafe { libc::kill(parent_pid, libc::SIGUSR2) };
    assert_eq!(kill_rc, 0, "SIGUSR2 to parent failed");
    let discovered_child = wait_reloadrain_child(parent_pid).await;
    if let Some(pid) = discovered_child {
        guard.track(pid);
    }

    // 3. While the parent drains, the upgraded child serves fresh connections.
    let child_pid = discovered_child.unwrap_or_else(|| {
        panic!(
            "upgraded child never appeared; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(&stdout_log),
            reloadrain_log_tail(&stderr_log)
        )
    });
    let mut fresh = connect_reloadrain_retry(edge_port, "fresh conn while draining").await;
    let fresh_body = get_reloadrain_ok(&mut fresh, "/", "fresh GET while draining").await;
    assert_eq!(fresh_body, b"ok", "fresh response body while draining");
    drop(fresh);

    // 4. The parent must exit within the bound although `held` never closed.
    assert!(
        wait_reloadrain_parent_exit(&mut guard).await,
        "parent did not exit within {RELOADRAIN_DRAIN_TIMEOUT:?} despite {DRAIN_DEADLINE_SECS}s drain deadline"
    );
    let elapsed = upgrade_at.elapsed();
    eprintln!("deadline drain: parent exited after {elapsed:?} with held conn still open");
    // The deadline must actually bound the wait for the OLD permit: without
    // the registry the parent would exit almost immediately (fresh semaphore
    // looked full), so insist it stayed around for the deadline. The lower
    // bound is deliberately loose (deadline minus slack) to absorb handoff
    // overhead on slow CI; the fixed wait itself is the full deadline.
    assert!(
        elapsed >= Duration::from_secs(DRAIN_DEADLINE_SECS) - Duration::from_millis(500),
        "parent exited after {elapsed:?}, before the {DRAIN_DEADLINE_SECS}s deadline could expire the old-permit wait"
    );

    // 5. The held connection was dropped by the parent's exit, while fresh
    //    connections keep working on the child that now owns the listener.
    let reused = timeout(RELOADRAIN_OP_TIMEOUT, async {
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
    let mut after = connect_reloadrain_retry(edge_port, "fresh conn after deadline exit").await;
    let after_body = get_reloadrain_ok(&mut after, "/", "GET after parent exit").await;
    assert_eq!(after_body, b"ok", "response body after parent exit");

    terminate_reloadrain_pid(child_pid).await;
    backend_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_reload_then_upgrade_drain_waits_for_post_reload_connection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stdout_log = dir.path().join("qpxd-idlereload.stdout.log");
    let stderr_log = dir.path().join("qpxd-idlereload.stderr.log");
    let logs = [stdout_log.as_path(), stderr_log.as_path()];

    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = backend.local_addr().expect("backend addr").port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_reloadrain_backend(backend, slow_seen.clone()));

    let config_path = dir.path().join("qpxd.yaml");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).expect("state dir");
    let mut marker = 0;
    let mut guard: Option<ReloadDrainGuard> = None;
    let mut edge_port = 0;
    for _ in 0..RELOADRAIN_SPAWN_ATTEMPTS {
        edge_port = free_reloadrain_port();
        write_reloadrain_config(
            &config_path,
            &state_dir,
            edge_port,
            backend_port,
            None,
            marker,
        );
        let child = spawn_reloadrain_qpxd(&config_path, &stdout_log, &stderr_log);
        if wait_reloadrain_ready(edge_port).await {
            guard = Some(ReloadDrainGuard::new(child));
            break;
        }
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut guard = guard.unwrap_or_else(|| {
        panic!(
            "qpxd did not become ready; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(&stdout_log),
            reloadrain_log_tail(&stderr_log)
        )
    });
    let parent_pid = guard.pid();

    // 1. In-place reload while IDLE: no connection holds a permit, so the old
    //    semaphore generation looks fully idle at swap time -- but the
    //    still-running listener retains its generation's semaphore clone.
    trigger_reloadrain_reload(
        &config_path,
        &logs,
        &state_dir,
        edge_port,
        backend_port,
        None,
        &mut marker,
    )
    .await;

    // 2. Only now open a slow request: the pre-reload listener accepts it on
    //    the old semaphore generation.
    let mut conn_b = connect_reloadrain_retry(edge_port, "conn B post-reload").await;
    let slow_arrived = slow_seen.notified();
    timeout(RELOADRAIN_OP_TIMEOUT, conn_b.get("/slow"))
        .await
        .expect("send /slow timed out")
        .expect("send /slow failed");
    timeout(RELOADRAIN_OP_TIMEOUT, slow_arrived)
        .await
        .expect("backend never saw /slow");

    // 3. Upgrade handoff mid-flight.
    // SAFETY: SIGUSR2 is qpxd's documented binary-upgrade trigger; the pid is
    // the spawned parent daemon owned by this test's guard.
    let kill_rc = unsafe { libc::kill(parent_pid, libc::SIGUSR2) };
    assert_eq!(kill_rc, 0, "SIGUSR2 to parent failed");
    let discovered_child = wait_reloadrain_child(parent_pid).await;
    if let Some(pid) = discovered_child {
        guard.track(pid);
    }

    // 4. The parent must still be draining (the post-reload slow response is
    //    in flight on an old-generation permit), and the response must
    //    complete fully despite the earlier idle reload.
    assert!(
        guard.child.try_wait().expect("poll parent").is_none(),
        "parent exited while the post-reload slow response was still in flight"
    );
    let (status, body) = timeout(RELOADRAIN_OP_TIMEOUT, conn_b.read_response())
        .await
        .expect("post-reload in-flight /slow response timed out")
        .expect("read post-reload in-flight /slow response failed");
    assert_eq!(status, 200, "in-flight request status");
    assert_eq!(body, b"slow-done", "in-flight request body");

    // 5. The parent must still be draining (conn B holds an old permit), and
    //    the held connection stays usable for a second request.
    assert!(
        guard.child.try_wait().expect("poll parent").is_none(),
        "parent exited while the post-reload connection was still held"
    );
    let second = get_reloadrain_ok(&mut conn_b, "/", "second GET on draining conn").await;
    assert_eq!(second, b"ok", "second response body");

    // 6. While the parent drains, the upgraded child serves fresh connections.
    let child_pid = discovered_child.unwrap_or_else(|| {
        panic!(
            "upgraded child never appeared; stdout:\n{}\nstderr:\n{}",
            reloadrain_log_tail(&stdout_log),
            reloadrain_log_tail(&stderr_log)
        )
    });
    let mut conn_c = connect_reloadrain_retry(edge_port, "fresh conn while draining").await;
    let fresh = get_reloadrain_ok(&mut conn_c, "/", "fresh GET while draining").await;
    assert_eq!(fresh, b"ok", "fresh response body while draining");

    // 7. Closing the held connection lets the parent exit; the child keeps
    //    serving afterwards.
    drop(conn_b);
    assert!(
        wait_reloadrain_parent_exit(&mut guard).await,
        "parent did not exit within {RELOADRAIN_DRAIN_TIMEOUT:?} after held conn closed"
    );
    drop(conn_c);
    let mut conn_d = connect_reloadrain_retry(edge_port, "fresh conn after drain").await;
    let after = get_reloadrain_ok(&mut conn_d, "/", "GET after parent exit").await;
    assert_eq!(after, b"ok", "response body after parent exit");

    terminate_reloadrain_pid(child_pid).await;
    backend_task.abort();
}
