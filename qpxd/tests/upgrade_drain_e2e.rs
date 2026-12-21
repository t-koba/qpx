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
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::timeout;

const SLOW_DELAY: Duration = Duration::from_millis(1500);

mod upgrade_drain_common;
use upgrade_drain_common::*;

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
    let backend_task = tokio::spawn(run_backend(backend, slow_seen.clone(), SLOW_DELAY));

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
    let backend_task = tokio::spawn(run_backend(backend, slow_seen.clone(), SLOW_DELAY));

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
