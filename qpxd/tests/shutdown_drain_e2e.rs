//! Linux regression for graceful ordinary SIGTERM shutdown.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::timeout;

#[cfg(all(feature = "http3", feature = "tls-rustls"))]
use bytes::Buf;

mod upgrade_drain_common;
use upgrade_drain_common::*;

#[cfg(all(feature = "http3", feature = "tls-rustls"))]
mod cert_support;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
mod h3_client_support;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
mod yaml_support;

const REQUEST_DELAY: Duration = Duration::from_millis(500);
const SHUTDOWN_DEADLINE_SECS: u64 = 3;

fn write_config(path: &Path, state_dir: &Path, edge_port: u16, backend_port: u16) {
    let yaml = format!(
        "state_dir: \"{}\"\n\
         telemetry:\n  system_log:\n    level: warn\n    format: json\n\
         runtime:\n  worker_threads: 1\n  acceptor_tasks_per_listener: 1\n  reuse_port: false\n  shutdown_drain_deadline_secs: {SHUTDOWN_DEADLINE_SECS}\n\
         edges:\n  - kind: reverse\n    name: sigterm-drain-test\n    listen: 127.0.0.1:{edge_port}\n    routes:\n      - name: all\n        match: {{}}\n        target:\n          type: upstream\n          upstreams: [http://127.0.0.1:{backend_port}]\n",
        state_dir.display()
    );
    fs::write(path, yaml).expect("write qpxd config");
}

async fn wait_for_listener_stop(port: u16) -> bool {
    let deadline = Instant::now() + OP_TIMEOUT;
    loop {
        match timeout(
            Duration::from_millis(250),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        {
            Ok(Err(_)) => return true,
            Ok(Ok(stream)) => drop(stream),
            Err(_) => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_drains_inflight_request_then_enforces_deadline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stdout_log = dir.path().join("qpxd.stdout.log");
    let stderr_log = dir.path().join("qpxd.stderr.log");
    let backend = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let backend_port = backend.local_addr().expect("backend addr").port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_backend(backend, slow_seen.clone(), REQUEST_DELAY));

    let config_path = dir.path().join("qpxd.yaml");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).expect("state dir");
    let mut guard = None;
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

    let mut conn = connect_retry(edge_port, "pre-shutdown connection").await;
    let slow_arrived = slow_seen.notified();
    timeout(OP_TIMEOUT, conn.get("/slow"))
        .await
        .expect("send /slow timed out")
        .expect("send /slow failed");
    timeout(OP_TIMEOUT, slow_arrived)
        .await
        .expect("backend never saw /slow");

    let signal_at = Instant::now();
    // SAFETY: SIGTERM is the normal shutdown signal under test; the pid is
    // the qpxd child spawned and owned by this test's process guard.
    let kill_rc = unsafe { libc::kill(guard.pid(), libc::SIGTERM) };
    assert_eq!(kill_rc, 0, "SIGTERM to qpxd failed");

    let (status, body) = timeout(OP_TIMEOUT, conn.read_response())
        .await
        .expect("in-flight response timed out after SIGTERM")
        .expect("read in-flight response failed after SIGTERM");
    assert_eq!(status, 200, "in-flight request status");
    assert_eq!(body, b"slow-done", "in-flight request body");

    assert!(
        wait_for_listener_stop(edge_port).await,
        "qpxd kept accepting new TCP connections after SIGTERM"
    );
    assert!(
        guard.child.try_wait().expect("query qpxd status").is_none(),
        "qpxd exited before the held connection reached its shutdown deadline"
    );

    assert!(
        wait_parent_exit(&mut guard).await,
        "qpxd did not exit within {DRAIN_TIMEOUT:?} while the connection stayed open"
    );
    let elapsed = signal_at.elapsed();
    assert!(
        elapsed >= Duration::from_secs(2),
        "qpxd exited before the configured {SHUTDOWN_DEADLINE_SECS}s deadline: {elapsed:?}"
    );

    drop(conn);
    backend_task.abort();
}

#[cfg(all(feature = "http3", feature = "tls-rustls"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_drains_inflight_http3_request() -> anyhow::Result<()> {
    const H3_HOST: &str = "sigterm.local";

    let dir = tempfile::tempdir()?;
    let stdout_log = dir.path().join("qpxd.stdout.log");
    let stderr_log = dir.path().join("qpxd.stderr.log");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let (cert_path, key_path) = cert_support::write_self_signed_cert(dir.path(), H3_HOST)?;

    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let backend_port = backend.local_addr()?.port();
    let slow_seen = Arc::new(Notify::new());
    let backend_task = tokio::spawn(run_backend(backend, slow_seen.clone(), REQUEST_DELAY));

    let config_path = dir.path().join("qpxd.yaml");
    let mut guard = None;
    let mut edge_port = 0;
    for _ in 0..SPAWN_ATTEMPTS {
        edge_port = free_port();
        let yaml = format!(
            r#"state_dir: {}
telemetry:
  system_log:
    level: warn
    format: json
runtime:
  worker_threads: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false
  shutdown_drain_deadline_secs: {SHUTDOWN_DEADLINE_SECS}
edges:
- kind: reverse
  name: sigterm-h3-drain-test
  listen: 127.0.0.1:{edge_port}
  tls:
    certificates:
    - sni: {H3_HOST}
      cert: {}
      key: {}
  http3:
    enabled: true
    listen: 127.0.0.1:{edge_port}
  routes:
  - name: slow
    match:
      path: [/slow]
    target:
      type: upstream
      upstreams: [http://127.0.0.1:{backend_port}]
"#,
            yaml_support::yaml_quote_path(&state_dir),
            yaml_support::yaml_quote_path(&cert_path),
            yaml_support::yaml_quote_path(&key_path),
        );
        fs::write(&config_path, yaml)?;
        let child = spawn_drain_qpxd(&config_path, &stdout_log, &stderr_log);
        if wait_ready(edge_port).await {
            guard = Some(ChildGuard::new(child));
            break;
        }
        let mut child = child;
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut guard = guard.ok_or_else(|| {
        anyhow::anyhow!(
            "qpxd did not become ready; stdout:\n{}\nstderr:\n{}",
            log_tail(&stdout_log),
            log_tail(&stderr_log)
        )
    })?;

    let address = std::net::SocketAddr::from(([127, 0, 0, 1], edge_port));
    let mut endpoint = h3_client_support::build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(h3_client_support::build_h3_test_client_config(&cert_path)?);
    let connection = endpoint.connect(address, H3_HOST)?;
    let connection = timeout(OP_TIMEOUT, connection).await??;
    let (mut h3_conn, mut sender) = ::h3::client::builder()
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(connection))
        .await?;

    let (status, body) = tokio::select! {
        result = async {
            let request = http::Request::get(format!("https://{H3_HOST}:{edge_port}/slow")).body(())?;
            let mut stream = sender.send_request(request).await?;
            stream.finish().await?;
            timeout(OP_TIMEOUT, slow_seen.notified()).await?;

            // SAFETY: SIGTERM is the signal under test; guard owns this qpxd child.
            let kill_rc = unsafe { libc::kill(guard.pid(), libc::SIGTERM) };
            anyhow::ensure!(kill_rc == 0, "SIGTERM to qpxd failed");

            let response = timeout(OP_TIMEOUT, stream.recv_response()).await??;
            let mut body = Vec::new();
            loop {
                let chunk = timeout(OP_TIMEOUT, stream.recv_data()).await??;
                let Some(mut chunk) = chunk else { break };
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok::<_, anyhow::Error>((response.status(), body))
        } => result?,
        closed = std::future::poll_fn(|cx| h3_conn.poll_close(cx)) => {
            return Err(anyhow::anyhow!("HTTP/3 connection closed before response drained: {closed:?}"));
        }
    };
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(body, b"slow-done");

    let new_connection = endpoint.connect(address, H3_HOST)?;
    let accepted = timeout(Duration::from_millis(750), new_connection).await;
    assert!(
        !matches!(accepted, Ok(Ok(_))),
        "qpx accepted a new HTTP/3 connection after SIGTERM"
    );

    drop(sender);
    drop(h3_conn);
    drop(endpoint);
    assert!(
        wait_parent_exit(&mut guard).await,
        "qpxd did not exit after the HTTP/3 connection closed"
    );
    backend_task.abort();
    Ok(())
}
