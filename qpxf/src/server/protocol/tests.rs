use super::*;

#[tokio::test]
async fn rejected_tcp_response_completes_after_bounded_stdin_drain() {
    let config = serde_json::from_str::<crate::config::QpxfConfig>("{}").expect("config");
    let router = Arc::new(crate::router::Router::new(&config).expect("router"));
    let meta: qpx_core::ipc::meta::IpcRequestMeta = serde_json::from_value(serde_json::json!({
        "method": "POST",
        "uri": "/missing",
        "server_protocol": "HTTP/1.1",
        "headers": [],
        "params": {}
    }))
    .expect("meta");
    let ctx = TcpRequestContext {
        router,
        semaphore: Arc::new(Semaphore::new(1)),
        input_idle: Duration::from_secs(60),
        output_idle: Duration::from_secs(1),
        max_params_bytes: 1024,
        max_stdin_bytes: 8,
    };
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(handle_one_request_tcp(server, meta, ctx));
    client
        .write_all(&[7; 4096])
        .await
        .expect("oversized rejected request body");

    let mut response = Vec::new();
    timeout(Duration::from_secs(1), client.read_to_end(&mut response))
        .await
        .expect("rejected response must complete without stdin EOF")
        .expect("read response");
    assert!(
        String::from_utf8_lossy(&response).contains("no handler matched"),
        "unexpected response: {response:?}"
    );
    task.await
        .expect("handler task")
        .expect("bounded rejected-request drain");
}

#[test]
fn declared_stdin_length_rejects_oversized_chunk_before_executor_send() {
    assert!(!stdin_chunk_exceeds_declared_length(Some(5), 0, 5));
    assert!(!stdin_chunk_exceeds_declared_length(Some(5), 3, 2));
    assert!(stdin_chunk_exceeds_declared_length(Some(5), 0, 6));
    assert!(stdin_chunk_exceeds_declared_length(Some(5), 4, 2));
    assert!(!stdin_chunk_exceeds_declared_length(None, usize::MAX, 1));
}

#[test]
fn cgi_header_parser_preserves_body_with_mixed_terminators_at_every_split() {
    for (headers, body) in [
        (
            b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n".as_slice(),
            b"alpha\n\nbeta".as_slice(),
        ),
        (
            b"Status: 200 OK\nContent-Type: text/plain\n\n".as_slice(),
            b"alpha\r\n\r\nbeta".as_slice(),
        ),
    ] {
        let response = [headers, body].concat();
        for split in 0..=response.len() {
            let mut header_buf = BytesMut::new();
            let mut parsed = false;
            let mut actual_body = Vec::new();
            for chunk in [&response[..split], &response[split..]] {
                if parsed {
                    actual_body.extend_from_slice(chunk);
                } else if let Some(head) =
                    consume_cgi_stdout_header(&mut header_buf, Bytes::copy_from_slice(chunk))
                        .expect("valid CGI headers")
                {
                    assert_eq!(head.meta.status, 200);
                    actual_body.extend_from_slice(&head.body_leftover);
                    parsed = true;
                }
            }
            assert!(parsed, "headers not parsed at split {split}");
            assert_eq!(actual_body, body, "body changed at split {split}");
        }
    }
}

#[test]
fn cgi_header_terminator_detects_boundary_and_chunk_local_sequences() {
    assert_eq!(
        find_cgi_header_terminator(b"X\r\n", b"\r\nbody"),
        Some((1, 4))
    );
    assert_eq!(
        find_cgi_header_terminator(b"", b"Status: 200\r\n\r\nbody"),
        Some((11, 4))
    );
    assert_eq!(find_cgi_header_terminator(b"X\n", b"\nbody"), Some((1, 2)));
    assert_eq!(find_cgi_header_terminator(b"", b"Status: 200"), None);
}

#[cfg(unix)]
fn unique_shm_drain_path(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("qpxf-shm-drain-{tag}-{}-{n}", std::process::id()))
}

#[cfg(unix)]
#[tokio::test]
async fn shm_drain_stops_at_byte_ceiling_with_data_remaining() {
    let path = unique_shm_drain_path("ceiling");
    let mut ring = ShmRingBuffer::create_or_open(&path, 64 * 1024).expect("ring");
    let chunk = [7u8; 8];
    for _ in 0..8 {
        assert!(
            ring.try_push(&chunk).expect("push"),
            "ring must accept chunk"
        );
    }
    timeout(
        Duration::from_secs(5),
        drain_req_ring(&path, &mut ring, Duration::from_millis(20), false, 8),
    )
    .await
    .expect("drain must return");
    // Ceiling arithmetic: the first pop drains 8 bytes (8 > 8 is false),
    // the second pop reaches 16 > 8 and breaks, leaving 6 messages behind.
    let mut leftover = Vec::new();
    assert!(
        ring.try_pop_into(&mut leftover).expect("pop"),
        "bytes must remain after the ceiling break"
    );
    assert!(!leftover.is_empty());
    assert!(!path.exists(), "reusable=false must release the SHM file");
    let _ = ring.unlink_doorbells();
    let _ = std::fs::remove_file(&path);
}

#[cfg(unix)]
struct TestIpcRings {
    req_path: std::path::PathBuf,
    res_path: std::path::PathBuf,
    req_ring: ShmRingBuffer,
    res_ring: ShmRingBuffer,
}

#[cfg(unix)]
impl Drop for TestIpcRings {
    fn drop(&mut self) {
        let _ = self.req_ring.unlink_doorbells();
        let _ = self.res_ring.unlink_doorbells();
        let _ = std::fs::remove_file(&self.req_path);
        let _ = std::fs::remove_file(&self.res_path);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn shm_rejection_overload_and_startup_error_bound_request_drain() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = tempfile::tempdir().expect("CGI root");
    let startup_error_script = root.path().join("startup_error.sh");
    // A missing interpreter fails spawn on both direct-exec and shebang-based platforms.
    std::fs::write(&startup_error_script, b"#!/qpxf-missing-test-interpreter\n")
        .expect("write script with unavailable interpreter");
    std::fs::set_permissions(
        &startup_error_script,
        std::fs::Permissions::from_mode(0o700),
    )
    .expect("make startup-error script executable");
    let handler_config = serde_yaml::from_str::<crate::config::QpxfConfig>(&format!(
        r#"handlers:
  - match:
      path_prefix: "/"
    backend:
      type: cgi
      root: "{}"
      timeout_ms: 5000
      env_passthrough: []
"#,
        root.path().display()
    ))
    .expect("handler config");
    let empty_config =
        serde_json::from_str::<crate::config::QpxfConfig>("{}").expect("empty config");
    let ring_size = 64 * 1024;
    let max_stdin_bytes = 8;

    for (name, uri, expected_status, use_handler, permits) in [
        ("rejected", "/missing", 404, false, 1),
        ("overloaded", "/startup_error.sh", 503, true, 0),
        ("startup", "/startup_error.sh", 502, true, 1),
    ] {
        let config = if use_handler {
            &handler_config
        } else {
            &empty_config
        };
        let router = Arc::new(crate::router::Router::new(config).expect("router"));
        let semaphore = Arc::new(Semaphore::new(permits));
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = format!("test_{}_{}", std::process::id(), id);
        let req_token = format!("ipc_req_{suffix}.shm");
        let res_token = format!("ipc_res_{suffix}.shm");
        let (req_path, req_ring) =
            qpx_core::ipc::shm::create_or_open_ipc_ring(&req_token, "ipc_req_", ring_size)
                .expect("request ring");
        let (res_path, res_ring) =
            qpx_core::ipc::shm::create_or_open_ipc_ring(&res_token, "ipc_res_", ring_size)
                .expect("response ring");
        let mut rings = TestIpcRings {
            req_path: req_path.clone(),
            res_path: res_path.clone(),
            req_ring,
            res_ring,
        };
        let chunk = [7u8; 8];
        for _ in 0..8 {
            assert!(
                rings.req_ring.try_push(&chunk).expect("request body push"),
                "request ring must accept body"
            );
        }
        let mut meta: IpcRequestMeta = serde_json::from_value(serde_json::json!({
            "method": "POST",
            "uri": uri,
            "server_protocol": "HTTP/2",
            "headers": [],
            "params": {}
        }))
        .expect("request meta");
        meta.req_body_shm_path = Some(req_token);
        meta.req_body_shm_size_bytes = Some(ring_size);
        meta.res_body_shm_path = Some(res_token);
        meta.res_body_shm_size_bytes = Some(ring_size);

        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            handle_one_request_shm(
                &mut server,
                meta,
                ShmRequestContext {
                    router: &router,
                    semaphore: &semaphore,
                    input_idle: Duration::from_millis(50),
                    max_params_bytes: 1024,
                    max_stdin_bytes,
                    allow_shm_reuse: false,
                },
            )
            .await
        });
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap_or_else(|_| panic!("{name} handler must respect the drain ceiling"))
            .expect("handler task")
            .expect("handler success");
        let response: IpcResponseMeta = qpx_core::ipc::protocol::read_frame(&mut client)
            .await
            .expect("response metadata");
        assert_eq!(response.status, expected_status, "{name} status");
        let mut remaining_bytes = 0;
        loop {
            let mut chunk = Vec::new();
            if !rings
                .req_ring
                .try_pop_into(&mut chunk)
                .expect("remaining data")
            {
                break;
            }
            remaining_bytes += chunk.len();
        }
        assert!(
            remaining_bytes >= 48,
            "{name} drain exceeded the configured byte ceiling: {remaining_bytes} bytes remain"
        );
        assert!(!req_path.exists(), "{name} request ring must be released");
        assert!(!res_path.exists(), "{name} response ring must be released");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn shm_response_push_failure_releases_rings_and_aborts_executor() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = tempfile::tempdir().expect("CGI root");
    let script = root.path().join("long-response.sh");
    std::fs::write(
        &script,
        b"#!/bin/sh\nprintf 'Status: 200 OK\\r\\nContent-Type: application/octet-stream\\r\\n\\r\\n'\nhead -c 8192 /dev/zero\nexec sleep 30\n",
    )
    .expect("write CGI script");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("make CGI script executable");
    let config = serde_yaml::from_str::<crate::config::QpxfConfig>(&format!(
        r#"handlers:
  - match:
      path_prefix: "/"
    backend:
      type: cgi
      root: "{}"
      timeout_ms: 5000
      env_passthrough: []
"#,
        root.path().display()
    ))
    .expect("handler config");
    let router = Arc::new(crate::router::Router::new(&config).expect("router"));
    let semaphore = Arc::new(Semaphore::new(1));
    let ring_size = 64 * 1024;
    let suffix = format!(
        "test_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let req_token = format!("ipc_req_{suffix}.shm");
    let res_token = format!("ipc_res_{suffix}.shm");
    let (req_path, req_ring) =
        qpx_core::ipc::shm::create_or_open_ipc_ring(&req_token, "ipc_req_", ring_size)
            .expect("request ring");
    let (res_path, res_ring) =
        qpx_core::ipc::shm::create_or_open_ipc_ring(&res_token, "ipc_res_", ring_size)
            .expect("response ring");
    let mut rings = TestIpcRings {
        req_path: req_path.clone(),
        res_path: res_path.clone(),
        req_ring,
        res_ring,
    };
    let fill_chunk = [0u8; 1024];
    let mut filled_bytes = 0;
    while rings
        .res_ring
        .try_push(&fill_chunk)
        .expect("fill response ring")
    {
        filled_bytes += fill_chunk.len();
    }
    assert!(filled_bytes > 0, "response ring must have been filled");
    // Leave no room at all: a chunk-sized fill can leave up to a chunk
    // minus one byte free, which a small body chunk would still fit into.
    while rings
        .res_ring
        .try_push(&[0u8])
        .expect("fill response ring to the last byte")
    {}

    let mut meta: IpcRequestMeta = serde_json::from_value(serde_json::json!({
        "method": "GET",
        "uri": "/long-response.sh",
        "server_protocol": "HTTP/2",
        "headers": [["Content-Length", "0"]],
        "params": {}
    }))
    .expect("request meta");
    meta.req_body_shm_path = Some(req_token);
    meta.req_body_shm_size_bytes = Some(ring_size);
    meta.res_body_shm_path = Some(res_token);
    meta.res_body_shm_size_bytes = Some(ring_size);

    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        handle_one_request_shm(
            &mut server,
            meta,
            ShmRequestContext {
                router: &router,
                semaphore: &semaphore,
                input_idle: Duration::from_millis(50),
                max_params_bytes: 1024,
                max_stdin_bytes: 1024,
                allow_shm_reuse: false,
            },
        )
        .await
    });
    // The guard must exceed the configured CGI timeout (5s): the handler can
    // legitimately reach the blocked push only when the CGI stage times out, and
    // under coverage instrumentation the two deadlines are otherwise a race.
    let result = timeout(Duration::from_secs(20), task)
        .await
        .expect("blocked SHM response push must time out")
        .expect("handler task");
    assert!(
        result.is_err(),
        "response-ring backpressure must fail the request"
    );
    let response: IpcResponseMeta = qpx_core::ipc::protocol::read_frame(&mut client)
        .await
        .expect("response metadata");
    assert_eq!(
        response.status, 200,
        "CGI must start before the SHM push fails"
    );
    assert!(!req_path.exists(), "request ring must be released");
    assert!(
        !res_path.exists(),
        "response ring must be released after push failure"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn shm_drain_below_ceiling_empties_ring() {
    let path = unique_shm_drain_path("under");
    let mut ring = ShmRingBuffer::create_or_open(&path, 64 * 1024).expect("ring");
    assert!(ring.try_push(b"hi").expect("push"));
    timeout(
        Duration::from_secs(5),
        drain_req_ring(&path, &mut ring, Duration::from_millis(20), false, 1024),
    )
    .await
    .expect("drain must return");
    let mut leftover = Vec::new();
    assert!(
        !ring.try_pop_into(&mut leftover).expect("pop"),
        "ring must be empty after draining below the ceiling"
    );
    assert!(!path.exists(), "reusable=false must release the SHM file");
    let _ = ring.unlink_doorbells();
    let _ = std::fs::remove_file(&path);
}
