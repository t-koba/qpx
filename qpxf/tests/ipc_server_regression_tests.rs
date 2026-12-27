#[cfg(unix)]
mod regression {
    use qpx_core::ipc::meta::{IpcRequestMeta, IpcResponseMeta};
    use qpx_core::ipc::protocol::{read_frame, write_frame};
    use qpx_core::shm_ring::ShmRingBuffer;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;
    use tokio::time::timeout;
    use tracing::warn;

    fn tempdir(prefix: &str) -> std::path::PathBuf {
        // Timestamp resolution does not guarantee uniqueness across parallel tests.
        // Exclusive creation prevents one test from overwriting/removing another's CGI scripts.
        tempfile::Builder::new()
            .prefix(prefix)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
            .keep()
    }

    // Writes the script from a helper process. A script left open for
    // writing in this process can be inherited by a child forked during the
    // write, and the exec of that script then fails with ETXTBSY.
    fn write_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("cat > \"$1\"")
            .arg("qpxf-cgi-script-writer")
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "the script writer must succeed"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    async fn spawn_qpxf(
        root: &std::path::Path,
        workers: usize,
        max_stdin_bytes: usize,
        input_idle_timeout_ms: u64,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::UnboundedReceiver<anyhow::Result<()>>,
    ) {
        spawn_qpxf_with_cgi_timeout(root, workers, max_stdin_bytes, input_idle_timeout_ms, 5000)
            .await
    }

    async fn spawn_qpxf_with_cgi_timeout(
        root: &std::path::Path,
        workers: usize,
        max_stdin_bytes: usize,
        input_idle_timeout_ms: u64,
        cgi_timeout_ms: u64,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::UnboundedReceiver<anyhow::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg_yaml = format!(
            r#"listen: "127.0.0.1:{}"
workers: {}
max_stdin_bytes: {}
input_idle_timeout_ms: {}
conn_idle_timeout_ms: 1000
handlers:
  - match:
      path_prefix: "/"
    backend:
      type: cgi
      root: "{}"
      timeout_ms: {cgi_timeout_ms}
      env_passthrough: []
"#,
            addr.port(),
            workers,
            max_stdin_bytes,
            input_idle_timeout_ms,
            root.display(),
            cgi_timeout_ms = cgi_timeout_ms
        );
        let cfg: qpxf::config::QpxfConfig = serde_yaml::from_str(&cfg_yaml).unwrap();
        let router = Arc::new(qpxf::router::Router::new(&cfg).unwrap());
        let semaphore = Arc::new(Semaphore::new(cfg.workers));
        let input_idle = Duration::from_millis(cfg.input_idle_timeout_ms);
        let conn_idle = Duration::from_millis(cfg.conn_idle_timeout_ms);
        let max_requests_per_connection = cfg.max_requests_per_connection;
        let max_params_bytes = cfg.max_params_bytes;
        let max_stdin_bytes = cfg.max_stdin_bytes;

        let (completed_tx, completed_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let router = Arc::clone(&router);
                let semaphore = Arc::clone(&semaphore);
                let completed_tx = completed_tx.clone();
                tokio::spawn(async move {
                    let result = qpxf::server::handle_connection(
                        stream,
                        qpxf::server::ConnectionContext {
                            router,
                            semaphore,
                            allow_shm_reuse: true,
                            input_idle,
                            conn_idle,
                            max_requests_per_connection,
                            max_params_bytes,
                            max_stdin_bytes,
                        },
                    )
                    .await;
                    if let Err(err) = &result {
                        warn!(error = ?err, "qpxf regression test connection failed");
                    }
                    let _ = completed_tx.send(result);
                });
            }
        });
        (format!("127.0.0.1:{}", addr.port()), task, completed_rx)
    }

    fn ipc_meta(script_name: &str, method: &str) -> IpcRequestMeta {
        let mut params = std::collections::HashMap::new();
        params.insert("REMOTE_ADDR".to_string(), "127.0.0.1".to_string());
        params.insert("REMOTE_PORT".to_string(), "12345".to_string());
        IpcRequestMeta {
            method: method.to_string(),
            uri: script_name.to_string(),
            server_protocol: "HTTP/2".to_string(),
            headers: qpx_core::ipc::meta::IpcRequestHeaders::from_pairs(vec![(
                "Host".to_string(),
                "localhost".to_string(),
            )]),
            params,
            verified_identity: None,
            authorization_decision: None,
            req_body_shm_path: None,
            req_body_shm_size_bytes: None,
            res_body_shm_path: None,
            res_body_shm_size_bytes: None,
            shm_reusable: false,
        }
    }

    async fn send_tcp_ipc_request(
        addr: &str,
        script_name: &str,
        method: &str,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|err| format!("connect: {err}"))?;
        write_frame(&mut stream, &ipc_meta(script_name, method))
            .await
            .map_err(|err| format!("write meta: {err}"))?;
        stream
            .shutdown()
            .await
            .map_err(|err| format!("shutdown: {err}"))?;
        let res_meta: IpcResponseMeta = read_frame(&mut stream)
            .await
            .map_err(|err| format!("read meta: {err}"))?;
        let mut body = Vec::new();
        stream
            .read_to_end(&mut body)
            .await
            .map_err(|err| format!("read body: {err}"))?;
        Ok((res_meta.status, body))
    }

    async fn send_tcp_partial_body_ipc_request(
        addr: &str,
        script_name: &str,
        declared_len: usize,
        body_prefix: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|err| format!("connect: {err}"))?;
        let mut meta = ipc_meta(script_name, "POST");
        meta.headers
            .push(("Content-Length".to_string(), declared_len.to_string()));
        write_frame(&mut stream, &meta)
            .await
            .map_err(|err| format!("write meta: {err}"))?;
        stream
            .write_all(body_prefix)
            .await
            .map_err(|err| format!("write partial body: {err}"))?;
        let res_meta: IpcResponseMeta = timeout(Duration::from_secs(2), read_frame(&mut stream))
            .await
            .map_err(|_| "read meta timeout".to_string())?
            .map_err(|err| format!("read meta: {err}"))?;
        let mut body = Vec::new();
        stream
            .read_to_end(&mut body)
            .await
            .map_err(|err| format!("read body: {err}"))?;
        Ok((res_meta.status, body))
    }

    async fn send_tcp_body_without_content_length(
        addr: &str,
        script_name: &str,
        body_bytes: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        send_tcp_body(addr, script_name, body_bytes, None).await
    }

    async fn send_tcp_body(
        addr: &str,
        script_name: &str,
        body_bytes: &[u8],
        declared_len: Option<usize>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|err| format!("connect: {err}"))?;
        let mut meta = ipc_meta(script_name, "POST");
        if let Some(len) = declared_len {
            meta.headers
                .push(("Content-Length".to_string(), len.to_string()));
        }
        write_frame(&mut stream, &meta)
            .await
            .map_err(|err| format!("write meta: {err}"))?;
        stream
            .write_all(body_bytes)
            .await
            .map_err(|err| format!("write body: {err}"))?;
        stream
            .shutdown()
            .await
            .map_err(|err| format!("shutdown: {err}"))?;
        let res_meta: IpcResponseMeta = read_frame(&mut stream)
            .await
            .map_err(|err| format!("read meta: {err}"))?;
        let mut body = Vec::new();
        stream
            .read_to_end(&mut body)
            .await
            .map_err(|err| format!("read body: {err}"))?;
        Ok((res_meta.status, body))
    }

    struct ShmRequest {
        _stream: TcpStream,
        _req_ring: ShmRingBuffer,
        _res_ring: ShmRingBuffer,
        req_path: std::path::PathBuf,
        res_path: std::path::PathBuf,
    }

    impl Drop for ShmRequest {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.req_path);
            let _ = std::fs::remove_file(&self.res_path);
        }
    }

    async fn start_shm_request(
        addr: &str,
        script_name: &str,
        ring_size: usize,
    ) -> Result<(ShmRequest, IpcResponseMeta), String> {
        let shm_dir = ShmRingBuffer::default_shm_dir().join("ipc");
        std::fs::create_dir_all(&shm_dir).map_err(|err| format!("create shm dir: {err}"))?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        static NEXT_RING: AtomicU64 = AtomicU64::new(0);
        let nonce = format!("{nonce}_{}", NEXT_RING.fetch_add(1, Ordering::Relaxed));
        let req_token = format!("ipc_req_regression_{}_{}.shm", std::process::id(), nonce);
        let res_token = format!("ipc_res_regression_{}_{}.shm", std::process::id(), nonce);
        let req_path = shm_dir.join(&req_token);
        let res_path = shm_dir.join(&res_token);
        let mut req_ring = ShmRingBuffer::create_or_open(&req_path, ring_size)
            .map_err(|err| format!("create req ring: {err}"))?;
        let res_ring = ShmRingBuffer::create_or_open(&res_path, ring_size)
            .map_err(|err| format!("create res ring: {err}"))?;

        let mut meta = ipc_meta(script_name, "GET");
        meta.req_body_shm_path = Some(req_token);
        meta.req_body_shm_size_bytes = Some(ring_size);
        meta.res_body_shm_path = Some(res_token);
        meta.res_body_shm_size_bytes = Some(ring_size);

        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|err| format!("connect: {err}"))?;
        write_frame(&mut stream, &meta)
            .await
            .map_err(|err| format!("write meta: {err}"))?;
        req_ring
            .try_push(&[])
            .map_err(|err| format!("push eof: {err}"))?;
        let res_meta: IpcResponseMeta = read_frame(&mut stream)
            .await
            .map_err(|err| format!("read meta: {err}"))?;

        Ok((
            ShmRequest {
                _stream: stream,
                _req_ring: req_ring,
                _res_ring: res_ring,
                req_path,
                res_path,
            },
            res_meta,
        ))
    }

    async fn send_shm_body_without_content_length(
        addr: &str,
        script_name: &str,
        body_bytes: &[u8],
    ) -> Result<(u16, Vec<u8>), String> {
        send_shm_body(addr, script_name, body_bytes, None, 4096).await
    }

    async fn send_shm_body(
        addr: &str,
        script_name: &str,
        body_bytes: &[u8],
        declared_len: Option<usize>,
        ring_size: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        let shm_dir = ShmRingBuffer::default_shm_dir().join("ipc");
        std::fs::create_dir_all(&shm_dir).map_err(|err| format!("create shm dir: {err}"))?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        static NEXT_RING: AtomicU64 = AtomicU64::new(0);
        let nonce = format!("{nonce}_{}", NEXT_RING.fetch_add(1, Ordering::Relaxed));
        let req_token = format!(
            "ipc_req_body_regression_{}_{}.shm",
            std::process::id(),
            nonce
        );
        let res_token = format!(
            "ipc_res_body_regression_{}_{}.shm",
            std::process::id(),
            nonce
        );
        let req_path = shm_dir.join(&req_token);
        let res_path = shm_dir.join(&res_token);
        let mut req_ring = ShmRingBuffer::create_or_open(&req_path, ring_size)
            .map_err(|err| format!("create req ring: {err}"))?;
        let mut res_ring = ShmRingBuffer::create_or_open(&res_path, ring_size)
            .map_err(|err| format!("create res ring: {err}"))?;

        let mut meta = ipc_meta(script_name, "POST");
        if let Some(len) = declared_len {
            meta.headers
                .push(("Content-Length".to_string(), len.to_string()));
        }
        meta.req_body_shm_path = Some(req_token);
        meta.req_body_shm_size_bytes = Some(ring_size);
        meta.res_body_shm_path = Some(res_token);
        meta.res_body_shm_size_bytes = Some(ring_size);

        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|err| format!("connect: {err}"))?;
        write_frame(&mut stream, &meta)
            .await
            .map_err(|err| format!("write meta: {err}"))?;
        // Upload fully before reading metadata, as a non-duplex IPC client may do.
        for chunk in body_bytes.chunks(8192).chain(std::iter::once(&[][..])) {
            while !req_ring
                .try_push(chunk)
                .map_err(|err| format!("push body: {err}"))?
            {
                timeout(Duration::from_secs(2), req_ring.wait_for_space(chunk.len()))
                    .await
                    .map_err(|_| "upload timeout".to_string())?
                    .map_err(|err| format!("wait upload: {err}"))?;
            }
        }
        let res_meta: IpcResponseMeta = read_frame(&mut stream)
            .await
            .map_err(|err| format!("read meta: {err}"))?;
        let mut response_body = Vec::new();
        loop {
            match res_ring.try_pop() {
                Ok(Some(data)) if data.is_empty() => break,
                Ok(Some(data)) => response_body.extend_from_slice(&data),
                Ok(None) => {
                    timeout(Duration::from_secs(2), res_ring.wait_for_data())
                        .await
                        .map_err(|_| "response body timeout".to_string())?
                        .map_err(|err| format!("wait response body: {err}"))?;
                }
                Err(err) => return Err(format!("read response body: {err}")),
            }
        }
        let _ = std::fs::remove_file(&req_path);
        let _ = std::fs::remove_file(&res_path);
        Ok((res_meta.status, response_body))
    }

    async fn large_cgi_duplex(shm: bool, truncated: bool) {
        let tmp = tempdir("qpxf-regression-duplex");
        let headers =
            "printf 'Status: 201 Created\\r\\nContent-Type: application/octet-stream\\r\\n\\r\\n'";
        write_script(&tmp, "duplex.sh", &format!("#!/bin/sh\n{headers}\ncat\n"));
        // Exercise stderr backpressure both before and after parsing headers.
        let noise = "dd if=/dev/zero bs=8192 count=32 >&2";
        write_script(
            &tmp,
            "noisy-duplex.sh",
            &format!("#!/bin/sh\n{noise}\n{headers}\n{noise}\ncat\n"),
        );
        // Duplex completeness, not executor-timeout enforcement, is the contract
        // here: the 5s fixture deadline can kill a legitimate 8 MiB transfer on
        // slow runners, so use the product-default CGI timeout. The per-iteration
        // 10s wrapper below still bounds a genuine hang.
        let (addr, server_task, _) =
            spawn_qpxf_with_cgi_timeout(&tmp, 2, 16 * 1024 * 1024, 2000, 30_000).await;
        let shm_ring_size = 256 * 1024;
        // The 8 MiB payload is 32x larger than each ring and exceeds all 16-chunk queues.
        // Its binary pattern detects missing, duplicated, or reordered bytes across ring and
        // replay/live boundaries.
        let payload: Vec<u8> = (0..8 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let lengths = if truncated {
            vec![Some(payload.len() + 1)]
        } else {
            vec![None, Some(payload.len())]
        };
        for (script, declared_len) in ["/duplex.sh", "/noisy-duplex.sh"]
            .into_iter()
            .flat_map(|script| lengths.iter().map(move |len| (script, *len)))
        {
            let result = timeout(Duration::from_secs(10), async {
                if shm {
                    send_shm_body(&addr, script, &payload, declared_len, shm_ring_size).await
                } else {
                    send_tcp_body(&addr, script, &payload, declared_len).await
                }
            })
            .await;
            // Clean up even when an assertion below fails.
            let (status, body) = match result {
                Ok(Ok(response)) => response,
                other => {
                    server_task.abort();
                    panic!(
                        "duplex request failed (shm={shm}, script={script}, length={declared_len:?}): {other:?}"
                    );
                }
            };
            if truncated {
                assert_eq!(status, 400);
                assert_eq!(body, b"request body truncated");
            } else {
                assert_eq!(status, 201);
                assert_eq!(body.len(), payload.len());
                assert!(body == payload, "duplex response payload differs");
            }
        }
        server_task.abort();
        std::fs::remove_dir_all(tmp).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_response_write_failure_releases_cgi_worker() {
        use std::os::fd::AsRawFd;

        let tmp = tempfile::tempdir().unwrap();
        let gate = tmp.path().join("release");
        write_script(
            tmp.path(),
            "gated.sh",
            &format!(
                "#!/bin/sh\nprintf 'Status: 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\nhello'\n\
                 while [ ! -e '{}' ]; do sleep 0.01; done\n\
                 printf 'after reset'\nexec sleep 30\n",
                gate.display()
            ),
        );
        let cfg: qpxf::config::QpxfConfig = serde_yaml::from_str(&format!(
            r#"workers: 1
handlers:
  - match:
      path_prefix: "/"
    backend:
      type: cgi
      root: "{}"
      timeout_ms: 5000
      env_passthrough: []
"#,
            tmp.path().display()
        ))
        .unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let ctx = qpxf::server::ConnectionContext {
            router: Arc::new(qpxf::router::Router::new(&cfg).unwrap()),
            semaphore: Arc::clone(&semaphore),
            allow_shm_reuse: false,
            input_idle: Duration::from_secs(1),
            conn_idle: Duration::from_secs(1),
            max_requests_per_connection: cfg.max_requests_per_connection,
            max_params_bytes: cfg.max_params_bytes,
            max_stdin_bytes: cfg.max_stdin_bytes,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        // Observe delivery of the RST on a duplicate real socket before opening
        // the file gate. No mock transport or timing assumption drives the write.
        let server = server.into_std().unwrap();
        let mut observer = TcpStream::from_std(server.try_clone().unwrap()).unwrap();
        let server = TcpStream::from_std(server).unwrap();
        let mut task = tokio::spawn(qpxf::server::handle_connection(server, ctx));
        let mut meta = ipc_meta("/gated.sh", "GET");
        meta.headers.push(("Content-Length".into(), "0".into()));
        write_frame(&mut client, &meta).await.unwrap();
        timeout(Duration::from_secs(2), async {
            let response: IpcResponseMeta = read_frame(&mut client).await.unwrap();
            assert_eq!(response.status, 200);
            let mut hello = [0; 5];
            client.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
        })
        .await
        .expect("initial response must stream before the gate opens");
        assert_eq!(semaphore.available_permits(), 0);
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        assert_eq!(
            // SAFETY: the live socket fd and linger pointer/length are valid.
            unsafe {
                libc::setsockopt(
                    client.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&linger as *const libc::linger).cast(),
                    std::mem::size_of_val(&linger) as libc::socklen_t,
                )
            },
            0
        );
        drop(client);
        let reset = timeout(Duration::from_secs(1), observer.read(&mut [0; 1]))
            .await
            .expect("RST must arrive before releasing CGI")
            .expect_err("client must close with RST, not FIN");
        assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
        drop(observer);
        std::fs::write(&gate, b"go").unwrap();

        let result = match timeout(Duration::from_secs(1), &mut task).await {
            Ok(result) => result.unwrap(),
            Err(_) => {
                let finished = task.is_finished();
                let permits = semaphore.available_permits();
                // Let the backend deadline clean up even on the unfixed path.
                let _ = task.await;
                panic!("write failure retained worker: finished={finished} permits={permits}");
            }
        };
        // Metadata and `hello` already arrived before the reset, so this raw I/O
        // error can only come from the live stdout forwarding write, not staging.
        let error = result.expect_err("forwarding must report the client write failure");
        let io = error
            .downcast_ref::<std::io::Error>()
            .expect("write I/O error");
        assert!(matches!(
            io.kind(),
            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
        ));
        let _permit = semaphore
            .try_acquire_owned()
            .expect("worker must be reusable");
    }

    #[tokio::test]
    async fn shm_response_push_failure_releases_cgi_worker() {
        let tmp = tempfile::tempdir().unwrap();
        let gate = tmp.path().join("release");
        write_script(
            tmp.path(),
            "gated.sh",
            &format!(
                "#!/bin/sh\nprintf 'Status: 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\nhello'\n\
                 while [ ! -e '{}' ]; do sleep 0.01; done\n\
                 printf '%s' '{}'\nexec sleep 30\n",
                gate.display(),
                "x".repeat(16 * 1024),
            ),
        );
        write_script(
            tmp.path(),
            "fast.sh",
            "#!/bin/sh\nprintf 'Status: 200 OK\\r\\n\\r\\nOK'\n",
        );
        let (addr, server_task, mut completed) = spawn_qpxf(tmp.path(), 1, 1024, 100).await;
        let (stalled, meta) = timeout(
            Duration::from_secs(2),
            start_shm_request(&addr, "/gated.sh", 4096),
        )
        .await
        .expect("initial metadata must stream before the gate opens")
        .unwrap();
        assert_eq!(meta.status, 200);
        // Wait for initial body output without consuming it. Opening the gate
        // only now ensures the 16 KiB is forwarded live, not during staging.
        timeout(Duration::from_secs(1), stalled._res_ring.wait_for_data())
            .await
            .expect("initial hello must stream")
            .unwrap();
        std::fs::write(&gate, b"go").unwrap();

        let result = timeout(Duration::from_secs(1), completed.recv()).await;
        if result.is_err() {
            // Join the production handler after its backend deadline on failure,
            // rather than leaving the CGI running when the assertion panics.
            let _ = completed.recv().await;
            server_task.abort();
            panic!("live SHM push failure retained the worker beyond one second");
        }
        let err = result
            .unwrap()
            .unwrap()
            .expect_err("report the live ring push failure");
        assert!(
            err.downcast_ref::<tokio::time::error::Elapsed>().is_some()
                || err
                    .to_string()
                    .contains("Message too large for ring buffer"),
            "unexpected forwarding error: {err:#}"
        );
        assert!(!stalled.req_path.exists(), "request path must be released");
        assert!(!stalled.res_path.exists(), "response path must be released");
        let (status, body) = timeout(
            Duration::from_secs(1),
            send_tcp_ipc_request(&addr, "/fast.sh", "GET"),
        )
        .await
        .expect("released worker must accept another request")
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"OK");
        server_task.abort();
    }

    #[tokio::test]
    async fn tcp_invalid_cgi_headers_abort_executor_and_release_worker() {
        let tmp = tempdir("qpxf-regression-invalid-cgi");
        write_script(
            &tmp,
            "invalid.sh",
            r#"#!/bin/sh
printf 'not-a-header\r\n\r\n'
exec sleep 30
"#,
        );
        write_script(
            &tmp,
            "fast.sh",
            r#"#!/bin/sh
printf 'Status: 200 OK\r\n'
printf 'Content-Type: text/plain\r\n'
printf 'Content-Length: 2\r\n\r\n'
printf 'OK'
"#,
        );
        let (addr, server_task, _) = spawn_qpxf(&tmp, 1, 1024, 1000).await;

        let (status, body) = timeout(
            Duration::from_secs(3),
            send_tcp_body(&addr, "/invalid.sh", b"", Some(0)),
        )
        .await
        .expect("invalid CGI response timeout")
        .expect("invalid CGI request");
        assert_eq!(status, 502);
        assert_eq!(body, b"bad gateway (no output)");

        let (status, body) = timeout(
            Duration::from_secs(2),
            send_tcp_ipc_request(&addr, "/fast.sh", "GET"),
        )
        .await
        .expect("released worker request timeout")
        .expect("released worker request");
        assert_eq!(status, 200);
        assert_eq!(body, b"OK");
        server_task.abort();
    }

    #[tokio::test]
    async fn tcp_large_cgi_duplex_completes() {
        large_cgi_duplex(false, false).await;
    }

    #[tokio::test]
    async fn shm_large_cgi_duplex_completes() {
        large_cgi_duplex(true, false).await;
    }

    #[tokio::test]
    async fn tcp_large_cgi_duplex_truncation_replaces_staged_response() {
        large_cgi_duplex(false, true).await;
    }

    #[tokio::test]
    async fn shm_large_cgi_duplex_truncation_replaces_staged_response() {
        large_cgi_duplex(true, true).await;
    }

    #[tokio::test]
    async fn tcp_over_limit_body_after_response_does_not_hold_worker() {
        let tmp = tempdir("qpxf-regression-tcp");
        write_script(
            &tmp,
            "fast.sh",
            "#!/bin/sh\nprintf 'Status: 200 OK\\r\\n'\nprintf 'Content-Type: text/plain\\r\\n'\nprintf 'Content-Length: 2\\r\\n\\r\\n'\nprintf 'OK'\n",
        );
        let (addr, server_task, _) = spawn_qpxf(&tmp, 1, 32, 150).await;

        let mut first = TcpStream::connect(&addr).await.unwrap();
        let mut meta = ipc_meta("/fast.sh", "POST");
        meta.headers
            .push(("Content-Length".to_string(), "1".to_string()));
        write_frame(&mut first, &meta).await.unwrap();
        first.write_all(b"x").await.unwrap();

        let res_meta: IpcResponseMeta = read_frame(&mut first).await.unwrap();
        assert_eq!(res_meta.status, 200);
        let mut body = [0u8; 2];
        first.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"OK");

        let _ = first.write_all(&[b'a'; 128]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (status, body) = loop {
            let (status, body) = timeout(
                Duration::from_secs(2),
                send_tcp_ipc_request(&addr, "/fast.sh", "GET"),
            )
            .await
            .expect("second request timeout")
            .expect("second request failed");
            if status == 200 || tokio::time::Instant::now() >= deadline {
                break (status, body);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(
            status,
            200,
            "unexpected status with body {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(body, b"OK");

        drop(first);
        server_task.abort();
    }

    #[tokio::test]
    async fn tcp_partial_body_timeout_returns_408_without_running_handler() {
        let tmp = tempdir("qpxf-regression-tcp-timeout");
        write_script(
            &tmp,
            "wait.sh",
            "#!/bin/sh\ncat >/dev/null\nprintf 'Status: 200 OK\\r\\n'\nprintf 'Content-Type: text/plain\\r\\n'\nprintf 'Content-Length: 2\\r\\n\\r\\n'\nprintf 'OK'\n",
        );
        let (addr, server_task, _) = spawn_qpxf(&tmp, 1, 1024, 100).await;

        let (status, body) = send_tcp_partial_body_ipc_request(&addr, "/wait.sh", 10, b"x")
            .await
            .expect("partial body request");

        assert_eq!(status, 408);
        assert_eq!(body, b"request body timed out");
        server_task.abort();
    }

    #[tokio::test]
    async fn body_without_content_length_reaches_handler() {
        let tmp = tempdir("qpxf-regression-unknown-body");
        write_script(
            &tmp,
            "echo-stdin.sh",
            "#!/bin/sh\nbody=$(cat)\nprintf 'Status: 200 OK\\r\\n'\nprintf 'Content-Type: text/plain\\r\\n'\nprintf 'Content-Length: %s\\r\\n\\r\\n' \"${#body}\"\nprintf '%s' \"$body\"\n",
        );
        let (addr, server_task, _) = spawn_qpxf(&tmp, 2, 1024, 300).await;

        let (tcp_status, tcp_body) =
            send_tcp_body_without_content_length(&addr, "/echo-stdin.sh", b"tcp-body")
                .await
                .expect("tcp body request");
        assert_eq!(tcp_status, 200);
        assert_eq!(tcp_body, b"tcp-body");

        let (shm_status, shm_body) =
            send_shm_body_without_content_length(&addr, "/echo-stdin.sh", b"shm-body")
                .await
                .expect("shm body request");
        assert_eq!(shm_status, 200);
        assert_eq!(shm_body, b"shm-body");

        server_task.abort();
    }

    #[tokio::test]
    async fn body_without_content_length_over_limit_rejects_before_fast_response() {
        let tmp = tempdir("qpxf-regression-unknown-over-limit");
        write_script(
            &tmp,
            "fast.sh",
            "#!/bin/sh\nprintf 'Status: 200 OK\\r\\n'\nprintf 'Content-Type: text/plain\\r\\n'\nprintf 'Content-Length: 2\\r\\n\\r\\n'\nprintf 'OK'\n",
        );
        let (addr, server_task, _) = spawn_qpxf(&tmp, 2, 32, 300).await;
        let body = vec![b'x'; 128];

        let (tcp_status, tcp_body) = send_tcp_body_without_content_length(&addr, "/fast.sh", &body)
            .await
            .expect("tcp over-limit request");
        assert_eq!(tcp_status, 413);
        assert_eq!(tcp_body, b"request body too large");

        let (shm_status, shm_body) = send_shm_body_without_content_length(&addr, "/fast.sh", &body)
            .await
            .expect("shm over-limit request");
        assert_eq!(shm_status, 413);
        assert_eq!(shm_body, b"request body too large");

        server_task.abort();
    }

    #[tokio::test]
    async fn shm_response_backpressure_timeout_releases_worker() {
        let tmp = tempdir("qpxf-regression-shm");
        let chunk = "x".repeat(512);
        write_script(
            &tmp,
            "stream.sh",
            format!(
                "#!/bin/sh\nprintf 'Status: 200 OK\\r\\n'\nprintf 'Content-Type: text/plain\\r\\n\\r\\n'\nchunk='{}'\ni=0\nwhile [ \"$i\" -lt 16 ]; do\n  printf '%s' \"$chunk\"\n  sleep 0.02\n  i=$((i + 1))\ndone\n",
                chunk
            )
            .as_str(),
        );
        write_script(
            &tmp,
            "fast.sh",
            "#!/bin/sh\nprintf 'Status: 200 OK\\r\\n'\nprintf 'Content-Type: text/plain\\r\\n'\nprintf 'Content-Length: 2\\r\\n\\r\\n'\nprintf 'OK'\n",
        );
        let (addr, server_task, _) = spawn_qpxf(&tmp, 1, 1024, 150).await;

        let (stalled_request, res_meta) = start_shm_request(&addr, "/stream.sh", 2048)
            .await
            .expect("start shm request");
        assert_eq!(res_meta.status, 200);

        tokio::time::sleep(Duration::from_millis(500)).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (status, body) = loop {
            let (status, body) = timeout(
                Duration::from_secs(2),
                send_tcp_ipc_request(&addr, "/fast.sh", "GET"),
            )
            .await
            .expect("second request timeout")
            .expect("second request failed");
            if status == 200 || tokio::time::Instant::now() >= deadline {
                break (status, body);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(
            status,
            200,
            "unexpected status with body {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(body, b"OK");

        drop(stalled_request);
        server_task.abort();
    }
}
