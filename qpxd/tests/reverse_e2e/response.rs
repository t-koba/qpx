use super::*;

fn qpxd_log_tail(dir: &std::path::Path) -> String {
    let log = std::fs::read_to_string(dir.join("reverse-cache.log")).unwrap_or_default();
    let lines: Vec<&str> = log.lines().rev().take(20).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join("\n")
}

async fn start_conditional_etag_backend() -> Result<(SocketAddr, Arc<AtomicUsize>)> {
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = StdTcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let service_hits = hits.clone();
    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
        let hits = service_hits.clone();
        async move {
            hits.fetch_add(1, Ordering::Relaxed);
            let condition = req
                .headers()
                .get("if-none-match")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let date = httpdate::fmt_http_date(SystemTime::now());
            let response = if condition.contains("\"v2\"") {
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header("cache-control", "public, max-age=0")
                    .header("date", date)
                    .header("etag", "\"v2\"")
                    .body(empty_body())
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=0")
                    .header("date", date)
                    .header("etag", "\"v1\"")
                    .body(full_body("STALE-A"))
            };
            Ok::<_, Infallible>(response.unwrap())
        }
    });
    spawn_http1_service(listener, service).await;
    Ok((addr, hits))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_cache_uses_http_backend_store() -> Result<()> {
    let dir = temp_dir("qpxd-reverse-cache-e2e")?;
    let cfg = dir.join("reverse-cache.yaml");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cache_state = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let cache_ops = Arc::new(AtomicUsize::new(0));
    let cache_addr = start_http_cache_backend(cache_state.clone(), cache_ops.clone()).await?;
    let origin_headers = vec![
        (
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=60"),
        ),
        (
            http::header::DATE,
            http::HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now()))?,
        ),
    ];
    let (origin_addr, origin_hits) = start_text_backend("CACHE", origin_headers).await?;

    let (port, _qpxd) = spawn_qpxd_on_random_port(&cfg, dir.join("reverse-cache.log"), |port| {
        let state_dir_yaml = yaml_quote_path(&state_dir);
        format!(
            r#"upstreams:
- name: origin
  url: http://{origin_addr}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
caches:
- name: http-cache
  kind: http
  endpoint: http://{cache_addr}
  timeout_ms: 10000
  max_object_bytes: 1048576
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - name: cache
    match:
      host:
      - cache.local
      path:
      - /cache
    cache:
      enabled: true
      backend: http-cache
      namespace: reverse-cache
      default_ttl_secs: 60
      max_object_bytes: 1048576
    target:
      type: upstream
      upstreams:
      - origin"#,
            state_dir_yaml = state_dir_yaml
        )
    })?;

    let client = test_client();
    let uri: hyper::Uri = format!("http://127.0.0.1:{port}/cache").parse()?;
    let first = client
        .request(
            Request::builder()
                .method("GET")
                .uri(uri.clone())
                .header("host", "cache.local")
                .body(empty_body())?,
        )
        .await?;
    if first.status() != StatusCode::OK {
        let status = first.status();
        let body = collect_body(first.into_body()).await?;
        panic!(
            "first request failed with {status}: {} (qpxd log: {})",
            String::from_utf8_lossy(&body),
            qpxd_log_tail(&dir)
        );
    }
    assert_eq!(&collect_body(first.into_body()).await?[..], b"CACHE");
    wait_for_counter(&cache_ops, 2).await?;

    let second = client
        .request(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("host", "cache.local")
                .body(empty_body())?,
        )
        .await?;
    if second.status() != StatusCode::OK {
        let status = second.status();
        let body = collect_body(second.into_body()).await?;
        panic!(
            "second (cached) request failed with {status}: {} (qpxd log: {})",
            String::from_utf8_lossy(&body),
            qpxd_log_tail(&dir)
        );
    }
    assert_eq!(&collect_body(second.into_body()).await?[..], b"CACHE");

    assert!(
        cache_ops.load(Ordering::Relaxed) >= 3,
        "expected cache GET/PUT/GET flow"
    );
    let cache_entries = cache_state.lock().await;
    assert!(
        !cache_entries.is_empty(),
        "cache backend should contain entries"
    );
    assert!(
        origin_hits.load(Ordering::Relaxed) >= 1,
        "origin should have been contacted at least once"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_preserves_http1_early_hints() -> Result<()> {
    let dir = temp_dir("qpxd-reverse-hints-e2e")?;
    let cfg = dir.join("reverse-hints.yaml");
    let backend_addr = start_raw_backend(
        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".to_vec(),
    )
    .await?;

    let (port, _qpxd) = spawn_qpxd_on_random_port(&cfg, dir.join("reverse-hints.log"), |port| {
        format!(
            r#"upstreams:
- name: hints
  url: http://{backend_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - name: hints
    match:
      host:
      - hints.local
      path:
      - /hints
    target:
      type: upstream
      upstreams:
      - hints"#
        )
    })?;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await??;
    stream
        .write_all(b"GET /hints HTTP/1.1\r\nHost: hints.local\r\nConnection: close\r\n\r\n")
        .await?;
    stream.flush().await?;
    let mut raw = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut raw)).await??;
    let raw = String::from_utf8_lossy(&raw);
    assert!(
        raw.contains("HTTP/1.1 103"),
        "missing early hints response:\n{raw}"
    );
    assert!(
        raw.contains("HTTP/1.1 200 OK"),
        "missing final response:\n{raw}"
    );
    assert!(
        raw.to_ascii_lowercase()
            .contains("link: </style.css>; rel=preload; as=style"),
        "missing Link header:\n{raw}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_client_condition_does_not_replay_stale_cached_response() -> Result<()> {
    let dir = temp_dir("qpxd-reverse-conditional-cache")?;
    let cfg = dir.join("reverse-conditional-cache.yaml");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cache_state = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
    let cache_ops = Arc::new(AtomicUsize::new(0));
    let cache_addr = start_http_cache_backend(cache_state.clone(), cache_ops.clone()).await?;
    let (origin_addr, origin_hits) = start_conditional_etag_backend().await?;

    let (port, _qpxd) = spawn_qpxd_on_random_port(&cfg, dir.join("reverse-cache.log"), |port| {
        let state_dir_yaml = yaml_quote_path(&state_dir);
        format!(
            r#"upstreams:
- name: origin
  url: http://{origin_addr}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
caches:
- name: http-cache
  kind: http
  endpoint: http://{cache_addr}
  timeout_ms: 10000
  max_object_bytes: 1048576
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - name: cache
    match:
      host:
      - cache.local
      path:
      - /cache
    cache:
      enabled: true
      backend: http-cache
      namespace: reverse-cache
      default_ttl_secs: 60
      max_object_bytes: 1048576
    target:
      type: upstream
      upstreams:
      - origin"#,
            state_dir_yaml = state_dir_yaml
        )
    })?;

    let client = test_client();
    let uri: hyper::Uri = format!("http://127.0.0.1:{port}/cache").parse()?;
    let prime = client
        .request(
            Request::builder()
                .method("GET")
                .uri(uri.clone())
                .header("host", "cache.local")
                .body(empty_body())?,
        )
        .await?;
    assert_eq!(prime.status(), StatusCode::OK);
    assert_eq!(&collect_body(prime.into_body()).await?[..], b"STALE-A");
    let stored = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if cache_state.lock().await.len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if stored.is_err() {
        panic!(
            "stale cached representation was not stored (qpxd log: {})",
            qpxd_log_tail(&dir)
        );
    }

    let conditional = client
        .request(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("host", "cache.local")
                .header("if-none-match", "\"v2\"")
                .body(empty_body())?,
        )
        .await?;
    let status = conditional.status();
    let body = collect_body(conditional.into_body()).await?;
    if status != StatusCode::NOT_MODIFIED || !body.is_empty() {
        panic!(
            "client condition must receive an empty 304, got {status} body={:?} (qpxd log: {})",
            String::from_utf8_lossy(&body),
            qpxd_log_tail(&dir)
        );
    }
    assert!(origin_hits.load(Ordering::Relaxed) >= 2);
    Ok(())
}

const AGE_CAP_REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: age.local\r\nConnection: keep-alive\r\n\r\n";
const AGE_CAP_FAST_REQUEST: &[u8] =
    b"GET /fast HTTP/1.1\r\nHost: age.local\r\nConnection: keep-alive\r\n\r\n";

async fn read_raw_http1_response(stream: &mut TcpStream) -> Result<(u16, Vec<u8>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        timeout(Duration::from_secs(5), stream.read_exact(&mut byte))
            .await
            .context("response head timed out")??;
        head.push(byte[0]);
        if head.len() >= 4 && head[head.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if head.len() > 128 * 1024 {
            anyhow::bail!("response head exceeded 128 KiB");
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .context("missing response status")?
        .parse()
        .context("invalid response status")?;
    let content_length: Option<usize> = text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    });
    let mut body = Vec::new();
    match content_length {
        Some(len) => {
            body.resize(len, 0);
            timeout(Duration::from_secs(5), stream.read_exact(&mut body))
                .await
                .context("response body timed out")??;
        }
        None => {
            // A connection-age close can land between the head and the body,
            // leaving the response close-delimited. Reading to EOF keeps the
            // status and body assertions meaningful instead of racing the cap.
            timeout(Duration::from_secs(5), stream.read_to_end(&mut body))
                .await
                .context("close-delimited response body timed out")??;
        }
    }
    Ok((status, body))
}

async fn expect_connection_closed(stream: &mut TcpStream) -> Result<()> {
    let mut buf = [0u8; 1024];
    match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Err(_) => anyhow::bail!("connection neither responded nor closed after expiry"),
        Ok(Err(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Ok(Err(err)) => Err(err).context("unexpected read error after expiry"),
        Ok(Ok(0)) => Ok(()),
        Ok(Ok(n)) => anyhow::bail!("expected connection close after expiry, got {n} bytes"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_max_connection_duration_closes_keep_alive_after_expiry() -> Result<()> {
    // Slow origin: the first response is still in flight when the 200 ms cap
    // passes, so it must complete normally; later requests must not reuse the
    // expired connection. The cap stays well above a loaded runner's first
    // round trip so the fast phase below cannot race it.
    let origin_listener = StdTcpListener::bind(("127.0.0.1", 0)).context("bind origin")?;
    origin_listener.set_nonblocking(true)?;
    let origin_addr = origin_listener.local_addr()?;
    let slow = service_fn(|_req: Request<hyper::body::Incoming>| async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        Ok::<_, Infallible>(Response::new(full_body("SLOW")))
    });
    spawn_http1_service(origin_listener, slow).await;

    let dir = temp_dir("qpxd-reverse-age-cap-e2e")?;
    let cfg = dir.join("reverse-age-cap.yaml");
    let (port, _qpxd) = spawn_qpxd_on_random_port(&cfg, dir.join("reverse-age-cap.log"), |port| {
        format!(
            r#"upstreams:
- name: origin
  url: http://{origin_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 200
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - match:
      path:
      - /fast
    target:
      type: local_response
      response:
        status: 200
        body: FAST
  - match:
      path:
      - /
    target:
      type: upstream
      upstreams:
      - origin"#
        )
    })?;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut conn = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .context("connect timed out")??;
    conn.write_all(AGE_CAP_REQUEST).await?;
    let (status, body) = read_raw_http1_response(&mut conn).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"SLOW");

    // The connection outlived the cap while the first response was in flight;
    // the next request on the same connection must observe the close. The
    // server may already have closed, in which case even the write fails.
    if let Ok(Ok(())) = timeout(Duration::from_secs(5), conn.write_all(AGE_CAP_REQUEST)).await {
        expect_connection_closed(&mut conn).await?;
    }

    // A fresh connection works, reuses keep-alive before the cap, and closes
    // again once the cap passes.
    let mut conn = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .context("reconnect timed out")??;
    for _ in 0..2 {
        conn.write_all(AGE_CAP_FAST_REQUEST).await?;
        let (status, body) = read_raw_http1_response(&mut conn).await?;
        assert_eq!(status, 200);
        assert_eq!(body, b"FAST");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    timeout(Duration::from_secs(5), conn.write_all(AGE_CAP_FAST_REQUEST))
        .await
        .context("write timed out")??;
    expect_connection_closed(&mut conn).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_upstream_rotation_uses_new_connection_after_max_age() -> Result<()> {
    // Prepared-session reuse must honor the upstream max connection age: the
    // sticky per-downstream slot bypasses `pop_idle` expiry checks, so an
    // expired stashed origin connection must be dropped and replaced. Pre-warm
    // the global pool so the persistent downstream's first request reuses a
    // pooled upstream connection older than itself; the second request on the
    // same downstream must then dial a fresh upstream connection.
    use hyper_util::rt::TokioIo;
    let origin_conns = Arc::new(AtomicUsize::new(0));
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_listener = StdTcpListener::bind(("127.0.0.1", 0)).context("bind origin")?;
    origin_listener.set_nonblocking(true)?;
    let origin_addr = origin_listener.local_addr()?;
    {
        let conns = Arc::clone(&origin_conns);
        let hits = Arc::clone(&origin_hits);
        tokio::spawn(async move {
            let listener =
                tokio::net::TcpListener::from_std(origin_listener).expect("tokio origin listener");
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                let conns = Arc::clone(&conns);
                tokio::spawn(async move {
                    let counted = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let service = service_fn(move |_req: Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        let conns = Arc::clone(&conns);
                        let counted = Arc::clone(&counted);
                        async move {
                            if !counted.swap(true, Ordering::Relaxed) {
                                conns.fetch_add(1, Ordering::Relaxed);
                            }
                            hits.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(Response::new(full_body("ROTATE")))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
    }
    // Give the origin accept loop a moment to start.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let dir = temp_dir("qpxd-reverse-rotation-e2e")?;
    let cfg = dir.join("reverse-rotation.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("reverse-rotation.log"), |port| {
            format!(
                r#"upstreams:
- name: origin
  url: http://{origin_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_upstream_connection_duration_ms: 5000
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - match:
      path:
      - /
    target:
      type: upstream
      upstreams:
      - origin"#
            )
        })?;

    // Pre-warm: create upstream connection C1, then close the downstream so
    // C1 is recycled to the global idle pool via the session-target drop.
    {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
        let mut warm = timeout(Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .context("warm connect timed out")??;
        warm.write_all(AGE_CAP_REQUEST).await?;
        let (status, body) = read_raw_http1_response(&mut warm).await?;
        assert_eq!(status, 200);
        assert_eq!(body, b"ROTATE");
    }
    // Synchronize on the pre-warm actually reaching the origin (and its
    // connection returning to the global pool) instead of sleeping a fixed
    // settle duration: the origin counters are the observable facts.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if origin_conns.load(Ordering::Relaxed) == 1 && origin_hits.load(Ordering::Relaxed) == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pre-warm did not reach the origin in time"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Age the pre-warmed upstream connection C1 for 1200 ms of its
    // 5000 ms cap, leaving 3800 ms before it expires.
    // Births are offset by this gap, which is what makes the rotation
    // window below wide instead of a scheduling knife-edge.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Persistent downstream: its first request takes the pooled C1 into the
    // session slot while C1 is inside its age cap. A loaded runner can delay
    // this request past the cap; then the correct outcome is a fresh dial, so
    // both connection counts are accepted here and the rotation below is the
    // invariant this test protects.
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut conn = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .context("connect timed out")??;
    conn.write_all(AGE_CAP_REQUEST).await?;
    let (status, body) = read_raw_http1_response(&mut conn).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"ROTATE");
    assert_eq!(
        origin_hits.load(Ordering::Relaxed),
        2,
        "pre-warm and the first persistent request must reach the origin"
    );
    let conns_after_first = origin_conns.load(Ordering::Relaxed);
    assert!(
        conns_after_first == 1 || conns_after_first == 2,
        "first persistent request must reuse the pooled upstream connection or \
         replace it once it is past its age cap, got {conns_after_first} connections"
    );

    // Wait at least 5200 ms: whatever connection the session holds was born at
    // or before the first response, so it is now past the 5000 ms cap at
    // checkout. The downstream connection has no age cap configured, so it can
    // remain open while its upstream is rotated.
    tokio::time::sleep(Duration::from_millis(5200)).await;
    conn.write_all(AGE_CAP_REQUEST).await?;
    let (status, body) = read_raw_http1_response(&mut conn).await?;
    assert_eq!(status, 200);
    assert_eq!(body, b"ROTATE");
    assert_eq!(
        origin_hits.load(Ordering::Relaxed),
        3,
        "both persistent requests plus pre-warm must reach the origin"
    );
    assert_eq!(
        origin_conns.load(Ordering::Relaxed),
        conns_after_first + 1,
        "expired session connection must rotate to a fresh upstream connection"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_max_connection_duration_closes_idle_keep_alive_without_new_request() -> Result<()>
{
    // Idle expiry: after one fast response, send nothing more. The server
    // must close at the cap on its own, well before the 10 s header timeout,
    // so the client observes EOF without sending a second request. The cap
    // must stay far above a loaded runner's first round trip: when it fires
    // before the response head is written, the response arrives
    // close-delimited without content-length.
    let origin_listener = StdTcpListener::bind(("127.0.0.1", 0)).context("bind origin")?;
    origin_listener.set_nonblocking(true)?;
    let origin_addr = origin_listener.local_addr()?;
    let slow = service_fn(|_req: Request<hyper::body::Incoming>| async move {
        Ok::<_, Infallible>(Response::new(full_body("FAST")))
    });
    spawn_http1_service(origin_listener, slow).await;

    let dir = temp_dir("qpxd-reverse-age-cap-idle-e2e")?;
    let cfg = dir.join("reverse-age-cap-idle.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("reverse-age-cap-idle.log"), |port| {
            format!(
                r#"upstreams:
- name: origin
  url: http://{origin_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 3000
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - match:
      path:
      - /fast
    target:
      type: local_response
      response:
        status: 200
        body: FAST
  - match:
      path:
      - /
    target:
      type: upstream
      upstreams:
      - origin"#
            )
        })?;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut conn = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .context("connect timed out")??;
    conn.write_all(AGE_CAP_FAST_REQUEST).await?;
    let (status, body) = read_raw_http1_response(&mut conn).await?;
    assert_eq!(status, 200);
    // A loaded runner can let the 3 s cap fire before the response head is
    // written; the streamed reply is then chunk-framed instead of carrying a
    // content-length. Both forms carry the same FAST payload.
    assert!(
        body == b"FAST" || body == b"4\r\nFAST\r\n0\r\n\r\n",
        "unexpected response body framing: {body:?}"
    );
    // Send nothing more: expiry during the idle wait must close the
    // connection without another request.
    timeout(Duration::from_secs(5), expect_connection_closed(&mut conn))
        .await
        .context("idle close timed out")??;
    Ok(())
}
