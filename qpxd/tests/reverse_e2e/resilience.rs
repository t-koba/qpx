use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_retry_budget_exhaustion_preserves_origin_response() -> Result<()> {
    let dir = temp_dir("qpxd-retry-budget-origin-response")?;
    let cfg = dir.join("reverse-route.yaml");
    let (origin_addr, origin_hits) = start_status_backend(
        StatusCode::SERVICE_UNAVAILABLE,
        "maintenance",
        vec![(http::header::RETRY_AFTER, "120".parse()?)],
    )
    .await?;

    let (port, mut qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("reverse-route.log"), |port| {
            format!(
                r#"upstreams:
- name: origin
  url: http://{origin_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - name: app
    streaming_requirement: preferred
    match:
      host:
      - reverse.local
      path:
      - /app/*
    resilience:
      retry:
        attempts: 2
        backoff_ms: 0
    timeout_ms: 1000
    target:
      type: upstream
      upstreams:
      - origin"#
            )
        })?;

    let client = test_client();
    let uri: hyper::Uri = format!("http://127.0.0.1:{port}/app/test").parse()?;
    for expected_hits in [2, 3] {
        let response = client
            .request(
                Request::builder()
                    .method("GET")
                    .uri(uri.clone())
                    .header("host", "reverse.local")
                    .body(empty_body())?,
            )
            .await
            .with_context(|| {
                format!(
                    "reverse request to {port}; child status: {:?}{}",
                    qpxd.child.try_wait(),
                    qpxd.log_tail(),
                )
            })?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "120");
        let body = collect_body(response.into_body()).await?;
        assert_eq!(&body[..], b"maintenance");
        wait_for_counter(&origin_hits, expected_hits).await?;
    }
    assert_eq!(origin_hits.load(Ordering::Relaxed), 3);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_route_retries_and_mirrors() -> Result<()> {
    let dir = temp_dir("qpxd-reverse-route-e2e")?;
    let cfg = dir.join("reverse-route.yaml");
    let (live_addr, live_hits) = start_text_backend("LIVE", vec![]).await?;
    // A literal destination port 0 cannot identify a listener: binding port 0
    // asks the OS to choose an ephemeral port. Connecting here fails fast with
    // connection-refused without a picked-then-released port reuse race.
    let (mirror_addr, mirror_hits) = start_text_backend("MIRROR", vec![]).await?;

    let (port, mut qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("reverse-route.log"), |port| {
            format!(
                r#"upstreams:
- name: dead
  url: http://127.0.0.1:0
- name: live
  url: http://{live_addr}
- name: mirror
  url: http://{mirror_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - name: app
    streaming_requirement: preferred
    match:
      host:
      - reverse.local
      path:
      - /app/*
    resilience:
      retry:
        attempts: 2
        backoff_ms: 10
    timeout_ms: 1000
    mirrors:
    - percent: 100
      upstreams:
      - mirror
    target:
      type: upstream
      upstreams:
      - dead
      - live"#
            )
        })?;

    let client = test_client();
    let uri: hyper::Uri = format!("http://127.0.0.1:{port}/app/test").parse()?;
    let response = client
        .request(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("host", "reverse.local")
                .body(empty_body())?,
        )
        .await
        .with_context(|| {
            format!(
                "reverse request to 127.0.0.1:{port}; child status: {:?}{}",
                qpxd.child.try_wait(),
                qpxd.log_tail(),
            )
        })?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = collect_body(response.into_body()).await?;
    assert_eq!(&body[..], b"LIVE");
    assert_eq!(live_hits.load(Ordering::Relaxed), 1);
    wait_for_counter(&mirror_hits, 1).await?;
    Ok(())
}

#[tokio::test]
async fn reverse_reloads_valid_atomic_config_after_rejected_replacement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("reverse.yaml");
    let log = dir.path().join("qpxd.log");
    let state_dir = yaml_quote_path(&dir.path().join("state"));
    let config = |port, body| {
        format!(
            r#"state_dir: {state_dir}
runtime:
  worker_threads: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - match:
      path:
      - /
    target:
      type: local_response
      response:
        status: 200
        body: {body}"#
        )
    };
    let (port, mut qpxd) =
        spawn_qpxd_on_random_port(&cfg, log.clone(), |port| config(port, "before"))?;
    let client = test_client();
    let deadline = Duration::from_secs(5);
    let response_body = || async {
        timeout(deadline, async {
            let response = client
                .request(
                    Request::builder()
                        .uri(format!("http://127.0.0.1:{port}/"))
                        .body(empty_body())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            collect_body(response.into_body()).await
        })
        .await?
    };
    let replace = |contents: &str| -> Result<()> {
        let replacement = cfg.with_extension("tmp");
        fs::write(&replacement, contents)?;
        fs::rename(replacement, &cfg)?;
        Ok(())
    };

    assert_eq!(response_body().await?.as_ref(), b"before");
    replace("edges: [")?;
    timeout(deadline, async {
        while !fs::read_to_string(&log)?.contains("config reload parse failed") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .with_context(|| {
        format!(
            "qpxd did not observe the rejected config{}",
            qpxd.log_tail()
        )
    })??;
    assert_eq!(response_body().await?.as_ref(), b"before");

    replace(&config(port, "after"))?;
    timeout(deadline, async {
        loop {
            let body = response_body().await?;
            if body.as_ref() == b"after" {
                return Ok::<_, anyhow::Error>(());
            }
            assert_eq!(body.as_ref(), b"before");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| format!("qpxd did not apply the valid config{}", qpxd.log_tail()))??;
    assert!(qpxd.child.try_wait()?.is_none());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn reverse_retries_rejected_config_and_named_set_symlinks() -> Result<()> {
    use std::os::unix::fs::symlink;
    use std::path::Path;

    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let cfg = root.join("reverse.yaml");
    let log = root.join("qpxd.log");
    // Use different parent directories for the symlink and its targets.
    let targets = root.join("targets");
    fs::create_dir(&targets)?;
    symlink(targets.join("v1.yaml"), &cfg)?;
    let invalid = targets.join("invalid.yaml");
    fs::write(&invalid, "edges: [")?;
    let v2 = targets.join("v2.yaml");
    let paths = root.join("paths.txt");
    symlink("targets", root.join("alias"))?;
    let broken = targets.join("broken.txt");
    fs::write(&broken, [0xff])?;
    fs::write(targets.join("original.txt"), "/other")?;
    symlink(targets.join("original.txt"), &paths)?;
    let set_file = yaml_quote_path(&paths);
    let state_dir = yaml_quote_path(&root.join("state"));
    let config = |port, body| {
        format!(
            r#"state_dir: {state_dir}
security:
  named_sets:
  - name: paths
    type: string
    file: {set_file}
runtime:
  worker_threads: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - match:
      path: ['@paths']
    target:
      type: local_response
      response:
        status: 200
        body: repaired
  - match:
      path:
      - /
    target:
      type: local_response
      response:
        status: 200
        body: {body}"#
        )
    };
    let (port, mut qpxd) =
        spawn_qpxd_on_random_port(&cfg, log.clone(), |port| config(port, "before"))?;
    fs::write(&v2, config(port, "after"))?;
    let client = test_client();
    let deadline = Duration::from_secs(5);
    let response_body = || async {
        timeout(deadline, async {
            let response = client
                .request(
                    Request::builder()
                        .uri(format!("http://127.0.0.1:{port}/"))
                        .body(empty_body())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::OK);
            collect_body(response.into_body()).await
        })
        .await?
    };
    let repoint = |entry: &Path, target: &Path| -> Result<()> {
        let replacement = entry.with_extension("tmp");
        symlink(target, &replacement)?;
        fs::rename(replacement, entry)?;
        Ok(())
    };

    let wait_for_rejection = async |start: usize, message: &'static str| {
        timeout(deadline, async {
            while !fs::read_to_string(&log)?[start..].contains(message) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| format!("expected {message}{}", qpxd.log_tail()))?
    };
    let wait_for_body = async |old: &'static [u8], new: &'static [u8]| {
        timeout(deadline, async {
            loop {
                let body = response_body().await?;
                if body.as_ref() == new {
                    return Ok::<_, anyhow::Error>(());
                }
                assert_eq!(body.as_ref(), old);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .with_context(|| format!("qpxd did not apply the reload{}", qpxd.log_tail()))?
    };

    assert_eq!(response_body().await?.as_ref(), b"before");
    repoint(&cfg, &invalid)?;
    wait_for_rejection(0, "config reload parse failed").await?;
    assert_eq!(response_body().await?.as_ref(), b"before");
    repoint(&cfg, &v2)?;
    wait_for_body(b"before", b"after").await?;

    repoint(&paths, Path::new("alias/broken.txt"))?;
    wait_for_rejection(0, "failed to read named set paths").await?;
    assert_eq!(response_body().await?.as_ref(), b"after");
    fs::write(&broken, "/")?;
    wait_for_body(b"after", b"repaired").await?;

    // Wait for the missing-file reload, not the earlier UTF-8 rejection.
    let start = fs::read(&log)?.len();
    fs::remove_file(&broken)?;
    wait_for_rejection(start, "failed to read named set paths").await?;
    assert_eq!(response_body().await?.as_ref(), b"repaired");
    fs::write(&broken, "/other")?;
    wait_for_body(b"repaired", b"after").await?;
    assert!(qpxd.child.try_wait()?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn explicit_retry_budget_finances_retries_only_from_first_attempt_successes() -> Result<()> {
    let dir = temp_dir("qpxd-explicit-retry-budget")?;
    let cfg = dir.join("reverse-route.yaml");
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = StdTcpListener::bind(("127.0.0.1", 0)).context("bind backend")?;
    listener.set_nonblocking(true)?;
    let origin_addr = listener.local_addr()?;
    // Cold 503, four qualifying 200s, a 503 retried into a 200, then a 503
    // that must not be retried by the success of the preceding retry.
    let statuses = Arc::new([
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::OK,
        StatusCode::SERVICE_UNAVAILABLE,
    ]);
    let service_hits = hits.clone();
    let service = service_fn(move |_req| {
        let hits = service_hits.clone();
        let statuses = statuses.clone();
        async move {
            let idx = hits.fetch_add(1, Ordering::Relaxed);
            let status = statuses
                .get(idx)
                .copied()
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            Ok::<_, Infallible>(
                Response::builder()
                    .status(status)
                    .body(full_body("origin"))
                    .expect("response"),
            )
        }
    });
    spawn_http1_service(listener, service).await;

    let (port, mut qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("reverse-route.log"), |port| {
            format!(
                r#"upstreams:
- name: origin
  url: http://{origin_addr}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: reverse
  listen: 127.0.0.1:{port}
  routes:
  - name: app
    streaming_requirement: preferred
    match:
      host:
      - reverse.local
      path:
      - /app/*
    resilience:
      retry:
        attempts: 2
        backoff_ms: 0
        budget:
          retry_percent: 25
          burst_tokens: 4
    timeout_ms: 1000
    target:
      type: upstream
      upstreams:
      - origin"#
            )
        })?;

    let client = test_client();
    let uri: hyper::Uri = format!("http://127.0.0.1:{port}/app/test").parse()?;
    let mut request = || {
        let child = format!(
            "child status: {:?}{}",
            qpxd.child.try_wait(),
            qpxd.log_tail()
        );
        let client = &client;
        let uri = uri.clone();
        async move {
            client
                .request(
                    Request::builder()
                        .method("GET")
                        .uri(uri.clone())
                        .header("host", "reverse.local")
                        .body(empty_body())?,
                )
                .await
                .with_context(|| format!("reverse request to {port}; {child}"))
        }
    };

    let cold = request().await?;
    assert_eq!(cold.status(), StatusCode::SERVICE_UNAVAILABLE);
    collect_body(cold.into_body()).await?;
    wait_for_counter(&hits, 1).await?;
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    for expected_hits in 2..=5 {
        let success = request().await?;
        assert_eq!(success.status(), StatusCode::OK);
        collect_body(success.into_body()).await?;
        wait_for_counter(&hits, expected_hits).await?;
        assert_eq!(hits.load(Ordering::Relaxed), expected_hits);
    }

    let financed = request().await?;
    assert_eq!(financed.status(), StatusCode::OK);
    collect_body(financed.into_body()).await?;
    wait_for_counter(&hits, 7).await?;
    assert_eq!(hits.load(Ordering::Relaxed), 7);

    let unfunded = request().await?;
    assert_eq!(unfunded.status(), StatusCode::SERVICE_UNAVAILABLE);
    collect_body(unfunded.into_body()).await?;
    wait_for_counter(&hits, 8).await?;
    assert_eq!(hits.load(Ordering::Relaxed), 8);
    Ok(())
}
