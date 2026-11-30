use super::*;
use anyhow::anyhow;

pub(crate) async fn cache_contract() -> Result<()> {
    let dir = temp_dir("qpxd-http-rfc-cache")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)
        .with_context(|| format!("create state dir {}", state_dir.display()))?;

    // Origin server: returns cacheable responses for /cacheable, and Set-Cookie for /cookie.
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let (origin_addr, _origin_shutdown) = start_origin_server(origin_hits.clone()).await?;

    // HTTP cache backend: simple in-memory object store.
    let (cache_addr, _cache_shutdown, cache_store) = start_http_cache_backend().await?;

    let cfg_path = dir.join("qpxd-cache-forward.yaml");
    let (forward_port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg_path, dir.join("qpxd-cache-forward.log"), |port| {
            let state_dir_yaml = yaml_quote_path(&state_dir);
            format!(
                r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
  cache:
    enabled: true
    backend: http-cache
    namespace: contract
    default_ttl_secs: 60
    max_object_bytes: 1048576
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
caches:
- name: http-cache
  kind: http
  endpoint: http://{cache_addr}
  timeout_ms: 1500
  max_object_bytes: 1048576"#,
                state_dir_yaml = state_dir_yaml
            )
        })?;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{forward_port}").parse()?;

    // Cacheable path: first request is MISS and calls origin; second is HIT and does not.
    let origin_uri = format!("http://{origin_addr}/cacheable");
    let h1_req = format!("GET {origin_uri} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (_, headers1, _) = send_http1_and_read_response(proxy_addr, h1_req.as_bytes()).await?;
    assert_header_present_contains(&headers1, "cache-status", "fwd=miss");
    if origin_hits.load(Ordering::SeqCst) != 1 {
        return Err(anyhow!("expected exactly 1 origin hit after first request"));
    }
    // Lookup reads the authoritative variant index, which is published after
    // the body and metadata, so wait for that index before requesting a HIT.
    wait_for_cache_index_publications(cache_store.clone(), 1).await?;
    let (_, headers2, _) = send_http1_and_read_response(proxy_addr, h1_req.as_bytes()).await?;
    assert_header_present_contains(&headers2, "cache-status", "hit");
    if origin_hits.load(Ordering::SeqCst) != 1 {
        return Err(anyhow!("expected cache HIT to avoid origin"));
    }

    // Set-Cookie responses are not stored by default (RFC 9111 shared-cache safety).
    let cookie_uri = format!("http://{origin_addr}/cookie");
    let cookie_req = format!("GET {cookie_uri} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (_, headers3, _) = send_http1_and_read_response(proxy_addr, cookie_req.as_bytes()).await?;
    assert_header_present_contains(&headers3, "cache-status", "fwd=miss");
    let (_, headers4, _) = send_http1_and_read_response(proxy_addr, cookie_req.as_bytes()).await?;
    assert_header_present_contains(&headers4, "cache-status", "fwd=miss");
    if origin_hits.load(Ordering::SeqCst) < 3 {
        return Err(anyhow!(
            "expected Set-Cookie responses to bypass storage and hit origin twice"
        ));
    }

    // A client-supplied condition stays end-to-end. An origin 304 for that
    // condition must not be converted into a stale cached representation with
    // the origin's new metadata.
    let conditional_uri = format!("http://{origin_addr}/cacheable-etag");
    let prime_req = format!("GET {conditional_uri} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (prime_status, _, prime_body) =
        send_http1_and_read_response(proxy_addr, prime_req.as_bytes()).await?;
    if prime_status != hyper::StatusCode::OK || prime_body != b"STALE-A" {
        return Err(anyhow!(
            "expected stale ETag representation to be cached, got {prime_status:?} {prime_body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 2).await?;

    let client_condition_req = format!(
        "GET {conditional_uri} HTTP/1.1\r\nHost: {origin_addr}\r\nIf-None-Match: \"v2\"\r\n\r\n"
    );
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, client_condition_req.as_bytes()).await?;
    if status != hyper::StatusCode::NOT_MODIFIED || !body.is_empty() {
        return Err(anyhow!(
            "client condition must receive an empty 304, got {status:?} body={:?}",
            String::from_utf8_lossy(&body)
        ));
    }

    // A stale-while-revalidate cache refresh must be cache-owned even when the
    // triggering client sent its own condition. Otherwise an origin 304 for
    // the client's condition can refresh the stale cached representation as
    // though it were the origin's current one.
    let swr_uri = format!("http://{origin_addr}/swr-etag");
    let prime_req = format!("GET {swr_uri} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) = send_http1_and_read_response(proxy_addr, prime_req.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"STALE-A" {
        return Err(anyhow!(
            "expected stale SWR representation to be cached, got {status:?} {body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 3).await?;

    let swr_req =
        format!("GET {swr_uri} HTTP/1.1\r\nHost: {origin_addr}\r\nIf-None-Match: \"v2\"\r\n\r\n");

    // Retry a collapsed dispatch that did not start the background refresh.
    let mut refreshed = false;
    for _ in 0..3 {
        let (status, _, body) =
            send_http1_and_read_response(proxy_addr, swr_req.as_bytes()).await?;
        let accepted = (status == hyper::StatusCode::OK
            && (body == b"STALE-A" || body == b"FRESH-B"))
            || (status == hyper::StatusCode::NOT_MODIFIED && body.is_empty());
        if !accepted {
            return Err(anyhow!(
                "SWR client condition must not bypass the cached representation, got {status:?} {body:?}"
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            refreshed = cache_store
                .lock()
                .await
                .values()
                .any(|value| value.windows(7).any(|window| window == b"FRESH-B"));
            if refreshed {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if refreshed {
            break;
        }
    }
    if !refreshed {
        return Err(anyhow!(
            "background revalidation did not publish the origin's current body"
        ));
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (status, _, body) =
            send_http1_and_read_response(proxy_addr, prime_req.as_bytes()).await?;
        if status == hyper::StatusCode::OK && body == b"FRESH-B" {
            break;
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "cache must serve the refreshed origin body, got {status:?} body={:?}",
                String::from_utf8_lossy(&body)
            ));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    Ok(())
}
