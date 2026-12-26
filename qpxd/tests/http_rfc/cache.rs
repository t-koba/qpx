use super::*;
use anyhow::anyhow;

pub(crate) async fn cache_contract() -> Result<()> {
    let dir = temp_dir("qpxd-http-rfc-cache")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)
        .with_context(|| format!("create state dir {}", state_dir.display()))?;

    // Origin server: returns cacheable responses for /cacheable, and Set-Cookie for /cookie.
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_requests: OriginRequestLog = Arc::new(Mutex::new(Vec::new()));
    let (origin_addr, _origin_shutdown) =
        start_origin_server(origin_hits.clone(), origin_requests.clone()).await?;

    // HTTP cache backend: simple in-memory object store.
    let (cache_addr, _cache_shutdown, cache_store) = start_http_cache_backend().await?;

    let cfg_path = dir.join("qpxd-cache-forward.yaml");
    let (forward_port, qpxd) =
        spawn_qpxd_on_random_port(&cfg_path, dir.join("qpxd-cache-forward.log"), |port| {
            let state_dir_yaml = yaml_quote_path(&state_dir);
            format!(
                r#"upstreams:
- name: refresh-proxy
  url: http://{origin_addr}
  resilience:
    max_upstream_concurrency: 1
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules:
  - name: refresh-through-proxy
    match:
      path: ["/swr-etag"]
    action:
      type: proxy
      upstream: refresh-proxy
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
    // Only the proxy serves this target. Re-selecting while the foreground
    // holds its sole permit would fail and must never cause a direct fetch.
    let swr_uri = "http://127.0.0.1:9/swr-etag";
    let prime_req = format!("GET {swr_uri} HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n");
    let (status, _, body) = send_http1_and_read_response(proxy_addr, prime_req.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"STALE-A" {
        return Err(anyhow!(
            "expected stale SWR representation to be cached, got {status:?} {body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 3).await?;

    let swr_req =
        format!("GET {swr_uri} HTTP/1.1\r\nHost: 127.0.0.1:9\r\nIf-None-Match: \"v2\"\r\n\r\n");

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

    // No-Vary-Search permits a fresh response to satisfy an equivalent
    // query, but RFC 9111 scopes validation metadata to the same target URI.
    // A stale candidate for ref=a therefore cannot contribute validators when
    // the cache forwards the alternate ref=b target.
    let foreground_a = format!("http://{origin_addr}/nvs-foreground?id=1&ref=a");
    let foreground_b = format!("http://{origin_addr}/nvs-foreground?id=1&ref=b");
    let foreground_prime = format!("GET {foreground_a} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, foreground_prime.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"FOREGROUND-A" {
        return Err(anyhow!(
            "failed to prime No-Vary-Search entry: {status:?} {body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 4).await?;

    let hits_after_prime = origin_hits.load(Ordering::SeqCst);
    let foreground_equivalent = format!("http://{origin_addr}/nvs-foreground?id=1&ref=c");
    let equivalent_request =
        format!("GET {foreground_equivalent} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, headers, body) =
        send_http1_and_read_response(proxy_addr, equivalent_request.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"FOREGROUND-A" {
        return Err(anyhow!(
            "fresh equivalent query did not reuse its stored response: {status:?} {body:?}"
        ));
    }
    assert_header_present_contains(&headers, "cache-status", "hit");
    if origin_hits.load(Ordering::SeqCst) != hits_after_prime {
        return Err(anyhow!(
            "fresh equivalent query unexpectedly reached origin"
        ));
    }

    let foreground_request = format!(
        "GET {foreground_b} HTTP/1.1\r\nHost: {origin_addr}\r\nCache-Control: no-cache\r\n\r\n"
    );
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, foreground_request.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"FOREGROUND-B" {
        return Err(anyhow!(
            "alternate foreground request was wrong: {status:?} {body:?}"
        ));
    }
    let foreground_record = origin_requests
        .lock()
        .await
        .iter()
        .rev()
        .find(|record| record.target == "/nvs-foreground?id=1&ref=b")
        .cloned();
    let Some(foreground_record) = foreground_record else {
        return Err(anyhow!("origin did not receive alternate foreground URI"));
    };
    if foreground_record.if_none_match.is_some() || foreground_record.if_modified_since.is_some() {
        return Err(anyhow!(
            "alternate foreground URI inherited validators from another target: {foreground_record:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 5).await?;

    let background_a = format!("http://{origin_addr}/nvs-background?id=1&ref=a");
    let background_b = format!("http://{origin_addr}/nvs-background?id=1&ref=b");
    let background_prime = format!("GET {background_a} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, background_prime.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"BACKGROUND-A" {
        return Err(anyhow!(
            "failed to prime background No-Vary-Search entry: {status:?} {body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 6).await?;

    let background_request = format!("GET {background_b} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, background_request.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"BACKGROUND-A" {
        return Err(anyhow!(
            "stale-while-revalidate should serve the permitted old equivalent response: {status:?} {body:?}"
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut background_record = None;
    while Instant::now() < deadline {
        background_record = origin_requests
            .lock()
            .await
            .iter()
            .rev()
            .find(|record| record.target == "/nvs-background?id=1&ref=b")
            .cloned();
        if background_record.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let Some(background_record) = background_record else {
        return Err(anyhow!(
            "background refresh did not request the alternate URI"
        ));
    };
    if background_record.if_none_match.is_some() || background_record.if_modified_since.is_some() {
        return Err(anyhow!(
            "alternate background URI inherited validators from another target: {background_record:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 7).await?;

    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, background_request.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"BACKGROUND-B" {
        return Err(anyhow!(
            "background refresh did not cache the alternate response: {status:?} {body:?}"
        ));
    }

    let stale_a = format!("http://{origin_addr}/nvs-stale-if-error?id=1&ref=a");
    let stale_b = format!("http://{origin_addr}/nvs-stale-if-error?id=1&ref=b");
    let stale_prime = format!("GET {stale_a} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, stale_prime.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"STALE-FALLBACK-A" {
        return Err(anyhow!(
            "failed to prime stale-if-error No-Vary-Search entry: {status:?} {body:?}"
        ));
    }
    if let Err(error) = wait_for_indexed_cached_body(cache_store.clone(), b"STALE-FALLBACK-A").await
    {
        return Err(anyhow!("{error}{}", qpxd.log_tail()));
    }

    let stale_request = format!("GET {stale_b} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, stale_request.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"STALE-FALLBACK-A" {
        return Err(anyhow!(
            "eligible alternate-URI stale-if-error fallback was not served: {status:?} {body:?}"
        ));
    }
    let stale_record = origin_requests
        .lock()
        .await
        .iter()
        .rev()
        .find(|record| record.target == "/nvs-stale-if-error?id=1&ref=b")
        .cloned();
    let Some(stale_record) = stale_record else {
        return Err(anyhow!(
            "origin did not receive alternate stale-if-error URI"
        ));
    };
    if stale_record.if_none_match.is_some() || stale_record.if_modified_since.is_some() {
        return Err(anyhow!(
            "alternate stale-if-error URI inherited validators from another target: {stale_record:?}"
        ));
    }

    // A foreground 304 for an alternate URI is valid only when it answers the
    // client's own condition. It must pass through, not refresh the cached
    // response for ref=a. A later exact-URI 304 must still use ref=a's ETag.
    let foreground_304_a = format!("http://{origin_addr}/nvs-foreground-304?id=1&ref=a");
    let foreground_304_b = format!("http://{origin_addr}/nvs-foreground-304?id=1&ref=b");
    let foreground_304_prime =
        format!("GET {foreground_304_a} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, foreground_304_prime.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"FOREGROUND-304-A" {
        return Err(anyhow!(
            "failed to prime foreground 304 candidate: {status:?} {body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 9).await?;

    // Model a client that actually holds ref=b's validator: obtain the selected
    // representation directly from the origin, without touching qpx's ref=a cache entry.
    let foreground_client_prime = format!(
        "GET /nvs-foreground-304?id=1&ref=b HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
    );
    let (client_prime_status, client_prime_headers, client_prime_body) =
        send_http1_and_read_response(origin_addr, foreground_client_prime.as_bytes()).await?;
    if client_prime_status != hyper::StatusCode::OK || client_prime_body != b"FOREGROUND-304-B" {
        return Err(anyhow!(
            "failed to obtain ref=b's selected representation from origin: {client_prime_status:?} {client_prime_body:?}"
        ));
    }
    let foreground_client_etag = client_prime_headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
        .map(|(_, value)| value.clone())
        .ok_or_else(|| anyhow!("ref=b origin response did not provide an ETag"))?;
    if foreground_client_etag != "\"foreground-304-b\"" {
        return Err(anyhow!(
            "unexpected ref=b origin validator: {foreground_client_etag:?}"
        ));
    }
    assert_header_present_contains(&client_prime_headers, "no-vary-search", "params=()");

    let foreground_304_request = format!(
        "GET {foreground_304_b} HTTP/1.1\r\nHost: {origin_addr}\r\nCache-Control: no-cache\r\nIf-None-Match: {foreground_client_etag}\r\n\r\n"
    );
    let (status, headers, body) =
        send_http1_and_read_response(proxy_addr, foreground_304_request.as_bytes()).await?;
    if status != hyper::StatusCode::NOT_MODIFIED || !body.is_empty() {
        return Err(anyhow!(
            "alternate foreground client condition must receive the origin 304: {status:?} {body:?}"
        ));
    }
    assert_header_present_contains(&headers, "etag", &foreground_client_etag);
    assert_header_present_contains(&headers, "no-vary-search", "params=()");
    let foreground_304_record = origin_requests
        .lock()
        .await
        .iter()
        .rev()
        .find(|record| record.target == "/nvs-foreground-304?id=1&ref=b")
        .cloned();
    let Some(foreground_304_record) = foreground_304_record else {
        return Err(anyhow!("origin did not receive foreground alternate URI"));
    };
    if foreground_304_record.status != hyper::StatusCode::NOT_MODIFIED
        || foreground_304_record.if_none_match.as_deref() != Some(foreground_client_etag.as_str())
        || foreground_304_record.if_modified_since.is_some()
    {
        return Err(anyhow!(
            "alternate foreground 304 did not use only the client's validator: {foreground_304_record:?}"
        ));
    }

    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, foreground_304_prime.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"FOREGROUND-304-A" {
        return Err(anyhow!(
            "alternate foreground 304 changed the ref=a cache entry: {status:?} {body:?}"
        ));
    }
    let foreground_exact_304 = origin_requests
        .lock()
        .await
        .iter()
        .rev()
        .find(|record| {
            record.target == "/nvs-foreground-304?id=1&ref=a" && record.if_none_match.is_some()
        })
        .cloned();
    let Some(foreground_exact_304) = foreground_exact_304 else {
        return Err(anyhow!(
            "alternate 304 renewed the candidate instead of exact-URI validation"
        ));
    };
    if foreground_exact_304.status != hyper::StatusCode::NOT_MODIFIED
        || foreground_exact_304.if_none_match.as_deref() != Some("\"foreground-304-a\"")
    {
        return Err(anyhow!(
            "exact-URI foreground revalidation used the wrong validator: {foreground_exact_304:?}"
        ));
    }

    // The background revalidation of ref=b is unconditional by design because
    // qpx cannot source ref=a's validator for it. Inject an unsolicited 304 to
    // cover the defensive dispatch guard, then prove ref=a remains stale and
    // its own validator is used on the next background refresh.
    let background_304_a = format!("http://{origin_addr}/nvs-background-304?id=1&ref=a");
    let background_304_b = format!("http://{origin_addr}/nvs-background-304?id=1&ref=b");
    let background_304_prime =
        format!("GET {background_304_a} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, background_304_prime.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"BACKGROUND-304-A" {
        return Err(anyhow!(
            "failed to prime background 304 candidate: {status:?} {body:?}"
        ));
    }
    wait_for_cache_index_publications(cache_store.clone(), 10).await?;

    let background_304_request =
        format!("GET {background_304_b} HTTP/1.1\r\nHost: {origin_addr}\r\n\r\n");
    let (status, _, body) =
        send_http1_and_read_response(proxy_addr, background_304_request.as_bytes()).await?;
    if status != hyper::StatusCode::OK || body != b"BACKGROUND-304-A" {
        return Err(anyhow!(
            "background alternate lookup did not serve the stale equivalent response: {status:?} {body:?}"
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut background_304_record = None;
    while Instant::now() < deadline {
        background_304_record = origin_requests
            .lock()
            .await
            .iter()
            .rev()
            .find(|record| record.target == "/nvs-background-304?id=1&ref=b")
            .cloned();
        if background_304_record.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let Some(background_304_record) = background_304_record else {
        return Err(anyhow!(
            "background revalidation did not request alternate URI"
        ));
    };
    if background_304_record.status != hyper::StatusCode::NOT_MODIFIED
        || background_304_record.if_none_match.is_some()
        || background_304_record.if_modified_since.is_some()
    {
        return Err(anyhow!(
            "alternate background 304 was not an unsolicited response to an unconditional request: {background_304_record:?}"
        ));
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut background_exact_304 = None;
    while Instant::now() < deadline {
        let (status, _, body) =
            send_http1_and_read_response(proxy_addr, background_304_prime.as_bytes()).await?;
        if status != hyper::StatusCode::OK || body != b"BACKGROUND-304-A" {
            return Err(anyhow!(
                "background alternate 304 changed the ref=a cache entry: {status:?} {body:?}"
            ));
        }
        background_exact_304 = origin_requests
            .lock()
            .await
            .iter()
            .rev()
            .find(|record| {
                record.target == "/nvs-background-304?id=1&ref=a"
                    && record.if_none_match.as_deref() == Some("\"background-304-a\"")
            })
            .cloned();
        if background_exact_304.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let Some(background_exact_304) = background_exact_304 else {
        return Err(anyhow!(
            "alternate background 304 renewed the candidate or exact-URI refresh did not start"
        ));
    };
    if background_exact_304.status != hyper::StatusCode::NOT_MODIFIED {
        return Err(anyhow!(
            "exact-URI background revalidation did not receive a 304: {background_exact_304:?}"
        ));
    }

    Ok(())
}
