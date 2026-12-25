#![cfg(all(feature = "http3", feature = "tls-rustls"))]

#[path = "../cert_support/mod.rs"]
mod cert_support;
#[path = "../collect_body_support/mod.rs"]
mod collect_body_support;
#[path = "../common/mod.rs"]
pub mod common;
#[path = "../empty_body_support/mod.rs"]
mod empty_body_support;
#[path = "../full_body_support/mod.rs"]
mod full_body_support;
#[path = "../h3_client_support/mod.rs"]
mod h3_client_support;
#[path = "../http1_support/mod.rs"]
mod http1_support;
use http1_support::{read_until, serve_http1_capture_once, websocket_accept_for_request};
#[path = "../http1_service_shutdown_support/mod.rs"]
mod http1_service_shutdown_support;
#[path = "../http2_client_support/mod.rs"]
mod http2_client_support;
#[path = "../yaml_support/mod.rs"]
mod yaml_support;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::{Buf, Bytes};
use cert_support::write_self_signed_cert;
use collect_body_support::collect_body;
use common::{spawn_qpxd_on_random_port, temp_dir};
use empty_body_support::empty_body;
use full_body_support::full_body;
use h3_client_support::{build_h3_test_client_config, build_quinn_client_endpoint};
use http_body_util::combinators::BoxBody;
use http1_service_shutdown_support::spawn_http1_service_with_shutdown;
use http2_client_support::handshake_http2;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};
use tokio::time::{Instant, timeout};
use yaml_support::yaml_quote_path;

type TestBody = BoxBody<Bytes, std::convert::Infallible>;

#[derive(Clone, Debug)]
struct OriginRequestRecord {
    target: String,
    if_none_match: Option<String>,
    if_modified_since: Option<String>,
    status: StatusCode,
}

type OriginRequestLog = Arc<Mutex<Vec<OriginRequestRecord>>>;

#[derive(Deserialize)]
struct BatchGetRequest {
    keys: Vec<String>,
}

#[derive(Serialize)]
struct BatchGetResponse {
    values: Vec<Option<String>>,
}

#[derive(Deserialize)]
struct TestVariantIndex {
    variants: Vec<String>,
}

#[derive(Deserialize)]
struct TestSearchIndex {
    members: Vec<TestSearchMember>,
}

#[derive(Deserialize)]
struct TestSearchMember {
    variant: String,
}

/// HTTP and related RFC contract tests.
///
/// Scope: provides black-box e2e/contract tests that detect regressions in
/// qpxd's implemented RFC compliance points (see docs/http-rfc-compliance.md).
mod cache;
mod hop_via;
mod http1;
mod http2;
mod http3;
mod tunnel_websocket;
use cache::cache_contract;
use hop_via::hop_by_hop_and_via_contract;
use http1::{
    http11_absolute_form_empty_options_uses_asterisk, http11_absolute_form_target_authority_wins,
    http11_content_length_is_emitted_as_one_canonical_value, http11_validation_cases,
};
use http2::{http2_h2c_contract, http2_tls_alpn_contract};
use http3::http3_reverse_terminate_smoke;
use tunnel_websocket::{connect_tunnel_contract, websocket_upgrade_contract};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_rfc_contract() -> Result<()> {
    http_rfc_contract_inner().await
}

async fn http_rfc_contract_inner() -> Result<()> {
    qpx_core::tls::init_rustls_crypto_provider()?;
    // --- Scenario 1: HTTP/1.1 forward proxy semantics (RFC 9110/9112 + 6455) ---
    {
        let dir = temp_dir("qpxd-http-rfc-forward")?;
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir)
            .with_context(|| format!("create state dir {}", state_dir.display()))?;

        let cfg_path = dir.join("qpxd-forward.yaml");
        let (forward_port, _qpxd) =
            spawn_qpxd_on_random_port(&cfg_path, dir.join("qpxd-forward.log"), |port| {
                let state_dir_yaml = yaml_quote_path(&state_dir);
                format!(
                    r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                    state_dir_yaml = state_dir_yaml
                )
            })?;

        // RFC 9112: Host-field syntax and message framing checks.
        http11_validation_cases(forward_port).await?;
        // Absolute-form routing and outgoing Host use the request-target authority, not the received Host.
        http11_absolute_form_target_authority_wins(forward_port).await?;
        // Empty-path absolute-form OPTIONS is forwarded as asterisk-form by the final proxy.
        http11_absolute_form_empty_options_uses_asterisk(forward_port).await?;
        http11_content_length_is_emitted_as_one_canonical_value(forward_port).await?;

        // RFC 9110: hop-by-hop header stripping + Via, and RFC 9110 section 11.7 proxy creds not forwarded.
        hop_by_hop_and_via_contract(forward_port).await?;

        // RFC 9110 CONNECT (authority-form) + successful CONNECT no-body framing.
        connect_tunnel_contract(forward_port).await?;

        // RFC 6455 WebSocket upgrade: preserve upgrade hop-by-hop pair and tunnel upgraded bytes.
        websocket_upgrade_contract(forward_port).await?;
    }

    // RFC 9112: preserve/reconstruct empty-path OPTIONS as absolute-form across proxy
    // hops so the final proxy can forward the required asterisk-form target.
    http1::http11_upstream_proxy_receives_absolute_form().await?;
    http1::http11_asterisk_options_reconstructs_target_for_upstream_proxy().await?;

    // --- Scenario 2: RFC 9111 caching (forward listener, HTTP cache backend) ---
    cache_contract().await?;

    // --- Scenario 3: RFC 9113 HTTP/2 (h2c prior knowledge, reverse + transparent) ---
    http2_h2c_contract().await?;

    // --- Scenario 4: RFC 9113 HTTP/2 over TLS (ALPN h2), reverse ---
    http2_tls_alpn_contract().await?;

    // --- Scenario 5: RFC 9114 HTTP/3 terminate smoke (reverse) ---
    http3_reverse_terminate_smoke().await?;

    Ok(())
}
async fn read_at_least(
    stream: &mut TcpStream,
    mut already: Vec<u8>,
    want_len: usize,
    timeout_dur: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout_dur;
    let mut tmp = [0u8; 1024];
    while already.len() < want_len && Instant::now() < deadline {
        let n = match timeout(Duration::from_millis(200), stream.read(&mut tmp)).await {
            Ok(read) => read?,
            Err(_) => continue,
        };
        if n == 0 {
            break;
        }
        already.extend_from_slice(&tmp[..n]);
    }
    if already.len() < want_len {
        return Err(anyhow!("deadline has elapsed"));
    }
    Ok(already)
}

async fn assert_status(addr: SocketAddr, req: String, expected: u16) -> Result<()> {
    let (status, _headers, _rest) = send_http1_and_read_head(addr, req.as_bytes()).await?;
    if status != expected {
        return Err(anyhow!(
            "unexpected status for request (expected={expected} got={status})\n--- request ---\n{req}\n-------------"
        ));
    }
    Ok(())
}

type Http1Head = (u16, Vec<(String, String)>, Vec<u8>);

/// The body length a response head declares.
///
/// The head is a list of raw header lines rather than a header map, so its
/// named values are handed to the owner, which finds the field's own values
/// and owns the member grammar and the conflict rule. A head that declares
/// no length, or one the owner refuses, declares no length here.
fn declared_content_length(headers: &[(String, String)]) -> usize {
    let named = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    qpx_core::http_content_length::declared_content_length_in_named_values(named)
        .ok()
        .flatten()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
}

async fn send_http1_and_read_head(addr: SocketAddr, request_bytes: &[u8]) -> Result<Http1Head> {
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .context("connect timed out")??;
    stream.write_all(request_bytes).await?;
    stream.flush().await?;
    read_http1_head(&mut stream).await
}

async fn send_http1_and_read_response(addr: SocketAddr, request_bytes: &[u8]) -> Result<Http1Head> {
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .context("connect timed out")??;
    stream.write_all(request_bytes).await?;
    stream.flush().await?;
    let (status, headers, mut body) = read_http1_head(&mut stream).await?;
    if headers.iter().any(|(name, value)| {
        name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
    }) {
        body = read_http1_chunked_body(&mut stream, body).await?;
        return Ok((status, headers, body));
    }
    let content_length = declared_content_length(&headers);
    while body.len() < content_length {
        let need = content_length - body.len();
        let mut chunk = vec![0u8; need.min(2048)];
        let read = timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .context("body read timed out")??;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok((status, headers, body))
}

async fn read_http1_chunked_body(stream: &mut TcpStream, mut buf: Vec<u8>) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = loop {
            if let Some(rel) = find_crlf(&buf[pos..]) {
                break pos + rel;
            }
            read_more_http1_body(stream, &mut buf).await?;
        };
        let size_line = std::str::from_utf8(&buf[pos..line_end]).context("chunk size utf8")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).context("chunk size parse")?;
        pos = line_end + 2;
        while buf.len().saturating_sub(pos) < size + 2 {
            read_more_http1_body(stream, &mut buf).await?;
        }
        decoded.extend_from_slice(&buf[pos..pos + size]);
        pos += size;
        if buf.get(pos..pos + 2) != Some(b"\r\n") {
            return Err(anyhow!("chunk payload missing trailing CRLF"));
        }
        pos += 2;
        if size == 0 {
            return Ok(decoded);
        }
        if pos > 8192 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

async fn read_more_http1_body(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0u8; 2048];
    let read = timeout(Duration::from_secs(3), stream.read(&mut chunk))
        .await
        .context("body read timed out")??;
    if read == 0 {
        return Err(anyhow!("unexpected EOF while reading HTTP/1 body"));
    }
    buf.extend_from_slice(&chunk[..read]);
    Ok(())
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn read_http1_head(stream: &mut TcpStream) -> Result<Http1Head> {
    let buf = read_until(stream, b"\r\n\r\n", 128 * 1024, Duration::from_secs(3)).await?;
    parse_http1_head(&buf)
}

fn parse_http1_head(buf: &[u8]) -> Result<Http1Head> {
    let s = String::from_utf8_lossy(buf);
    let Some(idx) = s.find("\r\n\r\n") else {
        return Err(anyhow!("missing header delimiter"));
    };
    let (head, rest) = buf.split_at(idx + 4);
    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("invalid status line: {status_line:?}"))?
        .parse::<u16>()
        .context("parse status code")?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Ok((code, headers, rest.to_vec()))
}

fn assert_header_absent(headers: &[(String, String)], name: &str) {
    let name = name.to_ascii_lowercase();
    assert!(
        headers.iter().all(|(k, _)| k != &name),
        "unexpected header present: {name}\nheaders={headers:?}"
    );
}

fn assert_header_present(headers: &[(String, String)], name: &str) {
    let name = name.to_ascii_lowercase();
    assert!(
        headers.iter().any(|(k, _)| k == &name),
        "expected header missing: {name}\nheaders={headers:?}"
    );
}

fn assert_header_present_contains(headers: &[(String, String)], name: &str, needle: &str) {
    let name = name.to_ascii_lowercase();
    let needle = needle.to_ascii_lowercase();
    let values = headers
        .iter()
        .filter(|(k, _)| k == &name)
        .map(|(_, v)| v.to_ascii_lowercase())
        .collect::<Vec<_>>();
    assert!(
        values.iter().any(|v| v.contains(&needle)),
        "expected header {name} to contain {needle:?}, got {values:?}"
    );
}

async fn serve_tcp_echo_once() -> Result<(SocketAddr, oneshot::Receiver<Vec<u8>>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("bind tcp")?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = run_tcp_echo_once(listener, tx).await;
    });
    Ok((addr, rx))
}

async fn run_tcp_echo_once(listener: TcpListener, tx: oneshot::Sender<Vec<u8>>) -> Result<()> {
    let (mut stream, _) = listener.accept().await?;
    let mut buf = [0u8; 64];
    let n = timeout(Duration::from_secs(3), stream.read(&mut buf)).await??;
    let received = buf[..n].to_vec();
    let _ = tx.send(received.clone());
    if received == b"ping" {
        stream.write_all(b"pong").await?;
    } else {
        stream.write_all(&received).await?;
    }
    let _ = stream.shutdown().await;
    Ok(())
}

async fn serve_websocket_origin_once() -> Result<(
    SocketAddr,
    oneshot::Receiver<Vec<u8>>,
    oneshot::Receiver<Vec<u8>>,
)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("bind tcp")?;
    let addr = listener.local_addr()?;
    let (captured_tx, captured_rx) = oneshot::channel();
    let (upgraded_tx, upgraded_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = run_websocket_origin_once(listener, captured_tx, upgraded_tx).await;
    });
    Ok((addr, captured_rx, upgraded_rx))
}

async fn run_websocket_origin_once(
    listener: TcpListener,
    captured_tx: oneshot::Sender<Vec<u8>>,
    upgraded_tx: oneshot::Sender<Vec<u8>>,
) -> Result<()> {
    let (mut stream, _) = listener.accept().await?;
    let req = read_until(&mut stream, b"\r\n\r\n", 128 * 1024, Duration::from_secs(3)).await?;
    let accept = websocket_accept_for_request(&req)?;
    let _ = captured_tx.send(req);

    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
Connection: Upgrade\r\n\
Upgrade: websocket\r\n\
Sec-WebSocket-Accept: {accept}\r\n\
\r\n"
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = [0u8; 128];
    let n = timeout(Duration::from_secs(3), stream.read(&mut buf)).await??;
    let received = buf[..n].to_vec();
    let _ = upgraded_tx.send(received);
    stream.write_all(b"server-bytes").await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn start_origin_server(
    hits: Arc<AtomicUsize>,
    requests: OriginRequestLog,
) -> Result<(SocketAddr, oneshot::Sender<()>)> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
        let hits = hits.clone();
        let requests = requests.clone();
        async move { Ok::<_, std::convert::Infallible>(handle_origin(req, hits, requests).await) }
    });
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    spawn_http1_service_with_shutdown(listener, service, shutdown_rx);
    Ok((addr, shutdown_tx))
}

async fn handle_origin(
    req: Request<hyper::body::Incoming>,
    hits: Arc<AtomicUsize>,
    requests: OriginRequestLog,
) -> Response<TestBody> {
    hits.fetch_add(1, Ordering::SeqCst);
    let target = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(req.uri().path())
        .to_owned();
    let if_none_match = req
        .headers()
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let if_modified_since = req
        .headers()
        .get("if-modified-since")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let response = match req.uri().path() {
        "/cacheable" => Response::builder()
            .status(StatusCode::OK)
            .header("cache-control", "public, max-age=60")
            .body(full_body("CACHEABLE"))
            .unwrap(),
        "/cookie" => Response::builder()
            .status(StatusCode::OK)
            .header("cache-control", "public, max-age=60")
            .header("vary", "cookie")
            .header("set-cookie", "sid=abc; Path=/; HttpOnly")
            .body(full_body("COOKIE"))
            .unwrap(),
        "/cacheable-etag" => {
            let condition = req
                .headers()
                .get("if-none-match")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            if condition.contains("\"v2\"") {
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header("cache-control", "public, max-age=0")
                    .header("etag", "\"v2\"")
                    .body(full_body(""))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=0")
                    .header("etag", "\"v1\"")
                    .body(full_body("STALE-A"))
                    .unwrap()
            }
        }
        "/nvs-foreground" | "/nvs-background" => {
            let query = req.uri().query().unwrap_or("");
            let background = req.uri().path() == "/nvs-background";
            let alternate = query.split('&').any(|part| part == "ref=b");
            match (background, alternate) {
                (false, false) => Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=60")
                    .header("etag", "\"foreground-a\"")
                    .header("no-vary-search", r#"params=("ref")"#)
                    .body(full_body("FOREGROUND-A"))
                    .unwrap(),
                (false, true) => Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=60")
                    .header("etag", "\"foreground-b\"")
                    .header("no-vary-search", "params=()")
                    .body(full_body("FOREGROUND-B"))
                    .unwrap(),
                (true, false) => Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        "cache-control",
                        "public, max-age=0, stale-while-revalidate=60",
                    )
                    .header("etag", "\"background-a\"")
                    .header("no-vary-search", r#"params=("ref")"#)
                    .body(full_body("BACKGROUND-A"))
                    .unwrap(),
                (true, true) => Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=60")
                    .header("etag", "\"background-b\"")
                    .header("no-vary-search", "params=()")
                    .body(full_body("BACKGROUND-B"))
                    .unwrap(),
            }
        }
        "/nvs-foreground-304" => {
            let alternate = req
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .any(|part| part == "ref=b");
            let (etag, cache_control, no_vary_search, body) = if alternate {
                (
                    "\"foreground-304-b\"",
                    "public, max-age=60",
                    "params=()",
                    "FOREGROUND-304-B",
                )
            } else {
                (
                    "\"foreground-304-a\"",
                    "public, max-age=0",
                    r#"params=("ref")"#,
                    "FOREGROUND-304-A",
                )
            };
            let condition = req
                .headers()
                .get("if-none-match")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let (status, body) = if condition == etag {
                (StatusCode::NOT_MODIFIED, "")
            } else {
                (StatusCode::OK, body)
            };
            Response::builder()
                .status(status)
                .header("cache-control", cache_control)
                .header("etag", etag)
                .header("no-vary-search", no_vary_search)
                .body(full_body(body))
                .unwrap()
        }
        "/nvs-background-304" => {
            let alternate = req
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .any(|part| part == "ref=b");
            let condition = req
                .headers()
                .get("if-none-match")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            if alternate {
                // Deliberately inject an unsolicited 304 for the unconditional
                // alternate-URI background fetch. This fault path verifies
                // that qpx never applies the response to another URI's entry.
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header("cache-control", "public, max-age=60")
                    .header("etag", "\"background-304-b\"")
                    .header("no-vary-search", "params=()")
                    .body(full_body(""))
                    .unwrap()
            } else if condition == "\"background-304-a\"" {
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(
                        "cache-control",
                        "public, max-age=0, stale-while-revalidate=60",
                    )
                    .header("etag", "\"background-304-a\"")
                    .header("no-vary-search", r#"params=("ref")"#)
                    .body(full_body(""))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        "cache-control",
                        "public, max-age=0, stale-while-revalidate=60",
                    )
                    .header("etag", "\"background-304-a\"")
                    .header("no-vary-search", r#"params=("ref")"#)
                    .body(full_body("BACKGROUND-304-A"))
                    .unwrap()
            }
        }
        "/nvs-stale-if-error" => {
            if req
                .uri()
                .query()
                .unwrap_or("")
                .split('&')
                .any(|part| part == "ref=b")
            {
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(full_body("ORIGIN-ERROR"))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=0, stale-if-error=60")
                    .header("etag", "\"nvs-stale\"")
                    .header("no-vary-search", r#"params=("ref")"#)
                    .body(full_body("STALE-FALLBACK-A"))
                    .unwrap()
            }
        }
        "/swr-etag" => {
            let condition = req
                .headers()
                .get("if-none-match")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            if condition.contains("\"v2\"") {
                // A client condition that matches the origin's current
                // representation. A cache-owned background revalidation must
                // never be confused by this response.
                Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header("cache-control", "public, max-age=60")
                    .header("etag", "\"v2\"")
                    .body(full_body(""))
                    .unwrap()
            } else if condition.contains("\"v1\"") {
                // The cached validator: the origin's real current body.
                Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=60")
                    .header("etag", "\"v2\"")
                    .body(full_body("FRESH-B"))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        "cache-control",
                        "public, max-age=0, stale-while-revalidate=60",
                    )
                    .header("etag", "\"v1\"")
                    .body(full_body("STALE-A"))
                    .unwrap()
            }
        }
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(full_body("not found"))
            .unwrap(),
    };
    requests.lock().await.push(OriginRequestRecord {
        target,
        if_none_match,
        if_modified_since,
        status: response.status(),
    });
    response
}

type TestCacheStore = Arc<Mutex<HashMap<String, Vec<u8>>>>;

async fn start_http_cache_backend() -> Result<(SocketAddr, oneshot::Sender<()>, TestCacheStore)> {
    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let service_store = store.clone();
    let leases: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let service_leases = leases.clone();
    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
        let store = service_store.clone();
        let leases = service_leases.clone();
        async move { Ok::<_, std::convert::Infallible>(handle_cache_backend(req, store, leases).await) }
    });
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    spawn_http1_service_with_shutdown(listener, service, shutdown_rx);
    Ok((addr, shutdown_tx, store))
}

async fn wait_for_cache_index_publications(
    store: TestCacheStore,
    min_indices: usize,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let indices = store
            .lock()
            .await
            .keys()
            .filter(|key| {
                key.rsplit('/')
                    .next()
                    .is_some_and(|suffix| suffix.starts_with("idx:"))
            })
            .count();
        if indices >= min_indices {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(anyhow!("timed out waiting for cache writeback"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until the exact body is referenced by both its primary variant
/// index and the No-Vary-Search index used by the alternate request.
async fn wait_for_indexed_cached_body(store: TestCacheStore, body: &[u8]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (published, diagnostic) = {
            let store = store.lock().await;
            let mut body_keys: Vec<_> = store
                .iter()
                .filter(|(key, value)| {
                    key.ends_with(":body") && value.windows(body.len()).any(|window| window == body)
                })
                .map(|(key, _)| key.clone())
                .collect();
            body_keys.sort();

            let mut primary_variants = Vec::new();
            for (index_key, raw) in store.iter() {
                let Some((namespace, _)) = index_key.rsplit_once("/idx:") else {
                    continue;
                };
                let Ok(index) = serde_json::from_slice::<TestVariantIndex>(raw) else {
                    continue;
                };
                for variant in index.variants {
                    let body_key = format!("{namespace}/{variant}:body");
                    if body_keys.binary_search(&body_key).is_ok() {
                        primary_variants.push(format!("{namespace}/{variant}"));
                    }
                }
            }
            primary_variants.sort();
            primary_variants.dedup();

            let mut search_variants = Vec::new();
            for (index_key, raw) in store.iter() {
                let Some((namespace, index_name)) = index_key.rsplit_once('/') else {
                    continue;
                };
                if !index_name.starts_with("nvs:") {
                    continue;
                }
                let Ok(index) = serde_json::from_slice::<TestSearchIndex>(raw) else {
                    continue;
                };
                for member in index.members {
                    let variant = format!("{namespace}/{}", member.variant);
                    if primary_variants.binary_search(&variant).is_ok() {
                        search_variants.push(variant);
                    }
                }
            }
            search_variants.sort();
            search_variants.dedup();
            let published = primary_variants
                .iter()
                .any(|variant| search_variants.binary_search(variant).is_ok());
            (
                published,
                format!(
                    "stored body objects={body_keys:?}, primary-indexed variants={primary_variants:?}, No-Vary-Search variants={search_variants:?}"
                ),
            )
        };
        if published {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "timed out waiting for the exact No-Vary-Search publication of {:?}: {diagnostic}",
                String::from_utf8_lossy(body)
            ));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn handle_cache_backend(
    req: Request<hyper::body::Incoming>,
    store: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    leases: Arc<Mutex<HashMap<String, String>>>,
) -> Response<TestBody> {
    let path = req.uri().path().to_string();
    let key = path.strip_prefix("/v1/cache/").unwrap_or("").to_string();
    if key.ends_with("/_writer_lock") {
        return match *req.method() {
            Method::PUT if req.headers().get("if-match").is_some() => {
                let expected = leases
                    .lock()
                    .await
                    .get(&key)
                    .map(|token| format!("\"{token}\""));
                let matched = expected.is_some()
                    && req.headers().get("if-match").map(|v| v.as_bytes())
                        == expected.as_deref().map(str::as_bytes);
                Response::builder()
                    .status(if matched {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::PRECONDITION_FAILED
                    })
                    .body(empty_body())
                    .unwrap()
            }
            Method::PUT
                if req.headers().get("if-none-match").map(|v| v.as_bytes()) == Some(b"*") =>
            {
                let token = String::from_utf8(
                    collect_body(req.into_body())
                        .await
                        .unwrap_or_default()
                        .to_vec(),
                )
                .unwrap_or_default();
                let mut leases = leases.lock().await;
                match leases.entry(key) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(token);
                        Response::builder()
                            .status(StatusCode::CREATED)
                            .body(empty_body())
                            .unwrap()
                    }
                    std::collections::hash_map::Entry::Occupied(_) => Response::builder()
                        .status(StatusCode::PRECONDITION_FAILED)
                        .body(empty_body())
                        .unwrap(),
                }
            }
            Method::GET => {
                let token = leases.lock().await.get(&key).cloned();
                match token {
                    Some(token) => Response::builder()
                        .status(StatusCode::OK)
                        .body(full_body(token.into_bytes()))
                        .unwrap(),
                    None => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(empty_body())
                        .unwrap(),
                }
            }
            Method::DELETE => {
                let expected = leases
                    .lock()
                    .await
                    .get(&key)
                    .map(|token| format!("\"{token}\""));
                let matched = expected.is_some()
                    && req.headers().get("if-match").map(|v| v.as_bytes())
                        == expected.as_deref().map(str::as_bytes);
                if matched {
                    leases.lock().await.remove(&key);
                }
                Response::builder()
                    .status(if matched {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::PRECONDITION_FAILED
                    })
                    .body(empty_body())
                    .unwrap()
            }
            _ => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(empty_body())
                .unwrap(),
        };
    }
    match *req.method() {
        Method::POST if key.ends_with("/_batch_get") => {
            let namespace = key.trim_end_matches("/_batch_get");
            let bytes = collect_body(req.into_body()).await.unwrap_or_default();
            let batch: BatchGetRequest = serde_json::from_slice(bytes.as_ref()).unwrap();
            let map = store.lock().await;
            let values = batch
                .keys
                .iter()
                .map(|key| {
                    map.get(format!("{namespace}/{key}").as_str())
                        .map(|value| BASE64.encode(value))
                })
                .collect();
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(full_body(
                    serde_json::to_vec(&BatchGetResponse { values }).unwrap(),
                ))
                .unwrap()
        }
        Method::GET => {
            let map = store.lock().await;
            match map.get(&key) {
                Some(v) => Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/octet-stream")
                    .body(full_body(v.clone()))
                    .unwrap(),
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(empty_body())
                    .unwrap(),
            }
        }
        Method::PUT => {
            let bytes = collect_body(req.into_body()).await.unwrap_or_default();
            let mut map = store.lock().await;
            map.insert(key, bytes.to_vec());
            Response::builder()
                .status(StatusCode::CREATED)
                .body(empty_body())
                .unwrap()
        }
        Method::DELETE => {
            let mut map = store.lock().await;
            map.remove(&key);
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(empty_body())
                .unwrap()
        }
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(empty_body())
            .unwrap(),
    }
}

async fn connect_tls_with_alpn_h2(
    addr: impl tokio::net::ToSocketAddrs,
    ca_cert_pem: &Path,
    server_name: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    let certs = qpx_core::tls::load_cert_chain(ca_cert_pem)?;
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(anyhow!("no certs loaded from {}", ca_cert_pem.display()));
    }
    let mut config = qpx_core::tls::client_config_builder()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let stream = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .context("tcp connect timed out")??;
    let name = rustls::pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|_| anyhow!("invalid server name"))?;
    Ok(timeout(Duration::from_secs(3), connector.connect(name, stream)).await??)
}
