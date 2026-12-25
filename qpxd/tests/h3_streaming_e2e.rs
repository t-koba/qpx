#![cfg(all(feature = "http3", feature = "tls-rustls"))]

use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Buf, Bytes};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Duration, Instant, timeout};

mod cert_support;
pub mod common;
mod h3_client_support;
mod streaming_backend;
mod yaml_support;

use cert_support::write_self_signed_cert;
use common::{QpxdHandle, spawn_qpxd_on_random_tcp_udp_port, temp_dir};
use h3_client_support::{build_h3_test_client_config, build_quinn_client_endpoint};
use yaml_support::yaml_quote_path;

const H3_HOST: &str = "reverse.local";

struct H3StreamingProxy {
    _handle: QpxdHandle,
    _permit: OwnedSemaphorePermit,
}

impl H3StreamingProxy {
    fn log_tail(&self) -> String {
        self._handle.log_tail()
    }
}

struct H3ReadResult {
    status: http::StatusCode,
    headers: http::HeaderMap,
    ttfb: Duration,
    first_data_at: Option<Duration>,
    ttlb: Duration,
    body_len: usize,
    body: Vec<u8>,
    trailers: Option<http::HeaderMap>,
    data_error: Option<String>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_response_streaming_not_buffered() -> Result<()> {
    let expected_body = (0..5)
        .map(|idx| format!("data: event-{idx}\n\n"))
        .collect::<String>();
    let chunks = (0..5)
        .map(|idx| {
            (
                Bytes::from(format!("data: event-{idx}\n\n")),
                Duration::from_millis(if idx == 0 { 0 } else { 100 }),
            )
        })
        .collect();
    let (backend_port, backend_task, _closed) = streaming_backend::spawn_slow_chunked_backend(
        chunks,
        vec![("content-type", "text/event-stream")],
        None,
    )
    .await;
    let (_qpxd, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3(port, &cert_path, "/stream", &[], false).await?;

    assert_eq!(response.status, http::StatusCode::OK);
    assert_eq!(
        response
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream")
    );
    assert!(
        response.ttfb < Duration::from_millis(150),
        "TTFB was {:?}",
        response.ttfb
    );
    assert!(
        response.ttlb > Duration::from_millis(350),
        "TTLB was {:?}",
        response.ttlb
    );
    let first_data = response.first_data_at.expect("SSE response DATA");
    assert!(
        first_data < response.ttlb.saturating_sub(Duration::from_millis(100)),
        "first DATA at {first_data:?} was not early relative to TTLB {:?}",
        response.ttlb
    );
    assert_eq!(response.body, expected_body.as_bytes());
    backend_task.await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reverse_h3_preserves_early_response_when_abort_stops_request_body() -> Result<()> {
    let deadline = Duration::from_secs(10);
    let (backend_port, backend_task, _closed) = streaming_backend::spawn_slow_chunked_backend(
        vec![(Bytes::from_static(b"ok"), Duration::ZERO)],
        vec![("content-type", "text/plain")],
        None,
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy_with_runtime_extra(
        backend_port,
        "",
        "  h3_request_body_drain:\n    mode: abort\n",
    )
    .await?;

    // Keep the request stream open and short of its declared length. The
    // reverse origin answers from the headers, so the proxy must stop reading
    // the body without resetting the already-produced H3 response.
    let response = request_h3_post_trickled(
        port,
        &cert_path,
        "/early",
        &[("content-length", "100")],
        Bytes::from_static(b"x"),
    )
    .await?;
    assert_eq!(
        response.status,
        http::StatusCode::OK,
        "{}\nbody: {}",
        proxy.log_tail(),
        String::from_utf8_lossy(&response.body)
    );
    assert_eq!(response.body, b"ok");
    timeout(deadline, backend_task).await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_response_bounded_memory() -> Result<()> {
    let payload = Bytes::from(vec![b'x'; 16 * 1024]);
    let chunks = (0..625)
        .map(|_| (payload.clone(), Duration::ZERO))
        .collect();
    let (backend_port, backend_task, _closed) = streaming_backend::spawn_slow_chunked_backend(
        chunks,
        vec![("content-type", "application/octet-stream")],
        None,
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy(
        backend_port,
        "    streaming:\n      max_response_body_bytes: 12582912\n",
    )
    .await?;

    let response = request_h3_counting(port, &cert_path, "/large", &[]).await?;

    assert_eq!(response.status, http::StatusCode::OK);
    if let Some(err) = response.data_error.as_deref() {
        anyhow::bail!("unexpected response body error: {err}{}", proxy.log_tail());
    }
    assert_eq!(response.body_len, 625 * 16 * 1024);
    assert!(
        response.body.is_empty(),
        "large streaming test should count bytes without retaining the response body"
    );
    let first_data = response.first_data_at.expect("first data");
    assert!(
        first_data < response.ttlb,
        "expected DATA before response completion: first_data={first_data:?}, ttlb={:?}",
        response.ttlb
    );
    backend_task.await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_cancel_propagates_to_upstream() -> Result<()> {
    let (backend_port, backend_task, closed) = streaming_backend::spawn_infinite_stream_backend(
        Bytes::from_static(b"x"),
        Duration::from_millis(50),
    )
    .await;
    let (_qpxd, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3(port, &cert_path, "/infinite", &[], true).await?;

    assert_eq!(response.status, http::StatusCode::OK);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if closed.load(Ordering::SeqCst) {
            let _ = timeout(Duration::from_millis(200), backend_task).await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(anyhow!(
        "upstream did not observe client cancellation within 5s"
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_abort_resets_h3_stream() -> Result<()> {
    let (backend_port, backend_task, abort) = streaming_backend::spawn_abort_after_partial_backend(
        "HTTP/1.1 200 OK",
        vec![("content-length", "10")],
        b"partial",
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3_inner(
        port,
        &cert_path,
        "/abort",
        &[],
        false,
        true,
        Some((b"partial".len(), abort)),
    )
    .await
    .with_context(|| {
        format!(
            "partial response request failed; backend {backend_port}{}",
            proxy.log_tail()
        )
    })?;

    assert_eq!(
        response.status,
        http::StatusCode::OK,
        "backend {backend_port}; body={:?}; data_error={:?}{}",
        String::from_utf8_lossy(&response.body),
        response.data_error,
        proxy.log_tail()
    );
    assert_eq!(response.body, b"partial", "{}", proxy.log_tail());
    let error = response.data_error.as_deref().with_context(|| {
        format!(
            "expected stream reset after partial upstream body; backend {backend_port}{}",
            proxy.log_tail()
        )
    })?;
    assert!(
        error.contains("Remote reset"),
        "expected H3 reset, got {error}{}",
        proxy.log_tail()
    );
    backend_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_frame_split_across_chunks() -> Result<()> {
    let frame = streaming_backend::build_grpc_frame(b"grpc");
    let (backend_port, backend_task) = streaming_backend::spawn_grpc_backend(
        vec![frame.clone()],
        vec![("grpc-status", "0")],
        "application/grpc",
        vec![3, 5],
    )
    .await;
    let (_qpxd, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3(port, &cert_path, "/grpc", &[], false).await?;

    assert_eq!(response.status, http::StatusCode::OK);
    assert_eq!(response.body, frame.as_ref());
    backend_task.await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_message_exceeds_limit_aborts() -> Result<()> {
    let frame = streaming_backend::build_grpc_frame(&vec![b'x'; 2048]);
    let (backend_port, backend_task) = streaming_backend::spawn_grpc_backend(
        vec![frame],
        vec![("grpc-status", "0")],
        "application/grpc",
        vec![5],
    )
    .await;
    let (_qpxd, port, cert_path) = spawn_reverse_h3_proxy(
        backend_port,
        r#"    grpc:
      max_message_bytes: 1024
"#,
    )
    .await?;

    let response = timeout(
        Duration::from_secs(10),
        request_h3(port, &cert_path, "/grpc-limit", &[], false),
    )
    .await
    .context("oversized gRPC message did not reset within 10s")?;
    match response {
        Ok(response) => {
            assert_eq!(response.status, http::StatusCode::OK);
            let data_error = response
                .data_error
                .as_deref()
                .expect("oversized gRPC message should reset the stream");
            assert!(
                data_error.contains("Remote reset"),
                "expected an H3 stream reset, got: {data_error}"
            );
        }
        Err(err) if err.to_string().contains("Remote reset") => {}
        Err(err) => return Err(err),
    }
    // The shared fixture can wait for another request after a downstream reset; this
    // case only needs the over-limit response that triggers the reset.
    backend_task.abort();
    if let Err(err) = backend_task.await
        && !err.is_cancelled()
    {
        return Err(err.into());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_web_text_base64_boundary_split() -> Result<()> {
    let frame = streaming_backend::build_grpc_frame(b"grpc-web-text");
    let trailers = streaming_backend::build_grpc_web_trailer_frame(&[("grpc-status", "0")]);
    let mut framed = Vec::with_capacity(frame.len() + trailers.len());
    framed.extend_from_slice(frame.as_ref());
    framed.extend_from_slice(trailers.as_ref());
    let encoded = Bytes::from(BASE64.encode(framed));
    let chunks = vec![
        (encoded.slice(0..3), Duration::ZERO),
        (encoded.slice(3..7), Duration::ZERO),
        (encoded.slice(7..), Duration::ZERO),
    ];
    let (backend_port, backend_task, _closed) = streaming_backend::spawn_slow_chunked_backend(
        chunks,
        vec![("content-type", "application/grpc-web-text")],
        None,
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3(port, &cert_path, "/grpc-web-text", &[], false).await?;

    assert_eq!(
        response.status,
        http::StatusCode::OK,
        "backend {backend_port}; body={:?}; data_error={:?}{}",
        String::from_utf8_lossy(&response.body),
        response.data_error,
        proxy.log_tail()
    );
    assert_eq!(response.body, encoded.as_ref());
    assert!(
        response.data_error.is_none(),
        "grpc-web-text boundary split should not abort"
    );
    backend_task.await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trailers_preserved_through_streaming() -> Result<()> {
    let (backend_port, backend_task, _closed) = streaming_backend::spawn_slow_chunked_backend(
        vec![(Bytes::from_static(b"done"), Duration::ZERO)],
        vec![("content-type", "text/plain")],
        Some(vec![("grpc-status", "0"), ("x-trailer", "kept")]),
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3(port, &cert_path, "/trailers", &[], false)
        .await
        .with_context(|| {
            format!(
                "trailers request failed; backend {backend_port}{}",
                proxy.log_tail()
            )
        })?;
    assert_eq!(
        response.status,
        http::StatusCode::OK,
        "backend {backend_port}; body={:?}; data_error={:?}{}",
        String::from_utf8_lossy(&response.body),
        response.data_error,
        proxy.log_tail()
    );
    assert!(
        response.data_error.is_none(),
        "unexpected body error: {:?}{}",
        response.data_error,
        proxy.log_tail()
    );
    let trailers = response.trailers.with_context(|| {
        format!(
            "missing trailers; backend {backend_port}{}",
            proxy.log_tail()
        )
    })?;
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("0"),
        "{}",
        proxy.log_tail()
    );
    assert_eq!(
        trailers
            .get("x-trailer")
            .and_then(|value| value.to_str().ok()),
        Some("kept"),
        "{}",
        proxy.log_tail()
    );
    backend_task.await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_failure_no_double_response() -> Result<()> {
    let (backend_port, backend_task, abort) = streaming_backend::spawn_abort_after_partial_backend(
        "HTTP/1.1 200 OK",
        vec![("content-length", "10")],
        b"partial",
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy(backend_port, "").await?;

    let response = request_h3_inner(
        port,
        &cert_path,
        "/partial",
        &[],
        false,
        true,
        Some((b"partial".len(), abort)),
    )
    .await
    .with_context(|| {
        format!(
            "partial response request failed; backend {backend_port}{}",
            proxy.log_tail()
        )
    })?;

    assert_eq!(
        response.status,
        http::StatusCode::OK,
        "backend {backend_port}; body={:?}; data_error={:?}{}",
        String::from_utf8_lossy(&response.body),
        response.data_error,
        proxy.log_tail()
    );
    assert_eq!(response.body, b"partial", "{}", proxy.log_tail());
    let error = response.data_error.as_deref().with_context(|| {
        format!(
            "expected stream reset after partial upstream body; backend {backend_port}{}",
            proxy.log_tail()
        )
    })?;
    assert!(
        error.contains("Remote reset"),
        "expected H3 reset, got {error}{}",
        proxy.log_tail()
    );
    backend_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_streaming_deadline_replies_framed() -> Result<()> {
    let (backend_port, backend_task) = streaming_backend::spawn_delayed_headers_backend(
        Duration::from_secs(5),
        vec![("content-type", "application/connect+proto")],
    )
    .await;
    let (_qpxd, port, cert_path) = spawn_reverse_h3_proxy(
        backend_port,
        "    grpc:\n      max_stream_duration_ms: 300\n",
    )
    .await?;

    let mut frame = Vec::new();
    frame.push(0x00);
    frame.extend_from_slice(&(b"hello".len() as u32).to_be_bytes());
    frame.extend_from_slice(b"hello");
    let response = request_h3_post(
        port,
        &cert_path,
        "/svc.Service/Method",
        &[
            ("content-type", "application/connect+proto"),
            ("connect-protocol-version", "1"),
        ],
        Bytes::from(frame),
    )
    .await?;

    assert_eq!(response.status, http::StatusCode::OK);
    assert_eq!(
        response
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/connect+proto")
    );
    assert!(
        response.ttfb < Duration::from_secs(4),
        "deadline must fire before the delayed upstream headers: {:?}",
        response.ttfb
    );
    assert!(response.body.len() > 5);
    assert_eq!(response.body[0], 0x02);
    let envelope_len = u32::from_be_bytes([
        response.body[1],
        response.body[2],
        response.body[3],
        response.body[4],
    ]) as usize;
    assert_eq!(response.body.len(), 5 + envelope_len);
    let text = std::str::from_utf8(&response.body[5..])?;
    assert!(text.contains("\"code\":\"deadline_exceeded\""));
    let _ = timeout(Duration::from_secs(10), backend_task).await?;
    Ok(())
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_streaming_deadline_survives_pending_relay() -> Result<()> {
    let (backend_port, backend_task) = streaming_backend::spawn_delayed_headers_backend(
        Duration::from_secs(5),
        vec![("content-type", "application/connect+proto")],
    )
    .await;
    let (proxy, port, cert_path) = spawn_reverse_h3_proxy(
        backend_port,
        "    grpc:\n      max_stream_duration_ms: 300\n",
    )
    .await?;

    let mut frame = Vec::new();
    frame.push(0x00);
    frame.extend_from_slice(&(b"hello".len() as u32).to_be_bytes());
    frame.extend_from_slice(b"hello");
    // Send only a prefix and never finish: the relay parks in recv_data
    // waiting for the rest while the 300ms stream budget expires, so the
    // deadline reply must go out alone instead of letting the relay reset
    // the stream. recv_response below waits for the stream's own deadline
    // reply rather than straddling it with a wall-clock sleep.
    let response = request_h3_post_trickled(
        port,
        &cert_path,
        "/svc.Service/Method",
        &[
            ("content-type", "application/connect+proto"),
            ("connect-protocol-version", "1"),
        ],
        Bytes::copy_from_slice(&frame[..3]),
    )
    .await?;

    assert_eq!(response.status, http::StatusCode::OK);
    assert_eq!(
        response
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/connect+proto")
    );
    assert!(response.body.len() > 5);
    assert_eq!(response.body[0], 0x02);
    let envelope_len = u32::from_be_bytes([
        response.body[1],
        response.body[2],
        response.body[3],
        response.body[4],
    ]) as usize;
    assert_eq!(response.body.len(), 5 + envelope_len);
    let text = std::str::from_utf8(&response.body[5..])?;
    assert!(text.contains("\"code\":\"deadline_exceeded\""));
    assert!(
        !proxy.log_tail().contains("request body relay failed"),
        "pending relay must not reset the synthetic deadline reply"
    );
    let _ = timeout(Duration::from_secs(10), backend_task).await?;
    Ok(())
}

#[cfg(feature = "http3")]
async fn request_h3_post_trickled(
    port: u16,
    ca_cert: &Path,
    path: &str,
    headers: &[(&str, &str)],
    partial_body: Bytes,
) -> Result<H3ReadResult> {
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(ca_cert)?);
    let started = Instant::now();
    let conn = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], port)), H3_HOST)?,
    )
    .await??;

    let mut builder = ::h3::client::builder();
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let uri = http::Uri::builder()
        .scheme("https")
        .authority(format!("{H3_HOST}:{port}"))
        .path_and_query(path)
        .build()?;
    let mut request = http::Request::builder().method(http::Method::POST).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.send_data(partial_body).await?;
    // No wall-clock sleep here: the server parks the relay on the partial
    // body concurrently, and recv_response resolves when the stream's own
    // 300ms budget fires, however long setup took.
    let response = timeout(Duration::from_secs(30), stream.recv_response())
        .await
        .map_err(|_| anyhow!("H3 response head timed out after 30s"))??;
    let ttfb = started.elapsed();
    let status = response.status();
    let headers = response.headers().clone();
    let mut response_body = Vec::new();
    loop {
        match timeout(Duration::from_secs(30), stream.recv_data())
            .await
            .map_err(|_| anyhow!("H3 response body chunk timed out after 30s"))?
        {
            Ok(Some(mut chunk)) => {
                let chunk_len = chunk.remaining();
                response_body.extend_from_slice(&chunk.copy_to_bytes(chunk_len));
            }
            Ok(None) => break,
            Err(err) => return Err(anyhow!("H3 response body error: {err}")),
        }
    }
    driver.abort();
    let _ = driver.await;
    Ok(H3ReadResult {
        status,
        headers,
        ttfb,
        first_data_at: None,
        ttlb: started.elapsed(),
        body_len: response_body.len(),
        body: response_body,
        trailers: None,
        data_error: None,
    })
}

async fn request_h3_post(
    port: u16,
    ca_cert: &Path,
    path: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> Result<H3ReadResult> {
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(ca_cert)?);
    let started = Instant::now();
    let conn = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], port)), H3_HOST)?,
    )
    .await??;

    let mut builder = ::h3::client::builder();
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let uri = http::Uri::builder()
        .scheme("https")
        .authority(format!("{H3_HOST}:{port}"))
        .path_and_query(path)
        .build()?;
    let mut request = http::Request::builder().method(http::Method::POST).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.send_data(body).await?;
    stream.finish().await?;
    let response = timeout(Duration::from_secs(30), stream.recv_response())
        .await
        .map_err(|_| anyhow!("H3 response head timed out after 30s"))??;
    let ttfb = started.elapsed();
    let status = response.status();
    let headers = response.headers().clone();
    let mut response_body = Vec::new();
    loop {
        match timeout(Duration::from_secs(30), stream.recv_data())
            .await
            .map_err(|_| anyhow!("H3 response body chunk timed out after 30s"))?
        {
            Ok(Some(mut chunk)) => {
                let chunk_len = chunk.remaining();
                response_body.extend_from_slice(&chunk.copy_to_bytes(chunk_len));
            }
            Ok(None) => break,
            Err(err) => return Err(anyhow!("H3 response body error: {err}")),
        }
    }
    driver.abort();
    let _ = driver.await;
    Ok(H3ReadResult {
        status,
        headers,
        ttfb,
        first_data_at: None,
        ttlb: started.elapsed(),
        body_len: response_body.len(),
        body: response_body,
        trailers: None,
        data_error: None,
    })
}

async fn spawn_reverse_h3_proxy(
    backend_port: u16,
    route_extra: &str,
) -> Result<(H3StreamingProxy, u16, PathBuf)> {
    spawn_reverse_h3_proxy_with_runtime_extra(backend_port, route_extra, "").await
}

async fn spawn_reverse_h3_proxy_with_runtime_extra(
    backend_port: u16,
    route_extra: &str,
    runtime_extra: &str,
) -> Result<(H3StreamingProxy, u16, PathBuf)> {
    let permit = h3_streaming_proxy_permit().await?;
    let dir = temp_dir("qpxd-h3-streaming")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).context("create state dir")?;
    let (cert_path, key_path) = write_self_signed_cert(&dir, H3_HOST)?;
    let cfg = dir.join("qpxd.yaml");
    let (port, handle) = spawn_qpxd_on_random_tcp_udp_port(&cfg, dir.join("qpxd.log"), |port| {
        format!(
            r#"upstreams:
- name: streaming
  url: http://127.0.0.1:{backend_port}
state_dir: {state_dir}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
{runtime_extra}edges:
- kind: reverse
  name: h3-streaming
  listen: 127.0.0.1:{port}
  tls:
    certificates:
    - sni: {H3_HOST}
      cert: {cert_path}
      key: {key_path}
  http3:
    enabled: true
  routes:
  - name: streaming
    match:
      host:
      - {H3_HOST}
      path:
      - /*
{route_extra}    target:
      type: upstream
      upstreams:
      - streaming"#,
            state_dir = yaml_quote_path(&state_dir),
            cert_path = yaml_quote_path(&cert_path),
            key_path = yaml_quote_path(&key_path),
        )
    })?;
    Ok((
        H3StreamingProxy {
            _handle: handle,
            _permit: permit,
        },
        port,
        cert_path,
    ))
}

async fn h3_streaming_proxy_permit() -> Result<OwnedSemaphorePermit> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(1)))
        .clone()
        .acquire_owned()
        .await
        .map_err(|err| anyhow!("h3 streaming proxy semaphore closed: {err}"))
}

async fn request_h3(
    port: u16,
    ca_cert: &Path,
    path: &str,
    headers: &[(&str, &str)],
    close_after_first_data: bool,
) -> Result<H3ReadResult> {
    request_h3_inner(
        port,
        ca_cert,
        path,
        headers,
        close_after_first_data,
        true,
        None,
    )
    .await
}

async fn request_h3_counting(
    port: u16,
    ca_cert: &Path,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<H3ReadResult> {
    request_h3_inner(port, ca_cert, path, headers, false, false, None).await
}

async fn request_h3_inner(
    port: u16,
    ca_cert: &Path,
    path: &str,
    headers: &[(&str, &str)],
    close_after_first_data: bool,
    collect_body: bool,
    mut abort_after_bytes: Option<(usize, tokio::sync::oneshot::Sender<()>)>,
) -> Result<H3ReadResult> {
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(ca_cert)?);
    let conn = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], port)), H3_HOST)?,
    )
    .await??;

    let mut builder = ::h3::client::builder();
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let uri = http::Uri::builder()
        .scheme("https")
        .authority(format!("{H3_HOST}:{port}"))
        .path_and_query(path)
        .build()?;
    let mut request = http::Request::builder().method(http::Method::GET).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.finish().await?;
    // TTFB starts when the request is sent, not before QUIC connection setup.
    let started = Instant::now();
    let response = timeout(Duration::from_secs(30), stream.recv_response())
        .await
        .map_err(|_| anyhow!("H3 response head timed out after 30s"))??;
    let ttfb = started.elapsed();
    let status = response.status();
    let mut body = Vec::new();
    let mut body_len = 0usize;
    let mut first_data_at = None;
    let mut data_error = None;

    loop {
        match timeout(Duration::from_secs(30), stream.recv_data())
            .await
            .map_err(|_| anyhow!("H3 response body chunk timed out after 30s"))?
        {
            Ok(Some(mut chunk)) => {
                first_data_at.get_or_insert_with(|| started.elapsed());
                let chunk_len = chunk.remaining();
                body_len = body_len
                    .checked_add(chunk_len)
                    .ok_or_else(|| anyhow!("H3 response body length overflow"))?;
                if collect_body {
                    body.extend_from_slice(&chunk.copy_to_bytes(chunk_len));
                } else {
                    chunk.advance(chunk_len);
                }
                if abort_after_bytes
                    .as_ref()
                    .is_some_and(|(len, _)| body_len >= *len)
                {
                    let (_, abort) = abort_after_bytes.take().expect("partial DATA signal");
                    abort.send(()).map_err(|_| {
                        anyhow!("backend closed before client observed partial DATA")
                    })?;
                }
                if close_after_first_data {
                    conn.close(quinn::VarInt::from_u32(0), b"client cancel");
                    driver.abort();
                    let _ = driver.await;
                    return Ok(H3ReadResult {
                        status,
                        headers: response.headers().clone(),
                        ttfb,
                        first_data_at,
                        ttlb: started.elapsed(),
                        body_len,
                        body,
                        trailers: None,
                        data_error: None,
                    });
                }
            }
            Ok(None) => break,
            Err(err) => {
                data_error = Some(err.to_string());
                break;
            }
        }
    }

    let trailers = if data_error.is_none() {
        stream.recv_trailers().await?
    } else {
        None
    };
    driver.abort();
    let _ = driver.await;
    Ok(H3ReadResult {
        status,
        headers: response.headers().clone(),
        ttfb,
        first_data_at,
        ttlb: started.elapsed(),
        body_len,
        body,
        trailers,
        data_error,
    })
}
