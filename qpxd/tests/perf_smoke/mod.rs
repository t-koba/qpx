#[cfg(all(feature = "http3", feature = "tls-rustls"))]
#[path = "../cert_support/mod.rs"]
mod cert_support;
#[path = "../common/mod.rs"]
pub mod common;
#[path = "../empty_body_support/mod.rs"]
mod empty_body_support;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
#[path = "../h3_client_support/mod.rs"]
mod h3_client_support;
#[path = "../http2_client_support/mod.rs"]
mod http2_client_support;
#[path = "../perf_harness/mod.rs"]
mod perf_harness;
#[path = "../test_client_support/mod.rs"]
mod test_client_support;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
#[path = "../yaml_support/mod.rs"]
mod yaml_support;

use anyhow::{Result, anyhow};
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
use bytes::Buf;
use bytes::Bytes;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
use cert_support::write_self_signed_cert;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
use common::pick_free_tcp_port;
use common::temp_dir;
use empty_body_support::empty_body;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
use h3_client_support::{build_h3_test_client_config, build_quinn_client_endpoint};
use http_body_util::{BodyExt as _, Full};
use http2_client_support::handshake_http2;
use hyper::Method;
use hyper::Request;
use hyper::StatusCode;
use perf_harness::{
    PerfOperation, PerfReport, PerfThresholds, QpxdHandle, perf_profile_mode, profile_timeout,
    profile_total_requests, report_perf,
};
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use test_client_support::test_client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::time::timeout;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
use yaml_support::yaml_quote_path;

#[cfg(all(feature = "http3", feature = "tls-rustls"))]
const PERF_TLS_SERVER_NAME: &str = "reverse.local";

const PERF_REPORT: PerfReport = PerfReport {
    target: "perf_smoke",
    req_per_sec_decimals: 1,
    record_percentiles: true,
};

fn spawn_qpxd_on_random_port(
    config_path: &Path,
    log_path: PathBuf,
    make_config: impl Fn(u16) -> String,
) -> Result<(u16, QpxdHandle)> {
    let (port, handle) = common::spawn_qpxd_on_random_port(config_path, log_path, make_config)?;
    Ok((port, QpxdHandle::new(handle)))
}

mod dispatch_rules;
mod grpc;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
mod h3_bulk;
mod http;
#[cfg(all(feature = "http3", feature = "tls-rustls"))]
mod http3;
#[cfg(unix)]
mod ipc_executor;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
mod mitm;

async fn measure_parallel_perf(
    label: &str,
    total_requests: usize,
    concurrency: usize,
    thresholds: PerfThresholds,
    op: PerfOperation,
) -> Result<()> {
    let total_requests = profile_total_requests(total_requests, 32);
    let concurrency = profile_concurrency(concurrency, total_requests);
    let latencies = Arc::new(Mutex::new(Vec::with_capacity(total_requests)));
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(concurrency);

    for _ in 0..concurrency {
        let latencies = latencies.clone();
        let next = next.clone();
        let op = op.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= total_requests {
                    break;
                }
                let req_started = Instant::now();
                (op)().await?;
                latencies.lock().await.push(req_started.elapsed());
            }
            Ok::<_, anyhow::Error>(())
        }));
    }

    for task in tasks {
        task.await.expect("join")?;
    }

    let latencies = latencies.lock().await.clone();
    report_perf(
        PERF_REPORT,
        label,
        total_requests,
        started.elapsed(),
        latencies,
        thresholds,
    )
}

fn profile_concurrency(concurrency: usize, total_requests: usize) -> usize {
    if !perf_profile_mode() {
        return concurrency;
    }
    let limit = std::env::var("QPX_PERF_PROFILE_CONCURRENCY")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(4);
    concurrency.min(limit).min(total_requests).max(1)
}

fn full_body(
    bytes: Bytes,
) -> http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible> {
    Full::new(bytes).boxed()
}

fn frame_grpc_message(bytes: Bytes) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(0);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&bytes);
    out
}

async fn serve_tcp_echo_loop() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
    Ok(addr)
}

async fn read_http1_status(stream: &mut TcpStream) -> Result<u16> {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = timeout(
            profile_timeout(Duration::from_secs(3)),
            stream.read(&mut buf),
        )
        .await??;
        if n == 0 {
            return Err(anyhow!("connection closed before HTTP/1 response head"));
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if head.len() > 128 * 1024 {
            return Err(anyhow!("HTTP/1 response head exceeded 128 KiB"));
        }
    }
    let raw = String::from_utf8(head)?;
    let status = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| anyhow!("missing HTTP/1 status line"))?;
    Ok(status.parse::<u16>()?)
}

fn build_test_client_hello() -> Vec<u8> {
    fn push_u16(out: &mut Vec<u8>, value: u16) {
        out.extend_from_slice(&value.to_be_bytes());
    }

    fn push_u24(out: &mut Vec<u8>, value: usize) {
        out.push(((value >> 16) & 0xff) as u8);
        out.push(((value >> 8) & 0xff) as u8);
        out.push((value & 0xff) as u8);
    }

    fn push_extension(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
        push_u16(out, ty);
        push_u16(out, data.len() as u16);
        out.extend_from_slice(data);
    }

    let mut body = Vec::new();
    push_u16(&mut body, 0x0303);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);

    let cipher_suites = [0x13u8, 0x01, 0x13, 0x02, 0x13, 0x03];
    push_u16(&mut body, cipher_suites.len() as u16);
    body.extend_from_slice(&cipher_suites);

    body.push(1);
    body.push(0);

    let mut extensions = Vec::new();

    let sni = b"example.com";
    let mut sni_ext = Vec::new();
    push_u16(&mut sni_ext, (sni.len() + 3) as u16);
    sni_ext.push(0);
    push_u16(&mut sni_ext, sni.len() as u16);
    sni_ext.extend_from_slice(sni);
    push_extension(&mut extensions, 0, &sni_ext);

    let groups = [0x00u8, 0x04, 0x00, 0x1d, 0x00, 0x17];
    push_extension(&mut extensions, 10, &groups);

    let ec_point_formats = [1u8, 0];
    push_extension(&mut extensions, 11, &ec_point_formats);

    let alpn = b"h2";
    let mut alpn_ext = Vec::new();
    push_u16(&mut alpn_ext, (alpn.len() + 1) as u16);
    alpn_ext.push(alpn.len() as u8);
    alpn_ext.extend_from_slice(alpn);
    push_extension(&mut extensions, 16, &alpn_ext);

    let supported_versions = [4u8, 0x03, 0x04, 0x03, 0x03];
    push_extension(&mut extensions, 43, &supported_versions);

    push_u16(&mut body, extensions.len() as u16);
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(1);
    push_u24(&mut handshake, body.len());
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(22);
    push_u16(&mut record, 0x0301);
    push_u16(&mut record, handshake.len() as u16);
    record.extend_from_slice(&handshake);
    record
}
