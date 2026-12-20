//! Shared support for the qpxd performance test targets.

use super::common;
use anyhow::{Context, Result, anyhow};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

pub(crate) type PerfOperation =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

pub(crate) struct QpxdHandle {
    inner: common::QpxdHandle,
}

impl QpxdHandle {
    pub(crate) fn new(inner: common::QpxdHandle) -> Self {
        live_qpxd_pids()
            .lock()
            .expect("qpxd pid lock")
            .push(inner.child.id());
        Self { inner }
    }
}

impl Drop for QpxdHandle {
    fn drop(&mut self) {
        live_qpxd_pids()
            .lock()
            .expect("qpxd pid lock")
            .retain(|pid| *pid != self.inner.child.id());
    }
}

fn live_qpxd_pids() -> &'static StdMutex<Vec<u32>> {
    static PIDS: OnceLock<StdMutex<Vec<u32>>> = OnceLock::new();
    PIDS.get_or_init(|| StdMutex::new(Vec::new()))
}

#[derive(Clone, Copy)]
pub(crate) struct PerfThresholds {
    pub(crate) min_req_per_sec: f64,
    pub(crate) max_p95: Duration,
}

#[derive(Clone, Copy)]
pub(crate) struct PerfReport {
    pub(crate) target: &'static str,
    pub(crate) req_per_sec_decimals: usize,
    pub(crate) record_percentiles: bool,
}

pub(crate) fn report_perf(
    report: PerfReport,
    label: &str,
    total_requests: usize,
    elapsed: Duration,
    mut latencies: Vec<Duration>,
    thresholds: PerfThresholds,
) -> Result<()> {
    if latencies.is_empty() {
        return Err(anyhow!("no perf samples recorded for {label}"));
    }
    latencies.sort_unstable();
    let p95 = percentile(&latencies, 0.95);
    let req_per_sec = total_requests as f64 / elapsed.as_secs_f64();
    let decimals = report.req_per_sec_decimals;

    eprintln!(
        "{}[{label}] total={} elapsed_ms={} req_per_sec={req_per_sec:.decimals$} p95_ms={}",
        report.target,
        total_requests,
        elapsed.as_millis(),
        p95.as_millis()
    );
    let (p50, p99) = if report.record_percentiles {
        (
            Some(percentile(&latencies, 0.50)),
            Some(percentile(&latencies, 0.99)),
        )
    } else {
        (None, None)
    };
    write_perf_artifact(label, total_requests, elapsed, req_per_sec, p50, p95, p99)?;

    if perf_profile_mode() {
        return Ok(());
    }

    assert!(
        req_per_sec >= thresholds.min_req_per_sec,
        "throughput regression on {label}: req_per_sec={req_per_sec:.decimals$} (< {})",
        thresholds.min_req_per_sec
    );
    assert!(
        p95 <= thresholds.max_p95,
        "tail-latency regression on {label}: p95={}ms (> {}ms)",
        p95.as_millis(),
        thresholds.max_p95.as_millis()
    );
    Ok(())
}

fn percentile(sorted: &[Duration], fraction: f64) -> Duration {
    sorted[((sorted.len() as f64) * fraction).ceil() as usize - 1]
}

fn write_perf_artifact(
    label: &str,
    total_requests: usize,
    elapsed: Duration,
    req_per_sec: f64,
    p50: Option<Duration>,
    p95: Duration,
    p99: Option<Duration>,
) -> Result<()> {
    let Some(path) = std::env::var_os("QPX_PERF_SMOKE_JSON") else {
        return Ok(());
    };
    let _guard = perf_artifact_lock().lock().expect("perf artifact lock");
    let path = PathBuf::from(path);
    let (rss_peak_mb, cpu_ms) = resource_snapshot();
    let mut record = serde_json::json!({
        "bench": canonical_perf_bench_label(label),
        "legacy_bench": label,
        "first_byte_ms": serde_json::Value::Null,
        "p95_chunk_gap_ms": serde_json::Value::Null,
        "total_ms": elapsed.as_secs_f64() * 1000.0,
        "rss_peak_mb": rss_peak_mb,
        "cpu_ms": cpu_ms,
        "bytes": serde_json::Value::Null,
        "commit": perf_commit(),
        "total_requests": total_requests,
        "elapsed_ms": elapsed.as_secs_f64() * 1000.0,
        "req_per_sec": req_per_sec,
        "p95_ms": p95.as_secs_f64() * 1000.0,
        "profile_mode": perf_profile_mode(),
    });
    if let Some(p50) = p50 {
        record["p50_ms"] = serde_json::json!(p50.as_secs_f64() * 1000.0);
    }
    if let Some(p99) = p99 {
        record["p99_ms"] = serde_json::json!(p99.as_secs_f64() * 1000.0);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create perf artifact dir {}", parent.display()))?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("open perf artifact {}", path.display()))?;
    writeln!(file, "{}", serde_json::to_string(&record)?).context("write perf artifact")?;
    Ok(())
}

#[cfg(unix)]
fn resource_snapshot() -> (serde_json::Value, serde_json::Value) {
    // SAFETY: getrusage initializes the provided rusage structs and does not retain the pointers.
    unsafe {
        let mut self_usage: libc::rusage = std::mem::zeroed();
        let mut child_usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut self_usage) != 0
            || libc::getrusage(libc::RUSAGE_CHILDREN, &mut child_usage) != 0
        {
            return (serde_json::Value::Null, serde_json::Value::Null);
        }
        let (live_qpxd_rss_peak_mb, live_qpxd_cpu_ms) = live_qpxd_resource_snapshot();
        let cpu_ms = timeval_ms(self_usage.ru_utime)
            + timeval_ms(self_usage.ru_stime)
            + timeval_ms(child_usage.ru_utime)
            + timeval_ms(child_usage.ru_stime)
            + live_qpxd_cpu_ms;
        let rss_peak_mb = maxrss_to_mb(self_usage.ru_maxrss.max(child_usage.ru_maxrss))
            .max(live_qpxd_rss_peak_mb);
        (serde_json::json!(rss_peak_mb), serde_json::json!(cpu_ms))
    }
}

#[cfg(not(unix))]
fn resource_snapshot() -> (serde_json::Value, serde_json::Value) {
    (serde_json::Value::Null, serde_json::Value::Null)
}

#[cfg(unix)]
fn timeval_ms(value: libc::timeval) -> f64 {
    value.tv_sec as f64 * 1000.0 + value.tv_usec as f64 / 1000.0
}

#[cfg(all(unix, target_os = "linux"))]
fn maxrss_to_mb(value: libc::c_long) -> f64 {
    value as f64 / 1024.0
}

#[cfg(all(unix, not(target_os = "linux")))]
fn maxrss_to_mb(value: libc::c_long) -> f64 {
    value as f64 / 1024.0 / 1024.0
}

#[cfg(all(unix, target_os = "linux"))]
fn live_qpxd_resource_snapshot() -> (f64, f64) {
    // SAFETY: sysconf reads a process-global constant and does not dereference pointers.
    let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if clock_ticks <= 0 {
        return (0.0, 0.0);
    }
    let mut rss_peak_kb = 0.0_f64;
    let mut cpu_ms = 0.0_f64;
    let pids = live_qpxd_pids().lock().expect("qpxd pid lock").clone();
    for pid in pids {
        rss_peak_kb += linux_status_kb(pid, "VmHWM");
        cpu_ms += linux_cpu_ticks(pid) * 1000.0 / clock_ticks as f64;
    }
    (rss_peak_kb / 1024.0, cpu_ms)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn live_qpxd_resource_snapshot() -> (f64, f64) {
    (0.0, 0.0)
}

#[cfg(all(unix, target_os = "linux"))]
fn linux_status_kb(pid: u32, key: &str) -> f64 {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return 0.0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(&format!("{key}:")) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<f64>().ok())
                .unwrap_or(0.0);
        }
    }
    0.0
}

#[cfg(all(unix, target_os = "linux"))]
fn linux_cpu_ticks(pid: u32) -> f64 {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0.0;
    };
    let Some((_, rest)) = stat.split_once(") ") else {
        return 0.0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime = fields
        .get(11)
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0);
    let stime = fields
        .get(12)
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0);
    utime + stime
}

pub(crate) fn perf_profile_mode() -> bool {
    std::env::var("QPX_PERF_PROFILE").is_ok_and(|value| value == "1" || value == "true")
}

pub(crate) fn profile_total_requests(total_requests: usize, default_limit: usize) -> usize {
    if !perf_profile_mode() {
        return total_requests;
    }
    let limit = std::env::var("QPX_PERF_PROFILE_REQUESTS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(default_limit);
    total_requests.min(limit).max(1)
}

pub(crate) fn profile_timeout(duration: Duration) -> Duration {
    if !perf_profile_mode() {
        return duration;
    }
    let multiplier = std::env::var("QPX_PERF_PROFILE_TIMEOUT_MULTIPLIER")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(50);
    duration.saturating_mul(multiplier)
}

fn perf_artifact_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

fn canonical_perf_bench_label(label: &str) -> &str {
    match label {
        "reverse_upstream_http1" | "reverse_local_response" => "reverse_http1_plain_small",
        "grpc_unary" => "reverse_http2_plain_small",
        "reverse_http3_terminate" => {
            #[cfg(feature = "http3-backend-qpx")]
            {
                "h3_qpx_backend_unary_1kb"
            }
            #[cfg(all(not(feature = "http3-backend-qpx"), feature = "http3-backend-h3"))]
            {
                "h3_h3_backend_unary_1kb"
            }
            #[cfg(not(any(feature = "http3-backend-qpx", feature = "http3-backend-h3")))]
            {
                "h3_h3_backend_unary_1kb"
            }
        }
        "reverse_h3_bulk" => {
            #[cfg(feature = "http3-backend-qpx")]
            {
                "h3_qpx_backend_stream_100mb"
            }
            #[cfg(all(not(feature = "http3-backend-qpx"), feature = "http3-backend-h3"))]
            {
                "h3_h3_backend_stream_100mb"
            }
            #[cfg(not(any(feature = "http3-backend-qpx", feature = "http3-backend-h3")))]
            {
                "h3_h3_backend_stream_100mb"
            }
        }
        "grpc_streaming" => "grpc_server_stream_10000_messages",
        "forward_connect" | "forward_h3_connect_udp" | "forward_h3_extended_connect" => {
            "connect_streaming_messages"
        }
        other => other,
    }
}

fn perf_commit() -> String {
    if let Ok(value) = std::env::var("GITHUB_SHA")
        && !value.trim().is_empty()
    {
        return value;
    }
    std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
