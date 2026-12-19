use anyhow::{Context, Result, anyhow};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod readiness;
use readiness::Readiness;

pub struct QpxdHandle {
    pub(crate) child: Child,
    #[allow(
        dead_code,
        reason = "log tail diagnostics are only consumed by tests that capture the qpxd log"
    )]
    log_path: Option<PathBuf>,
}

impl QpxdHandle {
    #[allow(
        dead_code,
        reason = "shared integration support is compiled into tests that do not start qpxd"
    )]
    pub fn new(child: Child) -> Self {
        Self {
            child,
            log_path: None,
        }
    }

    fn with_log_path(child: Child, log_path: PathBuf) -> Self {
        Self {
            child,
            log_path: Some(log_path),
        }
    }

    /// Tail of the captured qpxd process log, for embedding in failure messages.
    #[allow(
        dead_code,
        reason = "shared integration support is compiled into tests that do not capture the qpxd log"
    )]
    pub fn log_tail(&self) -> String {
        match &self.log_path {
            Some(path) => log_excerpt(path),
            None => String::new(),
        }
    }
}

impl Drop for QpxdHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const PORT_PICK_ATTEMPTS: usize = 256;

pub fn temp_dir(prefix: &str) -> Result<PathBuf> {
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system time before unix epoch")?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}.{suffix}"));
    fs::create_dir_all(&dir).with_context(|| format!("create temp dir {}", dir.display()))?;
    Ok(dir)
}

pub fn pick_free_tcp_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).context("pick free tcp port")?;
    Ok(listener.local_addr()?.port())
}

#[allow(
    dead_code,
    reason = "shared integration support is compiled into tests that do not start HTTP/3"
)]
fn pick_free_tcp_udp_port() -> Result<u16> {
    for _ in 0..PORT_PICK_ATTEMPTS {
        let listener =
            std::net::TcpListener::bind(("127.0.0.1", 0)).context("pick free tcp/udp port")?;
        let port = listener.local_addr()?.port();
        let udp = match std::net::UdpSocket::bind(("127.0.0.1", port)) {
            Ok(udp) => udp,
            Err(error) if is_retryable_bind_error_text(&error.to_string()) => continue,
            Err(error) => return Err(error).context("reserve matching udp port"),
        };
        drop(udp);
        drop(listener);
        return Ok(port);
    }
    Err(anyhow!(
        "failed to reserve a matching tcp/udp port after {} attempts",
        PORT_PICK_ATTEMPTS
    ))
}

pub fn spawn_qpxd_with_log_filter(
    config_path: &Path,
    ready_port: u16,
    log_path: PathBuf,
    filter: &str,
) -> Result<QpxdHandle> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_qpxd"));
    let log = fs::File::create(&log_path).context("create qpxd log")?;
    let log_err = log.try_clone().context("clone qpxd log")?;

    let mut cmd = Command::new(bin);
    cmd.arg("run")
        .arg("--config")
        .arg(config_path)
        .env("RUST_LOG", filter)
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    let (child, mut readiness) = Readiness::spawn(cmd).context("spawn qpxd")?;
    let mut handle = QpxdHandle::with_log_path(child, log_path);
    wait_for_qpxd(&mut handle, || readiness.is_ready(), ready_port)?;
    Ok(handle)
}

#[allow(
    dead_code,
    reason = "shared integration support is compiled into tests that do not start UDP/QUIC-only qpxd"
)]
pub fn spawn_qpxd_without_ready_check(config_path: &Path, log_path: PathBuf) -> Result<QpxdHandle> {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_qpxd"));
    let log = fs::File::create(&log_path).context("create qpxd log")?;
    let log_err = log.try_clone().context("clone qpxd log")?;

    let mut cmd = Command::new(bin);
    cmd.arg("run")
        .arg("--config")
        .arg(config_path)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));
    let mut child = cmd.spawn().context("spawn qpxd")?;
    std::thread::sleep(Duration::from_millis(200));
    if child.try_wait()?.is_some() {
        return Err(anyhow!(
            "qpxd exited early while starting UDP/QUIC-only config (log: {})",
            log_path.display()
        ));
    }
    Ok(QpxdHandle::new(child))
}

pub fn spawn_qpxd_on_random_port(
    config_path: &Path,
    log_path: PathBuf,
    make_config: impl Fn(u16) -> String,
) -> Result<(u16, QpxdHandle)> {
    spawn_qpxd_on_random_ports_with(
        config_path,
        log_path,
        pick_free_tcp_port,
        |port| *port,
        |port| make_config(*port),
        "warn",
        "port",
    )
}

#[allow(
    dead_code,
    reason = "shared integration support is compiled into tests that do not start HTTP/3"
)]
pub fn spawn_qpxd_on_random_tcp_udp_port(
    config_path: &Path,
    log_path: PathBuf,
    make_config: impl Fn(u16) -> String,
) -> Result<(u16, QpxdHandle)> {
    spawn_qpxd_on_random_ports_with(
        config_path,
        log_path,
        pick_free_tcp_udp_port,
        |port| *port,
        |port| make_config(*port),
        "warn",
        "tcp/udp port",
    )
}

#[allow(
    dead_code,
    reason = "shared integration support is compiled into tests that do not start HTTP/3"
)]
pub fn spawn_qpxd_on_random_tcp_udp_ports_with_log_filter(
    config_path: &Path,
    log_path: PathBuf,
    filter: &str,
    make_config: impl Fn(u16, u16) -> String,
) -> Result<(u16, u16, QpxdHandle)> {
    let (ports, handle) = spawn_qpxd_on_random_ports_with(
        config_path,
        log_path,
        pick_free_tcp_and_udp_ports,
        |ports| ports.0,
        |ports| make_config(ports.0, ports.1),
        filter,
        "tcp/udp ports",
    )?;
    Ok((ports.0, ports.1, handle))
}

#[allow(
    dead_code,
    reason = "shared integration support is compiled into tests that do not start HTTP/3"
)]
fn pick_free_tcp_and_udp_ports() -> Result<(u16, u16)> {
    let tcp_port = pick_free_tcp_port()?;
    let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).context("pick free udp port")?;
    Ok((tcp_port, udp.local_addr()?.port()))
}

/// Starts qpxd with freshly picked ports, retrying only while the failure is
/// a bind conflict. `P` is the port value handed back to the caller and to
/// `make_config`; `ready_port` names the port the readiness check connects to.
fn spawn_qpxd_on_random_ports_with<P>(
    config_path: &Path,
    log_path: PathBuf,
    pick_ports: impl Fn() -> Result<P>,
    ready_port: impl Fn(&P) -> u16,
    make_config: impl Fn(&P) -> String,
    filter: &str,
    failure_label: &str,
) -> Result<(P, QpxdHandle)> {
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..PORT_PICK_ATTEMPTS {
        let ports = pick_ports()?;
        fs::write(config_path, make_config(&ports)).context("write qpxd config")?;
        match spawn_qpxd_with_log_filter(config_path, ready_port(&ports), log_path.clone(), filter)
        {
            Ok(handle) => return Ok((ports, handle)),
            Err(err) => {
                let log_retryable = fs::read_to_string(&log_path)
                    .ok()
                    .map(|value| is_retryable_bind_error_text(&value))
                    .unwrap_or(false);
                let err_retryable = is_retryable_bind_error_text(&err.to_string());
                if log_retryable || err_retryable {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow!(
            "failed to start qpxd after {} {} attempts",
            PORT_PICK_ATTEMPTS,
            failure_label,
        )
    }))
}

fn wait_for_qpxd(
    handle: &mut QpxdHandle,
    mut is_ready: impl FnMut() -> std::io::Result<bool>,
    ready_port: u16,
) -> Result<()> {
    let started = Instant::now();
    let addr = SocketAddr::from(([127, 0, 0, 1], ready_port));
    let result = (|| {
        while started.elapsed() < Duration::from_secs(15) {
            if let Some(status) = handle.child.try_wait().context("qpxd wait")? {
                return Err(anyhow!("qpxd exited early: {status}"));
            }
            match is_ready() {
                Ok(true) => {
                    if let Some(status) = handle.child.try_wait().context("qpxd wait")? {
                        return Err(anyhow!("qpxd exited after notifying readiness: {status}"));
                    }
                    return Ok(());
                }
                // Startup unwind drops the Unix notifier before main prints
                // its error. Let the child finish within this same deadline so
                // the final log can still drive the existing bind retry.
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
                Ok(false) => {}
                Err(error) => return Err(error).context("qpxd readiness notification"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(anyhow!("timed out waiting for qpxd readiness"))
    })();
    if let Err(error) = result {
        // Reap before reading the log, including on notification/protocol errors.
        let _ = handle.child.kill();
        let status = handle.child.wait();
        return Err(anyhow!(
            "{error:#}; address {addr}; child status {status:?} (log: {}){}",
            handle
                .log_path
                .as_deref()
                .unwrap_or(Path::new("<uncaptured>"))
                .display(),
            handle.log_tail(),
        ));
    }
    Ok(())
}

fn log_excerpt(log_path: &Path) -> String {
    let Ok(bytes) = fs::read(log_path) else {
        return String::new();
    };
    if bytes.is_empty() {
        return String::new();
    }
    const MAX_LOG_BYTES: usize = 4096;
    let start = bytes.len().saturating_sub(MAX_LOG_BYTES);
    let text = String::from_utf8_lossy(&bytes[start..]);
    format!("\nqpxd log tail:\n{text}")
}

fn is_retryable_bind_error_text(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("address already in use")
        || message.contains("eaddrinuse")
        || message.contains("permission denied")
        || message.contains("operation not permitted")
        || message.contains("os error 1")
}
