#![cfg(all(feature = "http3", feature = "tls-rustls", feature = "mitm"))]

use anyhow::{Result, anyhow};
use bytes::Bytes;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::generate_simple_self_signed;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub mod common;
mod h3_client_support;
#[path = "perf_harness/mod.rs"]
mod perf_harness;
mod yaml_support;

use common::{pick_free_tcp_port, temp_dir};
use h3_client_support::{
    build_h3_test_client_config, build_quinn_client_endpoint, ok_qpx_response_head,
    shutdown_qpx_extended_stream,
};
use perf_harness::{
    PerfOperation, PerfReport, PerfThresholds, QpxdHandle, profile_timeout, profile_total_requests,
    report_perf,
};
use yaml_support::yaml_quote_path;

const PERF_REPORT: PerfReport = PerfReport {
    target: "advanced_transport_perf",
    req_per_sec_decimals: 2,
    record_percentiles: false,
};

const DATAGRAM_ECHO_TIMEOUT: Duration = Duration::from_secs(10);
const DATAGRAM_FIXTURE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const DATAGRAM_RETRY_INTERVAL: Duration = Duration::from_millis(250);

fn benchmark_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn spawn_qpxd_on_random_tcp_udp_ports(
    config_path: &Path,
    log_path: PathBuf,
    make_config: impl Fn(u16, u16) -> String,
) -> Result<(u16, u16, QpxdHandle)> {
    let (tcp_port, udp_port, handle) = common::spawn_qpxd_on_random_tcp_udp_ports_with_log_filter(
        config_path,
        log_path,
        "warn",
        make_config,
    )?;
    Ok((tcp_port, udp_port, QpxdHandle::new(handle)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_connect_udp_transport_perf() -> Result<()> {
    if cfg!(debug_assertions) {
        eprintln!("skipping advanced transport perf assertions in debug build");
        return Ok(());
    }

    let _guard = benchmark_lock().lock().await;

    let op: PerfOperation = Arc::new(|| Box::pin(run_connect_udp_round()));
    measure_isolated_perf(
        "forward_h3_connect_udp",
        4,
        PerfThresholds {
            min_req_per_sec: 0.1,
            max_p95: Duration::from_secs(8),
        },
        op,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_extended_connect_transport_perf() -> Result<()> {
    if cfg!(debug_assertions) {
        eprintln!("skipping advanced transport perf assertions in debug build");
        return Ok(());
    }

    let _guard = benchmark_lock().lock().await;

    let op: PerfOperation = Arc::new(|| Box::pin(run_extended_connect_round()));
    measure_isolated_perf(
        "forward_h3_extended_connect",
        4,
        PerfThresholds {
            min_req_per_sec: 0.08,
            max_p95: Duration::from_secs(10),
        },
        op,
    )
    .await
}

async fn measure_isolated_perf(
    label: &str,
    total_requests: usize,
    thresholds: PerfThresholds,
    op: PerfOperation,
) -> Result<()> {
    let total_requests = profile_total_requests(total_requests, 2);
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(total_requests);
    for _ in 0..total_requests {
        let req_started = Instant::now();
        (op)().await?;
        latencies.push(req_started.elapsed());
    }
    report_perf(
        PERF_REPORT,
        label,
        total_requests,
        started.elapsed(),
        latencies,
        thresholds,
    )
}

async fn run_connect_udp_round() -> Result<()> {
    let dir = temp_dir("qpxd-forward-connect-udp-advanced-perf")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-connect-udp.yaml");
    let target_port = pick_free_tcp_port()?;
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-connect-udp.log"),
        |tcp_port, udp_port| {
            let state_dir_yaml = yaml_quote_path(&state_dir);
            format!(
                r#"edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: direct
  tls_inspection:
    enabled: true
    verify_upstream: false
  rules: []
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
    connect_udp:
      enabled: true
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
            )
        },
    )?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let conn = timeout(
        profile_timeout(Duration::from_secs(5)),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let mut builder = ::h3::client::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let uri = http::Uri::builder()
        .scheme("https")
        .authority(format!("localhost:{udp_port}"))
        .path_and_query(format!("/.well-known/masque/udp/127.0.0.1/{target_port}/"))
        .build()?;
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri)
        .header("capsule-protocol", "?1")
        .body(())?;
    request
        .extensions_mut()
        .insert(::h3::ext::Protocol::CONNECT_UDP);

    let mut stream = sender.send_request(request).await?;
    stream.finish().await?;
    let response = timeout(
        profile_timeout(Duration::from_secs(5)),
        stream.recv_response(),
    )
    .await??;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("capsule-protocol")
            .and_then(|value| value.to_str().ok()),
        Some("?1")
    );
    driver.abort();
    let _ = driver.await;
    Ok(())
}

async fn echo_extended_connect_datagram(
    datagrams: &mut qpx_h3::StreamDatagrams,
    payload: Bytes,
) -> Result<Bytes> {
    let deadline = tokio::time::Instant::now() + profile_timeout(DATAGRAM_ECHO_TIMEOUT);
    let mut scratch = bytes::BytesMut::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(anyhow!(
                "timed out waiting for extended CONNECT datagram echo"
            ));
        }
        datagrams
            .sender
            .send_unprefixed_datagram_with_scratch(payload.clone(), &mut scratch)?;
        match timeout(
            remaining.min(DATAGRAM_RETRY_INTERVAL),
            datagrams.receiver.recv(),
        )
        .await
        {
            Ok(Some(echo)) => return Ok(echo),
            Ok(None) => return Err(anyhow!("missing extended CONNECT datagram echo")),
            Err(_) if tokio::time::Instant::now() >= deadline => {
                return Err(anyhow!(
                    "timed out waiting for extended CONNECT datagram echo"
                ));
            }
            Err(_) => {}
        }
    }
}

async fn echo_extended_connect_datagrams_until_request_fin(
    req_stream: &mut qpx_h3::RequestStream,
    datagrams: &mut qpx_h3::StreamDatagrams,
) -> Result<()> {
    let mut scratch = bytes::BytesMut::new();
    loop {
        let keep_open = timeout(profile_timeout(DATAGRAM_FIXTURE_IDLE_TIMEOUT), async {
            let event: qpx_h3::H3Result<bool> = tokio::select! {
                payload = datagrams.receiver.recv() => {
                    if let Some(payload) = payload {
                        datagrams
                            .sender
                            .send_unprefixed_datagram_with_scratch(payload, &mut scratch)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
                data = req_stream.recv_data() => {
                    if data?.is_some() {
                        Err(anyhow!("unexpected extended CONNECT request data while awaiting close").into())
                    } else {
                        Ok(false)
                    }
                }
            };
            event
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for extended CONNECT close"))??;
        if !keep_open {
            return Ok(());
        }
    }
}

async fn run_extended_connect_round() -> Result<()> {
    let (upstream_addr, upstream_task) = start_qpx_h3_server(QpxH3ExtendedEchoHandler).await?;
    let dir = temp_dir("qpxd-forward-qpx-extended-connect-advanced-perf")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-qpx-extended-connect.yaml");
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-qpx-extended-connect.log"),
        |tcp_port, udp_port| {
            let state_dir_yaml = yaml_quote_path(&state_dir);
            format!(
                r#"edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: direct
  tls_inspection:
    enabled: true
    verify_upstream: false
  rules: []
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
    connect_udp:
      enabled: true
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
            )
        },
    )?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        profile_timeout(Duration::from_secs(5)),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://127.0.0.1:{}/extended",
            upstream_addr.port()
        ))
        .header("sec-websocket-version", "13")
        .body(())?;
    let mut stream = qpx_h3::open_extended_connect_stream(
        endpoint,
        connection,
        request,
        Some(qpx_h3::Protocol::Other("websocket".to_string())),
        qpx_h3::Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: profile_timeout(DATAGRAM_FIXTURE_IDLE_TIMEOUT),
            ..Default::default()
        },
        profile_timeout(Duration::from_secs(5)),
    )
    .await?;
    assert_eq!(stream.response.status(), http::StatusCode::OK);

    stream
        .request_stream
        .send_data(Bytes::from_static(b"ping"))
        .await?;
    let echoed = timeout(
        profile_timeout(Duration::from_secs(5)),
        stream.request_stream.recv_data(),
    )
    .await
    .map_err(|_| anyhow!("timed out waiting for extended CONNECT echo"))??
    .ok_or_else(|| anyhow!("missing extended CONNECT echo"))?;
    assert_eq!(echoed, Bytes::from_static(b"ping"));

    let datagrams = stream
        .datagrams
        .as_mut()
        .ok_or_else(|| anyhow!("missing extended CONNECT datagrams"))?;
    let echoed_datagram =
        echo_extended_connect_datagram(datagrams, Bytes::from_static(b"dg")).await?;
    assert_eq!(echoed_datagram, Bytes::from_static(b"dg"));

    shutdown_qpx_extended_stream(stream).await?;
    upstream_task.abort();
    let _ = upstream_task.await;
    Ok(())
}

async fn wait_for_file(path: &Path) -> Result<()> {
    let started = tokio::time::Instant::now();
    while started.elapsed() < profile_timeout(Duration::from_secs(15)) {
        if path.is_file() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(anyhow!("timed out waiting for {}", path.display()))
}

#[derive(Clone, Default)]
struct QpxH3ExtendedEchoHandler;

impl qpx_h3::RequestHandler for QpxH3ExtendedEchoHandler {
    fn settings(&self) -> qpx_h3::Settings {
        qpx_h3::Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: profile_timeout(DATAGRAM_FIXTURE_IDLE_TIMEOUT),
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: qpx_h3::Request,
        _conn: qpx_h3::ConnectionInfo,
        _stream: qpx_h3::RequestStream,
    ) -> std::result::Result<(), qpx_h3::H3Error> {
        Err(anyhow!("unexpected buffered request").into())
    }

    async fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: qpx_h3::RequestStream,
        _conn: qpx_h3::ConnectionInfo,
        protocol: qpx_h3::Protocol,
        mut datagrams: Option<qpx_h3::StreamDatagrams>,
    ) -> std::result::Result<(), qpx_h3::H3Error> {
        match protocol {
            qpx_h3::Protocol::Other(name) if name == "websocket" => {}
            other => return Err(anyhow!("unexpected protocol: {other:?}").into()),
        }
        req_stream
            .send_response_head(&ok_qpx_response_head(false))
            .await?;
        let chunk = timeout(
            profile_timeout(Duration::from_secs(5)),
            req_stream.recv_data(),
        )
        .await
        .map_err(|_| anyhow!("timed out waiting for extended CONNECT request data"))??
        .ok_or_else(|| anyhow!("missing extended CONNECT request data"))?;
        req_stream.send_data(chunk).await?;
        echo_extended_connect_datagrams_until_request_fin(
            &mut req_stream,
            datagrams
                .as_mut()
                .ok_or_else(|| anyhow!("missing upstream extended CONNECT datagrams"))?,
        )
        .await?;
        req_stream.finish().await
    }
}

async fn start_qpx_h3_server<H: qpx_h3::RequestHandler>(
    handler: H,
) -> Result<(
    SocketAddr,
    JoinHandle<std::result::Result<(), qpx_h3::H3Error>>,
)> {
    let server_config = build_qpx_h3_server_config()?;
    let endpoint = quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let addr = endpoint.local_addr()?;
    let task = tokio::spawn(async move {
        let connecting = timeout(profile_timeout(Duration::from_secs(5)), endpoint.accept())
            .await
            .map_err(|_| anyhow!("timed out waiting for inbound QUIC connection"))?
            .ok_or_else(|| anyhow!("server endpoint closed before accept"))?;
        qpx_h3::serve_connection(connecting, addr.port(), Arc::from("perf-test"), handler).await
    });
    Ok((addr, task))
}

fn build_qpx_h3_server_config() -> Result<quinn::ServerConfig> {
    let certified =
        generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .map_err(|_| anyhow!("failed to configure qpx-h3 perf server tls versions"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;

    let quic_crypto = QuicServerConfig::try_from(tls)
        .map_err(|_| anyhow!("failed to build qpx-h3 perf QUIC server config"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let transport = Arc::get_mut(&mut server_config.transport)
        .ok_or_else(|| anyhow!("failed to configure qpx-h3 perf QUIC transport"))?;
    transport.max_concurrent_bidi_streams(64_u32.into());
    transport.max_concurrent_uni_streams(64_u32.into());
    server_config.migration(false);
    Ok(server_config)
}
