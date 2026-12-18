use super::*;

#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use rcgen::generate_simple_self_signed;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use std::fs;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use std::io::ErrorKind;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use std::path::Path;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use std::sync::Arc;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use tokio::net::TcpListener;
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
const MITM_SERVER_NAME: &str = "mitm.local";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_connect_tunnels_bytes() -> Result<()> {
    let dir = temp_dir("qpxd-forward-connect-e2e")?;
    let cfg = dir.join("forward-connect.yaml");
    let (echo_addr, captured) = serve_tcp_echo_once().await?;

    let (port, _qpxd) = spawn_qpxd_on_random_port(&cfg, dir.join("forward-connect.log"), |port| {
        format!(
            r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
        )
    })?;

    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(proxy_addr)).await??;
    let authority = echo_addr.to_string();
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let (status, _, _) = read_http1_head(&mut stream).await?;
    assert_eq!(status, 200);

    stream.write_all(b"ping").await?;
    stream.flush().await?;
    let mut pong = [0u8; 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut pong)).await??;
    assert_eq!(&pong, b"pong");

    let echoed = timeout(Duration::from_secs(5), captured)
        .await
        .context("timed out waiting for echo capture")??;
    assert_eq!(echoed, b"ping");
    Ok(())
}

#[tokio::test]
async fn forward_connect_withholds_early_bytes_on_upstream_rejection() -> Result<()> {
    let dir = temp_dir("qpxd-connect-rejection")?;
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = proxy.local_addr()?;
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&dir.join("proxy.yaml"), dir.join("proxy.log"), |port| {
            format!(
                r#"upstreams:
- name: egress
  url: http://{addr}
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: proxy
    upstream: egress
  rules: []
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
            )
        })?;
    timeout(Duration::from_secs(5), async {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
        client.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nearly data").await?;
        let (mut upstream, _) = proxy.accept().await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(upstream.read_u8().await?);
        }
        assert!(head.starts_with(b"CONNECT example.com:443 HTTP/1.1\r\n"));
        upstream.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await?;
        assert_eq!(upstream.read(&mut [0]).await?, 0);
        assert_eq!(read_http1_head(&mut client).await?.0, 502);
        Ok(())
    }).await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_connect_uses_configured_handshake_timeout() -> Result<()> {
    // Entry point: forward HTTP/1.1 CONNECT through the compiled forward
    // plan/server path (handle_connect -> connect_tunnel_target ->
    // connect_via_upstream with TimeoutLimits::connect_handshake_timeout()).
    // The stalling loopback peer accepts the upstream CONNECT and never
    // responds, so `runtime.connect_handshake_timeout_ms` decides the client
    // outcome.
    async fn stalled_forward_connect_status(
        handshake_ms: u64,
        client_bound: Duration,
    ) -> Result<(Option<u16>, Duration)> {
        let stall = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let stall_addr = stall.local_addr()?;
        tokio::spawn(async move {
            let Ok((mut socket, _)) = stall.accept().await else {
                return;
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let byte = match tokio::io::AsyncReadExt::read_u8(&mut socket).await {
                    Ok(byte) => byte,
                    Err(_) => return,
                };
                head.push(byte);
                if head.len() > 64 * 1024 {
                    return;
                }
            }
            // Stall: hold the upstream leg open without responding so only the
            // configured handshake timer can complete the CONNECT.
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let dir = temp_dir("qpxd-forward-connect-handshake-timeout")?;
        let (port, _qpxd) =
            spawn_qpxd_on_random_port(&dir.join("proxy.yaml"), dir.join("proxy.log"), |port| {
                format!(
                    r#"upstreams:
- name: egress
  url: http://{stall_addr}
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: proxy
    upstream: egress
  rules: []
runtime:
  connect_handshake_timeout_ms: {handshake_ms}
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
                )
            })?;
        let mut client = timeout(
            Duration::from_secs(3),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await??;
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await?;
        let started = std::time::Instant::now();
        match timeout(client_bound, read_http1_head(&mut client)).await {
            Ok(Ok((status, _, _))) => Ok((Some(status), started.elapsed())),
            Ok(Err(err)) => Err(err),
            Err(_) => Ok((None, started.elapsed())),
        }
    }

    // Small configured timeout fails the stalled CONNECT fast (502 < 2s).
    let (status, elapsed) = stalled_forward_connect_status(125, Duration::from_secs(2)).await?;
    assert_eq!(status, Some(502), "stalled CONNECT must fail via 502");
    assert!(
        elapsed < Duration::from_secs(2),
        "configured 125ms handshake timeout took {elapsed:?}"
    );

    // Large configured timeout stays pending at 300ms (no early failure).
    let (status, _) = stalled_forward_connect_status(10_000, Duration::from_millis(300)).await?;
    assert_eq!(status, None, "10s handshake timeout fired early at 300ms");
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum H2ExtendedConnectTestMode {
    Payload,
    EmptyUpload,
    ResponseFirstPayload,
    ResponseFirstEmptyUpload,
    RequestTrailers,
    ResponseTrailers,
}

async fn run_forward_h2_extended_connect_websocket_tunnel(
    mode: H2ExtendedConnectTestMode,
) -> Result<()> {
    use bytes::Bytes;

    let response_first = matches!(
        mode,
        H2ExtendedConnectTestMode::ResponseFirstPayload
            | H2ExtendedConnectTestMode::ResponseFirstEmptyUpload
    );
    let deadline = Duration::from_secs(5);
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream_listener.local_addr()?;
    let (release_upstream, wait_to_release_upstream) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (socket, _) = timeout(deadline, upstream_listener.accept())
            .await
            .context("timed out accepting upstream H2 connection")??;
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut connection = builder.handshake::<_, Bytes>(socket).await?;
        let (request, mut respond) = timeout(deadline, connection.accept())
            .await
            .context("timed out waiting for upstream extended CONNECT")?
            .ok_or_else(|| anyhow::anyhow!("upstream H2 connection closed before request"))??;
        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(
            request
                .extensions()
                .get::<h2::ext::Protocol>()
                .map(h2::ext::Protocol::as_str),
            Some("websocket")
        );
        assert_eq!(request.headers()["sec-websocket-version"], "13");
        assert_eq!(
            request.headers()["sec-websocket-protocol"],
            "chat, superchat"
        );
        let mut request_body = request.into_body();
        let _connection_driver = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| connection.poll_closed(cx)).await;
        });

        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("sec-websocket-protocol", "chat")
            .body(())?;
        let mut response_body = respond.send_response(response, false)?;
        if mode == H2ExtendedConnectTestMode::ResponseTrailers {
            response_body
                .send_trailers(http::HeaderMap::new())
                .context("sending forbidden upstream tunnel trailers")?;
            let _ = wait_to_release_upstream.await;
            return Ok::<_, anyhow::Error>(());
        }
        if mode == H2ExtendedConnectTestMode::RequestTrailers {
            loop {
                match timeout(deadline, request_body.data())
                    .await
                    .context("timed out waiting for the proxy to reject request trailers")?
                {
                    Some(Err(_)) => return Ok::<_, anyhow::Error>(()),
                    Some(Ok(data)) if data.is_empty() => {}
                    Some(Ok(data)) => {
                        return Err(anyhow::anyhow!(
                            "unexpected tunneled request data before trailers: {} bytes",
                            data.len()
                        ));
                    }
                    None => {
                        match timeout(deadline, request_body.trailers())
                            .await
                            .context("timed out reading request trailers at upstream")?
                        {
                            Err(_) => return Ok::<_, anyhow::Error>(()),
                            Ok(Some(_)) => {
                                return Err(anyhow::anyhow!(
                                    "proxy forwarded forbidden request trailers upstream"
                                ));
                            }
                            Ok(None) => {
                                return Err(anyhow::anyhow!(
                                    "proxy ended the request without rejecting trailers"
                                ));
                            }
                        }
                    }
                }
            }
        }
        let send_final_response = |body: &mut h2::SendStream<Bytes>| {
            body.send_data(Bytes::from_static(b"done"), true)
                .context("sending final tunneled response data")
        };
        if response_first {
            send_final_response(&mut response_body)?;
        } else if mode == H2ExtendedConnectTestMode::Payload {
            let ping = timeout(deadline, request_body.data())
                .await
                .context("timed out waiting for tunneled WebSocket data")?
                .ok_or_else(|| anyhow::anyhow!("missing tunneled WebSocket data"))?
                .context("reading upstream tunnel DATA")?;
            assert_eq!(ping, Bytes::from_static(b"ping"));
            request_body
                .flow_control()
                .release_capacity(ping.len())
                .context("releasing ping flow-control capacity")?;
            response_body
                .send_data(Bytes::from_static(b"pong"), false)
                .context("sending tunneled pong")?;
        }

        if matches!(
            mode,
            H2ExtendedConnectTestMode::Payload | H2ExtendedConnectTestMode::ResponseFirstPayload
        ) {
            let tail = timeout(deadline, request_body.data())
                .await
                .context("timed out waiting for the WebSocket half-close")?
                .ok_or_else(|| anyhow::anyhow!("missing final WebSocket data"))?
                .context("reading final upstream tunnel DATA")?;
            assert_eq!(tail, Bytes::from_static(b"tail"));
            request_body
                .flow_control()
                .release_capacity(tail.len())
                .context("releasing tail flow-control capacity")?;
        }
        loop {
            match timeout(deadline, request_body.data())
                .await
                .context("timed out waiting for WebSocket request EOF")?
            {
                None => break,
                Some(Ok(data)) if data.is_empty() => {}
                Some(Ok(data)) => {
                    return Err(anyhow::anyhow!(
                        "expected WebSocket request EOF, got {} bytes",
                        data.len()
                    ));
                }
                Some(Err(err)) => {
                    return Err(anyhow::anyhow!("upstream request DATA failed: {err}"));
                }
            }
        }
        let trailers = timeout(deadline, request_body.trailers())
            .await
            .context("timed out reading WebSocket request trailers")?
            .context("reading upstream tunnel trailers")?;
        if trailers.is_some() {
            return Err(anyhow::anyhow!(
                "expected DATA END_STREAM without trailing HEADERS"
            ));
        }
        if !response_first {
            send_final_response(&mut response_body)?;
        }
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h2-extended-connect-e2e")?;
    let cfg = dir.join("forward-h2-extended-connect.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-extended-connect.log"), |port| {
            format!(
                r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
            )
        })?;

    let proxy_stream = timeout(deadline, TcpStream::connect(("127.0.0.1", port)))
        .await
        .context("timed out connecting to forward proxy")??;
    let (mut client, connection) = h2::client::handshake(proxy_stream).await?;
    let client_driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await?;
    timeout(deadline, async {
        while !client.is_extended_connect_protocol_enabled() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .context("forward proxy did not enable extended CONNECT")?;

    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("http://{upstream_addr}/websocket"))
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", "chat, superchat")
        .body(())?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("websocket"));
    let (response, mut upload) = client.send_request(request, false)?;
    let response = timeout(deadline, response)
        .await
        .context("timed out waiting for WebSocket CONNECT response")??;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(response.headers()["sec-websocket-protocol"], "chat");
    let mut download = response.into_body();

    if mode == H2ExtendedConnectTestMode::Payload {
        upload
            .send_data(Bytes::from_static(b"ping"), false)
            .context("sending ping through the proxy")?;
        let pong = timeout(deadline, download.data())
            .await
            .context("timed out waiting for tunneled response data")?
            .ok_or_else(|| anyhow::anyhow!("missing tunneled response data"))?
            .context("reading proxied tunnel response DATA")?;
        download
            .flow_control()
            .release_capacity(pong.len())
            .context("releasing pong flow-control capacity")?;
        assert_eq!(pong, Bytes::from_static(b"pong"));
        upload
            .send_data(Bytes::from_static(b"tail"), true)
            .context("sending final WebSocket data through the proxy")?;
    } else if mode == H2ExtendedConnectTestMode::RequestTrailers {
        upload
            .send_trailers(http::HeaderMap::new())
            .context("sending forbidden WebSocket request trailers")?;
    } else if !response_first {
        // Exercise the empty half-close: it must still be a DATA END_STREAM
        // and must not close the reverse direction of the CONNECT tunnel.
        upload
            .send_data(Bytes::new(), true)
            .context("half-closing an empty WebSocket upload")?;
    }

    if matches!(
        mode,
        H2ExtendedConnectTestMode::RequestTrailers | H2ExtendedConnectTestMode::ResponseTrailers
    ) {
        match timeout(deadline, download.data())
            .await
            .context("timed out waiting for the proxy to reject tunnel trailers")?
        {
            Some(Err(_)) => {}
            Some(Ok(data)) => {
                return Err(anyhow::anyhow!(
                    "expected tunnel reset, received {} response bytes",
                    data.len()
                ));
            }
            None => return Err(anyhow::anyhow!("expected tunnel reset, received clean EOF")),
        }
        let _ = release_upstream.send(());
        upstream_task.await.context("upstream H2 task failed")??;
        client_driver.abort();
        return Ok(());
    }

    let done = timeout(deadline, download.data())
        .await
        .context("timed out waiting for final tunneled response data")?
        .ok_or_else(|| anyhow::anyhow!("missing final tunneled response data"))?
        .context("reading final proxied tunnel response DATA")?;
    download
        .flow_control()
        .release_capacity(done.len())
        .context("releasing final response flow-control capacity")?;
    assert_eq!(done, Bytes::from_static(b"done"));
    timeout(deadline, async {
        loop {
            match download.data().await {
                None => return Ok(()),
                Some(Ok(data)) if data.is_empty() => {}
                Some(Ok(data)) => {
                    return Err(anyhow::anyhow!(
                        "expected WebSocket response EOF, got {} bytes",
                        data.len()
                    ));
                }
                Some(Err(err)) => return Err(err.into()),
            }
        }
    })
    .await
    .context("timed out waiting for WebSocket response EOF")??;
    let trailers = timeout(deadline, download.trailers())
        .await
        .context("timed out checking WebSocket response trailers")?
        .context("reading WebSocket response trailers")?;
    if trailers.is_some() {
        return Err(anyhow::anyhow!(
            "expected DATA END_STREAM without trailing HEADERS"
        ));
    }
    if response_first {
        // Keep upload open until the client has observed clean response EOF.
        let tail = if mode == H2ExtendedConnectTestMode::ResponseFirstPayload {
            Bytes::from_static(b"tail")
        } else {
            Bytes::new()
        };
        upload
            .send_data(tail, true)
            .context("half-closing the WebSocket upload after response EOF")?;
    }
    upstream_task.await.context("upstream H2 task failed")??;
    client_driver.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_extended_connect_websocket_tunnels_bytes() -> Result<()> {
    run_forward_h2_extended_connect_websocket_tunnel(H2ExtendedConnectTestMode::Payload).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_extended_connect_websocket_empty_upload_keeps_response_open()
-> Result<()> {
    run_forward_h2_extended_connect_websocket_tunnel(H2ExtendedConnectTestMode::EmptyUpload).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h2_extended_connect_websocket_response_first_keeps_upload_open() -> Result<()> {
    run_forward_h2_extended_connect_websocket_tunnel(
        H2ExtendedConnectTestMode::ResponseFirstPayload,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h2_extended_connect_websocket_response_first_allows_empty_upload() -> Result<()> {
    run_forward_h2_extended_connect_websocket_tunnel(
        H2ExtendedConnectTestMode::ResponseFirstEmptyUpload,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_extended_connect_websocket_rejects_request_trailers() -> Result<()> {
    run_forward_h2_extended_connect_websocket_tunnel(H2ExtendedConnectTestMode::RequestTrailers)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_extended_connect_websocket_rejects_response_trailers() -> Result<()>
{
    run_forward_h2_extended_connect_websocket_tunnel(H2ExtendedConnectTestMode::ResponseTrailers)
        .await
}

#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_connect_mitm_negotiates_http1() -> Result<()> {
    qpx_core::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = temp_dir("qpxd-forward-connect-mitm-alpn")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let origin = spawn_mitm_origin().await?;
    let cfg = dir.join("forward-connect-mitm.yaml");
    let origin_authority = origin.addr.to_string();
    let state_dir_yaml = serde_json::to_string(state_dir.to_string_lossy().as_ref())?;
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-connect-mitm.log"), |port| {
            format!(
                r#"state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: forward
  name: forward-mitm
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  tls_inspection:
    enabled: true
    verify_upstream: false
  rules:
  - name: inspect-mitm-local
    match:
      sni:
      - {MITM_SERVER_NAME}
      method:
      - CONNECT
    action:
      type: inspect"#
            )
        })?;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_ca(&ca_cert).await?;
    let mut stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await??;
    let connect = format!(
        "CONNECT {origin_authority} HTTP/1.1\r\nHost: {origin_authority}\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(connect.as_bytes()).await?;
    stream.flush().await?;
    let (status, _, _) = read_http1_head(&mut stream).await?;
    assert_eq!(status, 200, "CONNECT was not established");

    let mut roots = rustls::RootCertStore::empty();
    let certs = qpx_core::tls::load_cert_chain(&ca_cert)?;
    let (added, _) = roots.add_parsable_certificates(certs);
    assert!(added > 0, "no qpxd MITM CA loaded");
    let mut client_config = qpx_core::tls::client_config_builder()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Offer h2 first: the MITM listener selects it, but the inspected inner
    // connection is served as HTTP/1.1.
    client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from(MITM_SERVER_NAME.to_string())
        .map_err(|_| anyhow::anyhow!("bad sni"))?;
    let mut tls = timeout(
        Duration::from_secs(5),
        connector.connect(server_name, stream),
    )
    .await??;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );

    tls.write_all(
        format!("GET /mitm HTTP/1.1\r\nHost: {MITM_SERVER_NAME}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    tls.flush().await?;
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match timeout(Duration::from_secs(3), tls.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => response.extend_from_slice(&buf[..n]),
            Ok(Err(err)) if err.kind() == ErrorKind::UnexpectedEof => break,
            Ok(Err(err)) => return Err(err.into()),
            Err(err) => return Err(err.into()),
        }
        if let Ok((_, _, body)) = common::parse_http1_head(&response)
            && !body.is_empty()
        {
            break;
        }
    }
    let (status, _, body) = common::parse_http1_head(&response)?;
    assert_eq!(
        status,
        200,
        "unexpected MITM response: {}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(body, b"MITM");
    origin.task.abort();
    Ok(())
}

#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
struct MitmOrigin {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
async fn spawn_mitm_origin() -> Result<MitmOrigin> {
    let certified = generate_simple_self_signed(vec![MITM_SERVER_NAME.to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let config = qpx_core::tls::server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(Ok(n)) = timeout(Duration::from_secs(3), tls.read(&mut buf)).await
                    else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                    if head.len() > 8192 {
                        return;
                    }
                }
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nMITM")
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Ok(MitmOrigin { addr, task })
}

#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
async fn wait_for_ca(ca_cert: &Path) -> Result<()> {
    let started = tokio::time::Instant::now();
    while started.elapsed() < Duration::from_secs(15) {
        if ca_cert.is_file() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(anyhow::anyhow!(
        "timed out waiting for {}",
        ca_cert.display()
    ))
}

// HTTP/2 CONNECT-TCP (draft-ietf-httpbis-connect-tcp-18, an Internet-Draft).
//
// `:authority` names this proxy; the destination comes from the URI-template
// path (`target_host`/`target_port`) and `:scheme`. The capsule helpers below
// use one-byte QUIC varints, matching the bounded test payloads.

fn h2_connect_tcp_capsule(capsule_type: u8, payload: &[u8]) -> bytes::Bytes {
    assert!(
        payload.len() < 64,
        "test capsule uses one-byte QUIC varints"
    );
    let mut capsule = Vec::with_capacity(2 + payload.len());
    capsule.push(capsule_type);
    capsule.push(payload.len() as u8);
    capsule.extend_from_slice(payload);
    bytes::Bytes::from(capsule)
}

async fn request_h2_connect_tcp_stream(
    port: u16,
    uri: http::Uri,
    headers: Vec<(&'static str, String)>,
) -> Result<(h2::SendStream<bytes::Bytes>, http::Response<h2::RecvStream>)> {
    let deadline = Duration::from_secs(5);
    let proxy_stream = timeout(deadline, TcpStream::connect(("127.0.0.1", port)))
        .await
        .context("timed out connecting to forward proxy")??;
    let (mut client, connection) = h2::client::handshake(proxy_stream).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await?;
    timeout(deadline, async {
        while !client.is_extended_connect_protocol_enabled() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .context("forward proxy did not enable extended CONNECT")?;
    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let mut request = builder.body(())?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("connect-tcp"));
    let (response, upload) = client.send_request(request, false)?;
    Ok((
        upload,
        timeout(deadline, response)
            .await
            .context("timed out waiting for CONNECT-TCP response")??,
    ))
}

async fn open_h2_connect_tcp_stream(
    port: u16,
    uri: http::Uri,
    headers: Vec<(&'static str, String)>,
) -> Result<(h2::SendStream<bytes::Bytes>, h2::RecvStream)> {
    let (upload, response) = request_h2_connect_tcp_stream(port, uri, headers).await?;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("capsule-protocol")
            .map(|value| value.as_bytes()),
        Some(b"?1".as_slice()),
        "CONNECT-TCP success must negotiate capsules"
    );
    Ok((upload, response.into_body()))
}

async fn read_h2_connect_tcp_response(download: &mut h2::RecvStream) -> Result<(Vec<u8>, usize)> {
    let deadline = Duration::from_secs(5);
    let mut raw = Vec::new();
    while let Some(chunk) = timeout(deadline, download.data())
        .await
        .context("timed out waiting for CONNECT-TCP response capsules")?
    {
        let chunk = chunk.context("reading CONNECT-TCP response DATA")?;
        let len = chunk.len();
        raw.extend_from_slice(&chunk);
        download
            .flow_control()
            .release_capacity(len)
            .context("releasing response flow-control capacity")?;
    }
    let mut offset = 0usize;
    let mut data = Vec::new();
    let mut final_data_count = 0usize;
    while offset < raw.len() {
        if raw.len() - offset < 2 {
            anyhow::bail!("truncated test CONNECT-TCP capsule header");
        }
        let (capsule_type, length) = (raw[offset], raw[offset + 1] as usize);
        offset += 2;
        if raw.len() - offset < length {
            anyhow::bail!("truncated test CONNECT-TCP capsule payload");
        }
        match capsule_type {
            0x08 => data.extend_from_slice(&raw[offset..offset + length]),
            0x09 => {
                final_data_count += 1;
                data.extend_from_slice(&raw[offset..offset + length]);
            }
            other => anyhow::bail!("unexpected response capsule type {other}"),
        }
        offset += length;
    }
    Ok((data, final_data_count))
}

fn forward_h2_connect_tcp_config(port: u16, extra: &str) -> String {
    forward_h2_connect_tcp_config_with_idle_timeout(port, 3, extra)
}

fn forward_h2_connect_tcp_config_with_idle_timeout(
    port: u16,
    idle_timeout_secs: u64,
    extra: &str,
) -> String {
    format!(
        r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
  connect_tcp:
    enabled: true
    idle_timeout_secs: {idle_timeout_secs}
    {extra}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_relays_bytes_and_half_closes() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let deadline = Duration::from_secs(5);
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let mut payload = Vec::new();
        socket.read_to_end(&mut payload).await?;
        socket.write_all(b"reply:").await?;
        socket.write_all(&payload).await?;
        socket.shutdown().await?;
        Ok::<_, anyhow::Error>(payload)
    });

    let dir = temp_dir("qpxd-forward-h2-connect-tcp-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-connect-tcp.log"), |port| {
            forward_h2_connect_tcp_config(port, "allowed_destination_cidrs: [127.0.0.1/32]")
        })?;

    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let (mut upload, mut download) = open_h2_connect_tcp_stream(port, uri, Vec::new()).await?;
    upload
        .send_data(h2_connect_tcp_capsule(0x08, b"up"), false)
        .context("sending CONNECT-TCP DATA")?;
    upload
        .send_data(h2_connect_tcp_capsule(0x09, b"stream"), false)
        .context("sending CONNECT-TCP FINAL_DATA")?;
    upload
        .send_data(bytes::Bytes::new(), true)
        .context("half-closing CONNECT-TCP upload")?;

    let (data, final_data_count) = read_h2_connect_tcp_response(&mut download).await?;
    assert_eq!(data, b"reply:upstream");
    assert_eq!(final_data_count, 1, "server TCP FIN maps to one FINAL_DATA");

    let target_result = timeout(deadline, target_task)
        .await
        .context("target TCP exchange timed out")??;
    assert_eq!(target_result?, b"upstream");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_template_target_maps_server_fin() -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await?;
        socket.write_all(b"hello").await?;
        socket.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h2-connect-tcp-template-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-template.yaml");
    let (port, _qpxd) = spawn_qpxd_on_random_port(
        &cfg,
        dir.join("forward-h2-connect-tcp-template.log"),
        |port| forward_h2_connect_tcp_config(port, "allowed_destination_cidrs: [127.0.0.1/32]"),
    )?;

    // Draft template target: the proxy authority stays the local listener.
    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let (mut upload, mut download) = open_h2_connect_tcp_stream(port, uri, Vec::new()).await?;

    let (data, final_data_count) = read_h2_connect_tcp_response(&mut download).await?;
    assert_eq!(data, b"hello");
    assert_eq!(final_data_count, 1, "server TCP EOF maps to FINAL_DATA");

    // Client half-close after server EOF completes the stream cleanly.
    upload
        .send_data(h2_connect_tcp_capsule(0x09, b""), false)
        .context("sending client FINAL_DATA")?;
    upload
        .send_data(bytes::Bytes::new(), true)
        .context("half-closing CONNECT-TCP upload")?;
    timeout(Duration::from_secs(5), target_task)
        .await
        .context("target TCP exchange timed out")???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_uses_configured_idle_timeout() -> Result<()> {
    use tokio::io::AsyncReadExt;

    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let mut byte = [0u8; 1];
        let read = socket.read(&mut byte).await?;
        assert_eq!(read, 0, "proxy should close the idle TCP leg");
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h2-connect-tcp-idle-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-idle.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-connect-tcp-idle.log"), |port| {
            forward_h2_connect_tcp_config_with_idle_timeout(
                port,
                1,
                "allowed_destination_cidrs: [127.0.0.1/32]",
            )
        })?;

    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let (_upload, mut download) = open_h2_connect_tcp_stream(port, uri, Vec::new()).await?;
    match timeout(Duration::from_secs(4), download.data())
        .await
        .context("configured CONNECT-TCP idle timeout did not expire")?
    {
        Some(Err(err)) => assert_eq!(err.reason(), Some(h2::Reason::CONNECT_ERROR)),
        other => anyhow::bail!("expected CONNECT_ERROR after idle timeout, got {other:?}"),
    }
    timeout(Duration::from_secs(2), target_task)
        .await
        .context("proxy did not close the idle TCP leg")???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_malformed_resets_with_connect_error() -> Result<()> {
    let deadline = Duration::from_secs(5);
    // Hold the TCP peer open; the CONNECT-TCP handshake must succeed first.
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (_socket, _) = target.accept().await?;
        tokio::time::sleep(deadline).await;
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h2-connect-tcp-reset-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-reset.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-connect-tcp-reset.log"), |port| {
            forward_h2_connect_tcp_config(port, "allowed_destination_cidrs: [127.0.0.1/32]")
        })?;

    // DATA after FINAL_DATA violates draft-18 §4.
    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let (mut upload, mut download) = open_h2_connect_tcp_stream(port, uri, Vec::new()).await?;
    upload
        .send_data(h2_connect_tcp_capsule(0x09, b""), false)
        .context("sending CONNECT-TCP FINAL_DATA")?;
    upload
        .send_data(h2_connect_tcp_capsule(0x08, b"x"), false)
        .context("sending CONNECT-TCP DATA after FINAL_DATA")?;
    match timeout(deadline, download.data())
        .await
        .context("timed out waiting for CONNECT-TCP reset")?
    {
        Some(Err(err)) => assert_eq!(
            err.reason(),
            Some(h2::Reason::CONNECT_ERROR),
            "malformed capsules must reset with CONNECT_ERROR"
        ),
        other => anyhow::bail!("expected CONNECT_ERROR reset, got {other:?}"),
    }

    // A clean FIN without FINAL_DATA is an abrupt closure (draft-18 §4).
    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let (mut upload, mut download) = open_h2_connect_tcp_stream(port, uri, Vec::new()).await?;
    upload
        .send_data(bytes::Bytes::new(), true)
        .context("half-closing CONNECT-TCP upload without FINAL_DATA")?;
    match timeout(deadline, download.data())
        .await
        .context("timed out waiting for CONNECT-TCP truncation reset")?
    {
        Some(Err(err)) => assert_eq!(
            err.reason(),
            Some(h2::Reason::CONNECT_ERROR),
            "truncated capsules must reset with CONNECT_ERROR"
        ),
        other => anyhow::bail!("expected CONNECT_ERROR reset, got {other:?}"),
    }

    target_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_disabled_returns_501() -> Result<()> {
    let dir = temp_dir("qpxd-forward-h2-connect-tcp-disabled-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-disabled.yaml");
    let (port, _qpxd) = spawn_qpxd_on_random_port(
        &cfg,
        dir.join("forward-h2-connect-tcp-disabled.log"),
        |port| {
            format!(
                r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
            )
        },
    )?;

    let deadline = Duration::from_secs(5);
    let proxy_stream = timeout(deadline, TcpStream::connect(("127.0.0.1", port)))
        .await
        .context("timed out connecting to forward proxy")??;
    let (mut client, connection) = h2::client::handshake(proxy_stream).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await?;
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/443/"
        ))
        .body(())?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("connect-tcp"));
    let (response, _) = client.send_request(request, false)?;
    let response = timeout(deadline, response)
        .await
        .context("timed out waiting for CONNECT-TCP response")??;
    assert_eq!(response.status(), http::StatusCode::NOT_IMPLEMENTED);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_rejects_bad_requests() -> Result<()> {
    let deadline = Duration::from_secs(5);
    let dir = temp_dir("qpxd-forward-h2-connect-tcp-bad-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-bad.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-connect-tcp-bad.log"), |port| {
            forward_h2_connect_tcp_config(port, "allowed_destination_cidrs: [127.0.0.1/32]")
        })?;

    async fn status_for(
        port: u16,
        uri: http::Uri,
        headers: Vec<(&'static str, String)>,
    ) -> Result<http::StatusCode> {
        let deadline = Duration::from_secs(5);
        let proxy_stream = timeout(deadline, TcpStream::connect(("127.0.0.1", port)))
            .await
            .context("timed out connecting to forward proxy")??;
        let (mut client, connection) = h2::client::handshake(proxy_stream).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client = client.ready().await?;
        timeout(deadline, async {
            while !client.is_extended_connect_protocol_enabled() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let mut request = builder.body(())?;
        request
            .extensions_mut()
            .insert(h2::ext::Protocol::from("connect-tcp"));
        let (response, _) = client.send_request(request, false)?;
        Ok(timeout(deadline, response)
            .await
            .context("timed out waiting for CONNECT-TCP response")??
            .status())
    }

    // Unknown target shape.
    assert_eq!(
        status_for(
            port,
            format!("https://localhost:{port}/not-a-target").parse()?,
            Vec::new()
        )
        .await?,
        http::StatusCode::BAD_REQUEST
    );
    // Non-https scheme.
    assert_eq!(
        status_for(
            port,
            format!("http://localhost:{port}/.well-known/masque/tcp/127.0.0.1/80/").parse()?,
            Vec::new()
        )
        .await?,
        http::StatusCode::BAD_REQUEST
    );
    // Capsule-Protocol other than ?1.
    assert_eq!(
        status_for(
            port,
            format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/443/").parse()?,
            vec![("capsule-protocol", "?0".to_string())]
        )
        .await?,
        http::StatusCode::BAD_REQUEST
    );
    // Host must name the proxy authority.
    assert_eq!(
        status_for(
            port,
            format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/443/").parse()?,
            vec![("host", "other.example".to_string())]
        )
        .await?,
        http::StatusCode::BAD_REQUEST
    );
    let _ = deadline;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_denied_destination_is_blocked() -> Result<()> {
    let deadline = Duration::from_secs(5);
    let dir = temp_dir("qpxd-forward-h2-connect-tcp-cidr-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-cidr.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-connect-tcp-cidr.log"), |port| {
            forward_h2_connect_tcp_config(port, "allowed_destination_cidrs: [198.51.100.0/24]")
        })?;

    let proxy_stream = timeout(deadline, TcpStream::connect(("127.0.0.1", port)))
        .await
        .context("timed out connecting to forward proxy")??;
    let (mut client, connection) = h2::client::handshake(proxy_stream).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client = client.ready().await?;
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/443/"
        ))
        .body(())?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from("connect-tcp"));
    let (response, _) = client.send_request(request, false)?;
    let response = timeout(deadline, response)
        .await
        .context("timed out waiting for CONNECT-TCP response")??;
    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_holds_concurrency_slot_for_tunnel() -> Result<()> {
    let deadline = Duration::from_secs(5);
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let mut byte = [0u8; 1];
        let read = socket.read(&mut byte).await?;
        anyhow::ensure!(read == 0, "unexpected tunnel payload");
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h2-connect-tcp-concurrency-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-concurrency.yaml");
    let (port, _qpxd) = spawn_qpxd_on_random_port(
        &cfg,
        dir.join("forward-h2-connect-tcp-concurrency.log"),
        |port| {
            format!(
                r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rate_limit:
    enabled: true
    apply_to: [connect]
    key: global
    sessions:
      max_concurrency: 1
  connect_tcp:
    enabled: true
    allowed_destination_cidrs: [127.0.0.1/32]
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
            )
        },
    )?;
    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let (upload, download) =
        open_h2_connect_tcp_stream(port, uri.clone(), vec![("incremental", "?1".to_string())])
            .await?;
    let second =
        request_h2_connect_tcp_stream(port, uri, vec![("incremental", "?1".to_string())]).await?;
    assert_eq!(second.1.status(), http::StatusCode::TOO_MANY_REQUESTS);
    let proxy_status = second
        .1
        .headers()
        .get("proxy-status")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        proxy_status.contains("error=connection_limit_reached"),
        "expected connection-limit Proxy-Status, got {proxy_status:?}"
    );
    drop(second);
    drop(upload);
    drop(download);
    timeout(deadline, target_task)
        .await
        .context("first CONNECT-TCP stream did not release its TCP leg")???;
    Ok(())
}

#[cfg(feature = "auth-basic")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h2_connect_tcp_uses_http_authentication() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let deadline = Duration::from_secs(5);
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let mut payload = Vec::new();
        socket.read_to_end(&mut payload).await?;
        socket.shutdown().await?;
        Ok::<_, anyhow::Error>(payload)
    });

    let dir = temp_dir("qpxd-forward-h2-connect-tcp-auth-e2e")?;
    let cfg = dir.join("forward-h2-connect-tcp-auth.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-h2-connect-tcp-auth.log"), |port| {
            format!(
                r#"security:
  auth:
    users:
    - username: tester
      password: secret
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: block
  rules:
  - name: connect-tcp-auth
    match:
      method: [CONNECT]
    auth:
      require: [local]
    action:
      type: direct
  connect_tcp:
    enabled: true
    allowed_destination_cidrs: [127.0.0.1/32]
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#
            )
        })?;
    let uri: http::Uri =
        format!("https://localhost:{port}/.well-known/masque/tcp/127.0.0.1/{target_port}/")
            .parse()?;
    let denied_headers = |name: &'static str| {
        vec![(
            name,
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("tester:secret")
            ),
        )]
    };

    async fn raw_status_for(
        port: u16,
        uri: http::Uri,
        headers: Vec<(&'static str, String)>,
    ) -> Result<http::Response<h2::RecvStream>> {
        let deadline = Duration::from_secs(5);
        let proxy_stream = timeout(deadline, TcpStream::connect(("127.0.0.1", port)))
            .await
            .context("timed out connecting to forward proxy")??;
        let (mut client, connection) = h2::client::handshake(proxy_stream).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client = client.ready().await?;
        timeout(deadline, async {
            while !client.is_extended_connect_protocol_enabled() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let mut request = builder.body(())?;
        request
            .extensions_mut()
            .insert(h2::ext::Protocol::from("connect-tcp"));
        let (response, _) = client.send_request(request, false)?;
        Ok(timeout(deadline, response)
            .await
            .context("timed out waiting for CONNECT-TCP response")??)
    }

    // Missing credentials challenge with 401, never 407.
    let denied = raw_status_for(port, uri.clone(), Vec::new()).await?;
    assert_eq!(denied.status(), http::StatusCode::UNAUTHORIZED);
    assert!(
        denied
            .headers()
            .contains_key(http::header::WWW_AUTHENTICATE)
    );
    assert!(
        !denied
            .headers()
            .contains_key(http::header::PROXY_AUTHENTICATE)
    );

    // Proxy-Authorization alone is ignored for CONNECT-TCP.
    let denied = raw_status_for(port, uri.clone(), denied_headers("proxy-authorization")).await?;
    assert_eq!(denied.status(), http::StatusCode::UNAUTHORIZED);
    assert!(
        denied
            .headers()
            .contains_key(http::header::WWW_AUTHENTICATE)
    );
    assert!(
        !denied
            .headers()
            .contains_key(http::header::PROXY_AUTHENTICATE)
    );

    // Ordinary Authorization opens the tunnel.
    let (mut upload, mut download) =
        open_h2_connect_tcp_stream(port, uri, denied_headers("authorization")).await?;
    upload
        .send_data(h2_connect_tcp_capsule(0x08, b"hi"), false)
        .context("sending authenticated CONNECT-TCP DATA")?;
    upload
        .send_data(h2_connect_tcp_capsule(0x09, b""), false)
        .context("sending authenticated CONNECT-TCP FINAL_DATA")?;
    upload
        .send_data(bytes::Bytes::new(), true)
        .context("half-closing authenticated CONNECT-TCP upload")?;
    let (data, _) = read_h2_connect_tcp_response(&mut download).await?;
    assert!(data.is_empty());
    let target_payload = timeout(deadline, target_task)
        .await
        .context("target TCP exchange timed out")??;
    assert_eq!(target_payload?, b"hi");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_age_cap_delayed_first_bytes_not_served() -> Result<()> {
    // The age clock starts at accept: a client that waits beyond the 100 ms
    // cap before sending its first bytes (within the 30 s header timeout) is
    // NOT served, while an immediate request on a fresh connection is.
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = backend.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 8192];
                let mut seen = Vec::new();
                // Read until end of request head.
                let mut tmp = [0u8; 1024];
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        stream.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            seen.extend_from_slice(&tmp[..n]);
                            if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            if seen.len() > 16384 {
                                break;
                            }
                            let _ = &mut buf;
                        }
                        _ => break,
                    }
                }
                if seen.is_empty() {
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let dir = temp_dir("qpxd-forward-age-cap-sniff-e2e")?;
    let cfg = dir.join("forward-age-cap-sniff.yaml");
    let (port, _qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-age-cap-sniff.log"), |port| {
            format!(
                r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  rules: []
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 100
  http_header_read_timeout_ms: 30000"#
            )
        })?;
    let proxy_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;

    // Immediate request is served.
    let mut fast = timeout(Duration::from_secs(5), TcpStream::connect(proxy_addr))
        .await
        .context("fast connect timed out")??;
    let fast_request = format!(
        "GET http://{backend_addr}/ HTTP/1.1\r\nHost: {backend_addr}\r\nConnection: close\r\n\r\n"
    );
    fast.write_all(fast_request.as_bytes()).await?;
    let (status, _, _) = timeout(Duration::from_secs(5), read_http1_head(&mut fast))
        .await
        .context("fast response timed out")??;
    assert_eq!(status, 200);

    // Delayed first bytes beyond the cap are NOT served: the connection
    // closes without a response, well before the 30 s header timeout.
    let mut slow = timeout(Duration::from_secs(5), TcpStream::connect(proxy_addr))
        .await
        .context("slow connect timed out")??;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let slow_request = format!(
        "GET http://{backend_addr}/ HTTP/1.1\r\nHost: {backend_addr}\r\nConnection: close\r\n\r\n"
    );
    slow.write_all(slow_request.as_bytes()).await?;
    let mut buf = [0u8; 4096];
    let outcome = timeout(Duration::from_secs(5), slow.read(&mut buf))
        .await
        .context("delayed close timed out")?;
    match outcome {
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) => {}
        Err(err) => return Err(err).context("unexpected delayed read error"),
        Ok(0) => {}
        Ok(n) => {
            let text = String::from_utf8_lossy(&buf[..n]);
            anyhow::bail!("delayed first bytes must not be served, got {n} bytes: {text:?}");
        }
    }
    Ok(())
}

// Forward-MITM inner chains enforce the outer connection's age limit: expiry
// never interrupts an in-flight inner request, then the inner keep-alive
// chain closes at the outer cap instead of serving another request.
#[cfg(all(feature = "tls-rustls", feature = "mitm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_connect_mitm_inner_chain_expires_at_outer_cap() -> Result<()> {
    qpx_core::tls::init_rustls_crypto_provider().expect("crypto provider");
    let dir = temp_dir("qpxd-forward-connect-mitm-age")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;

    // Keep-alive TLS origin: /slow responds after 3000 ms so it is in flight
    // when the 2000 ms outer cap passes; other paths respond immediately.
    // The cap is deliberately generous: the CONNECT+MITM handshake on a
    // loaded runner must comfortably finish before the cap, so /slow is
    // always dispatched (in flight) before expiry.
    let certified = generate_simple_self_signed(vec![MITM_SERVER_NAME.to_string()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let server_tls = qpx_core::tls::server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    // Fires when the origin receives the /slow head: proof the inner
    // request was dispatched before the outer cap passed.
    let (slow_received_tx, mut slow_received_rx) = tokio::sync::mpsc::channel::<()>(1);
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let slow_received_tx = slow_received_tx.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                loop {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let Ok(Ok(n)) = timeout(Duration::from_secs(3), tls.read(&mut buf)).await
                        else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                        if head.len() > 8192 {
                            return;
                        }
                    }
                    let slow = head.starts_with(b"GET /slow");
                    if slow {
                        let _ = slow_received_tx.try_send(());
                        tokio::time::sleep(Duration::from_millis(3000)).await;
                    }
                    if tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nMITM")
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });

    let origin_authority = origin_addr.to_string();
    let state_dir_yaml = serde_json::to_string(state_dir.to_string_lossy().as_ref())?;
    let cfg = dir.join("forward-connect-mitm-age.yaml");
    let (port, qpxd) =
        spawn_qpxd_on_random_port(&cfg, dir.join("forward-connect-mitm-age.log"), |port| {
            format!(
                r#"state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 2000
edges:
- kind: forward
  name: forward-mitm
  listen: 127.0.0.1:{port}
  default_action:
    type: direct
  tls_inspection:
    enabled: true
    verify_upstream: false
  rules:
  - name: inspect-mitm-local
    match:
      sni:
      - {MITM_SERVER_NAME}
      method:
      - CONNECT
    action:
      type: inspect"#
            )
        })?;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_ca(&ca_cert).await?;
    let mut stream = timeout(
        Duration::from_secs(3),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await??;
    let connect = format!(
        "CONNECT {origin_authority} HTTP/1.1\r\nHost: {origin_authority}\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(connect.as_bytes()).await?;
    stream.flush().await?;
    let (status, _, _) = read_http1_head(&mut stream).await?;
    assert_eq!(status, 200, "CONNECT was not established");

    let mut roots = rustls::RootCertStore::empty();
    let certs = qpx_core::tls::load_cert_chain(&ca_cert)?;
    let (added, _) = roots.add_parsable_certificates(certs);
    assert!(added > 0, "no qpxd MITM CA loaded");
    let mut client_config = qpx_core::tls::client_config_builder()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from(MITM_SERVER_NAME.to_string())
        .map_err(|_| anyhow::anyhow!("bad sni"))?;
    let mut tls = timeout(
        Duration::from_secs(5),
        connector.connect(server_name, stream),
    )
    .await??;

    async fn read_inner_response(
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    ) -> Result<(u16, Vec<u8>)> {
        let mut response = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match timeout(Duration::from_secs(10), tls.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => response.extend_from_slice(&buf[..n]),
                Ok(Err(err)) if err.kind() == ErrorKind::UnexpectedEof => break,
                Ok(Err(err)) => return Err(err.into()),
                Err(err) => return Err(err.into()),
            }
            if let Ok((_, _, body)) = common::parse_http1_head(&response)
                && !body.is_empty()
            {
                break;
            }
        }
        let (status, _, body) = common::parse_http1_head(&response)?;
        Ok((status, body))
    }

    // Slow inner request is in flight when the outer cap passes; it must
    // complete normally rather than being interrupted at expiry.
    tls.write_all(
        format!("GET /slow HTTP/1.1\r\nHost: {MITM_SERVER_NAME}\r\nConnection: keep-alive\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    tls.flush().await?;
    // Prove /slow reached the origin (dispatched before the cap) before
    // asserting it completes across the cap: on a loaded runner a slow
    // handshake must still dispatch in time, and this wait fails loudly
    // instead of surfacing as a truncated inner response below.
    timeout(Duration::from_secs(10), slow_received_rx.recv())
        .await?
        .ok_or_else(|| anyhow::anyhow!("origin never received /slow head"))?;
    let (status, body) = read_inner_response(&mut tls).await?;
    assert_eq!(status, 200, "slow inner MITM request was interrupted");
    assert_eq!(body, b"MITM");

    // The inner chain outlived the outer cap while the first request was in
    // flight; no further inner request may be served after expiry. The write
    // itself may already fail if the close landed first; either outcome proves
    // the second request was not served.
    let _ = tls
        .write_all(
            format!(
                "GET /fast HTTP/1.1\r\nHost: {MITM_SERVER_NAME}\r\nConnection: keep-alive\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
    let _ = tls.flush().await;
    let mut buf = [0u8; 1024];
    let closed = timeout(Duration::from_secs(10), async {
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "expired MITM inner chain did not close without serving the second request; log: {}",
        qpxd.log_tail()
    );
    origin_task.abort();
    Ok(())
}
