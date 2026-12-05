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

    let proxy_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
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
    let mut client_config = rustls::ClientConfig::builder()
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
    let config = rustls::ServerConfig::builder()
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
