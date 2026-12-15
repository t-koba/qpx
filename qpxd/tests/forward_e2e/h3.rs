use super::*;
#[cfg(all(feature = "auth-basic", feature = "http3-backend-qpx"))]
use base64::Engine;
use bytes::Buf;

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_qpx_admits_a_request_while_the_only_handler_slot_is_busy() -> Result<()> {
    let deadline = Duration::from_secs(5);
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin.local_addr()?;
    let accept = async |expected: &str| -> Result<TcpStream> {
        let (mut stream, _) = timeout(deadline, origin.accept())
            .await
            .with_context(|| format!("origin waiting for {expected}"))??;
        let head = common::read_until(&mut stream, b"\r\n\r\n", 128 * 1024, deadline).await?;
        assert_eq!(
            String::from_utf8_lossy(&head).split_whitespace().nth(1),
            Some(expected)
        );
        Ok(stream)
    };

    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let state_dir_yaml = yaml_quote_path(&state_dir);
    let (_tcp_port, udp_port, qpxd) = common::spawn_qpxd_on_random_tcp_udp_ports_with_log_filter(
        &dir.path().join("forward-admission.yaml"),
        dir.path().join("forward-admission.log"),
        "warn,qpx_h3::server=trace",
        |tcp_port, udp_port| {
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
state_dir: {state_dir_yaml}
runtime:
  max_h3_streams_per_connection: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
            )
        },
    )?;
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await
    .context("connect to the forward HTTP/3 listener")??;
    let (mut h3_conn, mut sender) = ::h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });
    let request = |path: &str, urgency: u8| {
        http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("http://{origin_addr}{path}"))
            .header(http::header::HOST, origin_addr.to_string())
            .header(http::header::CONTENT_LENGTH, "0")
            .header("priority", format!("u={urgency}"))
            .body(())
    };

    let mut first = timeout(deadline, sender.send_request(request("/hold", 3)?)).await??;
    first.finish().await?;
    let held = accept("/hold").await?;

    // A client FIN does not imply server admission. Wait for each successful
    // scheduler send before opening the next stream or freeing the slot.
    let mut pending = Vec::new();
    for (path, urgency) in [("/low", 7), ("/high", 0)] {
        let mut stream = timeout(deadline, sender.send_request(request(path, urgency)?)).await??;
        stream.finish().await?;
        pending.push((path, stream));
        let marker = format!("admission queued urgency={urgency} active=1");
        tokio::select! {
            biased;
            result = origin.accept() => anyhow::bail!("concurrent origin dispatch while holding /hold: {result:?}"),
            result = timeout(deadline, async {
                let mut poll = tokio::time::interval(Duration::from_millis(10));
                while !qpxd.log_tail().contains(&marker) {
                    poll.tick().await;
                }
            }) => result.with_context(|| format!("missing {marker}: {}", qpxd.log_tail()))?,
        }
    }

    let mut upstream = held;
    let mut client = first;
    loop {
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        drop(upstream);
        let response = timeout(deadline, client.recv_response()).await??;
        assert_eq!(
            response.status(),
            http::StatusCode::OK,
            "{}",
            qpxd.log_tail()
        );
        while timeout(deadline, client.recv_data()).await??.is_some() {}
        // Higher urgency must overtake the earlier arrival.
        let Some((path, next)) = pending.pop() else {
            break;
        };
        upstream = accept(path).await?;
        client = next;
    }

    driver.abort();
    let _ = driver.await;
    Ok(())
}

// When both features are enabled, qpxd selects the qpx-h3 listener.
#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[tokio::test]
async fn forward_h3_standard_connect_incremental_concurrency_limit() -> Result<()> {
    assert_classic_connect_incremental_concurrency_limit().await
}

#[cfg(feature = "http3-backend-qpx")]
#[tokio::test]
async fn forward_h3_qpx_connect_incremental_concurrency_limit() -> Result<()> {
    assert_classic_connect_incremental_concurrency_limit().await
}

async fn assert_classic_connect_incremental_concurrency_limit() -> Result<()> {
    let deadline = Duration::from_secs(5);
    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let state_dir_yaml = yaml_quote_path(&state_dir);
    let (_, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &dir.path().join("forward.yaml"),
        dir.path().join("forward.log"),
        |tcp_port, udp_port| {
            format!(
                r#"edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: direct
  tls_inspection:
    enabled: true
  rate_limit:
    enabled: true
    apply_to: [connect]
    key: global
    sessions:
      max_concurrency: 1
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
            )
        },
    )?;
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await
    .context("connect to the forward HTTP/3 listener")??;
    // The upstream h3 client adds :scheme and :path even for authority-only CONNECT,
    // which the standard listener correctly rejects. Use the qpx-h3 client for
    // both listener builds so both exercise classic CONNECT, not another handler.
    let session = timeout(
        deadline,
        qpx_h3::ClientSession::new(endpoint, connection, qpx_h3::Settings::default(), deadline),
    )
    .await??;
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = target.local_addr()?;
    let open = async |incremental| -> Result<qpx_h3::ExtendedConnectStream> {
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(addr.to_string());
        if incremental {
            request = request.header("incremental", "?1");
        }
        // No :protocol and an authority-only URI make this classic CONNECT.
        Ok(session
            .open_extended_connect_stream(request.body(())?, None, deadline)
            .await?)
    };

    timeout(deadline, async {
        let first = open(false).await?;
        assert_eq!(first.response.status(), http::StatusCode::OK);
        let (_held_tcp, _) = target.accept().await?;

        // Keep both ends of the first tunnel open while checking both rejections.
        for incremental in [true, false] {
            let response = open(incremental).await?.response;
            assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
            let headers = response.headers();
            let connection_limit_reached = headers.get_all("proxy-status").iter().any(|value| {
                value
                    .to_str()
                    .expect("ASCII Proxy-Status")
                    .split([',', ';'])
                    .any(|part| part.trim() == "error=connection_limit_reached")
            });
            assert_eq!(connection_limit_reached, incremental, "{headers:?}");
            assert!(
                !headers.contains_key(http::header::RETRY_AFTER),
                "{headers:?}"
            );
        }
        Ok(())
    })
    .await
    .context("classic HTTP/3 CONNECT concurrency exchange timed out")?
}

// CONNECT-UDP exercises the dedicated UDP handlers (standard/udp.rs and
// qpx/connect/udp.rs), not the classic CONNECT path above. Both backends must
// signal an Incremental concurrency rejection on the wire.
#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[tokio::test]
async fn forward_h3_standard_connect_udp_incremental_concurrency_limit() -> Result<()> {
    assert_connect_udp_incremental_concurrency_limit().await
}

#[cfg(feature = "http3-backend-qpx")]
#[tokio::test]
async fn forward_h3_qpx_connect_udp_incremental_concurrency_limit() -> Result<()> {
    assert_connect_udp_incremental_concurrency_limit().await
}

async fn assert_connect_udp_incremental_concurrency_limit() -> Result<()> {
    let deadline = Duration::from_secs(5);
    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let state_dir_yaml = yaml_quote_path(&state_dir);
    let (_, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &dir.path().join("forward-connect-udp.yaml"),
        dir.path().join("forward-connect-udp.log"),
        |tcp_port, udp_port| {
            format!(
                r#"edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: direct
  tls_inspection:
    enabled: true
  rate_limit:
    enabled: true
    apply_to: [http3_datagram]
    key: global
    sessions:
      max_concurrency: 1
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
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await
    .context("connect to the forward HTTP/3 listener")??;
    let session_settings = qpx_h3::Settings {
        enable_extended_connect: true,
        enable_datagram: true,
        read_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let session = timeout(
        deadline,
        qpx_h3::ClientSession::new(endpoint, connection, session_settings, deadline),
    )
    .await??;
    // Hold a local UDP target so the direct CONNECT-UDP relay has a peer.
    let target = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let uri =
        format!("https://localhost:{udp_port}/.well-known/masque/udp/127.0.0.1/{target_port}/");
    let open = async |incremental: bool| -> Result<qpx_h3::ExtendedConnectStream> {
        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(uri.clone())
            .header("capsule-protocol", "?1");
        if incremental {
            builder = builder.header("incremental", "?1");
        }
        // :protocol connect-udp selects the CONNECT-UDP handlers.
        Ok(session
            .open_extended_connect_stream(
                builder.body(())?,
                Some(qpx_h3::Protocol::ConnectUdp),
                deadline,
            )
            .await?)
    };

    timeout(deadline, async {
        let first = open(false).await?;
        assert_eq!(first.response.status(), http::StatusCode::OK);
        // Keep the first stream and local UDP target alive while probing limits.
        for incremental in [true, false] {
            let response = open(incremental).await?.response;
            assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
            let headers = response.headers();
            let connection_limit_reached = headers.get_all("proxy-status").iter().any(|value| {
                value
                    .to_str()
                    .expect("ASCII Proxy-Status")
                    .split([',', ';'])
                    .any(|part| part.trim() == "error=connection_limit_reached")
            });
            assert_eq!(connection_limit_reached, incremental, "{headers:?}");
            assert!(
                !headers.contains_key(http::header::RETRY_AFTER),
                "{headers:?}"
            );
        }
        Ok(())
    })
    .await
    .context("CONNECT-UDP concurrency exchange timed out")?
}

#[cfg(all(feature = "http3", feature = "tls-rustls", feature = "mitm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_connect_udp_smoke() -> Result<()> {
    let dir = temp_dir("qpxd-forward-connect-udp-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-connect-udp.yaml");
    let target = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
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
      allowed_destination_cidrs: [127.0.0.1/32]
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir_yaml = state_dir_yaml
            )
        },
    )?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let conn = timeout(
        Duration::from_secs(5),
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

    // Exercise the shared handler policy through both listener backends for a
    // denied literal, an allowed literal, and an allowed DNS hostname.
    for (target_host, expected) in [
        ("127.0.0.2", http::StatusCode::FORBIDDEN),
        ("127.0.0.1", http::StatusCode::OK),
        ("localhost", http::StatusCode::OK),
    ] {
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!(
                "https://localhost:{udp_port}/.well-known/masque/udp/{target_host}/{target_port}/"
            ))
            .header("capsule-protocol", "?1")
            .body(())?;
        request
            .extensions_mut()
            .insert(::h3::ext::Protocol::CONNECT_UDP);

        let mut stream = sender.send_request(request).await?;
        stream.finish().await?;
        let response = timeout(Duration::from_secs(5), stream.recv_response()).await??;
        assert_eq!(response.status(), expected, "target: {target_host}");
        let capsule_protocol = response.headers().get("capsule-protocol");
        if expected == http::StatusCode::OK {
            assert_eq!(
                capsule_protocol,
                Some(&http::HeaderValue::from_static("?1"))
            );
        } else {
            assert!(capsule_protocol.is_none());
            let body = timeout(Duration::from_secs(5), async {
                let mut body = Vec::new();
                while let Some(mut chunk) = stream.recv_data().await? {
                    body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                }
                Ok::<_, anyhow::Error>(body)
            })
            .await??;
            assert_eq!(body, b"blocked");
        }
    }

    driver.abort();
    let _ = driver.await;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_connect_tcp_streams_data_and_both_fin_signals() -> Result<()> {
    let dir = temp_dir("qpxd-forward-qpx-connect-tcp-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-connect-tcp.yaml");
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
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-connect-tcp.log"),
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
  connect_tcp:
    enabled: true
    idle_timeout_secs: 3
    allowed_destination_cidrs: [127.0.0.1/32]
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir_yaml = state_dir_yaml
            )
        },
    )?;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!(
            "https://localhost:{udp_port}/.well-known/masque/tcp/127.0.0.1/{target_port}/"
        ))
        // draft-18 says Capsule-Protocol is recommended, not required.
        .body(())?;
    let mut stream = qpx_h3::open_extended_connect_stream(
        endpoint,
        connection,
        request,
        Some(qpx_h3::Protocol::Other("connect-tcp".to_string())),
        qpx_h3::Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: Duration::from_secs(5),
            ..Default::default()
        },
        Duration::from_secs(5),
    )
    .await?;
    assert_eq!(stream.response.status(), http::StatusCode::OK);
    assert_eq!(
        stream.response.headers().get("capsule-protocol"),
        Some(&http::HeaderValue::from_static("?1"))
    );

    let encode_capsule = |capsule_type: u8, payload: &[u8]| {
        assert!(
            payload.len() < 64,
            "test capsule uses one-byte QUIC varints"
        );
        let mut capsule = Vec::with_capacity(2 + payload.len());
        capsule.extend_from_slice(&[capsule_type, payload.len() as u8]);
        capsule.extend_from_slice(payload);
        Bytes::from(capsule)
    };
    stream
        .request_stream
        .send_data(encode_capsule(0x08, b"up"))
        .await?;
    stream
        .request_stream
        .send_data(encode_capsule(0x09, b"stream"))
        .await?;
    stream.request_stream.finish().await?;

    let response_capsules = timeout(Duration::from_secs(5), async {
        let mut raw = Vec::new();
        while let Some(chunk) = stream.request_stream.recv_data().await? {
            raw.extend_from_slice(chunk.as_ref());
        }
        Ok::<_, anyhow::Error>(raw)
    })
    .await
    .context("timed out waiting for CONNECT-TCP response capsules")??;
    let mut offset = 0usize;
    let mut response_data = Vec::new();
    let mut final_data_count = 0usize;
    while offset < response_capsules.len() {
        if response_capsules.len() - offset < 2 {
            anyhow::bail!("truncated test CONNECT-TCP capsule header");
        }
        let capsule_type = response_capsules[offset];
        let length = response_capsules[offset + 1] as usize;
        offset += 2;
        if response_capsules.len() - offset < length {
            anyhow::bail!("truncated test CONNECT-TCP capsule payload");
        }
        match capsule_type {
            0x08 => response_data.extend_from_slice(&response_capsules[offset..offset + length]),
            0x09 => {
                final_data_count += 1;
                assert_eq!(length, 0, "the target EOF has no final payload");
            }
            other => anyhow::bail!("unexpected response capsule type {other}"),
        }
        offset += length;
    }
    assert_eq!(response_data, b"reply:upstream");
    assert_eq!(final_data_count, 1, "server TCP FIN maps to FINAL_DATA");

    let target_result = timeout(Duration::from_secs(5), target_task)
        .await
        .context("target TCP exchange timed out")??;
    assert_eq!(target_result?, b"upstream");
    shutdown_qpx_extended_stream(stream).await?;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm",
    feature = "auth-basic"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_connect_tcp_uses_http_authentication() -> Result<()> {
    let dir = temp_dir("qpxd-forward-qpx-connect-tcp-auth-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-connect-tcp-auth.yaml");
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let target_port = target.local_addr()?.port();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await?;
        let mut payload = Vec::new();
        socket.read_to_end(&mut payload).await?;
        socket.shutdown().await?;
        Ok::<_, anyhow::Error>(payload)
    });
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-connect-tcp-auth.log"),
        |tcp_port, udp_port| {
            let state_dir_yaml = yaml_quote_path(&state_dir);
            format!(
                r#"security:
  auth:
    users:
    - username: tester
      password: secret
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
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
  tls_inspection:
    enabled: true
    verify_upstream: false
  connect_tcp:
    enabled: true
    allowed_destination_cidrs: [127.0.0.1/32]
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir_yaml = state_dir_yaml
            )
        },
    )?;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let deadline = Duration::from_secs(5);
    let connection = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let session = timeout(
        deadline,
        qpx_h3::ClientSession::new(
            endpoint,
            connection,
            qpx_h3::Settings {
                enable_extended_connect: true,
                enable_datagram: true,
                read_timeout: deadline,
                ..Default::default()
            },
            deadline,
        ),
    )
    .await??;
    let target_uri =
        format!("https://localhost:{udp_port}/.well-known/masque/tcp/127.0.0.1/{target_port}/");

    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(target_uri.clone())
        .header(
            http::header::PROXY_AUTHORIZATION,
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("tester:secret")
            ),
        )
        .body(())?;
    let mut denied = session
        .open_extended_connect_stream(
            request,
            Some(qpx_h3::Protocol::Other("connect-tcp".to_string())),
            deadline,
        )
        .await?;
    assert_eq!(denied.response.status(), http::StatusCode::UNAUTHORIZED);
    assert!(
        denied
            .response
            .headers()
            .contains_key(http::header::WWW_AUTHENTICATE)
    );
    assert!(
        !denied
            .response
            .headers()
            .contains_key(http::header::PROXY_AUTHENTICATE)
    );
    denied.request_stream.finish().await?;
    while denied.request_stream.recv_data().await?.is_some() {}
    drop(denied);

    let authorization = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("tester:secret")
    );
    request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(target_uri)
        .header(http::header::AUTHORIZATION, authorization)
        .body(())?;
    let mut authorized = session
        .open_extended_connect_stream(
            request,
            Some(qpx_h3::Protocol::Other("connect-tcp".to_string())),
            deadline,
        )
        .await?;
    assert_eq!(authorized.response.status(), http::StatusCode::OK);
    authorized
        .request_stream
        .send_data(Bytes::from_static(&[0x09, 0x00]))
        .await?;
    authorized.request_stream.finish().await?;
    let response = timeout(deadline, async {
        let mut data = Vec::new();
        while let Some(chunk) = authorized.request_stream.recv_data().await? {
            data.extend_from_slice(chunk.as_ref());
        }
        Ok::<_, anyhow::Error>(data)
    })
    .await
    .context("timed out waiting for authenticated CONNECT-TCP closure")??;
    assert_eq!(response, [0x09, 0x00]);

    let target_payload = timeout(deadline, target_task)
        .await
        .context("authenticated TCP target did not close")??;
    assert!(target_payload?.is_empty());
    shutdown_qpx_extended_stream(authorized).await?;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_extended_connect_websocket_smoke() -> Result<()> {
    let (upstream_addr, upstream_client_config, upstream_task) =
        start_qpx_h3_server(QpxH3ExtendedEchoHandler).await?;
    let dir = temp_dir("qpxd-forward-qpx-extended-connect-e2e")?;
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
                state_dir_yaml = state_dir_yaml
            )
        },
    )?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        Duration::from_secs(5),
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
            read_timeout: Duration::from_secs(5),
            ..Default::default()
        },
        Duration::from_secs(5),
    )
    .await?;
    assert_eq!(stream.response.status(), http::StatusCode::OK);

    stream
        .request_stream
        .send_data(Bytes::from_static(b"ping"))
        .await?;
    let echoed = timeout(Duration::from_secs(5), stream.request_stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for extended CONNECT echo"))??
        .ok_or_else(|| anyhow!("missing extended CONNECT echo"))?;
    assert_eq!(echoed, Bytes::from_static(b"ping"));

    stream
        .datagrams
        .as_mut()
        .ok_or_else(|| anyhow!("missing extended CONNECT datagrams"))?
        .sender
        .send_unprefixed_datagram_with_scratch(
            Bytes::from_static(b"dg"),
            &mut bytes::BytesMut::new(),
        )?;
    let echoed_datagram = timeout(
        Duration::from_secs(5),
        stream
            .datagrams
            .as_mut()
            .expect("checked above")
            .receiver
            .recv(),
    )
    .await
    .map_err(|_| anyhow!("timed out waiting for extended CONNECT datagram echo"))?
    .ok_or_else(|| anyhow!("missing extended CONNECT datagram echo"))?;
    assert_eq!(echoed_datagram, Bytes::from_static(b"dg"));

    shutdown_qpx_extended_stream(stream).await?;
    drop(upstream_client_config);
    upstream_task.abort();
    let _ = upstream_task.await;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_webtransport_rate_limit_scope_enforced() -> Result<()> {
    let (upstream_addr, upstream_client_config, upstream_task) =
        start_qpx_h3_server(QpxH3WebTransportEchoHandler).await?;
    let dir = temp_dir("qpxd-forward-qpx-webtransport-rate-limit-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-qpx-webtransport-rate-limit.yaml");
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-qpx-webtransport-rate-limit.log"),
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
  rate_limit:
    enabled: true
    apply_to: [webtransport]
    key: global
    sessions:
      max_concurrency: 1
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
    connect_udp:
      enabled: true
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir_yaml = state_dir_yaml
            )
        },
    )?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;

    let first =
        wait_for_forward_qpx_webtransport_session(udp_port, upstream_addr.port(), &ca_cert).await?;
    assert_eq!(first.response.status(), http::StatusCode::OK);

    let second =
        wait_for_forward_qpx_webtransport_session(udp_port, upstream_addr.port(), &ca_cert).await?;
    assert_eq!(
        second.response.status(),
        http::StatusCode::TOO_MANY_REQUESTS
    );

    shutdown_qpx_extended_stream(first).await?;
    shutdown_qpx_extended_stream(second).await?;
    drop(upstream_client_config);
    upstream_task.abort();
    let _ = upstream_task.await;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_webtransport_individual_flow_scopes_smoke() -> Result<()> {
    let (upstream_addr, upstream_client_config, upstream_task) =
        start_qpx_h3_server(QpxH3WebTransportEchoHandler).await?;
    let dir = temp_dir("qpxd-forward-qpx-webtransport-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-qpx-webtransport.yaml");
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-qpx-webtransport.log"),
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
  rate_limit:
    enabled: true
    apply_to:
    - webtransport_bidi_downstream
    - webtransport_bidi_upstream
    - webtransport_uni_downstream
    - webtransport_uni_upstream
    - webtransport_datagram_downstream
    - webtransport_datagram_upstream
    key: global
    traffic:
      quota_bytes:
        amount: 1048576
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
    connect_udp:
      enabled: true
state_dir: {state_dir_yaml}
runtime:
  max_h3_streams_per_connection: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir_yaml = state_dir_yaml
            )
        },
    )?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut stream =
        wait_for_forward_qpx_webtransport_ready_session(udp_port, upstream_addr.port(), &ca_cert)
            .await?;

    stream
        .request_stream
        .send_data(Bytes::from_static(b"request-stream"))
        .await?;
    let echoed = timeout(Duration::from_secs(5), stream.request_stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for WebTransport request echo"))??
        .ok_or_else(|| anyhow!("missing WebTransport request echo"))?;
    assert_eq!(echoed, Bytes::from_static(b"request-stream"));

    stream
        .datagrams
        .as_mut()
        .ok_or_else(|| anyhow!("missing WebTransport datagrams"))?
        .sender
        .send_unprefixed_datagram_with_scratch(
            Bytes::from_static(b"wt-dgram"),
            &mut bytes::BytesMut::new(),
        )?;
    let echoed_datagram = timeout(
        Duration::from_secs(5),
        stream
            .datagrams
            .as_mut()
            .expect("checked above")
            .receiver
            .recv(),
    )
    .await
    .map_err(|_| anyhow!("timed out waiting for WebTransport datagram echo"))?
    .ok_or_else(|| anyhow!("missing WebTransport datagram echo"))?;
    assert_eq!(echoed_datagram, Bytes::from_static(b"wt-dgram"));

    let session_id = stream.request_stream.id();
    let mut opener = stream
        .opener
        .take()
        .ok_or_else(|| anyhow!("missing WebTransport opener"))?;
    let mut associated_bidi = stream
        .associated_bidi
        .take()
        .ok_or_else(|| anyhow!("missing associated bidi receiver"))?;
    let mut associated_uni = stream
        .associated_uni
        .take()
        .ok_or_else(|| anyhow!("missing associated uni receiver"))?;

    let server_bidi = timeout(Duration::from_secs(5), associated_bidi.recv())
        .await
        .map_err(|_| anyhow!("timed out waiting for server-initiated bidi"))?
        .ok_or_else(|| anyhow!("missing server-initiated bidi"))?;
    assert_eq!(read_qpx_bidi_stream(server_bidi).await?, b"server-bidi");

    let client_bidi = opener.open_webtransport_bidi(session_id).await?;
    let (mut client_bidi_send, mut client_bidi_recv) = client_bidi.split();
    client_bidi_send
        .send_chunk(Bytes::from_static(b"client-bidi"))
        .await?;
    client_bidi_send.finish().await?;
    let mut echoed_bidi = Vec::new();
    while let Some(chunk) = client_bidi_recv.recv_chunk().await? {
        echoed_bidi.extend_from_slice(chunk.as_ref());
    }
    assert_eq!(echoed_bidi, b"client-bidi");

    let server_uni = timeout(Duration::from_secs(5), associated_uni.recv())
        .await
        .map_err(|_| anyhow!("timed out waiting for server-initiated uni"))?
        .ok_or_else(|| anyhow!("missing server-initiated uni"))?;
    assert_eq!(read_qpx_uni_stream(server_uni).await?, b"server-uni");

    let mut client_uni = opener.open_webtransport_uni(session_id).await?;
    client_uni
        .send_chunk(Bytes::from_static(b"client-uni"))
        .await?;
    client_uni.finish().await?;
    let echoed_uni = timeout(Duration::from_secs(5), associated_uni.recv())
        .await
        .map_err(|_| anyhow!("timed out waiting for echoed uni"))?
        .ok_or_else(|| anyhow!("missing echoed uni"))?;
    assert_eq!(read_qpx_uni_stream(echoed_uni).await?, b"client-uni");

    shutdown_qpx_extended_stream(stream).await?;
    drop(upstream_client_config);
    upstream_task.abort();
    let _ = upstream_task.await;
    Ok(())
}

#[cfg(all(feature = "http3", feature = "tls-rustls", feature = "mitm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_asterisk_options_direct_origin_preserves_asterisk_form() -> Result<()>
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = listener.local_addr()?;
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let request =
            common::read_until(&mut stream, b"\r\n\r\n", 128 * 1024, Duration::from_secs(5))
                .await?;
        let _ = captured_tx.send(request);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h3-asterisk-direct")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-h3-asterisk-direct.yaml");
    let (_tcp_port, udp_port, qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-h3-asterisk-direct.log"),
        |tcp_port, udp_port| {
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
state_dir: {state_dir}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir = yaml_quote_path(&state_dir)
            )
        },
    )?;
    // qpxd startup waits for the TCP listener, but this test uses its separate
    // HTTP/3 UDP listener; allow that listener to finish startup before the
    // first request (as the other H3 end-to-end tests do).
    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;

    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let mut builder = ::h3::client::builder();
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let target_authority = origin_addr.to_string();
    let uri = http::Uri::builder()
        .scheme("http")
        .authority(target_authority.as_str())
        .path_and_query("*")
        .build()?;
    // The mock origin responds immediately after the request head; make the
    // body explicitly empty so this test isolates target-form forwarding from
    // HTTP/1 chunked-body completion timing.
    let request = http::Request::builder()
        .method(http::Method::OPTIONS)
        .uri(uri)
        .header(http::header::HOST, target_authority.as_str())
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.finish().await?;
    let response = timeout(Duration::from_secs(5), stream.recv_response()).await??;
    let status = response.status();
    while let Some(mut chunk) = timeout(Duration::from_secs(5), stream.recv_data()).await?? {
        let len = chunk.remaining();
        let _ = chunk.copy_to_bytes(len);
    }
    assert_eq!(
        status,
        http::StatusCode::OK,
        "qpxd log: {}",
        qpxd.log_tail()
    );
    driver.abort();
    let _ = driver.await;

    let captured = timeout(Duration::from_secs(5), captured_rx)
        .await
        .context("timed out waiting for direct origin request")??;
    let captured = String::from_utf8_lossy(&captured);
    let request_line = captured.split_once("\r\n").map(|(line, _)| line);
    assert_eq!(
        request_line,
        Some("OPTIONS * HTTP/1.1"),
        "direct origin did not receive the asterisk-form request line:\n{captured}"
    );
    origin_task.await??;
    Ok(())
}

#[cfg(all(feature = "http3", feature = "tls-rustls", feature = "mitm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_asterisk_options_reconstructs_upstream_proxy_target() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let request =
            common::read_until(&mut stream, b"\r\n\r\n", 128 * 1024, Duration::from_secs(5))
                .await?;
        let _ = captured_tx.send(request);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        Ok::<_, anyhow::Error>(())
    });

    let dir = temp_dir("qpxd-forward-h3-asterisk-proxy")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-h3-asterisk-proxy.yaml");
    let (_tcp_port, udp_port, qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-h3-asterisk-proxy.log"),
        |tcp_port, udp_port| {
            format!(
                r#"upstreams:
- name: test-egress
  url: http://{proxy_addr}
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: proxy
    upstream: test-egress
  tls_inspection:
    enabled: true
    verify_upstream: false
  rules: []
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
state_dir: {state_dir}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                state_dir = yaml_quote_path(&state_dir)
            )
        },
    )?;
    // Startup readiness covers the TCP listener, while this request uses the
    // separate HTTP/3 UDP listener. Let that listener finish startup before
    // connecting, as in the adjacent OPTIONS * direct-origin test.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;

    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let mut builder = ::h3::client::builder();
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let target_authority = "origin.example.test:443";
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(target_authority)
        .path_and_query("*")
        .build()?;
    let request = http::Request::builder()
        .method(http::Method::OPTIONS)
        .uri(uri)
        .header(http::header::HOST, target_authority)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(())?;
    let mut stream = sender.send_request(request).await?;
    stream.finish().await?;
    let response = timeout(Duration::from_secs(5), stream.recv_response()).await??;
    let status = response.status();
    let mut response_body = Vec::new();
    while let Some(mut chunk) = timeout(Duration::from_secs(5), stream.recv_data()).await?? {
        let len = chunk.remaining();
        response_body.extend_from_slice(&chunk.copy_to_bytes(len));
    }
    assert_eq!(
        status,
        http::StatusCode::OK,
        "response body: {}; qpxd log: {}",
        String::from_utf8_lossy(&response_body),
        qpxd.log_tail()
    );
    driver.abort();
    let _ = driver.await;

    let captured = timeout(Duration::from_secs(5), captured_rx)
        .await
        .context("timed out waiting for upstream proxy request")??;
    let captured = String::from_utf8_lossy(&captured);
    assert!(
        captured.starts_with("OPTIONS https://origin.example.test:443 HTTP/1.1\r\n"),
        "upstream proxy did not receive an empty-path absolute-form target:\n{captured}"
    );
    proxy_task.await??;
    Ok(())
}

// Runs against the selected backend: stock h3 by default, qpx-h3 with
// --features http3-backend-qpx. A response reset, not merely a relay log or
// connection failure, is the observable result of malformed capsule EOF.
#[cfg(all(feature = "http3", feature = "tls-rustls", feature = "mitm"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_connect_udp_capsule_eof() -> Result<()> {
    let dir = temp_dir("qpxd-connect-udp-capsule-eof")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("proxy.yaml");
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let target_port = target.local_addr()?.port();
    let (_, udp_port, _qpxd) =
        spawn_qpxd_on_random_tcp_udp_ports(&cfg, dir.join("proxy.log"), |tcp_port, udp_port| {
            format!(
                r#"edges:
- kind: forward
  name: capsule-eof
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
state_dir: {}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
                yaml_quote_path(&state_dir)
            )
        })?;
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let conn = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let mut builder = ::h3::client::builder();
    builder.enable_extended_connect(true).enable_datagram(true);
    let (mut connection, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let (datagram_tx, mut datagram_rx) = tokio::sync::mpsc::channel(8);
    let datagram_task = {
        use h3_datagram::datagram_handler::HandleDatagramsExt as _;
        let mut reader = connection.get_datagram_reader();
        tokio::spawn(async move {
            while let Ok(datagram) = reader.read_datagram().await {
                let payload = Bytes::copy_from_slice(datagram.payload().chunk());
                if datagram_tx.send(payload).await.is_err() {
                    break;
                }
            }
        })
    };
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| connection.poll_close(cx)).await;
    });
    let uri =
        format!("https://localhost:{udp_port}/.well-known/masque/udp/127.0.0.1/{target_port}/");
    for residue in [&[][..], &[0x40], &[0, 0x40], &[0, 3, 0, 42]] {
        for complete_prefix in [false, true] {
            let mut request = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(&uri)
                .header("capsule-protocol", "?1")
                .body(())?;
            request
                .extensions_mut()
                .insert(::h3::ext::Protocol::CONNECT_UDP);
            let mut stream = sender.send_request(request).await?;
            assert_eq!(
                timeout(Duration::from_secs(5), stream.recv_response())
                    .await??
                    .status(),
                http::StatusCode::OK
            );
            let mut relay_peer = None;
            if complete_prefix || residue.is_empty() {
                // Unknown capsule must be skipped; the complete DATAGRAM must
                // still reach the UDP target before the trailing EOF check.
                // The clean-FIN case needs one datagram to learn the relay's
                // UDP address so a response can be sent back after the FIN.
                stream
                    .send_data(Bytes::from_static(&[37, 1, 99, 0, 2, 0, 42]))
                    .await?;
                let mut packet = [0; 16];
                let (n, peer) =
                    timeout(Duration::from_secs(5), target.recv_from(&mut packet)).await??;
                assert_eq!(&packet[..n], &[42]);
                relay_peer = Some(peer);
            }
            // Separate DATA writes exercise fragmented arrival as well as a
            // complete capsule followed by partial type, length or value.
            for byte in residue {
                stream.send_data(Bytes::copy_from_slice(&[*byte])).await?;
            }
            stream.finish().await?;
            if residue.is_empty() {
                // Both backends must keep the response half open after a clean
                // client FIN and deliver UDP responses arriving afterwards.
                target
                    .send_to(b"post-fin", relay_peer.expect("relay UDP address"))
                    .await?;
                assert_connect_udp_post_fin_response(&mut stream, &mut datagram_rx, b"post-fin")
                    .await?;
                drop(stream);
            } else {
                let result = timeout(Duration::from_secs(5), stream.recv_data()).await?;
                assert!(
                    matches!(result, Err(::h3::error::StreamError::RemoteTerminate { code })
                    if code == ::h3::error::Code::H3_MESSAGE_ERROR),
                    "expected H3_MESSAGE_ERROR for {residue:?}"
                );
            }
        }
    }
    datagram_task.abort();
    let _ = datagram_task.await;
    driver.abort();
    let _ = driver.await;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
async fn assert_qpx_test_tunnel_echo(
    handler: QpxH3NonWebSocketTunnelEchoHandler,
    dir_name: &str,
    cfg_name: &str,
    log_name: &str,
    render_yaml: impl Fn(u16, u16, &str, u16) -> String,
    build_request: impl FnOnce(u16) -> Result<http::Request<()>>,
    expected_echo: &'static [u8],
) -> Result<()> {
    let (upstream_addr, upstream_client_config, upstream_task) =
        start_qpx_h3_server(handler).await?;
    let upstream_port = upstream_addr.port();
    let dir = temp_dir(dir_name)?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join(cfg_name);
    let (_tcp_port, udp_port, _qpxd) =
        spawn_qpxd_on_random_tcp_udp_ports(&cfg, dir.join(log_name), |tcp_port, udp_port| {
            render_yaml(
                tcp_port,
                udp_port,
                &yaml_quote_path(&state_dir),
                upstream_port,
            )
        })?;

    tokio::time::sleep(Duration::from_millis(200)).await;

    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;
    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        Duration::from_secs(5),
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let request = build_request(upstream_port)?;
    let mut stream = qpx_h3::open_extended_connect_stream(
        endpoint,
        connection,
        request,
        Some(qpx_h3::Protocol::Other("qpx-test-tunnel".to_string())),
        qpx_h3::Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: Duration::from_secs(5),
            ..Default::default()
        },
        Duration::from_secs(5),
    )
    .await?;
    assert_eq!(stream.response.status(), http::StatusCode::OK);

    stream
        .request_stream
        .send_data(Bytes::copy_from_slice(expected_echo))
        .await?;
    let echoed = timeout(Duration::from_secs(5), stream.request_stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for tunnel echo"))??
        .ok_or_else(|| anyhow!("missing tunnel echo"))?;
    assert_eq!(echoed, Bytes::copy_from_slice(expected_echo));

    shutdown_qpx_extended_stream(stream).await?;
    drop(upstream_client_config);
    upstream_task.abort();
    let _ = upstream_task.await;
    Ok(())
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_non_websocket_extended_connect_direct() -> Result<()> {
    assert_qpx_test_tunnel_echo(
        QpxH3NonWebSocketTunnelEchoHandler::for_direct(),
        "qpxd-forward-qpx-non-websocket-direct-e2e",
        "forward-qpx-non-websocket-direct.yaml",
        "forward-qpx-non-websocket-direct.log",
        |tcp_port, udp_port, state_dir_yaml, _upstream_port| {
            format!(
                r#"edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: block
  tls_inspection:
    enabled: true
    verify_upstream: false
  rules:
  - name: direct-loopback
    match:
      method:
      - CONNECT
      host:
      - 127.0.0.1
    action:
      type: direct
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
            )
        },
        |upstream_port| {
            Ok(http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(format!("https://127.0.0.1:{upstream_port}/qpx-test-tunnel"))
                .body(())?)
        },
        b"direct-tunnel-ping",
    )
    .await
}

#[cfg(all(
    feature = "http3-backend-qpx",
    feature = "tls-rustls",
    feature = "mitm",
    feature = "auth-basic"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn forward_h3_qpx_non_websocket_extended_connect_chained() -> Result<()> {
    const TARGET_AUTHORITY: &str = "tunnel.capsule.corp.example";
    assert_qpx_test_tunnel_echo(
        QpxH3NonWebSocketTunnelEchoHandler::for_target(TARGET_AUTHORITY),
        "qpxd-forward-qpx-non-websocket-chained-e2e",
        "forward-qpx-non-websocket-chained.yaml",
        "forward-qpx-non-websocket-chained.log",
        |tcp_port, udp_port, state_dir_yaml, upstream_port| {
            format!(
                r#"security:
  auth:
    users:
    - username: tester
      password: secret
edges:
- kind: forward
  name: forward-h3
  listen: 127.0.0.1:{tcp_port}
  default_action:
    type: block
  rules:
  - name: chain-capsule-protocols
    match:
      src_ip:
      - 127.0.0.1/32
      - "::1/128"
      method:
      - CONNECT
      host:
      - "*.capsule.corp.example"
      headers:
      - name: capsule-protocol
        value: "?1"
    auth:
      require:
      - local
    action:
      type: proxy
      upstream: https://127.0.0.1:{upstream_port}
  tls_inspection:
    enabled: true
    verify_upstream: false
  http3:
    enabled: true
    listen: 127.0.0.1:{udp_port}
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false"#,
            )
        },
        |_upstream_port| {
            let authorization = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("tester:secret")
            );
            Ok(http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(format!("https://{TARGET_AUTHORITY}/qpx-test-tunnel"))
                .header("capsule-protocol", "?1")
                .header(http::header::PROXY_AUTHORIZATION, authorization)
                .body(())?)
        },
        b"chained-tunnel-ping",
    )
    .await
}

// Standard-backend generic extended CONNECT (RFC 9220 websocket) E2E. Uses the
// stock h3 0.0.9 crate on both ends (no qpx-h3) and sends no Sec-WebSocket-*
// headers to prove the generic relay performs no WebSocket validation.
#[cfg(all(
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx"),
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_standard_extended_connect_websocket_smoke() -> Result<()> {
    let deadline = Duration::from_secs(5);

    // Local H3 origin: accepts one websocket extended CONNECT per upstream QUIC
    // connection, records :protocol + handshake header, echoes client bytes
    // then sends its own. Critically, the origin KEEPS its H3 connection open
    // after the CONNECT stream ends (it finishes only the stream, then waits
    // for the proxy to tear down its side): the proxy must still release its
    // upstream connection driver promptly. Before the seq678 fix the handler
    // awaited its connection driver while retaining the last `SendRequest`, so
    // `poll_close` never completed and the handler hung whenever the origin
    // kept the connection open like this.
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key_der = certified.signing_key.serialize_der();
    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let mut server_tls =
        quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|_| anyhow!("origin tls versions"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(
                    quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
            )?;
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    server_tls.max_early_data_size = 0;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
            .map_err(|_| anyhow!("origin quic tls"))?,
    ));
    let origin_endpoint =
        quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let origin_addr = origin_endpoint.local_addr()?;
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<(String, Option<String>)>();
    let (upstream_closed_tx, upstream_closed_rx) = tokio::sync::oneshot::channel::<()>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let origin_task = tokio::spawn(async move {
        let mut seen_tx = Some(seen_tx);
        let mut upstream_closed_tx = Some(upstream_closed_tx);
        let inner: Result<()> = async {
            // Serve two sequential tunnels: the first proves the relay plus
            // upstream release, the second proves the proxy still forwards
            // afterwards. The proxy dials a fresh upstream QUIC connection per
            // downstream CONNECT, so accept one connection per iteration.
            for first in [true, false] {
                let incoming = timeout(deadline, origin_endpoint.accept())
                    .await
                    .map_err(|_| anyhow!("origin accept timeout"))?
                    .ok_or_else(|| anyhow!("origin endpoint closed"))?;
                let conn = timeout(deadline, incoming)
                    .await
                    .map_err(|_| anyhow!("origin handshake timeout"))??;
                let mut builder = ::h3::server::builder();
                builder.enable_extended_connect(true);
                let mut h3_conn = builder
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                    .await
                    .map_err(|e| anyhow!("origin h3 build: {e}"))?;
                let resolver = timeout(deadline, h3_conn.accept())
                    .await
                    .map_err(|_| anyhow!("origin request accept timeout"))?
                    .map_err(|e| anyhow!("origin accept: {e}"))?
                    .ok_or_else(|| anyhow!("origin got GOAWAY"))?;
                let (req, mut stream) = timeout(deadline, resolver.resolve_request())
                    .await
                    .map_err(|_| anyhow!("origin resolve timeout"))?
                    .map_err(|e| anyhow!("origin resolve: {e}"))?;
                anyhow::ensure!(req.method() == http::Method::CONNECT, "origin method");
                let protocol = req
                    .extensions()
                    .get::<::h3::ext::Protocol>()
                    .copied()
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_default();
                let handshake = req
                    .headers()
                    .get("x-ws-handshake")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                if first && let Some(tx) = seen_tx.take() {
                    let _ = tx.send((protocol, handshake));
                }
                stream
                    .send_response(
                        http::Response::builder()
                            .status(http::StatusCode::OK)
                            .body(())?,
                    )
                    .await
                    .map_err(|e| anyhow!("origin response: {e}"))?;
                let chunk = timeout(deadline, stream.recv_data())
                    .await
                    .map_err(|_| anyhow!("origin recv timeout"))?
                    .map_err(|e| anyhow!("origin recv: {e}"))?
                    .ok_or_else(|| anyhow!("origin missing client data"))?;
                let mut chunk = chunk;
                let data = chunk.copy_to_bytes(chunk.remaining()).to_vec();
                stream
                    .send_data(Bytes::from(data))
                    .await
                    .map_err(|e| anyhow!("origin echo: {e}"))?;
                stream
                    .send_data(Bytes::from_static(b"origin-to-client"))
                    .await
                    .map_err(|e| anyhow!("origin send: {e}"))?;
                timeout(deadline, async {
                    while let Some(mut c) = stream
                        .recv_data()
                        .await
                        .map_err(|e| anyhow!("origin drain: {e}"))?
                    {
                        let _ = c.copy_to_bytes(c.remaining());
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .map_err(|_| anyhow!("origin drain timeout"))??;
                stream
                    .finish()
                    .await
                    .map_err(|e| anyhow!("origin finish: {e}"))?;
                // Hold the H3 connection open on every tunnel: only the
                // stream is finished. The proxy dropping its last upstream
                // `SendRequest` closes its side with H3_NO_ERROR, which
                // resolves this pending accept (with an error or GOAWAY
                // shutdown). Never resolving means the proxy retained its
                // sender while awaiting its driver (seq678). Holding also
                // keeps the origin from racing the proxy's read of the
                // trailing stream data with a connection close.
                let _ = timeout(deadline, h3_conn.accept()).await.map_err(|_| {
                    anyhow!("proxy kept its upstream H3 connection open after the tunnel ended")
                })?;
                if first && let Some(tx) = upstream_closed_tx.take() {
                    let _ = tx.send(());
                }
                // `h3_conn` drops here; the endpoint stays alive for the next
                // upstream connection.
            }
            // Keep the endpoint alive until the test ends so "kept open" is
            // real for the whole run; the test signals shutdown below.
            let _ = shutdown_rx.await;
            Ok(())
        }
        .await;
        inner
    });

    // qpxd forward proxy with the standard (generic h3) backend.
    let dir = temp_dir("qpxd-forward-standard-extended-connect-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-standard-extended-connect.yaml");
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-standard-extended-connect.log"),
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
    let mut client_endpoint = build_quinn_client_endpoint()?;
    client_endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        deadline,
        client_endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let mut builder = ::h3::client::builder();
    builder.enable_extended_connect(true);
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    // Minimal generic headers: no Sec-WebSocket-* proves no validator runs.
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://127.0.0.1:{}/extended", origin_addr.port()))
        .header("x-ws-handshake", "handshake-through-proxy")
        .body(())?;
    request
        .extensions_mut()
        .insert(::h3::ext::Protocol::WEBSOCKET);
    let mut stream = timeout(deadline, sender.send_request(request)).await??;
    let response = timeout(deadline, stream.recv_response()).await??;
    assert_eq!(response.status(), http::StatusCode::OK);

    stream
        .send_data(Bytes::from_static(b"client-to-origin"))
        .await?;
    let echo = timeout(deadline, stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for echo"))??
        .ok_or_else(|| anyhow!("missing extended CONNECT echo"))?;
    let mut echo = echo;
    assert_eq!(
        echo.copy_to_bytes(echo.remaining()),
        Bytes::from_static(b"client-to-origin")
    );

    let from_origin = timeout(deadline, stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for origin data"))??
        .ok_or_else(|| anyhow!("missing origin data"))?;
    let mut from_origin = from_origin;
    assert_eq!(
        from_origin.copy_to_bytes(from_origin.remaining()),
        Bytes::from_static(b"origin-to-client")
    );

    stream.finish().await?;
    let tail = timeout(deadline, stream.recv_data()).await??;
    assert!(tail.is_none(), "expected clean FIN, got trailing data");

    // The proxy must have released its upstream connection even though the
    // origin kept the H3 connection open: without the fix the handler awaits
    // its driver forever and this times out.
    timeout(deadline, upstream_closed_rx)
        .await
        .map_err(|_| {
            anyhow!("proxy did not release its upstream H3 connection after the tunnel ended")
        })?
        .map_err(|_| anyhow!("origin ended before reporting upstream release"))?;

    // A second tunnel through the same proxy connection must still work,
    // proving the first handler released its resources.
    let mut second = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://127.0.0.1:{}/extended", origin_addr.port()))
        .header("x-ws-handshake", "second-tunnel")
        .body(())?;
    second
        .extensions_mut()
        .insert(::h3::ext::Protocol::WEBSOCKET);
    let mut stream = timeout(deadline, sender.send_request(second)).await??;
    let response = timeout(deadline, stream.recv_response()).await??;
    assert_eq!(response.status(), http::StatusCode::OK);

    stream
        .send_data(Bytes::from_static(b"client-to-origin-2"))
        .await?;
    let echo = timeout(deadline, stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for second echo"))??
        .ok_or_else(|| anyhow!("missing second extended CONNECT echo"))?;
    let mut echo = echo;
    assert_eq!(
        echo.copy_to_bytes(echo.remaining()),
        Bytes::from_static(b"client-to-origin-2")
    );

    let from_origin = timeout(deadline, stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out waiting for second origin data"))??
        .ok_or_else(|| anyhow!("missing second origin data"))?;
    let mut from_origin = from_origin;
    assert_eq!(
        from_origin.copy_to_bytes(from_origin.remaining()),
        Bytes::from_static(b"origin-to-client")
    );

    stream.finish().await?;
    let tail = timeout(deadline, stream.recv_data()).await??;
    assert!(tail.is_none(), "expected clean FIN, got trailing data");

    let (seen_protocol, seen_handshake) = timeout(deadline, seen_rx)
        .await
        .map_err(|_| anyhow!("origin did not record request"))?
        .map_err(|_| anyhow!("origin sender dropped"))?;
    assert_eq!(seen_protocol, "websocket");
    assert_eq!(seen_handshake.as_deref(), Some("handshake-through-proxy"));

    driver.abort();
    let _ = driver.await;
    let _ = shutdown_tx.send(());
    timeout(deadline, origin_task)
        .await
        .map_err(|_| anyhow!("origin task timeout"))?
        .map_err(|e| anyhow!("origin join: {e}"))??;
    client_endpoint.close(0u32.into(), b"done");
    Ok(())
}

// Non-2xx sibling of the smoke above: the origin rejects the extended CONNECT
// with 403 yet still KEEPS its H3 connection open. The proxy must deliver the
// error response downstream and still release its upstream driver; before the
// seq678 fix the non-success teardown path awaited the driver while retaining
// the sender and hung the same way.
#[cfg(all(
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx"),
    feature = "tls-rustls",
    feature = "mitm"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_standard_extended_connect_error_releases_upstream() -> Result<()> {
    let deadline = Duration::from_secs(5);

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key_der = certified.signing_key.serialize_der();
    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let mut server_tls =
        quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .map_err(|_| anyhow!("origin tls versions"))?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(
                    quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
            )?;
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    server_tls.max_early_data_size = 0;
    let server_config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
            .map_err(|_| anyhow!("origin quic tls"))?,
    ));
    let origin_endpoint =
        quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let origin_addr = origin_endpoint.local_addr()?;
    let (upstream_closed_tx, upstream_closed_rx) = tokio::sync::oneshot::channel::<()>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let origin_task = tokio::spawn(async move {
        let mut upstream_closed_tx = Some(upstream_closed_tx);
        let serve: Result<()> = async {
            // Two sequential rejections: the first proves the error path
            // releases upstream, the second proves the proxy still forwards.
            for first in [true, false] {
                let incoming = timeout(deadline, origin_endpoint.accept())
                    .await
                    .map_err(|_| anyhow!("origin accept timeout"))?
                    .ok_or_else(|| anyhow!("origin endpoint closed"))?;
                let conn = timeout(deadline, incoming)
                    .await
                    .map_err(|_| anyhow!("origin handshake timeout"))??;
                let mut builder = ::h3::server::builder();
                builder.enable_extended_connect(true);
                let mut h3_conn = builder
                    .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                    .await
                    .map_err(|e| anyhow!("origin h3 build: {e}"))?;
                let resolver = timeout(deadline, h3_conn.accept())
                    .await
                    .map_err(|_| anyhow!("origin request accept timeout"))?
                    .map_err(|e| anyhow!("origin accept: {e}"))?
                    .ok_or_else(|| anyhow!("origin got GOAWAY"))?;
                let (req, mut stream) = timeout(deadline, resolver.resolve_request())
                    .await
                    .map_err(|_| anyhow!("origin resolve timeout"))?
                    .map_err(|e| anyhow!("origin resolve: {e}"))?;
                anyhow::ensure!(req.method() == http::Method::CONNECT, "origin method");
                anyhow::ensure!(
                    req.extensions()
                        .get::<::h3::ext::Protocol>()
                        .copied()
                        .map(|p| p.as_str().to_string())
                        .as_deref()
                        == Some("websocket"),
                    "origin protocol",
                );
                stream
                    .send_response(
                        http::Response::builder()
                            .status(http::StatusCode::FORBIDDEN)
                            .body(())?,
                    )
                    .await
                    .map_err(|e| anyhow!("origin response: {e}"))?;
                // End the stream so the proxy's error-body read completes,
                // but keep the H3 connection itself open.
                stream
                    .finish()
                    .await
                    .map_err(|e| anyhow!("origin finish: {e}"))?;
                // Hold the H3 connection open on every rejection: only the
                // stream is finished. The proxy dropping its last upstream
                // `SendRequest` closes its side with H3_NO_ERROR, which
                // resolves this pending accept. Holding also keeps the
                // origin from racing the proxy's read of the 403 with a
                // connection close.
                let _ = timeout(deadline, h3_conn.accept()).await.map_err(|_| {
                    anyhow!("proxy kept its upstream H3 connection open after the 403")
                })?;
                if first && let Some(tx) = upstream_closed_tx.take() {
                    let _ = tx.send(());
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = &serve {
            eprintln!("ORIGIN ERROR: {e:?}");
            return serve;
        }
        let _ = shutdown_rx.await;
        serve
    });

    let dir = temp_dir("qpxd-forward-standard-extended-connect-error-e2e")?;
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir)?;
    let cfg = dir.join("forward-standard-extended-connect-error.yaml");
    let (_tcp_port, udp_port, qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &cfg,
        dir.join("forward-standard-extended-connect-error.log"),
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
    let mut client_endpoint = build_quinn_client_endpoint()?;
    client_endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let connection = timeout(
        deadline,
        client_endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await??;
    let mut builder = ::h3::client::builder();
    builder.enable_extended_connect(true);
    let (mut h3_conn, mut sender) = builder
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    let mut upstream_closed_rx = Some(upstream_closed_rx);
    for attempt in ["first-403", "second-403"] {
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!(
                "https://127.0.0.1:{}/forbidden",
                origin_addr.port()
            ))
            .header("x-ws-handshake", attempt)
            .body(())?;
        request
            .extensions_mut()
            .insert(::h3::ext::Protocol::WEBSOCKET);
        let mut stream = timeout(deadline, sender.send_request(request)).await??;
        let response = timeout(deadline, stream.recv_response()).await??;
        assert_eq!(
            response.status(),
            http::StatusCode::FORBIDDEN,
            "{}",
            qpxd.log_tail()
        );
        // The error body must terminate: the proxy finished its upstream
        // read and its downstream send.
        let tail = timeout(deadline, stream.recv_data())
            .await
            .map_err(|_| anyhow!("timed out waiting for 403 stream end"))??;
        assert!(tail.is_none(), "expected clean FIN, got trailing data");
        if attempt == "first-403" {
            let rx = upstream_closed_rx
                .take()
                .ok_or_else(|| anyhow!("upstream release already awaited"))?;
            timeout(deadline, rx)
                .await
                .map_err(|_| {
                    anyhow!("proxy did not release its upstream H3 connection after the 403")
                })?
                .map_err(|_| anyhow!("origin ended before reporting upstream release"))?;
        }
    }

    driver.abort();
    let _ = driver.await;
    let _ = shutdown_tx.send(());
    timeout(deadline, origin_task)
        .await
        .map_err(|_| anyhow!("origin task timeout"))?
        .map_err(|e| anyhow!("origin join: {e}"))??;
    client_endpoint.close(0u32.into(), b"done");
    Ok(())
}

// Opt-in downstream H3 age cap (standard backend): expiry never interrupts an
// in-flight stream, then closes the connection instead of accepting more.
#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_standard_max_connection_duration_drains_gracefully() -> Result<()> {
    let deadline = Duration::from_secs(10);
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let head = match common::read_until(&mut stream, b"\r\n\r\n", 128 * 1024, deadline)
                    .await
                {
                    Ok(head) => head,
                    Err(_) => return,
                };
                let path = String::from_utf8_lossy(&head)
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                if path == "/slow" {
                    tokio::time::sleep(Duration::from_millis(3000)).await;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSLOW",
                    )
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let state_dir_yaml = yaml_quote_path(&state_dir);
    let (_tcp_port, udp_port, _qpxd) = common::spawn_qpxd_on_random_tcp_udp_ports(
        &dir.path().join("forward-h3-age.yaml"),
        dir.path().join("forward-h3-age.log"),
        |tcp_port, udp_port| {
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
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 2000"#,
            )
        },
    )?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;

    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let quinn_conn = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await
    .context("connect to the forward HTTP/3 listener")??;
    let (mut h3_conn, mut sender) = ::h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(quinn_conn.clone()))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });

    // Slow request is in flight when the 200 ms cap passes; it must complete.
    let mut slow = timeout(
        deadline,
        sender.send_request(
            http::Request::builder()
                .method(http::Method::GET)
                .uri(format!("http://{origin_addr}/slow"))
                .header(http::header::HOST, origin_addr.to_string())
                .header(http::header::CONTENT_LENGTH, "0")
                .body(())?,
        ),
    )
    .await??;
    slow.finish().await?;
    let response = timeout(deadline, slow.recv_response()).await??;
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut chunk) = timeout(deadline, slow.recv_data()).await?? {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(body, b"SLOW");

    // The connection outlived the cap while the first stream was in flight;
    // no new stream may be accepted after expiry.
    let second = timeout(deadline, async {
        let mut stream = sender
            .send_request(
                http::Request::builder()
                    .method(http::Method::GET)
                    .uri(format!("http://{origin_addr}/fast"))
                    .header(http::header::HOST, origin_addr.to_string())
                    .header(http::header::CONTENT_LENGTH, "0")
                    .body(())?,
            )
            .await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await? {
            use bytes::Buf;
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        anyhow::Ok((response.status(), body))
    })
    .await;
    if let Ok(Ok((status, _))) = second {
        anyhow::bail!("expired H3 connection accepted a new stream: {status}")
    }
    // The expired connection closes once in-flight work finishes.
    timeout(deadline, async {
        while quinn_conn.close_reason().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("expired H3 connection did not close")?;
    driver.abort();
    let _ = driver.await;
    Ok(())
}

// Idle standard-backend H3 connections close at the age cap without a new request.
#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_standard_max_connection_duration_closes_idle() -> Result<()> {
    let deadline = Duration::from_secs(10);
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let head = match common::read_until(&mut stream, b"\r\n\r\n", 128 * 1024, deadline)
                    .await
                {
                    Ok(head) => head,
                    Err(_) => return,
                };
                let _ = head;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nFAST",
                    )
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let state_dir_yaml = yaml_quote_path(&state_dir);
    let (_tcp_port, udp_port, _qpxd) = common::spawn_qpxd_on_random_tcp_udp_ports(
        &dir.path().join("forward-h3-age-idle.yaml"),
        dir.path().join("forward-h3-age-idle.log"),
        |tcp_port, udp_port| {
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
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 2000"#,
            )
        },
    )?;
    tokio::time::sleep(Duration::from_millis(200)).await; // listener startup grace
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;

    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let quinn_conn = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await
    .context("connect to the forward HTTP/3 listener")??;
    let (mut h3_conn, mut sender) = ::h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(quinn_conn.clone()))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });
    let mut stream = timeout(
        deadline,
        sender.send_request(
            http::Request::builder()
                .method(http::Method::GET)
                .uri(format!("http://{origin_addr}/fast"))
                .header(http::header::HOST, origin_addr.to_string())
                .header(http::header::CONTENT_LENGTH, "0")
                .body(())?,
        ),
    )
    .await??;
    stream.finish().await?;
    let response = timeout(deadline, stream.recv_response()).await??;
    assert_eq!(response.status(), http::StatusCode::OK);
    // Send nothing more: expiry during the idle wait must close the connection.
    timeout(deadline, async {
        while quinn_conn.close_reason().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("idle H3 connection did not close at the age cap")?;
    driver.abort();
    let _ = driver.await;
    Ok(())
}

// Opt-in downstream H3 age cap (standard backend): a client that opens a
// stream but withholds the request HEADERS stalls `resolve_request`; the age
// deadline is also raced during resolution, so the connection still closes
// instead of hanging.
#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_h3_standard_max_connection_duration_expires_stalled_header() -> Result<()> {
    let deadline = Duration::from_secs(10);
    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir)?;
    let state_dir_yaml = yaml_quote_path(&state_dir);
    let (_tcp_port, udp_port, _qpxd) = spawn_qpxd_on_random_tcp_udp_ports(
        &dir.path().join("forward-h3-age-stalled.yaml"),
        dir.path().join("forward-h3-age-stalled.log"),
        |tcp_port, udp_port| {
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
state_dir: {state_dir_yaml}
runtime:
  acceptor_tasks_per_listener: 1
  reuse_port: false
  max_connection_duration_ms: 2000"#,
            )
        },
    )?;
    tokio::time::sleep(Duration::from_millis(200)).await; // listener startup grace
    let ca_cert = state_dir.join("ca.crt");
    wait_for_file(&ca_cert).await?;

    let mut endpoint = build_quinn_client_endpoint()?;
    endpoint.set_default_client_config(build_h3_test_client_config(&ca_cert)?);
    let quinn_conn = timeout(
        deadline,
        endpoint.connect(SocketAddr::from(([127, 0, 0, 1], udp_port)), "localhost")?,
    )
    .await
    .context("connect to the forward HTTP/3 listener")??;

    // Open a request stream but send only the HEADERS frame-type byte; the
    // frame length and payload never arrive, so header resolution stalls.
    // The stream must be accepted (not merely opened) for the test to cover
    // the resolution race: the arriving STREAM frame makes it visible.
    let opened = tokio::time::Instant::now();
    let (mut send, _recv) = quinn_conn.open_bi().await?;
    send.write_all(&[0x01]).await?;

    // The stalled resolution must not hang the connection: the age cap fires
    // and the server closes the connection.
    timeout(deadline, async {
        while quinn_conn.close_reason().is_none() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("stalled H3 header stream did not expire at the age cap")?;
    // The close must wait for the cap rather than failing instantly: a
    // generous one-sided lower bound guards against vacuous passes.
    assert!(
        opened.elapsed() >= Duration::from_secs(1),
        "stalled H3 header stream closed before the age cap could fire"
    );
    endpoint.close(0u32.into(), b"done");
    Ok(())
}
