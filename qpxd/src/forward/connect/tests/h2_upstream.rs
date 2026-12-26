use super::*;

use crate::forward::request::{prepare_extended_connect_request, resolve_extended_proxy};

#[test]
fn extended_connect_only_sends_next_hop_credentials() -> anyhow::Result<()> {
    use qpx_core::http_message::OrdinaryHeaderName;
    let runtime = connect_runtime();
    let action = ActionConfig {
        kind: ActionKind::Proxy,
        upstream: Some("https://a%40b@proxy.test".into()),
        local_response: None,
    };
    let proxy = resolve_extended_proxy(&action, &runtime.state(), "forward")?;
    let uri = "https://example.com:443/chat".parse()?;
    let mut headers = Headers::new();
    let auth = OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION)?;
    let connection = OrdinaryHeaderName::try_from(http::header::CONNECTION)?;
    headers.insert(auth.clone(), http::HeaderValue::from_static("client"));
    headers.insert(
        connection.clone(),
        http::HeaderValue::from_static("keep-alive"),
    );
    for (version, via) in [
        (http::Version::HTTP_2, "2 qpx"),
        (http::Version::HTTP_3, "3 qpx"),
    ] {
        let prepare =
            |proxy| prepare_extended_connect_request(&uri, &headers, "qpx", version, proxy);
        assert!(prepare(None).headers().get(&auth).is_none());
        let request = prepare(proxy.as_ref());
        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(request.version(), version);
        let fields = request.headers();
        assert!(fields.get(&connection).is_none());
        let value = fields.get(&auth).expect("next hop authorization");
        assert!(value.is_sensitive());
        assert_eq!(value, "Basic YUBiOg==");
        assert_eq!(
            fields
                .get(&OrdinaryHeaderName::try_from(http::header::VIA)?)
                .unwrap(),
            via
        );
        assert_eq!(
            fields
                .get(&OrdinaryHeaderName::try_from(http::header::HOST)?)
                .unwrap(),
            "example.com:443"
        );
    }
    Ok(())
}

#[tokio::test]
async fn h2_extended_connect_upload_stalls_without_upstream_window() {
    use super::extended::spawn_h2_extended_connect_relay;
    use bytes::Bytes;
    use qpx_http::body::Body;
    use std::time::Duration;

    // Peer withholds WINDOW_UPDATE: zero stream window, and the request body
    // is never read, so no window is ever granted back.
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let mut server_builder = h2::server::Builder::new();
    server_builder.initial_window_size(0);
    // Drive the server connection for the whole test; forward the first
    // accepted stream. The handshake must run concurrently with the client's.
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut server_conn = server_builder
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("server handshake");
        let mut accepted_tx = Some(accepted_tx);
        while let Some(accepted) = server_conn.accept().await {
            let stream = accepted.expect("stream");
            if let Some(tx) = accepted_tx.take() {
                let _ = tx.send(stream);
            }
        }
    });
    let (mut send_req, client_conn) = h2::client::handshake(client_io)
        .await
        .expect("client handshake");
    tokio::spawn(async move {
        let _ = client_conn.await;
    });

    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://example.test/upload")
        .body(())
        .expect("request");
    let (response_future, upstream_send) =
        send_req.send_request(request, false).expect("send request");
    let (req, mut respond) = accepted_rx.await.expect("accepted");
    assert_eq!(req.method(), http::Method::POST);
    let mut req_body = req.into_body();
    let mut peer_send = respond
        .send_response(http::Response::new(()), false)
        .expect("respond");
    // Download direction stays live while the upload is stalled. The request
    // body is never read, so no WINDOW_UPDATE is ever granted back.
    peer_send
        .send_data(Bytes::from(vec![7u8; 1024]), false)
        .expect("peer download");

    let response = response_future.await.expect("response headers");
    assert_eq!(response.status(), http::StatusCode::OK);
    let upstream_body = response.into_body();

    let (mut downstream_tx, downstream_body) = Body::channel_with_capacity(1);
    let out_body = spawn_h2_extended_connect_relay(
        downstream_body,
        None,
        upstream_send,
        upstream_body,
        Duration::from_millis(300),
        (),
    );
    let response = crate::http::protocol::l7::finalize_extended_connect_response_with_headers(
        http::Version::HTTP_2,
        "qpx",
        OwnerResponse::new(out_body),
        None,
        false,
    );
    let (_, mut out_body) = response.into_head_and_body();

    let chunk = || Bytes::from(vec![0xABu8; 16384]);
    // The relay must consume these promptly; generous bounds fail loudly
    // instead of hanging the suite.
    tokio::time::timeout(Duration::from_secs(5), downstream_tx.send_data(chunk()))
        .await
        .expect("chunk 1 accepted")
        .expect("chunk 1 sent");
    tokio::time::timeout(Duration::from_secs(5), downstream_tx.send_data(chunk()))
        .await
        .expect("chunk 2 accepted")
        .expect("chunk 2 sent");
    // The relay parks at most one chunk and stops reading downstream, so the
    // third send must stall instead of queueing unboundedly inside h2.
    let stalled =
        tokio::time::timeout(Duration::from_millis(200), downstream_tx.send_data(chunk())).await;
    assert!(
        stalled.is_err(),
        "producer must stall without upstream window"
    );

    // Reverse traffic still progresses while the upload waits for capacity.
    let received = tokio::time::timeout(Duration::from_secs(5), out_body.data())
        .await
        .expect("download arrives")
        .expect("body item")
        .expect("download chunk");
    assert_eq!(received.len(), 1024);

    // The idle timer tears the tunnel down: no upload progress, no download end.
    // The abort surfaces downstream as a body error, which is what resets the
    // downstream stream; hanging or a clean end would both be wrong here.
    let end = tokio::time::timeout(Duration::from_secs(5), out_body.data())
        .await
        .expect("teardown arrives");
    assert!(
        matches!(end, Some(Err(_))),
        "downstream body must abort, got {end:?}"
    );
    // The relay's idle teardown resets the upstream stream: the peer must
    // observe termination instead of hanging on unread upload bytes.
    let peer_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match req_body.data().await {
                None | Some(Err(_)) => break,
                Some(Ok(_)) => continue,
            }
        }
    })
    .await;
    assert!(
        peer_end.is_ok(),
        "peer request stream must terminate when the relay tears down"
    );
    server_task.abort();
}

#[tokio::test]
async fn extended_proxy_uses_discovered_address_and_holds_capacity() -> anyhow::Result<()> {
    let (resolver, server) = crate::upstream::origin::tests::loopback_dns("proxy.invalid").await?;
    let mut config = connect_config();
    config.upstreams = serde_yaml::from_str(&format!(
        r#"
- name: chain
  url: https://a@proxy.invalid
  discovery: {{nameservers: ["{resolver}"], port: 8443}}
  resilience: {{max_upstream_concurrency: 1}}
"#
    ))?;
    let runtime = Runtime::new(config)?;
    let action = ActionConfig {
        kind: ActionKind::Proxy,
        upstream: Some("chain".into()),
        local_response: None,
    };
    let select = || resolve_extended_proxy(&action, &runtime.state(), "forward");
    let proxy = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Some(proxy)) = select() {
                break proxy;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    server.abort();
    assert_eq!(proxy.address, Some("127.0.0.1:8443".parse()?));
    let request = prepare_extended_connect_request(
        &"https://origin.test/".parse()?,
        &Headers::new(),
        "qpx",
        http::Version::HTTP_2,
        Some(&proxy),
    );
    assert!(
        request.into_http_for_codec()?.headers()[http::header::PROXY_AUTHORIZATION].is_sensitive()
    );
    assert!(select().is_err());
    drop(proxy);
    assert!(select()?.is_some());
    Ok(())
}
