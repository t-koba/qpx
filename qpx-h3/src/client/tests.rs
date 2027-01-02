use super::*;
use crate::protocol::{FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS, write_frame};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn endpoints() -> anyhow::Result<(quinn::Endpoint, quinn::Endpoint)> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let mut server_tls =
        quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)?;
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls)?));
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = quinn::Endpoint::server(config, addr)?;
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(cert)?;
    let mut client_tls = quinn::rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client(addr)?;
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls)?,
    )));
    Ok((client, server))
}

fn append_frame_with_declared_len(
    encoded: &mut Vec<u8>,
    frame_type: u64,
    declared_len: usize,
    payload: &[u8],
) {
    crate::protocol::push_varint(encoded, frame_type);
    crate::protocol::push_varint(encoded, declared_len as u64);
    encoded.extend_from_slice(payload);
}

#[tokio::test]
async fn session_setup_reports_peer_close_before_settings() -> anyhow::Result<()> {
    let (client, server) = endpoints()?;
    let connecting = client.connect(server.local_addr()?, "localhost")?;
    let peer = async {
        let connection = server.accept().await.unwrap().await?;
        let _control = connection.accept_uni().await?;
        connection.close(0x100u32.into(), b"shutting down");
        Ok::<_, anyhow::Error>(())
    };
    let setup = async {
        let result = ClientSession::new(
            client,
            connecting.await?,
            Settings {
                enable_extended_connect: true,
                ..Settings::default()
            },
            TEST_TIMEOUT,
        )
        .await;
        let err = result.err().expect("closed peer cannot complete setup");
        assert!(err.to_string().contains("shutting down"), "{err}");
        Ok::<_, anyhow::Error>(())
    };
    timeout(TEST_TIMEOUT, async { tokio::try_join!(peer, setup) }).await??;
    Ok(())
}

#[tokio::test]
async fn ordinary_request_before_settings_extended_connect_waits() -> anyhow::Result<()> {
    let (client, server) = endpoints()?;
    let addr = server.local_addr()?;
    let (ordinary_seen_tx, ordinary_seen_rx) = tokio::sync::oneshot::channel();
    let (extended_seen_tx, extended_seen_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let incoming = server
            .accept()
            .await
            .ok_or_else(|| anyhow!("raw peer closed before accepting"))?;
        let connection = incoming.await?;
        let (_send, mut recv) = connection.accept_bi().await?;
        let chunk = recv
            .read_chunk(1, true)
            .await?
            .ok_or_else(|| anyhow!("client closed before sending request headers"))?;
        let _ = ordinary_seen_tx.send(!chunk.bytes.is_empty());
        tokio::select! {
            result = connection.accept_bi() => {
                if result.is_ok() {
                    let _ = extended_seen_tx.send(());
                }
            }
            _ = connection.closed() => {}
        }
        Ok::<_, anyhow::Error>(())
    });

    let connection = timeout(TEST_TIMEOUT, client.connect(addr, "localhost")?)
        .await
        .map_err(|_| anyhow!("timed out connecting to raw HTTP/3 peer"))??;
    let session = ClientSession::new(
        client,
        connection.clone(),
        Settings::default(),
        Duration::from_millis(50),
    )
    .await?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/early")
        .body(())?;
    let _ordinary_stream = session.open_request_stream(request, TEST_TIMEOUT).await?;
    let ordinary_seen = timeout(TEST_TIMEOUT, ordinary_seen_rx)
        .await
        .map_err(|_| anyhow!("ordinary request did not reach peer before SETTINGS"))??;
    assert!(ordinary_seen, "ordinary request headers were not sent");

    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://localhost/tunnel")
        .body(())?;
    let connect_task = tokio::spawn(async move {
        session
            .open_extended_connect_stream(
                request,
                Some(Protocol::Other("test".into())),
                TEST_TIMEOUT,
            )
            .await
    });
    assert!(
        timeout(Duration::from_millis(50), extended_seen_rx)
            .await
            .is_err(),
        "extended CONNECT was sent before peer SETTINGS"
    );
    assert!(
        !connect_task.is_finished(),
        "extended CONNECT should still be waiting for peer SETTINGS"
    );
    connection.close(0x100u32.into(), b"test complete");
    let result = timeout(TEST_TIMEOUT, connect_task)
        .await
        .map_err(|_| anyhow!("extended CONNECT did not observe connection close"))??;
    assert!(result.is_err(), "closed peer unexpectedly accepted CONNECT");
    let server_result = timeout(TEST_TIMEOUT, server_task)
        .await
        .map_err(|_| anyhow!("raw peer did not observe connection close"))??;
    server_result?;
    Ok(())
}

#[tokio::test]
async fn extended_connect_settings_timeout_preserves_an_existing_request() -> anyhow::Result<()> {
    let (client, server) = endpoints()?;
    let addr = server.local_addr()?;
    let (request_seen_tx, request_seen_rx) = tokio::sync::oneshot::channel();
    let (release_settings_tx, release_settings_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let incoming = server
            .accept()
            .await
            .ok_or_else(|| anyhow!("raw peer closed before accepting"))?;
        let connection = incoming.await?;
        let mut stream_type = Vec::new();
        let mut encoder = connection.open_uni().await?;
        crate::protocol::push_varint(&mut stream_type, crate::protocol::STREAM_QPACK_ENCODER);
        encoder.write_all(&stream_type).await?;

        let mut decoder = connection.open_uni().await?;
        stream_type.clear();
        crate::protocol::push_varint(&mut stream_type, crate::protocol::STREAM_QPACK_DECODER);
        decoder.write_all(&stream_type).await?;

        let mut control = connection.open_uni().await?;
        stream_type.clear();
        crate::protocol::push_varint(&mut stream_type, crate::protocol::STREAM_CONTROL);
        control.write_all(&stream_type).await?;

        let (mut send, mut recv) = connection.accept_bi().await?;
        recv.read_chunk(1, true)
            .await?
            .ok_or_else(|| anyhow!("client closed before sending the request"))?;
        let _ = request_seen_tx.send(());
        release_settings_rx
            .await
            .map_err(|_| anyhow!("client did not release delayed SETTINGS"))?;
        write_frame(&mut control, FRAME_SETTINGS, &[]).await?;
        let head =
            crate::qpack::encode_response_head(&http::Response::builder().status(200).body(())?);
        write_frame(&mut send, FRAME_HEADERS, &head).await?;
        send.finish()?;
        let _critical_streams = (control, encoder, decoder);
        Ok::<_, anyhow::Error>(connection.closed().await)
    });

    let connection = timeout(TEST_TIMEOUT, client.connect(addr, "localhost")?)
        .await
        .map_err(|_| anyhow!("timed out connecting to raw HTTP/3 peer"))??;
    let session = ClientSession::new(
        client,
        connection.clone(),
        Settings::default(),
        TEST_TIMEOUT,
    )
    .await?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/in-flight")
        .body(())?;
    let mut exchange = session.open_request_stream(request, TEST_TIMEOUT).await?;
    exchange.request_stream.finish().await?;
    timeout(TEST_TIMEOUT, request_seen_rx)
        .await
        .map_err(|_| anyhow!("ordinary request did not reach the raw peer"))??;

    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://localhost/tunnel")
        .body(())?;
    let result = session
        .open_extended_connect_stream(
            request,
            Some(Protocol::Other("test".into())),
            Duration::from_millis(50),
        )
        .await;
    let err = match result {
        Ok(_) => {
            return Err(anyhow!(
                "missing peer SETTINGS did not time out extended CONNECT"
            ));
        }
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("timed out waiting for peer HTTP/3 SETTINGS"),
        "unexpected CONNECT error: {err}"
    );
    assert!(
        !session.is_closed(),
        "CONNECT timeout closed the shared session"
    );

    release_settings_tx
        .send(())
        .map_err(|_| anyhow!("raw peer stopped before delayed SETTINGS"))?;
    let (_, response) = timeout(
        TEST_TIMEOUT,
        exchange.request_stream.recv_response_with_interim(),
    )
    .await
    .map_err(|_| anyhow!("ordinary request did not complete after SETTINGS"))??;
    assert_eq!(response.status(), http::StatusCode::OK);
    connection.close(0x100u32.into(), b"test complete");
    let server_result = timeout(TEST_TIMEOUT, server_task)
        .await
        .map_err(|_| anyhow!("raw peer did not observe connection close"))??;
    server_result?;
    Ok(())
}

async fn raw_response_session(
    response_frames: Vec<u8>,
) -> anyhow::Result<(
    ClientSession,
    tokio::task::JoinHandle<anyhow::Result<quinn::ConnectionError>>,
)> {
    let (client, server) = endpoints()?;
    let addr = server.local_addr()?;
    let server_task = tokio::spawn(async move {
        let incoming = server
            .accept()
            .await
            .ok_or_else(|| anyhow!("raw HTTP/3 peer closed before accepting"))?;
        let connection = incoming.await?;
        // The peer may open both QPACK streams before sending SETTINGS,
        // even when the client allows only one concurrent request.
        let mut stream_type = Vec::new();
        let mut encoder = connection.open_uni().await?;
        crate::protocol::push_varint(&mut stream_type, crate::protocol::STREAM_QPACK_ENCODER);
        encoder.write_all(&stream_type).await?;

        let mut decoder = connection.open_uni().await?;
        stream_type.clear();
        crate::protocol::push_varint(&mut stream_type, crate::protocol::STREAM_QPACK_DECODER);
        decoder.write_all(&stream_type).await?;

        let mut control = connection.open_uni().await?;
        stream_type.clear();
        crate::protocol::push_varint(&mut stream_type, crate::protocol::STREAM_CONTROL);
        control.write_all(&stream_type).await?;
        write_frame(&mut control, FRAME_SETTINGS, &[]).await?;

        let (mut send, _recv) = connection.accept_bi().await?;
        send.write_all(&response_frames).await?;
        send.finish()?;
        let _critical_streams = (control, encoder, decoder);
        Ok::<_, anyhow::Error>(connection.closed().await)
    });

    let connection = timeout(TEST_TIMEOUT, client.connect(addr, "localhost")?)
        .await
        .map_err(|_| anyhow!("timed out connecting to raw HTTP/3 peer"))??;
    let session = ClientSession::new(
        client,
        connection.clone(),
        Settings {
            max_concurrent_streams_per_connection: 1,
            max_concurrent_uni_streams: 3,
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await?;
    Ok((session, server_task))
}

async fn assert_peer_close(
    code: u64,
    server_task: tokio::task::JoinHandle<anyhow::Result<quinn::ConnectionError>>,
) -> anyhow::Result<()> {
    let close = timeout(TEST_TIMEOUT, server_task)
        .await
        .map_err(|_| anyhow!("raw HTTP/3 peer did not observe connection close"))??;
    let close = close?;
    match close {
        quinn::ConnectionError::ApplicationClosed(reason) => {
            assert_eq!(u64::from(reason.error_code), code);
        }
        other => {
            return Err(anyhow!(
                "expected {code:#x} connection close, got {other:?}"
            ));
        }
    }
    Ok(())
}

#[tokio::test]
async fn recv_response_head_rejects_101() -> anyhow::Result<()> {
    let head = crate::qpack::encode_response_head(
        &http::Response::builder()
            .status(http::StatusCode::SWITCHING_PROTOCOLS)
            .body(())?,
    );
    let mut frames = Vec::new();
    append_frame_with_declared_len(&mut frames, FRAME_HEADERS, head.len(), &head);
    let (session, server_task) = raw_response_session(frames).await?;
    let request = http::Request::builder()
        .uri("https://localhost/switching-protocols")
        .body(())?;
    let mut exchange = session.open_request_stream(request, TEST_TIMEOUT).await?;
    exchange.request_stream.finish().await?;
    let result = timeout(TEST_TIMEOUT, exchange.request_stream.recv_response_head()).await?;
    let err = result.expect_err("HTTP/3 has no 101 response");
    assert!(err.to_string().contains("must not use 101"), "{err}");
    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn truncated_response_headers_payload_closes_connection_with_h3_frame_error()
-> anyhow::Result<()> {
    // A required insert count of one makes QPACK wait for dynamic state; frame
    // truncation must still win over that wait when the peer cleanly FINs.
    let head = [2, 0];
    let mut frames = Vec::new();
    append_frame_with_declared_len(&mut frames, FRAME_HEADERS, head.len() + 1, &head);
    let (session, server_task) = raw_response_session(frames).await?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/truncated-head")
        .body(())?;
    let mut exchange = session.open_request_stream(request, TEST_TIMEOUT).await?;
    exchange.request_stream.finish().await?;
    let response = timeout(TEST_TIMEOUT, exchange.request_stream.recv_response_head())
        .await
        .map_err(|_| anyhow!("timed out reading truncated response HEADERS"))?;
    let err = response.expect_err("truncated response HEADERS unexpectedly decoded");
    assert!(
        err.to_string().contains("truncated HTTP/3 frame payload"),
        "unexpected response HEADERS error: {err}"
    );
    assert_peer_close(crate::protocol::H3_FRAME_ERROR, server_task).await?;
    Ok(())
}

#[tokio::test]
async fn truncated_response_trailers_payload_closes_connection_with_h3_frame_error()
-> anyhow::Result<()> {
    let head = crate::qpack::encode_response_head(&http::Response::builder().status(200).body(())?);
    let trailers = crate::qpack::encode_trailers(&http::HeaderMap::new());
    let mut frames = Vec::new();
    append_frame_with_declared_len(&mut frames, FRAME_HEADERS, head.len(), &head);
    append_frame_with_declared_len(&mut frames, FRAME_DATA, 1, b"x");
    append_frame_with_declared_len(&mut frames, FRAME_HEADERS, trailers.len() + 1, &trailers);
    let (session, server_task) = raw_response_session(frames).await?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/truncated-trailers")
        .body(())?;
    let mut exchange = session.open_request_stream(request, TEST_TIMEOUT).await?;
    exchange.request_stream.finish().await?;
    let response = timeout(TEST_TIMEOUT, exchange.request_stream.recv_response_head())
        .await
        .map_err(|_| anyhow!("timed out reading response HEADERS before trailers"))??
        .ok_or_else(|| anyhow!("response closed before valid HEADERS"))?;
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = timeout(TEST_TIMEOUT, exchange.request_stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out reading response DATA before trailers"))??;
    assert_eq!(body.as_deref(), Some(&b"x"[..]));
    let trailers_result = timeout(TEST_TIMEOUT, exchange.request_stream.recv_data())
        .await
        .map_err(|_| anyhow!("timed out reading truncated response trailers"))?;
    let err = trailers_result.expect_err("truncated response trailers unexpectedly decoded");
    assert!(
        err.to_string().contains("truncated HTTP/3 frame payload"),
        "unexpected response trailers error: {err}"
    );
    assert_peer_close(crate::protocol::H3_FRAME_ERROR, server_task).await?;
    Ok(())
}

#[tokio::test]
async fn response_priority_is_set_before_handler_writes() -> anyhow::Result<()> {
    #[derive(Clone)]
    struct Probe(bool, tokio::sync::mpsc::Sender<i32>);
    impl crate::RequestHandler for Probe {
        fn settings(&self) -> Settings {
            Settings {
                response_priority_enabled: self.0,
                ..Settings::default()
            }
        }

        async fn handle_request(
            &self,
            _: crate::Request,
            _: crate::ConnectionInfo,
            mut stream: crate::RequestStream,
        ) -> crate::H3Result<()> {
            self.1.send(stream.send_mut().priority()?).await.unwrap();
            let (mut send, _recv) = stream.split();
            send.send_response_head(&http::Response::new(())).await?;
            send.finish().await
        }
    }
    timeout(TEST_TIMEOUT, async {
        assert!(!Settings::default().response_priority_enabled);
        for enabled in [false, true] {
            let (client, server) = endpoints()?;
            let addr = server.local_addr()?;
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            let connecting = client.connect(addr, "localhost")?;
            let incoming = server.accept().await.unwrap();
            let task = tokio::spawn(crate::serve_connection(
                incoming,
                addr.port(),
                Arc::from("h3-test"),
                Probe(enabled, tx),
            ));
            let connection = connecting.await?;
            let _critical = open_critical_streams(&connection, &Settings::default()).await?;
            for (method, value, expected) in [
                (http::Method::GET, Some("u=0, i"), -1),
                (http::Method::GET, None, -4),
                (http::Method::GET, Some("u=7"), -8),
                (http::Method::CONNECT, Some("u=0"), 0),
            ] {
                let uri = if method == http::Method::CONNECT {
                    "localhost:443"
                } else {
                    "https://localhost/"
                };
                let mut req = http::Request::builder().method(method).uri(uri);
                if let Some(value) = value {
                    req = req.header("priority", value);
                }
                let head = crate::qpack::encode_request_head(&req.body(())?, None)?;
                let (mut send, mut recv) = connection.open_bi().await?;
                write_frame(&mut send, FRAME_HEADERS, &head).await?;
                send.finish()?;
                recv.read_to_end(1024).await?;
                assert_eq!(rx.recv().await, Some(if enabled { expected } else { 0 }));
            }
            task.abort();
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn second_request_completes_while_first_handler_suspended() -> anyhow::Result<()> {
    const BULK_CHUNK_BYTES: usize = 32 * 1024;
    const BULK_REMAINING_CHUNKS: usize = 3;
    const BULK_TOTAL_BYTES: usize = BULK_CHUNK_BYTES * (1 + BULK_REMAINING_CHUNKS);
    const SECOND_BODY_BYTES: usize = 16 * 1024;

    #[derive(Clone)]
    struct ContentionHandler {
        gate: std::sync::Arc<tokio::sync::Notify>,
    }

    impl crate::RequestHandler for ContentionHandler {
        fn settings(&self) -> Settings {
            Settings::default()
        }

        async fn handle_request(
            &self,
            request: crate::Request,
            _: crate::ConnectionInfo,
            mut stream: crate::RequestStream,
        ) -> crate::H3Result<()> {
            let path = request.head.uri().path().to_owned();
            if path == "/bulk" {
                let response = http::Response::builder().status(200).body(())?;
                stream.send_response_head(&response).await?;
                stream
                    .send_data(bytes::Bytes::from(vec![b'B'; BULK_CHUNK_BYTES]))
                    .await?;
                self.gate.notified().await;
                for _ in 0..BULK_REMAINING_CHUNKS {
                    stream
                        .send_data(bytes::Bytes::from(vec![b'B'; BULK_CHUNK_BYTES]))
                        .await?;
                }
                stream.finish().await
            } else if path == "/second" {
                let response = http::Response::builder().status(200).body(())?;
                stream.send_response_head(&response).await?;
                stream
                    .send_data(bytes::Bytes::from(vec![b'U'; SECOND_BODY_BYTES]))
                    .await?;
                stream.finish().await
            } else {
                let response = http::Response::builder().status(404).body(())?;
                stream.send_full_response(&response, b"", None).await
            }
        }
    }

    async fn open_get(
        connection: &quinn::Connection,
        qpack: &crate::qpack::QpackConnection,
        path: &str,
    ) -> anyhow::Result<crate::RequestStream> {
        let (send, recv) = connection.open_bi().await?;
        let defaults = Settings::default();
        let config = crate::transport::RequestStreamConfig {
            read_timeout: TEST_TIMEOUT,
            max_frame_payload_bytes: defaults.max_frame_payload_bytes,
            max_non_data_frame_payload_bytes: defaults.max_control_frame_payload_bytes,
            max_field_section_bytes: defaults.max_field_section_size.min(usize::MAX as u64)
                as usize,
            max_request_body_bytes: None,
        };
        let mut stream = crate::RequestStream::new_client_request(
            send,
            recv,
            connection.clone(),
            qpack.clone(),
            config,
            http::Method::GET,
        );
        let builder = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://localhost{path}"));
        let head = crate::qpack::encode_request_head(&builder.body(())?, None)?;
        stream.send_headers(&head).await?;
        stream.finish().await?;
        Ok(stream)
    }

    async fn recv_body_to_end(stream: &mut crate::RequestStream) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(chunk) = timeout(TEST_TIMEOUT, stream.recv_data()).await?? {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn run_contention() -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let (client, server) = endpoints()?;
        let addr = server.local_addr()?;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let connecting = client.connect(addr, "localhost")?;
        let incoming = server.accept().await.unwrap();
        let task = tokio::spawn(crate::serve_connection(
            incoming,
            addr.port(),
            Arc::from("h3-test"),
            ContentionHandler { gate: gate.clone() },
        ));
        let connection = connecting.await?;
        let (_control, _encoder, decoder) =
            open_critical_streams(&connection, &Settings::default()).await?;
        let defaults = Settings::default();
        let qpack = crate::qpack::QpackConnection::new(
            decoder,
            defaults.qpack_max_table_capacity,
            defaults.qpack_max_blocked_streams,
            defaults.max_field_section_size,
            defaults.max_encoder_stream_buffer_bytes,
        );

        // Open bulk (default urgency) and read head + first chunk. The handler
        // blocks on `gate` afterwards, so remaining bytes are genuinely pending.
        let mut bulk = open_get(&connection, &qpack, "/bulk").await?;
        let head = timeout(TEST_TIMEOUT, bulk.recv_response_head())
            .await??
            .ok_or_else(|| anyhow::anyhow!("bulk missing response head"))?;
        assert_eq!(head.status(), http::StatusCode::OK);
        // `recv_data` may return partial DATA payloads, so accumulate until the
        // full first chunk arrives. Nothing more follows until `gate` releases.
        let mut first = Vec::new();
        while first.len() < BULK_CHUNK_BYTES {
            let chunk = timeout(TEST_TIMEOUT, bulk.recv_data())
                .await??
                .ok_or_else(|| anyhow::anyhow!("bulk missing first chunk"))?;
            first.extend_from_slice(&chunk);
        }
        assert_eq!(first.len(), BULK_CHUNK_BYTES);
        assert!(first.iter().all(|b| *b == b'B'));

        // While bulk is gated, second request must still make progress on the
        // same connection: read it fully before releasing the gate.
        let mut urgent = open_get(&connection, &qpack, "/second").await?;
        let shead = timeout(TEST_TIMEOUT, urgent.recv_response_head())
            .await??
            .ok_or_else(|| anyhow::anyhow!("second missing response head"))?;
        assert_eq!(shead.status(), http::StatusCode::OK);
        let sbody = recv_body_to_end(&mut urgent).await?;
        assert_eq!(sbody.len(), SECOND_BODY_BYTES);
        assert!(sbody.iter().all(|b| *b == b'U'));

        // Release bulk and verify the full expected body.
        gate.notify_one();
        let mut bulk_body = first;
        bulk_body.extend(recv_body_to_end(&mut bulk).await?);
        task.abort();
        Ok((sbody, bulk_body))
    }

    timeout(TEST_TIMEOUT, async {
        // The second response completes in full while the first handler is
        // still suspended on the gate; only then is the gate released and
        // the first body verified intact. This protects independent stream
        // progress (a server awaiting the first handler before dispatching
        // the next stream would deadlock here), not priority ordering.
        let (second_body, bulk_body) = run_contention().await?;
        assert_eq!(second_body.len(), SECOND_BODY_BYTES);
        assert!(second_body.iter().all(|b| *b == b'U'));
        assert_eq!(bulk_body.len(), BULK_TOTAL_BYTES);
        assert!(bulk_body.iter().all(|b| *b == b'B'));
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn response_priority_orders_pending_data_under_constraint() -> anyhow::Result<()> {
    // Paired coverage for `Settings::response_priority_enabled`: both
    // responses keep sendable bytes queued under a constrained sender, so any
    // client-visible service difference is the Quinn priority scheduler's
    // doing, not handler gating. Companion tests pin the priority *value*
    // (`response_priority_is_set_before_handler_writes`) and independent
    // stream progress (`second_request_completes_while_first_handler_suspended`);
    // this one pins the *service order* with pending data on both streams.
    //
    // Constraint model: both handlers offer their full 1 MiB bodies at once
    // (each fits inside the default stream flow-control window, so no handler
    // ever blocks on credit and both streams keep deep sendable queues), far
    // more than the congestion window can carry at once, so the two responses
    // contend for sender capacity while the client drains them concurrently.
    // Quinn sends larger priorities first (`-1` for `u=0` vs `-8` for `u=7`);
    // with the flag off both streams stay at `0` and share round-robin.
    // (Deliberately no shrunken receive windows: with tiny windows the
    // handlers block on credit and each client read decides which handler
    // refills next, so service follows the read pattern instead of priority.)
    const CHUNK_BYTES: usize = 32 * 1024;
    const CHUNKS: usize = 32; // 1 MiB per response
    const TOTAL_BYTES: usize = CHUNK_BYTES * CHUNKS;
    // Margins are wide on purpose: scheduling is packet-granular and the
    // handlers race to queue first. With priority on, only bulk's
    // pre-contention window can slip through before urgent takes over; with
    // the flag off the responses interleave, so bulk is nearly done as well.
    const STARVED_NUM: usize = 1;
    const STARVED_DEN: usize = 4; // bulk < 25% when urgent completes
    const SHARED_NUM: usize = 4;
    const SHARED_DEN: usize = 10; // bulk >= 40% when urgent completes

    #[derive(Clone)]
    struct PriorityLoad {
        enabled: bool,
        arrived: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        go: std::sync::Arc<tokio::sync::Notify>,
    }

    impl crate::RequestHandler for PriorityLoad {
        fn settings(&self) -> Settings {
            Settings {
                response_priority_enabled: self.enabled,
                ..Settings::default()
            }
        }

        async fn handle_request(
            &self,
            request: crate::Request,
            _: crate::ConnectionInfo,
            mut stream: crate::RequestStream,
        ) -> crate::H3Result<()> {
            let path = request.head.uri().path().to_owned();
            let byte = match path.as_str() {
                "/urgent" => b'U',
                "/bulk" => b'B',
                _ => {
                    let response = http::Response::builder().status(404).body(())?;
                    return stream.send_full_response(&response, b"", None).await;
                }
            };

            let response = http::Response::builder().status(200).body(())?;
            stream.send_response_head(&response).await?;
            // Queue the first chunk, then wait: when both handlers are
            // parked here, sendable bytes are pending on BOTH streams before
            // the client drains any body, and both priorities are already set.
            stream
                .send_data(bytes::Bytes::from(vec![byte; CHUNK_BYTES]))
                .await?;
            self.arrived
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.go.notified().await;
            for _ in 1..CHUNKS {
                stream
                    .send_data(bytes::Bytes::from(vec![byte; CHUNK_BYTES]))
                    .await?;
            }
            stream.finish().await
        }
    }

    async fn open_prioritized(
        connection: &quinn::Connection,
        qpack: &crate::qpack::QpackConnection,
        path: &str,
        priority: &str,
    ) -> anyhow::Result<crate::RequestStream> {
        let (send, recv) = connection.open_bi().await?;
        let defaults = Settings::default();
        let config = crate::transport::RequestStreamConfig {
            read_timeout: TEST_TIMEOUT,
            max_frame_payload_bytes: defaults.max_frame_payload_bytes,
            max_non_data_frame_payload_bytes: defaults.max_control_frame_payload_bytes,
            max_field_section_bytes: defaults.max_field_section_size.min(usize::MAX as u64)
                as usize,
            max_request_body_bytes: None,
        };
        let mut stream = crate::RequestStream::new_client_request(
            send,
            recv,
            connection.clone(),
            qpack.clone(),
            config,
            http::Method::GET,
        );
        let builder = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://localhost{path}"))
            .header("priority", priority);
        let head = crate::qpack::encode_request_head(&builder.body(())?, None)?;
        stream.send_headers(&head).await?;
        stream.finish().await?;
        Ok(stream)
    }

    // Runs one side of the pair. Returns (urgent bytes, bulk bytes seen when
    // urgent completed, bulk bytes total).
    async fn run_case(enabled: bool) -> anyhow::Result<(usize, usize, usize)> {
        let (client, server) = endpoints()?;
        let addr = server.local_addr()?;
        let arrived = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let go = std::sync::Arc::new(tokio::sync::Notify::new());
        let handler = PriorityLoad {
            enabled,
            arrived: arrived.clone(),
            go: go.clone(),
        };
        let connecting = client.connect(addr, "localhost")?;
        let incoming = server.accept().await.unwrap();
        let task = tokio::spawn(crate::serve_connection(
            incoming,
            addr.port(),
            Arc::from("h3-test"),
            handler,
        ));
        let connection = connecting.await?;
        let (_control, _encoder, decoder) =
            open_critical_streams(&connection, &Settings::default()).await?;
        let defaults = Settings::default();
        let qpack = crate::qpack::QpackConnection::new(
            decoder,
            defaults.qpack_max_table_capacity,
            defaults.qpack_max_blocked_streams,
            defaults.max_field_section_size,
            defaults.max_encoder_stream_buffer_bytes,
        );

        let mut urgent = open_prioritized(&connection, &qpack, "/urgent", "u=0").await?;
        let mut bulk = open_prioritized(&connection, &qpack, "/bulk", "u=7").await?;
        // Heads are tiny: receiving them proves both handlers are running
        // and both priorities are set, well before the bodies contend.
        for stream in [&mut urgent, &mut bulk] {
            let head = timeout(TEST_TIMEOUT, stream.recv_response_head())
                .await??
                .ok_or_else(|| anyhow::anyhow!("missing response head"))?;
            assert_eq!(head.status(), http::StatusCode::OK);
        }
        // Both handlers queued body bytes before the client reads any of
        // them; release them together so contention is genuine.
        timeout(TEST_TIMEOUT, async {
            while arrived.load(std::sync::atomic::Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        go.notify_waiters();

        // Drain both bodies concurrently with one reader task per stream.
        // Each reader owns its RequestStream and loops `recv_data` to
        // completion without ever being dropped mid-read: dropping a
        // `recv_data` future can strand bytes already consumed from the
        // QUIC stream into local frame-header state (transport::
        // read_next_frame_header, protocol::read_varint_after_first), so
        // racing the two streams in `tokio::select!` misaligns the next
        // read and flakes. Readers are never cancelled on the happy path;
        // they run to completion and are joined below, so no reader task
        // outlives the test (the server task keeps the existing abort).
        // Progress (bytes received, completion) is reported to the observer
        // below, which keeps the original snapshot assertions: bulk bytes
        // seen when urgent completes.
        #[derive(Clone, Copy, Debug)]
        enum Side {
            Urgent,
            Bulk,
        }
        enum Progress {
            Chunk(Side, usize),
            Done(Side),
        }
        let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<Progress>();
        let spawn_reader =
            |mut stream: crate::RequestStream,
             side: Side,
             expect: u8,
             tx: tokio::sync::mpsc::UnboundedSender<Progress>| {
                tokio::spawn(async move {
                    let mut total = 0usize;
                    loop {
                        match timeout(TEST_TIMEOUT, stream.recv_data()).await?? {
                            Some(data) => {
                                if !data.iter().all(|b| *b == expect) {
                                    anyhow::bail!("unexpected body byte on {side:?}");
                                }
                                total += data.len();
                                tx.send(Progress::Chunk(side, data.len()))
                                    .map_err(|_| anyhow::anyhow!("progress observer ended"))?;
                            }
                            None => {
                                tx.send(Progress::Done(side))
                                    .map_err(|_| anyhow::anyhow!("progress observer ended"))?;
                                return Ok::<_, anyhow::Error>(total);
                            }
                        }
                    }
                })
            };
        let urgent_reader = spawn_reader(urgent, Side::Urgent, b'U', progress_tx.clone());
        let bulk_reader = spawn_reader(bulk, Side::Bulk, b'B', progress_tx.clone());
        drop(progress_tx);

        // Snapshot bulk progress the moment urgent completes.
        let mut urgent_bytes = 0usize;
        let mut bulk_bytes = 0usize;
        let mut bulk_at_urgent_done = None::<usize>;
        let mut urgent_open = true;
        let mut bulk_open = true;
        let observed = async {
            while urgent_open || bulk_open {
                let progress = timeout(TEST_TIMEOUT, progress_rx.recv())
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!("body readers ended before both streams completed")
                    })?;
                match progress {
                    Progress::Chunk(Side::Urgent, len) => urgent_bytes += len,
                    Progress::Chunk(Side::Bulk, len) => bulk_bytes += len,
                    Progress::Done(Side::Urgent) => {
                        urgent_open = false;
                        bulk_at_urgent_done = Some(bulk_bytes);
                    }
                    Progress::Done(Side::Bulk) => bulk_open = false,
                }
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(err) = observed {
            // Deterministic teardown: never leave readers (or the server
            // task) running on the failure path either.
            urgent_reader.abort();
            bulk_reader.abort();
            let _ = urgent_reader.await;
            let _ = bulk_reader.await;
            task.abort();
            return Err(err);
        }
        // Both readers reported Done, so they hold no pending reads and the
        // plain joins below cannot hang; they just prove no reader outlives
        // the test and surface any reader-side failure.
        let urgent_total = urgent_reader
            .await
            .map_err(|err| anyhow::anyhow!("urgent body reader join failed: {err}"))??;
        let bulk_total = bulk_reader
            .await
            .map_err(|err| anyhow::anyhow!("bulk body reader join failed: {err}"))??;
        assert_eq!(urgent_total, urgent_bytes);
        assert_eq!(bulk_total, bulk_bytes);
        assert_eq!(urgent_bytes, TOTAL_BYTES);
        assert_eq!(bulk_bytes, TOTAL_BYTES);
        task.abort();
        Ok((
            urgent_bytes,
            bulk_at_urgent_done.unwrap_or(bulk_bytes),
            bulk_bytes,
        ))
    }

    timeout(TEST_TIMEOUT, async {
        let (_, bulk_at_urgent_on, _) = run_case(true).await?;
        assert!(
            bulk_at_urgent_on * STARVED_DEN < TOTAL_BYTES * STARVED_NUM,
            "priority on: expected bulk < {STARVED_NUM}/{STARVED_DEN} of {TOTAL_BYTES} \
             when urgent completed, saw {bulk_at_urgent_on}"
        );
        let (_, bulk_at_urgent_off, _) = run_case(false).await?;
        assert!(
            bulk_at_urgent_off * SHARED_DEN >= TOTAL_BYTES * SHARED_NUM,
            "priority off: expected bulk >= {SHARED_NUM}/{SHARED_DEN} of {TOTAL_BYTES} \
             when urgent completed, saw {bulk_at_urgent_off}"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn session_opens_an_ordinary_request_stream() -> anyhow::Result<()> {
    #[derive(Clone)]
    struct HelloHandler;

    impl crate::RequestHandler for HelloHandler {
        fn settings(&self) -> Settings {
            Settings::default()
        }

        async fn handle_request(
            &self,
            _request: crate::Request,
            _: crate::ConnectionInfo,
            mut stream: crate::RequestStream,
        ) -> crate::H3Result<()> {
            let response = http::Response::builder().status(200).body(())?;
            stream.send_response_head(&response).await?;
            stream
                .send_data(bytes::Bytes::from_static(b"hello"))
                .await?;
            stream.finish().await
        }
    }

    let (client, server) = endpoints()?;
    let addr = server.local_addr()?;
    let connecting = client.connect(addr, "localhost")?;
    let incoming = server.accept().await.unwrap();
    let task = tokio::spawn(crate::serve_connection(
        incoming,
        addr.port(),
        Arc::from("h3-test"),
        HelloHandler,
    ));
    let connection = connecting.await?;
    let session = ClientSession::new(client, connection, Settings::default(), TEST_TIMEOUT).await?;
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://localhost/hello")
        .body(())?;
    let mut exchange = session.open_request_stream(request, TEST_TIMEOUT).await?;
    // A pool waiting on this stream must reconsider on GOAWAY, even
    // though the stream itself can still receive its complete response.
    let waiting = session.clone();
    let (started, ready) = tokio::sync::oneshot::channel();
    let waiter = tokio::spawn(async move {
        started.send(()).unwrap();
        waiting.wait_for_inflight_below(1, TEST_TIMEOUT).await
    });
    ready.await?;
    assert!(!waiter.is_finished());
    session
        .inner
        .control_state
        .handle_control_frame(crate::protocol::FRAME_GOAWAY, &[4], true)
        .await
        .unwrap();
    assert!(timeout(Duration::from_secs(1), waiter).await??);
    assert_eq!(session.inflight_streams(), 1);
    let (_, response) = timeout(
        TEST_TIMEOUT,
        exchange.request_stream.recv_response_with_interim(),
    )
    .await??;
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = Vec::new();
    while let Some(chunk) = timeout(TEST_TIMEOUT, exchange.request_stream.recv_data()).await?? {
        body.extend_from_slice(&chunk);
    }
    assert_eq!(body, b"hello");
    task.abort();
    Ok(())
}

#[tokio::test]
async fn session_releases_inflight_stream_slot_on_drop_and_failed_open() -> anyhow::Result<()> {
    #[derive(Clone)]
    struct NoContentHandler;

    impl crate::RequestHandler for NoContentHandler {
        fn settings(&self) -> Settings {
            Settings {
                read_timeout: TEST_TIMEOUT,
                ..Default::default()
            }
        }

        async fn handle_request(
            &self,
            _request: crate::Request,
            _: crate::ConnectionInfo,
            mut stream: crate::RequestStream,
        ) -> crate::H3Result<()> {
            let response = http::Response::builder().status(204).body(())?;
            stream.send_response_head(&response).await?;
            stream.finish().await
        }
    }

    let (client, server) = endpoints()?;
    let addr = server.local_addr()?;
    let connecting = client.connect(addr, "localhost")?;
    let incoming = server.accept().await.unwrap();
    let task = tokio::spawn(crate::serve_connection(
        incoming,
        addr.port(),
        Arc::from("h3-test"),
        NoContentHandler,
    ));
    let connection = connecting.await?;
    let session = ClientSession::new(
        client,
        connection.clone(),
        Settings {
            read_timeout: TEST_TIMEOUT,
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await?;
    let request = || {
        http::Request::builder()
            .method(http::Method::GET)
            .uri("https://localhost/slot")
            .body(())
            .unwrap()
    };

    let exchange = session.open_request_stream(request(), TEST_TIMEOUT).await?;
    assert_eq!(session.inflight_streams(), 1);
    assert!(
        session
            .try_open_extended_connect_stream(request(), None, TEST_TIMEOUT, 1)
            .await?
            .is_none()
    );
    assert_eq!(session.inflight_streams(), 1);
    assert!(
        !session
            .wait_for_inflight_below(1, Duration::from_millis(25))
            .await,
        "a held stream keeps the capacity waiter waiting"
    );
    drop(exchange);
    assert_eq!(session.inflight_streams(), 0);
    assert!(
        session.wait_for_inflight_below(1, TEST_TIMEOUT).await,
        "dropping a stream must release its slot and wake capacity waiters"
    );

    connection.close(quinn::VarInt::from_u32(0x100), b"closed");
    assert!(
        session
            .open_request_stream(request(), TEST_TIMEOUT)
            .await
            .is_err(),
        "opening on a closed connection must fail"
    );
    assert_eq!(
        session.inflight_streams(),
        0,
        "a failed open must not leak its inflight slot"
    );
    task.abort();
    let _ = task.await;
    Ok(())
}

#[tokio::test]
async fn successful_connect_accepts_tunnel_data_but_not_trailers() -> anyhow::Result<()> {
    let response = http::Response::builder()
        .status(200)
        .header("content-length", "0")
        .body(())?;
    let head = crate::qpack::encode_response_head(&response);
    let mut frames = Vec::new();
    append_frame_with_declared_len(&mut frames, FRAME_HEADERS, head.len(), &head);
    append_frame_with_declared_len(&mut frames, FRAME_DATA, 1, b"x");
    append_frame_with_declared_len(&mut frames, FRAME_HEADERS, 2, &[0, 0]);
    let (session, server_task) = raw_response_session(frames).await?;
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("localhost:443")
        .body(())?;
    let mut exchange = session.open_request_stream(request, TEST_TIMEOUT).await?;
    let stream = &mut exchange.request_stream;
    let head = timeout(TEST_TIMEOUT, stream.recv_response_head())
        .await??
        .unwrap();
    assert!(!head.headers().contains_key("content-length"));
    assert_eq!(
        timeout(TEST_TIMEOUT, stream.recv_data()).await??.as_deref(),
        Some(&b"x"[..])
    );
    assert!(stream.send_trailers(&http::HeaderMap::new()).await.is_err());
    assert!(timeout(TEST_TIMEOUT, stream.recv_data()).await?.is_err());
    assert_peer_close(crate::protocol::H3_FRAME_UNEXPECTED, server_task).await?;
    Ok(())
}
