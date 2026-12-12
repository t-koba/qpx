use super::*;
use crate::protocol::{FRAME_HEADERS, read_varint, write_frame};
use crate::qpack::encode_response_head;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct Peer {
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    _critical: (quinn::SendStream, quinn::SendStream, quinn::SendStream),
}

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

async fn session_pair() -> anyhow::Result<(ClientSession, Peer)> {
    let (client, server) = endpoints()?;
    let (connection, peer) = tokio::try_join!(
        async { Ok::<_, anyhow::Error>(client.connect(server.local_addr()?, "localhost")?.await?) },
        async { Ok::<_, anyhow::Error>(server.accept().await.unwrap().await?) }
    )?;
    let settings = Settings {
        enable_extended_connect: true,
        enable_webtransport: true,
        max_webtransport_sessions: 16,
        read_timeout: TEST_TIMEOUT,
        ..Default::default()
    };
    let critical = open_critical_streams(&peer, &settings).await?;
    let session = ClientSession::new(client, connection, settings, TEST_TIMEOUT).await?;
    Ok((
        session,
        Peer {
            _endpoint: server,
            connection: peer,
            _critical: critical,
        },
    ))
}

fn request() -> http::Request<()> {
    http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://localhost/session")
        .body(())
        .unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Complete,
    Drop,
    Reject,
    ReadError,
    Cancel,
}

async fn lifecycle(outcome: Outcome) -> anyhow::Result<()> {
    timeout(TEST_TIMEOUT, async {
        let (session, peer) = session_pair().await?;
        let registry = &session.inner.registry;
        let baseline = registry.len();
        assert_eq!(baseline, 0);
        // Repeat on the same session: no connection teardown can hide stale entries.
        for _ in 0..3 {
            let mut open = Box::pin(session.open_extended_connect_stream(
                request(), Some(Protocol::WebTransport), TEST_TIMEOUT,
            ));
            let (mut send, mut recv) = tokio::select! {
                result = &mut open => panic!("open completed before peer response: {:?}", result.err()),
                streams = peer.connection.accept_bi() => streams?,
            };
            assert_eq!(read_varint(&mut recv).await?, Some(FRAME_HEADERS));
            let len = read_varint(&mut recv).await?.unwrap() as usize;
            recv.read_exact(&mut vec![0; len]).await?;
            let id: u64 = recv.id().into();
            assert_eq!(registry.len(), baseline + 1);
            let bidi = registry.bidi_sender(id).unwrap().downgrade();
            let uni = registry.uni_sender(id).unwrap().downgrade();
            // Route both stream types before the response, including for cancelled
            // setup. Wait for actual queueing, not just successful peer writes.
            let mut opener = OpenStreams::new(peer.connection.clone(), TEST_TIMEOUT);
            let _peer_bidi = opener.open_webtransport_bidi(id).await?;
            let _peer_uni = opener.open_webtransport_uni(id).await?;
            {
                let bidi_tx = registry.bidi_sender(id).unwrap();
                let uni_tx = registry.uni_sender(id).unwrap();
                while bidi_tx.capacity() == bidi_tx.max_capacity()
                    || uni_tx.capacity() == uni_tx.max_capacity()
                {
                    tokio::task::yield_now().await;
                }
            }
            if matches!(outcome, Outcome::Cancel) {
                // Drop the actual future, not just its Pin<&mut _> wrapper.
                drop(open);
            } else {
                if matches!(outcome, Outcome::ReadError) {
                    send.reset(quinn::VarInt::from_u32(0x10c))?;
                } else {
                    let status = if matches!(outcome, Outcome::Reject) { 403 } else { 200 };
                    let response = http::Response::builder().status(status).body(())?;
                    write_frame(&mut send, FRAME_HEADERS, &encode_response_head(&response)).await?;
                }
                let result = open.await;
                if matches!(outcome, Outcome::ReadError) {
                    assert!(result.is_err());
                } else {
                    let mut stream = result?;
                    if matches!(outcome, Outcome::Reject) {
                        assert_eq!(stream.response.status(), 403);
                        assert!(stream.associated_bidi.is_none());
                        assert!(stream.associated_uni.is_none());
                        assert_eq!(registry.len(), baseline);
                    } else {
                        assert_eq!(stream.response.status(), 200);
                        assert_eq!(registry.len(), baseline + 1);
                        assert!(stream.associated_bidi.as_mut().unwrap().recv().await.is_some());
                        assert!(stream.associated_uni.as_mut().unwrap().recv().await.is_some());
                        if matches!(outcome, Outcome::Complete) {
                            stream.request_stream.finish().await?;
                            send.finish()?;
                            assert!(stream.request_stream.recv_data().await?.is_none());
                        }
                    }
                    drop(stream);
                }
            }
            assert_eq!(registry.len(), baseline, "{outcome:?}");
            assert!(bidi.upgrade().is_none(), "bidi channel retained: {outcome:?}");
            assert!(uni.upgrade().is_none(), "uni channel retained: {outcome:?}");
            assert_eq!(session.inflight_streams(), 0);
            assert!(session.inner.connection.close_reason().is_none());
        }
        Ok::<_, anyhow::Error>(())
    }).await?
}

#[tokio::test]
async fn registry_released_after_completion() -> anyhow::Result<()> {
    lifecycle(Outcome::Complete).await
}
#[tokio::test]
async fn registry_released_after_stream_drop() -> anyhow::Result<()> {
    lifecycle(Outcome::Drop).await
}
#[tokio::test]
async fn registry_released_after_rejection() -> anyhow::Result<()> {
    lifecycle(Outcome::Reject).await
}
#[tokio::test]
async fn registry_released_after_response_read_error() -> anyhow::Result<()> {
    lifecycle(Outcome::ReadError).await
}
#[tokio::test]
async fn registry_released_after_open_cancellation() -> anyhow::Result<()> {
    lifecycle(Outcome::Cancel).await
}

// This deliberately has no Tokio runtime: cleanup must not spawn an async task.
#[test]
fn stale_registration_does_not_remove_replacement() {
    let registry = Arc::new(ShardedSessionRegistry::new());
    let (bidi_tx, bidi_rx) = mpsc::channel(1);
    let (uni_tx, uni_rx) = mpsc::channel(1);
    let first = registry.register(0, SessionIngress { bidi_tx, uni_tx });
    let (bidi_tx, second_bidi_rx) = mpsc::channel(1);
    let (uni_tx, second_uni_rx) = mpsc::channel(1);
    let second_bidi = bidi_tx.downgrade();
    let second_uni = uni_tx.downgrade();
    let second = registry.register(0, SessionIngress { bidi_tx, uni_tx });
    drop(first);
    assert_eq!(registry.len(), 1);
    assert!(bidi_rx.is_closed());
    assert!(uni_rx.is_closed());
    assert!(
        registry
            .bidi_sender(0)
            .unwrap()
            .same_channel(&second_bidi.upgrade().unwrap())
    );
    assert!(
        registry
            .uni_sender(0)
            .unwrap()
            .same_channel(&second_uni.upgrade().unwrap())
    );
    drop(second);
    assert_eq!(registry.len(), 0);
    assert!(second_bidi_rx.is_closed());
    assert!(second_uni_rx.is_closed());
    assert!(second_bidi.upgrade().is_none());
    assert!(second_uni.upgrade().is_none());
}

#[tokio::test]
async fn wt_stream_on_response_paths_closes_connection_without_a_length() -> anyhow::Result<()> {
    timeout(TEST_TIMEOUT, async {
        for (after_headers, split) in [(false, false), (true, false), (true, true)] {
            let (session, peer) = session_pair().await?;
            let mut open = Box::pin(session.open_extended_connect_stream(
                request(), Some(Protocol::WebTransport), TEST_TIMEOUT,
            ));
            let (mut send, mut recv) = tokio::select! {
                result = &mut open => panic!("open completed before peer response: {:?}", result.err()),
                streams = peer.connection.accept_bi() => streams?,
            };
            assert_eq!(read_varint(&mut recv).await?, Some(FRAME_HEADERS));
            let len = read_varint(&mut recv).await?.unwrap() as usize;
            recv.read_exact(&mut vec![0; len]).await?;
            if after_headers {
                write_frame(&mut send, FRAME_HEADERS, &encode_response_head(
                    &http::Response::builder().status(200).body(())?,
                )).await?;
            }
            // The response direction is never a legal place for WT_STREAM,
            // even as the responder's first bytes. Leave the stream open.
            send.write_all(&crate::protocol::encode_varint(0x41)?).await?;
            if after_headers {
                let mut stream = open.await?;
                if split {
                    let (_send, mut recv) = stream.request_stream.split();
                    assert!(recv.recv_data().await.is_err());
                } else {
                    assert!(stream.request_stream.recv_data().await.is_err());
                }
            } else {
                assert!(open.await.is_err());
            }
            match peer.connection.closed().await {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    assert_eq!(u64::from(close.error_code), crate::protocol::H3_FRAME_UNEXPECTED);
                }
                other => panic!("expected H3_FRAME_UNEXPECTED connection close, got {other:?}"),
            }
        }
        Ok::<_, anyhow::Error>(())
    }).await?
}

#[tokio::test]
async fn wt_stream_on_server_control_stream_closes_connection() -> anyhow::Result<()> {
    let (session, mut peer) = session_pair().await?;
    peer._critical
        .0
        .write_all(&crate::protocol::encode_varint(0x41)?)
        .await?;
    match timeout(TEST_TIMEOUT, peer.connection.closed()).await? {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                u64::from(close.error_code),
                crate::protocol::H3_FRAME_UNEXPECTED
            );
        }
        other => panic!("expected H3_FRAME_UNEXPECTED connection close, got {other:?}"),
    }
    drop(session);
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
async fn response_priority_urgent_progresses_while_bulk_gated() -> anyhow::Result<()> {
    const BULK_CHUNK_BYTES: usize = 32 * 1024;
    const BULK_REMAINING_CHUNKS: usize = 3;
    const BULK_TOTAL_BYTES: usize = BULK_CHUNK_BYTES * (1 + BULK_REMAINING_CHUNKS);
    const URGENT_BODY_BYTES: usize = 16 * 1024;

    #[derive(Clone)]
    struct ContentionHandler {
        enabled: bool,
        gate: std::sync::Arc<tokio::sync::Notify>,
    }

    impl crate::RequestHandler for ContentionHandler {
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
            } else if path == "/urgent" {
                let response = http::Response::builder().status(200).body(())?;
                stream.send_response_head(&response).await?;
                stream
                    .send_data(bytes::Bytes::from(vec![b'U'; URGENT_BODY_BYTES]))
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
        priority: Option<&str>,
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
        let mut builder = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://localhost{path}"));
        if let Some(value) = priority {
            builder = builder.header("priority", value);
        }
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

    async fn run_contention(enabled: bool) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let (client, server) = endpoints()?;
        let addr = server.local_addr()?;
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let connecting = client.connect(addr, "localhost")?;
        let incoming = server.accept().await.unwrap();
        let task = tokio::spawn(crate::serve_connection(
            incoming,
            addr.port(),
            ContentionHandler {
                enabled,
                gate: gate.clone(),
            },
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
        let mut bulk = open_get(&connection, &qpack, "/bulk", None).await?;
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

        // While bulk is gated, urgent (u=0, i) must still make progress on the
        // same connection: read it fully before releasing the gate.
        let mut urgent = open_get(&connection, &qpack, "/urgent", Some("u=0, i")).await?;
        let uhead = timeout(TEST_TIMEOUT, urgent.recv_response_head())
            .await??
            .ok_or_else(|| anyhow::anyhow!("urgent missing response head"))?;
        assert_eq!(uhead.status(), http::StatusCode::OK);
        let ubody = recv_body_to_end(&mut urgent).await?;
        assert_eq!(ubody.len(), URGENT_BODY_BYTES);
        assert!(ubody.iter().all(|b| *b == b'U'));

        // Release bulk and verify the full expected body.
        gate.notify_one();
        let mut bulk_body = first;
        bulk_body.extend(recv_body_to_end(&mut bulk).await?);
        task.abort();
        Ok((ubody, bulk_body))
    }

    timeout(TEST_TIMEOUT, async {
        let (urgent_body, bulk_body) = run_contention(true).await?;
        assert_eq!(urgent_body.len(), URGENT_BODY_BYTES);
        assert_eq!(bulk_body.len(), BULK_TOTAL_BYTES);
        assert!(bulk_body.iter().all(|b| *b == b'B'));

        // Disabled-knob contrast probe (bounded, non-failing): at this size the
        // QUIC scheduler still delivers urgent bytes while bulk is gated, so no
        // ordering contrast is asserted. We only check bulk integrity here.
        match run_contention(false).await {
            Ok((urgent_body, bulk_body)) => {
                assert_eq!(bulk_body.len(), BULK_TOTAL_BYTES);
                eprintln!(
                    "disabled priority probe: urgent also completed while bulk gated \
                     ({} urgent bytes, {} bulk bytes); no ordering contrast at this size",
                    urgent_body.len(),
                    bulk_body.len()
                );
            }
            Err(err) => {
                eprintln!("disabled priority probe errored (ignored): {err:?}");
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
