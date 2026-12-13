use super::{
    H3ConnInfo, H3ConnectKind, H3DatagramDispatch, H3RequestHandler, ScheduledH3Stream,
    classify_h3_connect_kind, request_priority, run_priority_scheduler,
};
use crate::server::control::SidecarControl;
use anyhow::Result;
use bytes::Bytes;
use std::future::pending;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::sleep;
use tracing::{info, warn};

// Bound pre-decode field-section buffering at the transport, aligned with the
// HTTP/1 edge cap (h1_common::MAX_HEADER_BYTES) and the H2 cap
// (http::codec::h2::H2_MAX_HEADER_LIST_SIZE). The h3 crate defaults to
// VarInt::MAX when unset, so an explicit cap is the fail-closed default.
pub(crate) const H3_MAX_FIELD_SECTION_SIZE: u64 = 128 * 1024;

pub(crate) async fn serve_endpoint<H: H3RequestHandler>(
    endpoint: quinn::Endpoint,
    dst_port: u16,
    handler: H,
    label: &str,
    connection_semaphore: Arc<Semaphore>,
    mut shutdown: watch::Receiver<SidecarControl>,
) -> Result<()> {
    info!(label = %label, "HTTP/3 listener starting");
    loop {
        let connecting = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || shutdown.borrow().should_stop() {
                    None
                } else {
                    continue;
                }
            }
            connecting = endpoint.accept() => connecting
        };
        let Some(connecting) = connecting else {
            break;
        };
        let handler = handler.clone();
        let label = label.to_string();
        let permit = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || shutdown.borrow().should_stop() {
                    None
                } else {
                    continue;
                }
            }
            permit = connection_semaphore.clone().acquire_owned() => Some(permit?),
        };
        let Some(permit) = permit else {
            break;
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = serve_connection(connecting, dst_port, handler).await {
                warn!(label = %label, error = ?err, "HTTP/3 connection failed");
            }
        });
    }
    Ok(())
}

fn extract_tls_sni(conn: &quinn::Connection) -> Option<Arc<str>> {
    conn.handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hs| hs.server_name.clone())
        .map(Arc::<str>::from)
}

#[cfg(feature = "tls-rustls")]
fn extract_peer_certificates(conn: &quinn::Connection) -> Option<Arc<Vec<Vec<u8>>>> {
    let identity = conn.peer_identity()?;
    let certs = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .ok()?;
    Some(Arc::new(
        certs
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect::<Vec<_>>(),
    ))
}

async fn serve_connection<H: H3RequestHandler>(
    connecting: quinn::Incoming,
    dst_port: u16,
    handler: H,
) -> Result<()> {
    // Accept-side capture: start the age clock at entry, before the
    // `connecting.await` handshake completes, so pre-handshake waits count
    // toward the cap (mirrors the TCP accept-clock pattern). Unset stays
    // byte-for-byte current behavior: no timers are armed.
    let connection_started = Instant::now();
    let limits = handler.limits();
    let age_limit = limits.max_connection_duration.map(|max_duration| {
        crate::http::codec::conn_age::ConnectionAgeLimit {
            started: connection_started,
            max_duration,
        }
    });
    let stream_semaphore = Arc::new(Semaphore::new(
        limits.max_concurrent_streams_per_connection.max(1),
    ));
    // The age deadline is armed here at accept and reused for the
    // post-handshake waits below, so a slow handshake plus setup never
    // grants a second full cap. A handshake stalled past the cap drops the
    // pending handshake and returns without serving anything (permit
    // released by the caller on return, same as the expiry path below).
    // Unset arms nothing: the handshake is awaited exactly as before.
    let mut age_deadline = age_limit.map(|limit| Box::pin(sleep(limit.remaining())));
    // Race the accept-side handshake against the same deadline pin: a
    // handshake stalled past the cap drops the pending `connecting` future,
    // returns without serving anything, and releases the connection permit
    // (caller-side) exactly like the post-handshake expiry path. Unset
    // leaves the await untouched.
    let connection = match age_deadline.as_mut() {
        Some(deadline) => tokio::select! {
            biased;
            () = deadline.as_mut() => return Ok(()),
            conn = connecting => conn?,
        },
        None => connecting.await?,
    };

    let conn_info = H3ConnInfo {
        remote_addr: connection.remote_address(),
        dst_port,
        connection_age_limit: age_limit,
        tls_sni: extract_tls_sni(&connection),
        #[cfg(feature = "tls-rustls")]
        peer_certificates: extract_peer_certificates(&connection),
    };
    let mut builder = ::h3::server::builder();
    builder
        // Keep response trailer/FIN sequencing deterministic. GREASE frames are
        // optional, and sending one after trailers has exposed platform-specific
        // trailer-drain flakes in the h3 client used by the e2e tests.
        .send_grease(false)
        .max_field_section_size(H3_MAX_FIELD_SECTION_SIZE)
        .enable_extended_connect(handler.enable_extended_connect())
        .enable_datagram(handler.enable_datagram());
    // Kept for the age-cap draining close below; the adapter above holds its
    // own clone, so this handle only observes state and closes gracefully.
    let quinn_conn = connection.clone();
    let build = builder.build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(connection));
    // Same pin races the H3 setup await for the same reason as the
    // handshake; expiry drops the pending setup and serves nothing.
    let mut h3_conn = match age_deadline.as_mut() {
        Some(deadline) => tokio::select! {
            biased;
            () = deadline.as_mut() => return Ok(()),
            built = build => built?,
        },
        None => build.await?,
    };

    let datagram_dispatch = if handler.enable_datagram() {
        use h3_datagram::datagram_handler::HandleDatagramsExt as _;

        let dispatch = Arc::new(H3DatagramDispatch::new(limits.datagram_channel_capacity));
        let reader = h3_conn.get_datagram_reader();
        let dispatch_task = dispatch.clone();
        tokio::spawn(async move {
            dispatch_task.run(reader).await;
        });
        Some(dispatch)
    } else {
        None
    };

    let scheduler_capacity =
        crate::http3::quic::h3_pending_request_budget(limits.max_concurrent_streams_per_connection);
    let (scheduler_tx, scheduler_rx) = mpsc::channel(scheduler_capacity);
    let scheduler = tokio::spawn(run_priority_scheduler(
        scheduler_rx,
        stream_semaphore.clone(),
        handler.clone(),
        conn_info.clone(),
        limits.clone(),
    ));

    // The age cap is a one-shot deadline, mirroring the H2 GOAWAY drain:
    // nothing is armed when unset. Firing once sends GOAWAY (no new streams);
    // the loop then breaks and the drain below lets in-flight handlers finish
    // before the connection is dropped (h3 closes QUIC with H3_NO_ERROR).
    // In-flight streams run to completion; idle connections close at expiry.
    // Note: the h3 crate only reports `accept() -> None` after shutdown once
    // a rejected post-shutdown stream arrives or the peer closes, so expiry
    // must not wait for it. Datagram/streaming handlers are independent quinn
    // streams and are not awaited here; the close below ends them.
    // Reuses the absolute deadline armed before the handshake above: the
    // post-handshake wait counts toward the same cap, not a fresh one.
    let age_armed = age_deadline.is_some();
    let mut age_expired = false;
    loop {
        tokio::select! {
            biased;
            () = async {
                match age_deadline.as_mut() {
                    Some(deadline) => deadline.as_mut().await,
                    None => pending::<()>().await,
                }
            }, if age_armed && age_deadline.is_some() => {
                age_expired = true;
                // Graceful GOAWAY: the peer stops opening streams; post-shutdown
                // streams are rejected with H3_REQUEST_REJECTED by the h3 crate.
                h3_conn.shutdown(0).await?;
                break;
            }
            accepted = h3_conn.accept() => {
                let Some(resolver) = accepted? else {
                    break;
                };
                // Resolution reads the request HEADERS and stalls when the
                // client withholds bytes; race it against the same age
                // deadline so a stalled header takes the expiry path instead
                // of hanging the loop. Requests already handed to the
                // scheduler are unaffected: only this resolution waits here.
                let (req_head, req_stream) = tokio::select! {
                    biased;
                    () = async {
                        match age_deadline.as_mut() {
                            Some(deadline) => deadline.as_mut().await,
                            None => pending::<()>().await,
                        }
                    }, if age_armed && age_deadline.is_some() => {
                        age_expired = true;
                        // Same expiry path as the loop's AgeExpired arm:
                        // GOAWAY, stop accepting, drain in-flight, close.
                        h3_conn.shutdown(0).await?;
                        break;
                    }
                    resolved = resolver.resolve_request() => resolved?,
                };
        let connect_kind = (req_head.method() == ::http::Method::CONNECT)
            .then(|| classify_h3_connect_kind(req_head.extensions().get().cloned()));
        let stream_id = req_stream.id();
        let (datagrams, disabled_datagram_registration) =
            match (datagram_dispatch.as_ref(), connect_kind) {
                (Some(dispatch), Some(H3ConnectKind::ConnectUdp))
                | (
                    Some(dispatch),
                    Some(H3ConnectKind::Extended(::h3::ext::Protocol::WEB_TRANSPORT)),
                ) => {
                    use h3_datagram::datagram_handler::HandleDatagramsExt as _;
                    let sender = h3_conn.get_datagram_sender(stream_id);
                    (
                        Some(dispatch.register_stream(stream_id, sender).await),
                        None,
                    )
                }
                (Some(dispatch), _) => (
                    None,
                    Some(dispatch.register_stream_without_datagrams(stream_id).await),
                ),
                (None, _) => (None, None),
            };
        let priority = request_priority(req_head.headers());
                if scheduler_tx
                    .send(ScheduledH3Stream {
                        req_head,
                        req_stream,
                        datagrams,
                        disabled_datagram_registration,
                        priority,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    drop(scheduler_tx);
    if age_expired {
        // Expired-only drain: unset or peer-closed paths keep prior behavior
        // exactly. Keep driving the h3 connection (control/QPACK progress for
        // in-flight streams) while the scheduler queue and handler slots
        // drain, then return so the h3 `Drop` closes QUIC with H3_NO_ERROR.
        // Idle expiry reaches here with slots free and closes promptly.
        let drain = async {
            let _ = scheduler.await;
            let permits = limits
                .max_concurrent_streams_per_connection
                .max(1)
                .min(usize::try_from(u32::MAX).unwrap_or(usize::MAX))
                as u32;
            let _ = stream_semaphore.acquire_many_owned(permits).await;
        };
        let drive = async {
            loop {
                match h3_conn.accept().await {
                    Ok(None) => break,
                    Ok(Some(_)) => continue,
                    Err(_) => break,
                }
            }
        };
        tokio::select! {
            _ = drain => {}
            _ = drive => {}
        }
        // Draining close: the immediate `Drop` close below may drop buffered
        // stream data the peer has not delivered yet, so give in-flight
        // responses time to arrive first. A peer close ends the wait; the
        // bounded linger keeps idle expiry prompt either way.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), quinn_conn.closed()).await;
    } else {
        let _ = scheduler.await;
    }
    Ok(())
}

#[cfg(test)]
mod handshake_age_tests {
    use super::super::{H3ConnInfo, H3ConnectKind, H3Limits, H3RequestHandler};
    use super::serve_connection;
    use crate::http3::datagram::H3StreamDatagrams;
    use crate::http3::server::{H3RequestBodyDrainControl, H3ServerRequestStream};
    use crate::runtime::ResolvedStreamingLimits;
    use anyhow::{Result, anyhow};
    use async_trait::async_trait;
    use bytes::Bytes;
    use qpx_core::http_message::Request;
    use qpx_http::body::Body;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::time::timeout;

    /// Mirrors the qpx backend's `CAP_HANDSHAKE_STALL`: the cap must fire
    /// while the handshake is stalled, not grant a fresh cap afterwards.
    const CAP_HANDSHAKE_STALL: Duration = Duration::from_secs(2);
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);
    const FRAME_HEADERS: u64 = 0x1;

    #[derive(Clone)]
    struct StallAgeHandler {
        served: Arc<AtomicBool>,
    }

    #[async_trait]
    impl H3RequestHandler for StallAgeHandler {
        type Response = hyper::Response<Body>;

        fn limits(&self) -> H3Limits {
            H3Limits {
                listener_name: "handshake-age-test".into(),
                max_concurrent_streams_per_connection: 1,
                datagram_channel_capacity: 1,
                streaming: ResolvedStreamingLimits {
                    body_channel_capacity: 1,
                    body_read_timeout_ms: 1000,
                    body_send_timeout_ms: 1000,
                    max_request_body_bytes: 1024,
                    max_response_body_bytes: 1024,
                    max_grpc_message_bytes: 1024,
                    max_grpc_web_trailer_bytes: 1024,
                    max_grpc_stream_duration_ms: 0,
                    observe_grpc_messages: false,
                    sse: Default::default(),
                },
                request_body_drain: H3RequestBodyDrainControl {
                    config: Default::default(),
                    semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
                },
                read_timeout: Duration::from_secs(5),
                proxy_name: "qpx-test".into(),
                error_body: "error".into(),
                max_connection_duration: Some(CAP_HANDSHAKE_STALL),
            }
        }

        async fn handle_http(&self, _req: Request<Body>, _conn: H3ConnInfo) -> Self::Response {
            self.served.store(true, Ordering::SeqCst);
            hyper::Response::new(Body::empty())
        }

        async fn handle_connect(
            &self,
            _req_head: Request<()>,
            _req_stream: H3ServerRequestStream,
            _conn: H3ConnInfo,
            _kind: H3ConnectKind,
            _datagrams: Option<H3StreamDatagrams>,
        ) -> Result<()> {
            panic!("ordinary request must not enter CONNECT handling")
        }
    }

    fn build_test_tls_configs() -> Result<(quinn::ServerConfig, quinn::ClientConfig)> {
        use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
        use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let der = cert.cert.der().clone();
        let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
        let mut server_tls =
            quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
                .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        cert.signing_key.serialize_der(),
                    )),
                )?;
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let server_config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls)?));

        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(der)?;
        let mut client_tls = quinn::rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls)?));
        Ok((server_config, client_config))
    }

    fn push_varint(out: &mut Vec<u8>, value: u64) {
        if value <= 63 {
            out.push(value as u8);
        } else if value <= 16_383 {
            out.push(((value >> 8) as u8) | 0x40);
            out.push((value & 0xff) as u8);
        } else {
            panic!("test helper only supports up to 14-bit varints");
        }
    }

    fn encode_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, flags: u8, value: u64) {
        let mask = if prefix_bits == 8 {
            u8::MAX
        } else {
            ((1u16 << prefix_bits) - 1) as u8
        };
        let prefix = if prefix_bits == 8 {
            0
        } else {
            flags << prefix_bits
        };
        if value < mask as u64 {
            out.push(prefix | value as u8);
            return;
        }
        out.push(prefix | mask);
        let mut remaining = value - mask as u64;
        while remaining >= 128 {
            out.push((remaining as u8 & 0x7f) | 0x80);
            remaining >>= 7;
        }
        out.push(remaining as u8);
    }

    fn encode_string(out: &mut Vec<u8>, total_bits: u8, flags: u8, value: &[u8]) {
        encode_prefixed_int(out, total_bits - 1, flags << 1, value.len() as u64);
        out.extend_from_slice(value);
    }

    /// HEAD request encoded with static-table literals only (no dynamic
    /// state): `:method GET`, `:scheme https`, `:authority`, `:path /`.
    fn build_head_request_headers(authority: &str) -> Vec<u8> {
        let mut out = Vec::new();
        encode_prefixed_int(&mut out, 8, 0, 0);
        encode_prefixed_int(&mut out, 7, 0, 0);
        encode_prefixed_int(&mut out, 6, 0b11, 18);
        encode_prefixed_int(&mut out, 6, 0b11, 23);
        encode_prefixed_int(&mut out, 4, 0b0101, 0);
        encode_string(&mut out, 8, 0, authority.as_bytes());
        encode_prefixed_int(&mut out, 6, 0b11, 1);
        out
    }

    async fn write_frame_raw(
        send: &mut quinn::SendStream,
        frame_type: u64,
        payload: &[u8],
    ) -> Result<()> {
        let mut encoded = Vec::new();
        push_varint(&mut encoded, frame_type);
        push_varint(&mut encoded, payload.len() as u64);
        encoded.extend_from_slice(payload);
        send.write_all(&encoded).await?;
        Ok(())
    }

    fn read_varint_partial(buf: &[u8]) -> Result<Option<(u64, usize)>> {
        let Some(first) = buf.first().copied() else {
            return Ok(None);
        };
        match first >> 6 {
            0 => Ok(Some((u64::from(first & 0x3f), 1))),
            1 => {
                if buf.len() < 2 {
                    return Ok(None);
                }
                Ok(Some((
                    ((u64::from(first & 0x3f)) << 8) | u64::from(buf[1]),
                    2,
                )))
            }
            _ => Err(anyhow!("test helper does not support long varints")),
        }
    }

    async fn read_frame_raw(recv: &mut quinn::RecvStream, label: &str) -> Result<(u64, Bytes)> {
        let mut buf = Vec::new();
        loop {
            if let Some((frame_type, used_type)) = read_varint_partial(buf.as_slice())? {
                if let Some((frame_len, used_len)) = read_varint_partial(&buf[used_type..])? {
                    let payload_start = used_type + used_len;
                    let payload_end = payload_start + frame_len as usize;
                    if buf.len() >= payload_end {
                        let payload = Bytes::copy_from_slice(&buf[payload_start..payload_end]);
                        return Ok((frame_type, payload));
                    }
                }
            }
            let chunk = timeout(TEST_TIMEOUT, recv.read_chunk(4096, true))
                .await
                .map_err(|_| anyhow!("timed out waiting for {label}"))?
                .map_err(|err| anyhow!("{label} ended: {err:?}"))?
                .ok_or_else(|| anyhow!("missing {label}"))?;
            if chunk.bytes.is_empty() {
                continue;
            }
            buf.extend_from_slice(chunk.bytes.as_ref());
        }
    }

    async fn open_client_control_stream(connection: &quinn::Connection) -> Result<()> {
        let mut control = connection.open_uni().await?;
        let mut bytes = Vec::new();
        push_varint(&mut bytes, 0x00);
        push_varint(&mut bytes, 0x04);
        push_varint(&mut bytes, 0x00);
        control.write_all(&bytes).await?;
        tokio::spawn(async move {
            let _control = control;
            std::future::pending::<()>().await;
        });
        Ok(())
    }

    async fn open_client_qpack_streams(connection: &quinn::Connection) -> Result<()> {
        let mut encoder = connection.open_uni().await?;
        encoder.write_all(&[0x02]).await?;
        let mut decoder = connection.open_uni().await?;
        decoder.write_all(&[0x03]).await?;
        tokio::spawn(async move {
            let _streams = (encoder, decoder);
            std::future::pending::<()>().await;
        });
        Ok(())
    }

    async fn head_request(
        connection: &quinn::Connection,
        authority: &str,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        let headers = build_head_request_headers(authority);
        let (mut send, recv) = connection.open_bi().await?;
        write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
        send.finish()?;
        Ok((send, recv))
    }

    // A handshake stalled past the cap must not hold the connection past
    // the cap: the accept-side deadline fires, the pending handshake is
    // dropped and the server returns without serving anything, releasing
    // the caller's connection permit. Without the race the handshake await
    // only ends at the QUIC transport timeout (~30 s default), holding the
    // permit that long.
    //
    // The stall is a true network stall, not a poll-withholding simulation:
    // a one-way UDP proxy delivers the client's Initials to the server, but
    // nothing ever comes back, so the handshake can never complete. (A
    // poll-withholding simulation cannot distinguish the fix here, because
    // pre-fix code computes the remaining cap at arm time — already zero
    // after a stall — and would likewise serve nothing on resume; the
    // observable defect is purely how long the stalled await holds the
    // connection. And a vanished peer cannot be simulated with quinn APIs
    // alone: dropping the client handshake sends CONNECTION_CLOSE, which
    // fails the handshake fast instead of stalling it.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handshake_stall_past_cap_serves_nothing() -> Result<()> {
        let served = Arc::new(AtomicBool::new(false));
        let handler = StallAgeHandler {
            served: served.clone(),
        };
        let (server_config, client_config) = build_test_tls_configs()?;
        let endpoint =
            quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let addr = endpoint.local_addr()?;

        // One-way UDP proxy: client Initials reach the server (so `accept`
        // yields an `Incoming`), but server flights addressed back to the
        // proxy are dropped. Neither side can complete the handshake.
        let proxy = tokio::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let proxy_addr = proxy.local_addr()?;
        let proxy_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65527];
            let mut client: Option<SocketAddr> = None;
            loop {
                let Ok((n, peer)) = proxy.recv_from(&mut buf).await else {
                    break;
                };
                // Only the client may speak; server flights back to the
                // proxy are blackholed. The first non-server sender is the
                // client.
                if peer == addr {
                    continue;
                }
                if client.get_or_insert(peer) != &peer {
                    continue;
                }
                if proxy.send_to(&buf[..n], addr).await.is_err() {
                    break;
                }
            }
        });

        // Keep the client (and its connecting future) alive for the whole
        // test: dropping either would send CONNECTION_CLOSE through the
        // proxy and fail the handshake fast instead of stalling it.
        let mut client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        client_endpoint.set_default_client_config(client_config);
        let _client_connecting = client_endpoint.connect(proxy_addr, "localhost")?;
        let incoming = timeout(TEST_TIMEOUT, endpoint.accept())
            .await
            .map_err(|_| anyhow!("timed out waiting for inbound QUIC connection"))?
            .ok_or_else(|| anyhow!("server endpoint closed before accept"))?;

        // The stalled handshake must resolve at the cap, not at the QUIC
        // transport timeout. The lower bound guards against a vacuous
        // instant return; the upper bound fails a regressed server that
        // waits out the transport timeout while holding the connection.
        let started = std::time::Instant::now();
        timeout(
            CAP_HANDSHAKE_STALL + Duration::from_secs(8),
            serve_connection(incoming, addr.port(), handler),
        )
        .await
        .map_err(|_| anyhow!("stalled handshake was not bounded by the age cap"))?
        .map_err(|err| anyhow!("stalled age-cap server task failed: {err}"))?;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= CAP_HANDSHAKE_STALL - Duration::from_millis(500),
            "server must wait out the cap, not return instantly: {elapsed:?}"
        );
        assert!(
            elapsed < CAP_HANDSHAKE_STALL + Duration::from_secs(5),
            "stalled handshake held the connection past the cap: {elapsed:?}"
        );
        assert!(
            !served.load(Ordering::SeqCst),
            "handshake stalled past the cap must serve nothing"
        );

        proxy_task.abort();
        client_endpoint.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        Ok(())
    }

    // A handshake that completes within the cap still serves normally: the
    // race only cuts handshakes that outlast the deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handshake_within_cap_serves() -> Result<()> {
        let served = Arc::new(AtomicBool::new(false));
        let handler = StallAgeHandler {
            served: served.clone(),
        };
        let (server_config, client_config) = build_test_tls_configs()?;
        let endpoint =
            quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let addr = endpoint.local_addr()?;

        let mut client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        client_endpoint.set_default_client_config(client_config);
        let client_connecting = client_endpoint.connect(addr, "localhost")?;

        let incoming = timeout(TEST_TIMEOUT, endpoint.accept())
            .await
            .map_err(|_| anyhow!("timed out waiting for inbound QUIC connection"))?
            .ok_or_else(|| anyhow!("server endpoint closed before accept"))?;
        let server_task = tokio::spawn(serve_connection(incoming, addr.port(), handler));

        let connection = timeout(TEST_TIMEOUT, client_connecting)
            .await
            .map_err(|_| anyhow!("timed out establishing QUIC client connection"))??;
        open_client_control_stream(&connection).await?;
        open_client_qpack_streams(&connection).await?;
        let authority = format!("localhost:{}", addr.port());
        let (_send, mut recv) = head_request(&connection, &authority).await?;

        let (frame_type, _) = timeout(TEST_TIMEOUT, read_frame_raw(&mut recv, "response"))
            .await
            .map_err(|_| anyhow!("timed out waiting for handshake response"))??;
        assert_eq!(frame_type, FRAME_HEADERS);
        assert!(
            served.load(Ordering::SeqCst),
            "handshake within the cap must be served"
        );

        server_task.abort();
        let _ = server_task.await;
        client_endpoint.close(0u32.into(), b"done");
        endpoint.close(0u32.into(), b"done");
        Ok(())
    }
}
