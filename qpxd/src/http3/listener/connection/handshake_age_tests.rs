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
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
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
    let client_config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls)?));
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
        if let Some((frame_type, used_type)) = read_varint_partial(buf.as_slice())?
            && let Some((frame_len, used_len)) = read_varint_partial(&buf[used_type..])?
        {
            let payload_start = used_type + used_len;
            let payload_end = payload_start + frame_len as usize;
            if buf.len() >= payload_end {
                let payload = Bytes::copy_from_slice(&buf[payload_start..payload_end]);
                return Ok((frame_type, payload));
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
    let endpoint = quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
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
    let endpoint = quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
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
