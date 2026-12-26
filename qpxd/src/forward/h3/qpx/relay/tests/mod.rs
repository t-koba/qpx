use super::*;
#[cfg(unix)]
use std::io::Write;
use std::sync::Arc;
use tokio::sync::mpsc;

#[cfg(test)]
mod ip;
#[cfg(test)]
mod udp;

const WAIT: Duration = Duration::from_secs(5);
// A clean FIN leaves the opposite direction open, so capsule regressions use
// a short idle deadline instead of the multi-second WAIT bound of assertions.
const RELAY_IDLE: Duration = Duration::from_millis(750);
// Bounded observation window for a DATAGRAM that must not cross a closed direction.
const DROP_WAIT: Duration = Duration::from_millis(250);

#[derive(Clone)]
struct CaptureStream(
    mpsc::Sender<qpx_h3::RequestStream>,
    mpsc::Sender<Option<qpx_h3::StreamDatagrams>>,
);

impl qpx_h3::RequestHandler for CaptureStream {
    fn settings(&self) -> qpx_h3::Settings {
        qpx_h3::Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: WAIT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _: qpx_h3::Request,
        _: qpx_h3::ConnectionInfo,
        _: qpx_h3::RequestStream,
    ) -> qpx_h3::H3Result<()> {
        panic!("expected CONNECT-IP");
    }

    async fn handle_connect_stream(
        &self,
        _: qpx_core::http_message::Request<()>,
        mut stream: qpx_h3::RequestStream,
        _: qpx_h3::ConnectionInfo,
        _: qpx_h3::Protocol,
        datagrams: Option<qpx_h3::StreamDatagrams>,
    ) -> qpx_h3::H3Result<()> {
        self.1
            .send(datagrams)
            .await
            .map_err(|_| anyhow!("datagram capture closed"))?;
        stream
            .send_response_head(
                &http::Response::builder()
                    .status(200)
                    .header("capsule-protocol", "?1")
                    .body(())?,
            )
            .await?;
        self.0
            .send(stream)
            .await
            .map_err(|_| anyhow!("capture closed"))?;
        Ok(())
    }
}

// Actual HTTP/3 streams keep the assertions at the wire boundary: a returned
// relay error alone would not prove that H3_MESSAGE_ERROR reached the sender.
async fn stream_pair() -> Result<(
    qpx_h3::ExtendedConnectStream,
    qpx_h3::RequestStream,
    Option<qpx_h3::StreamDatagrams>,
    tokio::task::JoinHandle<()>,
)> {
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let der = cert.cert.der().clone();
    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?)),
        "127.0.0.1:0".parse()?,
    )?;
    let addr = endpoint.local_addr()?;
    let (tx, mut rx) = mpsc::channel(1);
    let (datagram_tx, mut datagram_rx) = mpsc::channel(1);
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let _ = qpx_h3::serve_connection(
            incoming,
            addr.port(),
            Arc::from("relay-test"),
            CaptureStream(tx, datagram_tx),
        )
        .await;
    });
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(der)?;
    let mut tls = quinn::rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    // Keep backpressure tests small: an unread 8 KiB capsule cannot fit.
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(4096u32.into());
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);
    let conn = timeout(WAIT, endpoint.connect(addr, "localhost")?).await??;
    let client = timeout(
        WAIT,
        qpx_h3::open_extended_connect_stream(
            endpoint,
            conn,
            http::Request::builder()
                .method("CONNECT")
                .uri("https://localhost/ip/")
                .header("capsule-protocol", "?1")
                .body(())?,
            Some(qpx_h3::Protocol::ConnectIp),
            qpx_h3::Settings {
                enable_extended_connect: true,
                enable_datagram: true,
                read_timeout: WAIT,
                ..Default::default()
            },
            WAIT,
        ),
    )
    .await??;
    let stream = timeout(WAIT, rx.recv())
        .await?
        .ok_or_else(|| anyhow!("missing stream"))?;
    let server_datagrams = timeout(WAIT, datagram_rx.recv())
        .await?
        .ok_or_else(|| anyhow!("missing datagram handle"))?;
    Ok((client, stream, server_datagrams, server))
}

fn policy() -> ConnectIpPacketPolicy {
    ConnectIpPacketPolicy::new(
        vec!["192.0.2.0/24".parse().unwrap()],
        vec!["198.51.100.0/24".parse().unwrap()],
        1280,
    )
    .unwrap()
}

async fn send_fragmented(stream: &mut qpx_h3::RequestStream, bytes: &[u8]) -> Result<()> {
    for byte in bytes {
        stream.send_data(Bytes::copy_from_slice(&[*byte])).await?;
    }
    Ok(())
}

fn reset_code(result: qpx_h3::H3Result<Option<Bytes>>) -> u64 {
    let code = match result {
        Err(qpx_h3::H3Error::Backend(err)) => match err.downcast_ref::<quinn::ReadError>() {
            Some(quinn::ReadError::Reset(code)) => *code,
            other => panic!("expected QUIC reset, got {other:?}"),
        },
        Err(qpx_h3::H3Error::Io(err)) => match err
            .get_ref()
            .and_then(|e| e.downcast_ref::<quinn::ReadError>())
        {
            Some(quinn::ReadError::Reset(code)) => *code,
            other => panic!("expected QUIC reset, got {other:?}"),
        },
        Err(qpx_h3::H3Error::Read(quinn::ReadError::Reset(code))) => code,
        Err(qpx_h3::H3Error::ReadExact(quinn::ReadExactError::ReadError(
            quinn::ReadError::Reset(code),
        ))) => code,
        other => panic!("expected stream reset, got {other:?}"),
    };
    u64::from(code)
}

async fn assert_completion(stream: &mut qpx_h3::RequestStream, malformed: bool) -> Result<()> {
    let result = timeout(WAIT, stream.recv_data()).await?;
    if malformed {
        let code = reset_code(result);
        assert_eq!(code, 0x10e, "H3_MESSAGE_ERROR");
    } else {
        assert!(result?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn oversized_forwarded_datagram_neither_closes_stream_nor_becomes_capsule() -> Result<()> {
    let (mut client, stream, mut datagrams, server) = stream_pair().await?;
    assert!(datagrams.is_some());
    let (mut send, _recv) = stream.split();
    relay_datagram(
        Bytes::from(vec![0; 8192]),
        &mut datagrams,
        &mut BytesMut::new(),
        &mut send,
        tokio::time::Instant::now() + RELAY_IDLE,
    )
    .await?;
    send.finish().await?;
    assert_completion(&mut client.request_stream, false).await?;
    server.abort();
    if let Some(task) = client.driver {
        task.abort();
    }
    Ok(())
}

fn udp_config() -> ConnectUdpConfig {
    ConnectUdpConfig {
        enabled: true,
        idle_timeout_secs: 1,
        max_capsule_buffer_bytes: 1024,
        uri_template: None,
        allowed_destination_cidrs: Vec::new(),
    }
}

async fn send_data_capsule(stream: &mut qpx_h3::RequestStream, payload: &[u8]) -> Result<()> {
    stream
        .send_data(encode_capsule_header(0, payload.len())?)
        .await?;
    if !payload.is_empty() {
        stream.send_data(Bytes::copy_from_slice(payload)).await?;
    }
    Ok(())
}

// Both CONNECT-UDP and CONNECT-IP carry a context ID before the payload.
async fn assert_forwarded_datagram(
    stream: &mut qpx_h3::RequestStream,
    expected: &[u8],
) -> Result<()> {
    let mut capsules = CapsuleBuffer::new();
    loop {
        let chunk = timeout(WAIT, stream.recv_data())
            .await??
            .ok_or_else(|| anyhow!("stream FIN before the peer capsule arrived"))?;
        capsules.push(chunk, 1024)?;
        if let Some((capsule_type, payload)) = capsules.take_next()? {
            assert_eq!(capsule_type, 0);
            assert_eq!(decode_connect_udp_payload(&payload), Some(expected));
            return Ok(());
        }
    }
}

fn ipv4_test_packet() -> [u8; 20] {
    [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1,
    ]
}

async fn assert_datagram_received(
    receiver: &mut mpsc::Receiver<Bytes>,
    expected: &Bytes,
) -> Result<()> {
    let payload = timeout(WAIT, receiver.recv())
        .await?
        .ok_or_else(|| anyhow!("DATAGRAM handle closed before the peer payload"))?;
    assert_eq!(payload.as_ref(), expected.as_ref());
    Ok(())
}

async fn assert_no_datagram(receiver: &mut mpsc::Receiver<Bytes>, label: &str) {
    match timeout(DROP_WAIT, receiver.recv()).await {
        Err(_) => {}
        Ok(Some(payload)) => {
            panic!("{label}: unexpected DATAGRAM on a closed direction: {payload:?}")
        }
        Ok(None) => panic!("{label}: DATAGRAM handle closed"),
    }
}

#[cfg(unix)]
async fn assert_device_packet(peer: &mut tokio::net::UnixStream, expected: &[u8]) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let mut received = vec![0u8; expected.len()];
    timeout(WAIT, peer.read_exact(&mut received)).await??;
    assert_eq!(received, expected);
    Ok(())
}

// Live H3 DATAGRAM handles on both sides: an open-direction delivery is proven
// before the closed-direction drop is asserted, so the assertion cannot pass
// merely because the datagram path was never wired up.

// Live H3 DATAGRAM handles on both chained legs prove the closed-direction
// drop without requiring a broken datagram path to pass the negative check.

// The local relay drops client DATAGRAMs after req_eof while UDP responses
// keep flowing to the still-open client send half.
