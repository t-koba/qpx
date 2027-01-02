use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use qpx_h3::{
    ConnectionInfo, H3Result, Protocol, Request, RequestHandler, RequestStream, Settings,
    StreamDatagrams,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::generate_simple_self_signed;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
// Coverage instrumentation can delay unreliable loopback datagrams; retries add no success-path latency.
const DATAGRAM_ECHO_TIMEOUT: Duration = Duration::from_secs(10);
const DATAGRAM_FIXTURE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const FRAME_DATA: u64 = 0x0;
const FRAME_HEADERS: u64 = 0x1;
const FRAME_SETTINGS: u64 = 0x4;
const STREAM_QPACK_ENCODER: u64 = 0x2;
const STREAM_QPACK_DECODER: u64 = 0x3;
const H3_FRAME_UNEXPECTED: u64 = 0x105;
const H3_FRAME_ERROR: u64 = 0x106;
const H3_REQUEST_INCOMPLETE: u64 = 0x10d;
const H3_SETTINGS_ERROR: u64 = 0x109;
const H3_MESSAGE_ERROR: u64 = 0x10e;
const H3_DATAGRAM_ERROR: u64 = 0x33;
const DEFAULT_QPACK_TABLE_CAPACITY: usize = 4096;

fn send_test_datagram(datagrams: &mut StreamDatagrams, payload: Bytes) -> H3Result<()> {
    let prefix = datagrams.sender.datagram_prefix();
    let payload_len = payload.len();
    let mut framed = BytesMut::with_capacity(prefix.len() + payload.len());
    framed.extend_from_slice(prefix.as_ref());
    framed.extend_from_slice(payload.as_ref());
    datagrams
        .sender
        .send_prefixed_datagram(framed.freeze(), payload_len)
}

const DATAGRAM_RETRY_INTERVAL: Duration = Duration::from_millis(250);

async fn echo_test_datagram(
    datagrams: &mut StreamDatagrams,
    payload: Bytes,
    label: &str,
) -> Result<Bytes> {
    let deadline = tokio::time::Instant::now() + DATAGRAM_ECHO_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(anyhow!("timed out waiting for {label} datagram echo"));
        }
        send_test_datagram(datagrams, payload.clone())?;
        match timeout(
            remaining.min(DATAGRAM_RETRY_INTERVAL),
            datagrams.receiver.recv(),
        )
        .await
        {
            Ok(Some(echo)) => return Ok(echo),
            Ok(None) => return Err(anyhow!("missing {label} datagram echo")),
            Err(_) if tokio::time::Instant::now() >= deadline => {
                return Err(anyhow!("timed out waiting for {label} datagram echo"));
            }
            Err(_) => {}
        }
    }
}

async fn echo_datagrams_until_request_fin(
    req_stream: &mut RequestStream,
    datagrams: &mut StreamDatagrams,
    label: &str,
) -> H3Result<()> {
    loop {
        let keep_open = timeout(DATAGRAM_FIXTURE_IDLE_TIMEOUT, async {
            let event: H3Result<bool> = tokio::select! {
                payload = datagrams.receiver.recv() => {
                    if let Some(payload) = payload {
                        send_test_datagram(datagrams, payload)?;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
                data = req_stream.recv_data() => {
                    if data?.is_some() {
                        Err(anyhow!("unexpected request data while awaiting {label} close").into())
                    } else {
                        Ok(false)
                    }
                }
            };
            event
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for {label} close"))??;
        if !keep_open {
            return Ok(());
        }
    }
}

#[derive(Clone, Default)]
struct ExtendedEchoHandler;

impl RequestHandler for ExtendedEchoHandler {
    fn settings(&self) -> Settings {
        Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: DATAGRAM_FIXTURE_IDLE_TIMEOUT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        _stream: RequestStream,
    ) -> H3Result<()> {
        Err(anyhow!("unexpected request").into())
    }

    async fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: RequestStream,
        _conn: ConnectionInfo,
        protocol: Protocol,
        mut datagrams: Option<StreamDatagrams>,
    ) -> H3Result<()> {
        match protocol {
            Protocol::Other(name) if name == "websocket" => {}
            other => return Err(anyhow!("unexpected protocol: {other:?}").into()),
        }
        let mut head = ok_head(false);
        head.headers_mut()
            .insert("content-length", http::HeaderValue::from_static("0"));
        req_stream.send_response_head(&head).await?;
        assert!(
            req_stream
                .send_trailers(&http::HeaderMap::new())
                .await
                .is_err()
        );
        let chunk = timeout(TEST_TIMEOUT, req_stream.recv_data())
            .await
            .map_err(|_| anyhow!("timed out waiting for extended CONNECT request data"))??
            .ok_or_else(|| anyhow!("missing extended CONNECT request data"))?;
        req_stream.send_data(chunk).await?;
        echo_datagrams_until_request_fin(
            &mut req_stream,
            datagrams
                .as_mut()
                .ok_or_else(|| anyhow!("missing downstream datagrams"))?,
            "extended CONNECT",
        )
        .await?;
        req_stream.finish().await
    }
}

#[derive(Clone, Default)]
struct ConnectUdpEchoHandler;

impl RequestHandler for ConnectUdpEchoHandler {
    fn settings(&self) -> Settings {
        Settings {
            enable_extended_connect: true,
            enable_datagram: true,
            read_timeout: DATAGRAM_FIXTURE_IDLE_TIMEOUT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        _stream: RequestStream,
    ) -> H3Result<()> {
        Err(anyhow!("unexpected request").into())
    }

    async fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: RequestStream,
        _conn: ConnectionInfo,
        protocol: Protocol,
        mut datagrams: Option<StreamDatagrams>,
    ) -> H3Result<()> {
        if protocol != Protocol::ConnectUdp {
            return Err(anyhow!("unexpected protocol: {protocol:?}").into());
        }
        req_stream.send_response_head(&ok_head(true)).await?;
        let capsule = timeout(TEST_TIMEOUT, req_stream.recv_data())
            .await
            .map_err(|_| anyhow!("timed out waiting for CONNECT-UDP capsule"))??
            .ok_or_else(|| anyhow!("missing CONNECT-UDP capsule"))?;
        req_stream.send_data(capsule).await?;
        echo_datagrams_until_request_fin(
            &mut req_stream,
            datagrams
                .as_mut()
                .ok_or_else(|| anyhow!("missing CONNECT-UDP datagrams"))?,
            "CONNECT-UDP",
        )
        .await?;
        req_stream.finish().await
    }
}

#[derive(Clone, Default)]
struct TunnelDataEchoHandler;

impl RequestHandler for TunnelDataEchoHandler {
    fn settings(&self) -> Settings {
        Settings {
            enable_extended_connect: true,
            // Deliberately tiny: established tunnel DATA must not be charged
            // against the ordinary request-body limit.
            max_request_body_bytes: 4,
            read_timeout: TEST_TIMEOUT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        _stream: RequestStream,
    ) -> H3Result<()> {
        Err(anyhow!("unexpected request").into())
    }

    async fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: RequestStream,
        _conn: ConnectionInfo,
        _protocol: Protocol,
        _datagrams: Option<StreamDatagrams>,
    ) -> H3Result<()> {
        req_stream.send_response_head(&ok_head(false)).await?;
        while let Some(chunk) = timeout(TEST_TIMEOUT, req_stream.recv_data())
            .await
            .map_err(|_| anyhow!("timed out waiting for tunnel data"))??
        {
            req_stream.send_data(chunk).await?;
        }
        req_stream.finish().await
    }
}

#[derive(Clone)]
struct DynamicHeaderHandler {
    seen: Arc<Mutex<Option<oneshot::Sender<String>>>>,
}

impl RequestHandler for DynamicHeaderHandler {
    fn settings(&self) -> Settings {
        Settings {
            read_timeout: TEST_TIMEOUT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        request: Request,
        _conn: ConnectionInfo,
        mut stream: RequestStream,
    ) -> H3Result<()> {
        let value = request
            .head
            .headers()
            .get(
                &qpx_core::http_message::OrdinaryHeaderName::try_from("x-dynamic")
                    .expect("ordinary"),
            )
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| anyhow!("missing x-dynamic header"))?
            .to_string();
        if let Some(tx) = self.seen.lock().await.take() {
            let _ = tx.send(value);
        }
        let response = http::Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body(())?;
        stream.send_response_head(&response).await?;
        stream.finish().await
    }
}

#[derive(Clone, Default)]
struct HeadBodyAttemptHandler;

impl RequestHandler for HeadBodyAttemptHandler {
    fn settings(&self) -> Settings {
        Settings {
            read_timeout: TEST_TIMEOUT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        request: Request,
        _conn: ConnectionInfo,
        mut stream: RequestStream,
    ) -> H3Result<()> {
        if request.head.method() != http::Method::HEAD {
            return Err(anyhow!("expected HEAD request").into());
        }
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_LENGTH, "5")
            .body(())?;
        stream.send_response_head(&response).await?;
        let err = stream
            .send_data(Bytes::from_static(b"hello"))
            .await
            .expect_err("HEAD response DATA must be rejected");
        assert!(
            err.to_string().contains("DATA is not allowed"),
            "unexpected DATA rejection: {err}"
        );
        stream.finish().await
    }
}

#[derive(Clone)]
struct HeadOnlyHandler {
    read_timeout: Duration,
}

impl RequestHandler for HeadOnlyHandler {
    fn settings(&self) -> Settings {
        Settings {
            read_timeout: self.read_timeout,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        request: Request,
        _conn: ConnectionInfo,
        mut stream: RequestStream,
    ) -> H3Result<()> {
        if request.head.method() != http::Method::HEAD {
            return Err(anyhow!("expected HEAD request").into());
        }
        let response = http::Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body(())?;
        stream.send_response_head(&response).await?;
        stream.finish().await
    }
}

#[derive(Clone, Default)]
struct ExtendedConnectDisabledHandler;

impl RequestHandler for ExtendedConnectDisabledHandler {
    fn settings(&self) -> Settings {
        Settings {
            read_timeout: TEST_TIMEOUT,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        _stream: RequestStream,
    ) -> H3Result<()> {
        Err(anyhow!("unexpected request").into())
    }

    async fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        _req_stream: RequestStream,
        _conn: ConnectionInfo,
        _protocol: Protocol,
        _datagrams: Option<StreamDatagrams>,
    ) -> H3Result<()> {
        Err(anyhow!("extended CONNECT handler must not run when disabled").into())
    }
}

mod connect;
mod protocol;

async fn start_server<H: RequestHandler>(
    handler: H,
) -> Result<(SocketAddr, quinn::ClientConfig, JoinHandle<H3Result<()>>)> {
    let (server_config, client_config) = build_tls_configs()?;
    let endpoint = quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let addr = endpoint.local_addr()?;
    let task = tokio::spawn(async move {
        let connecting = timeout(TEST_TIMEOUT, endpoint.accept())
            .await
            .map_err(|_| anyhow!("timed out waiting for inbound QUIC connection"))?
            .ok_or_else(|| anyhow!("server endpoint closed before accept"))?;
        qpx_h3::serve_connection(connecting, addr.port(), Arc::from("e2e-test"), handler).await
    });
    Ok((addr, client_config, task))
}

async fn connect_client(
    addr: SocketAddr,
    client_config: quinn::ClientConfig,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    endpoint.set_default_client_config(client_config);
    let connection = timeout(TEST_TIMEOUT, endpoint.connect(addr, "localhost")?)
        .await
        .map_err(|_| anyhow!("timed out establishing QUIC client connection"))??;
    Ok((endpoint, connection))
}

fn build_tls_configs() -> Result<(quinn::ServerConfig, quinn::ClientConfig)> {
    let certified = generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    let mut tls = quinn::rustls::ServerConfig::builder_with_provider(provider.clone().into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .map_err(|_| anyhow!("failed to configure test server tls versions"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;

    let quic_crypto = QuicServerConfig::try_from(tls)
        .map_err(|_| anyhow!("failed to build test QUIC server config"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let transport = Arc::get_mut(&mut server_config.transport)
        .ok_or_else(|| anyhow!("failed to configure test QUIC transport"))?;
    transport.max_concurrent_bidi_streams(64_u32.into());
    transport.max_concurrent_uni_streams(64_u32.into());
    server_config.migration(false);

    let mut roots = quinn::rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates([cert_der]);
    if added == 0 {
        return Err(anyhow!("failed to add self-signed root certificate"));
    }
    let mut client_tls = quinn::rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .map_err(|_| anyhow!("failed to configure test client tls versions"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let client_quic = QuicClientConfig::try_from(client_tls)
        .map_err(|_| anyhow!("failed to build test QUIC client config"))?;
    let client_config = quinn::ClientConfig::new(Arc::new(client_quic));

    Ok((server_config, client_config))
}

fn ok_head(capsule_protocol: bool) -> http::Response<()> {
    let mut response = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .expect("static response");
    if capsule_protocol {
        response.headers_mut().insert(
            http::header::HeaderName::from_static("capsule-protocol"),
            http::HeaderValue::from_static("?1"),
        );
    }
    response
}

async fn shutdown_extended_stream(mut stream: qpx_h3::ExtendedConnectStream) -> Result<()> {
    let _ = stream.request_stream.finish().await;
    if let Some(task) = stream.datagram_task.take() {
        task.abort();
        let _ = task.await;
    }
    if let Some(driver) = stream.driver.take() {
        driver.abort();
        let _ = driver.await;
    }
    Ok(())
}

fn connect_udp_payload(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(payload);
    out
}

fn decode_connect_udp_payload(payload: &[u8]) -> Result<&[u8]> {
    if payload.first().copied() != Some(0) {
        return Err(anyhow!("CONNECT-UDP payload must start with context id 0"));
    }
    Ok(&payload[1..])
}

fn encode_datagram_capsule(payload: &[u8]) -> Bytes {
    let value = connect_udp_payload(payload);
    let mut out = Vec::with_capacity(value.len() + 4);
    push_varint(&mut out, 0);
    push_varint(&mut out, value.len() as u64);
    out.extend_from_slice(&value);
    Bytes::from(out)
}

fn decode_datagram_capsule(payload: &[u8]) -> Result<&[u8]> {
    let (capsule_type, used_type) = read_varint(payload)?;
    if capsule_type != 0 {
        return Err(anyhow!("unexpected capsule type {capsule_type}"));
    }
    let (len, used_len) = read_varint(&payload[used_type..])?;
    let len = len as usize;
    let start = used_type + used_len;
    let end = start + len;
    if payload.len() < end {
        return Err(anyhow!("truncated datagram capsule"));
    }
    decode_connect_udp_payload(&payload[start..end])
}

fn push_varint(out: &mut Vec<u8>, value: u64) {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16_383 {
        out.push(((value >> 8) as u8) | 0x40);
        out.push((value & 0xff) as u8);
    } else if value <= 1_073_741_823 {
        out.push(((value >> 24) as u8 & 0x3f) | 0x80);
        out.push(((value >> 16) & 0xff) as u8);
        out.push(((value >> 8) & 0xff) as u8);
        out.push((value & 0xff) as u8);
    } else {
        panic!("test helper only supports up to 30-bit varints");
    }
}

fn encode_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, flags: u8, value: u64) {
    let mask = if prefix_bits == 8 {
        u8::MAX
    } else {
        ((1u16 << prefix_bits) - 1) as u8
    };
    if value < mask as u64 {
        let prefix = if prefix_bits == 8 {
            0
        } else {
            flags << prefix_bits
        };
        out.push(prefix | value as u8);
        return;
    }
    let prefix = if prefix_bits == 8 {
        0
    } else {
        flags << prefix_bits
    };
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

fn encode_header_prefix(out: &mut Vec<u8>, required_insert_count: usize, base: usize) {
    let max_entries = DEFAULT_QPACK_TABLE_CAPACITY / 32;
    let encoded_insert_count = required_insert_count % (2 * max_entries) + 1;
    let (sign_bit, delta_base) = if required_insert_count > base {
        (1, required_insert_count - base - 1)
    } else {
        (0, base - required_insert_count)
    };
    encode_prefixed_int(out, 8, 0, encoded_insert_count as u64);
    encode_prefixed_int(out, 7, sign_bit, delta_base as u64);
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

async fn send_dynamic_qpack_request(connection: &quinn::Connection, authority: &str) -> Result<()> {
    open_client_control_stream(connection).await?;

    let mut encoder = connection.open_uni().await?;
    let mut encoder_stream = Vec::new();
    push_varint(&mut encoder_stream, STREAM_QPACK_ENCODER);
    encoder_stream.extend_from_slice(&build_dynamic_encoder_instructions("dynamic-value"));
    encoder.write_all(&encoder_stream).await?;
    tokio::spawn(async move {
        let _encoder = encoder;
        std::future::pending::<()>().await;
    });

    let (mut send, _) = connection.open_bi().await?;
    let headers = build_dynamic_request_headers(authority);
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;
    Ok(())
}

async fn open_client_control_stream(connection: &quinn::Connection) -> Result<()> {
    let mut control = connection.open_uni().await?;
    let mut control_stream = Vec::new();
    push_varint(&mut control_stream, 0);
    push_varint(&mut control_stream, FRAME_SETTINGS);
    push_varint(&mut control_stream, 0);
    control.write_all(&control_stream).await?;
    tokio::spawn(async move {
        let _control = control;
        std::future::pending::<()>().await;
    });
    Ok(())
}

async fn open_client_qpack_streams(connection: &quinn::Connection) -> Result<()> {
    let mut encoder = connection.open_uni().await?;
    encoder.write_all(&[STREAM_QPACK_ENCODER as u8]).await?;
    let mut decoder = connection.open_uni().await?;
    decoder.write_all(&[STREAM_QPACK_DECODER as u8]).await?;
    tokio::spawn(async move {
        let _critical_streams = (encoder, decoder);
        std::future::pending::<()>().await;
    });
    Ok(())
}

fn build_dynamic_encoder_instructions(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode_prefixed_int(&mut out, 5, 0b001, DEFAULT_QPACK_TABLE_CAPACITY as u64);
    encode_string(&mut out, 6, 0b01, b"x-dynamic");
    encode_string(&mut out, 8, 0, value.as_bytes());
    out
}

fn build_extended_connect_headers(authority: &str) -> Vec<u8> {
    build_extended_connect_headers_with_protocol(authority, "websocket")
}

fn build_extended_connect_headers_with_protocol(authority: &str, protocol: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode_prefixed_int(&mut out, 8, 0, 0);
    encode_prefixed_int(&mut out, 7, 0, 0);
    encode_prefixed_int(&mut out, 6, 0b11, 15);
    encode_prefixed_int(&mut out, 6, 0b11, 23);
    encode_prefixed_int(&mut out, 4, 0b0101, 0);
    encode_string(&mut out, 8, 0, authority.as_bytes());
    encode_prefixed_int(&mut out, 6, 0b11, 1);
    encode_string(&mut out, 4, 0b0010, b":protocol");
    encode_string(&mut out, 8, 0, protocol.as_bytes());
    out
}

fn build_extended_connect_headers_with_content_lengths(authority: &str) -> Vec<u8> {
    let mut out = build_extended_connect_headers(authority);
    encode_prefixed_int(&mut out, 6, 0b11, 1);
    encode_string(&mut out, 4, 0b0010, b"content-length");
    encode_string(&mut out, 8, 0, b"1");
    encode_prefixed_int(&mut out, 6, 0b11, 1);
    encode_string(&mut out, 4, 0b0010, b"content-length");
    encode_string(&mut out, 8, 0, b"2");
    out
}

fn build_dynamic_request_headers(authority: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode_header_prefix(&mut out, 1, 1);
    encode_prefixed_int(&mut out, 6, 0b11, 17);
    encode_prefixed_int(&mut out, 6, 0b11, 23);
    encode_prefixed_int(&mut out, 4, 0b0101, 0);
    encode_string(&mut out, 8, 0, authority.as_bytes());
    encode_prefixed_int(&mut out, 6, 0b11, 1);
    encode_prefixed_int(&mut out, 6, 0b10, 0);
    out
}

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

fn read_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf.first().ok_or_else(|| anyhow!("missing varint"))?;
    match first >> 6 {
        0 => Ok((u64::from(first & 0x3f), 1)),
        1 => {
            if buf.len() < 2 {
                return Err(anyhow!("truncated two-byte varint"));
            }
            Ok((((u64::from(first & 0x3f)) << 8) | u64::from(buf[1]), 2))
        }
        _ => Err(anyhow!("test helper does not support long varints")),
    }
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

async fn read_non_empty_chunk(recv: &mut quinn::RecvStream, label: &str) -> Result<Bytes> {
    loop {
        let chunk = timeout(TEST_TIMEOUT, recv.read_chunk(4096, true))
            .await
            .map_err(|_| anyhow!("timed out waiting for {label}"))??
            .ok_or_else(|| anyhow!("missing {label}"))?;
        if !chunk.bytes.is_empty() {
            return Ok(chunk.bytes);
        }
    }
}

async fn read_frame_raw(recv: &mut quinn::RecvStream, label: &str) -> Result<(u64, Bytes)> {
    let mut buf = Vec::new();
    read_frame_raw_buffered(recv, label, &mut buf).await
}

async fn read_frame_raw_buffered(
    recv: &mut quinn::RecvStream,
    label: &str,
    buf: &mut Vec<u8>,
) -> Result<(u64, Bytes)> {
    loop {
        let Some((frame_type, used_type)) = read_varint_partial(buf.as_slice())? else {
            let chunk = read_non_empty_chunk(recv, label).await?;
            buf.extend_from_slice(chunk.as_ref());
            continue;
        };
        let Some((frame_len, used_len)) = read_varint_partial(&buf[used_type..])? else {
            let chunk = read_non_empty_chunk(recv, label).await?;
            buf.extend_from_slice(chunk.as_ref());
            continue;
        };
        let payload_start = used_type + used_len;
        let payload_end = payload_start + frame_len as usize;
        if buf.len() >= payload_end {
            let payload = Bytes::copy_from_slice(&buf[payload_start..payload_end]);
            buf.drain(..payload_end);
            return Ok((frame_type, payload));
        }
        let chunk = read_non_empty_chunk(recv, label).await?;
        buf.extend_from_slice(chunk.as_ref());
    }
}
