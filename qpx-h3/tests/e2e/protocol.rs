use super::*;
use anyhow::anyhow;
use std::future::{Future, poll_fn};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Instant;

const SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const SETTING_H3_DATAGRAM: u64 = 0x33;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mismatched_request_authority_is_reset_before_dispatch() -> Result<()> {
    let (seen_tx, mut seen_rx) = oneshot::channel();
    let handler = DynamicHeaderHandler {
        seen: Arc::new(Mutex::new(Some(seen_tx))),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    // Send raw QPACK: a conforming client may refuse to encode this request.
    // The Host value is semantically equivalent by DNS case folding, but RFC
    // 9114 requires the two field values themselves to be the same.
    let authority = format!("localhost:{}", addr.port());
    let host = format!("LOCALHOST:{}", addr.port());
    let mut headers = build_head_request_headers(&authority);
    for (name, value) in [("host", host.as_str()), ("x-dynamic", "must-not-dispatch")] {
        encode_string(&mut headers, 4, 0b0010, name.as_bytes());
        encode_string(&mut headers, 8, 0, value.as_bytes());
    }
    let (mut send, mut recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    match timeout(TEST_TIMEOUT, recv.read_chunk(usize::MAX, true)).await? {
        Err(quinn::ReadError::Reset(code)) => {
            assert_eq!(u64::from(code), H3_MESSAGE_ERROR);
        }
        other => return Err(anyhow!("expected H3_MESSAGE_ERROR reset, got {other:?}")),
    }
    assert!(matches!(
        seen_rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[derive(Clone)]
struct DatagramViolationHandler {
    active_started: Arc<tokio::sync::Notify>,
    closed: Arc<tokio::sync::Notify>,
    release_closed: Arc<tokio::sync::Notify>,
}

impl RequestHandler for DatagramViolationHandler {
    fn settings(&self) -> Settings {
        Settings {
            enable_datagram: true,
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
        match request.head.uri().path() {
            "/active" => {
                self.active_started.notify_one();
                std::future::pending::<()>().await;
                Ok(())
            }
            "/closed" => {
                if stream.recv_data().await?.is_some() {
                    return Err(anyhow!("unexpected request body").into());
                }
                self.closed.notify_one();
                self.release_closed.notified().await;
                stream
                    .send_response_head(
                        &http::Response::builder()
                            .status(http::StatusCode::NO_CONTENT)
                            .body(())?,
                    )
                    .await?;
                stream.finish().await
            }
            "/ok" => {
                stream
                    .send_response_head(
                        &http::Response::builder()
                            .status(http::StatusCode::NO_CONTENT)
                            .body(())?,
                    )
                    .await?;
                stream.finish().await
            }
            path => Err(anyhow!("unexpected datagram test path: {path}").into()),
        }
    }
}

fn send_datagram_for_stream(connection: &quinn::Connection, stream_id: u64) -> Result<()> {
    let mut datagram = Vec::new();
    push_varint(&mut datagram, stream_id / 4);
    connection.send_datagram(Bytes::from(datagram))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_datagram_aborts_only_an_open_request_stream() -> Result<()> {
    let active_started = Arc::new(tokio::sync::Notify::new());
    let closed = Arc::new(tokio::sync::Notify::new());
    let release_closed = Arc::new(tokio::sync::Notify::new());
    let handler = DatagramViolationHandler {
        active_started: active_started.clone(),
        closed: closed.clone(),
        release_closed: release_closed.clone(),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (endpoint, connection) = connect_client(addr, client_config).await?;
    let datagram_connection = connection.clone();
    let session = qpx_h3::ClientSession::new(
        endpoint,
        connection,
        Settings {
            enable_datagram: true,
            read_timeout: TEST_TIMEOUT,
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await?;

    let request = http::Request::builder()
        .uri("https://localhost/active")
        .body(())?;
    let mut active = session.open_request_stream(request, TEST_TIMEOUT).await?;
    timeout(TEST_TIMEOUT, active_started.notified()).await?;
    send_datagram_for_stream(&datagram_connection, active.request_stream.id())?;
    let err = timeout(TEST_TIMEOUT, active.request_stream.recv_response_head())
        .await?
        .expect_err("invalid datagram must reset the active request stream");
    let reset_code = match &err {
        qpx_h3::H3Error::Read(quinn::ReadError::Reset(code)) => Some(u64::from(*code)),
        qpx_h3::H3Error::Io(error) => error
            .get_ref()
            .and_then(|source| source.downcast_ref::<quinn::ReadError>())
            .and_then(|error| match error {
                quinn::ReadError::Reset(code) => Some(u64::from(*code)),
                _ => None,
            }),
        _ => None,
    };
    assert_eq!(
        reset_code,
        Some(H3_DATAGRAM_ERROR),
        "expected H3_DATAGRAM_ERROR stream reset, got {err:?}"
    );
    drop(active);

    let request = http::Request::builder()
        .uri("https://localhost/closed")
        .body(())?;
    let mut closed_stream = session.open_request_stream(request, TEST_TIMEOUT).await?;
    let closed_id = closed_stream.request_stream.id();
    closed_stream.request_stream.finish().await?;
    timeout(TEST_TIMEOUT, closed.notified()).await?;
    send_datagram_for_stream(&datagram_connection, closed_id)?;
    release_closed.notify_one();
    let response = timeout(
        TEST_TIMEOUT,
        closed_stream.request_stream.recv_response_head(),
    )
    .await??
    .ok_or_else(|| anyhow!("closed request ended before its response"))?;
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);

    let request = http::Request::builder()
        .uri("https://localhost/ok")
        .body(())?;
    let mut next = session.open_request_stream(request, TEST_TIMEOUT).await?;
    next.request_stream.finish().await?;
    let response = timeout(TEST_TIMEOUT, next.request_stream.recv_response_head())
        .await??
        .ok_or_else(|| anyhow!("connection closed before the next response"))?;
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_critical_streams_survive_request_read_timeout() -> Result<()> {
    let (addr, client_config, server_task) = start_server(HeadOnlyHandler {
        read_timeout: Duration::from_millis(25),
    })
    .await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let (mut send, mut recv) = connection.open_bi().await?;
    let headers = build_head_request_headers(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;
    let (frame_type, _) = read_frame_raw(&mut recv, "idle critical stream response").await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_uses_initial_peer_settings_before_delayed_settings() -> Result<()> {
    let (addr, client_config, server_task) = start_server(HeadOnlyHandler {
        read_timeout: TEST_TIMEOUT,
    })
    .await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;

    // Open the control stream first, but hold its SETTINGS frame to model
    // cross-stream delivery delay. RFC 9114 requires using initial values
    // while peer settings are not yet available.
    let mut control = connection.open_uni().await?;
    control.write_all(&[0]).await?;
    open_client_qpack_streams(&connection).await?;

    let (mut send, mut recv) = connection.open_bi().await?;
    let headers = build_head_request_headers(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    let (frame_type, _) = read_frame_raw(&mut recv, "response before peer SETTINGS").await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    write_frame_raw(&mut control, FRAME_SETTINGS, &[]).await?;
    tokio::spawn(async move {
        let _control = control;
        std::future::pending::<()>().await;
    });

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[derive(Clone, Default)]
struct DelayedSettingsDatagramHandler;

impl RequestHandler for DelayedSettingsDatagramHandler {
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
        Err(anyhow!("unexpected buffered request").into())
    }

    async fn handle_connect_stream(
        &self,
        _req_head: qpx_core::http_message::Request<()>,
        mut req_stream: RequestStream,
        _conn: ConnectionInfo,
        protocol: Protocol,
        datagrams: Option<StreamDatagrams>,
    ) -> H3Result<()> {
        match protocol {
            Protocol::Other(name) if name == "websocket" => {}
            other => return Err(anyhow!("unexpected protocol: {other:?}").into()),
        }
        let mut datagrams =
            datagrams.ok_or_else(|| anyhow!("missing datagram route after delayed SETTINGS"))?;
        req_stream.send_response_head(&ok_head(false)).await?;
        echo_datagrams_until_request_fin(
            &mut req_stream,
            &mut datagrams,
            "delayed SETTINGS extended CONNECT",
        )
        .await?;
        req_stream.finish().await
    }
}

fn build_dynamic_extended_connect_headers(authority: &str) -> Vec<u8> {
    let mut out = Vec::new();
    encode_header_prefix(&mut out, 1, 1);
    // Replace the original two-byte zero/delta prefix with one requiring the
    // dynamic entry used as a decode-completion barrier.
    out.extend_from_slice(&build_extended_connect_headers(authority)[2..]);
    encode_prefixed_int(&mut out, 6, 0b10, 0);
    out
}

async fn accept_server_qpack_decoder_stream(
    connection: &quinn::Connection,
) -> Result<(quinn::RecvStream, Vec<quinn::RecvStream>)> {
    let mut held_streams = Vec::new();
    loop {
        let mut stream = timeout(TEST_TIMEOUT, connection.accept_uni())
            .await
            .map_err(|_| anyhow!("timed out waiting for a server critical stream"))??;
        let stream_type = loop {
            let chunk = timeout(TEST_TIMEOUT, stream.read_chunk(1, true))
                .await
                .map_err(|_| anyhow!("timed out reading a server critical stream type"))??
                .ok_or_else(|| anyhow!("server closed a critical stream before its type"))?;
            if let Some(stream_type) = chunk.bytes.first() {
                break u64::from(*stream_type);
            }
        };
        if stream_type == STREAM_QPACK_DECODER {
            return Ok((stream, held_streams));
        }
        held_streams.push(stream);
    }
}

async fn wait_for_qpack_section_ack(decoder: &mut quinn::RecvStream) -> Result<()> {
    loop {
        let instruction = loop {
            let chunk = timeout(TEST_TIMEOUT, decoder.read_chunk(1, true))
                .await
                .map_err(|_| anyhow!("timed out waiting for QPACK section acknowledgement"))??
                .ok_or_else(|| {
                    anyhow!("server closed QPACK decoder stream before acknowledgement")
                })?;
            if let Some(instruction) = chunk.bytes.first() {
                break *instruction;
            }
        };
        if instruction == 0x80 {
            return Ok(());
        }
        if instruction & 0x80 != 0 {
            return Err(anyhow!(
                "unexpected QPACK section acknowledgement: {instruction:#x}"
            ));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extended_connect_waits_for_delayed_settings_before_datagram_admission() -> Result<()> {
    let (addr, client_config, server_task) = start_server(DelayedSettingsDatagramHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;

    // Keep the client's control stream open but withhold SETTINGS. Dynamic
    // QPACK gives us a protocol-level acknowledgement that the server decoded
    // the extended CONNECT HEADERS before we release those settings.
    let mut control = connection.open_uni().await?;
    control.write_all(&[0]).await?;
    let mut encoder = connection.open_uni().await?;
    encoder.write_all(&[STREAM_QPACK_ENCODER as u8]).await?;
    encoder
        .write_all(&build_dynamic_encoder_instructions("dynamic-value"))
        .await?;
    let mut client_decoder = connection.open_uni().await?;
    client_decoder
        .write_all(&[STREAM_QPACK_DECODER as u8])
        .await?;

    let (mut send, mut recv) = connection.open_bi().await?;
    let stream_id: u64 = send.id().into();
    let headers = build_dynamic_extended_connect_headers(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;

    let (mut server_decoder, _held_server_streams) =
        accept_server_qpack_decoder_stream(&connection).await?;
    wait_for_qpack_section_ack(&mut server_decoder).await?;

    let mut settings = Vec::new();
    push_varint(&mut settings, SETTING_ENABLE_CONNECT_PROTOCOL);
    push_varint(&mut settings, 1);
    push_varint(&mut settings, SETTING_H3_DATAGRAM);
    push_varint(&mut settings, 1);
    write_frame_raw(&mut control, FRAME_SETTINGS, &settings).await?;

    let (frame_type, _) =
        read_frame_raw(&mut recv, "extended CONNECT response after SETTINGS").await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    let payload = b"datagram-after-settings";
    let mut datagram = Vec::new();
    push_varint(&mut datagram, stream_id / 4);
    datagram.extend_from_slice(payload);
    connection.send_datagram(Bytes::from(datagram))?;
    let echoed = timeout(TEST_TIMEOUT, connection.read_datagram())
        .await
        .map_err(|_| anyhow!("timed out waiting for delayed-SETTINGS datagram echo"))??;
    let (context, prefix_len) = read_varint(echoed.as_ref())?;
    assert_eq!(context, stream_id / 4);
    assert_eq!(&echoed[prefix_len..], payload);

    send.finish()?;
    assert!(
        timeout(TEST_TIMEOUT, recv.read_chunk(1, true))
            .await??
            .is_none()
    );

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_frame_before_request_headers_is_ignored() -> Result<()> {
    let (addr, client_config, server_task) = start_server(HeadOnlyHandler {
        read_timeout: TEST_TIMEOUT,
    })
    .await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    let (mut send, mut recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, 0x21, b"grease").await?;
    let headers = build_head_request_headers(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    let (frame_type, _) = read_frame_raw(&mut recv, "response after unknown frame").await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[derive(Clone)]
struct ResponseLengthMismatchHandler {
    release_body: Arc<tokio::sync::Notify>,
}

impl RequestHandler for ResponseLengthMismatchHandler {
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
        let mismatch = request.head.uri().path();
        if !matches!(mismatch, "/short" | "/trailers" | "/overflow") {
            return Err(anyhow!("unexpected mismatch-test path: {mismatch}").into());
        }
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_LENGTH, "4")
            .body(())?;
        stream.send_response_head(&response).await?;
        stream.send_data(Bytes::from_static(b"abc")).await?;

        // Let the client consume the valid prefix before ending short,
        // sending trailers early, or attempting to exceed the declared length.
        self.release_body.notified().await;
        let result = match mismatch {
            "/short" => stream.finish().await,
            "/trailers" => stream.send_trailers(&http::HeaderMap::new()).await,
            "/overflow" => stream.send_data(Bytes::from_static(b"de")).await,
            _ => unreachable!("mismatch path was checked"),
        };
        if result.is_err() {
            Ok(())
        } else {
            Err(anyhow!("qpx-h3 accepted a response Content-Length mismatch").into())
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_content_length_mismatch_resets_with_h3_message_error() -> Result<()> {
    let release_body = Arc::new(tokio::sync::Notify::new());
    let handler = ResponseLengthMismatchHandler {
        release_body: release_body.clone(),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (endpoint, connection) = connect_client(addr, client_config).await?;
    let session =
        qpx_h3::ClientSession::new(endpoint, connection, Settings::default(), TEST_TIMEOUT).await?;

    for path in ["/short", "/trailers", "/overflow"] {
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://localhost{path}"))
            .body(())?;
        let mut client_stream = session.open_request_stream(request, TEST_TIMEOUT).await?;
        client_stream.request_stream.finish().await?;
        let response = timeout(
            TEST_TIMEOUT,
            client_stream.request_stream.recv_response_head(),
        )
        .await??
        .ok_or_else(|| anyhow!("response closed before headers"))?;
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()[http::header::CONTENT_LENGTH], "4");

        let prefix = timeout(TEST_TIMEOUT, client_stream.request_stream.recv_data())
            .await??
            .ok_or_else(|| anyhow!("response closed before the valid body prefix"))?;
        assert_eq!(prefix, Bytes::from_static(b"abc"));
        release_body.notify_one();

        let err = timeout(TEST_TIMEOUT, client_stream.request_stream.recv_data())
            .await?
            .expect_err("mismatched response body must reset the stream");
        let is_message_error_reset = match &err {
            qpx_h3::H3Error::Read(quinn::ReadError::Reset(code)) => {
                u64::from(*code) == H3_MESSAGE_ERROR
            }
            qpx_h3::H3Error::Io(error) => error
                .get_ref()
                .and_then(|source| source.downcast_ref::<quinn::ReadError>())
                .is_some_and(|read_error| {
                    matches!(read_error, quinn::ReadError::Reset(code)
                        if u64::from(*code) == H3_MESSAGE_ERROR)
                }),
            _ => false,
        };
        assert!(
            is_message_error_reset,
            "expected H3_MESSAGE_ERROR, got {err:?}"
        );
    }

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[derive(Clone, Default)]
struct RequestBodyUnderflowHandler;

impl RequestHandler for RequestBodyUnderflowHandler {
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
        mut stream: RequestStream,
    ) -> H3Result<()> {
        while stream.recv_data().await?.is_some() {}
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_fin_inside_request_frame_closes_with_h3_frame_error() -> Result<()> {
    // A blocked QPACK section must still notice truncation.
    let mut blocked = Vec::new();
    push_varint(&mut blocked, FRAME_HEADERS);
    push_varint(&mut blocked, 100 * 1024);
    encode_header_prefix(&mut blocked, 1, 1);
    blocked.resize(blocked.len() + 8 * 1024, 0);

    // Before HEADERS, both type and length can be cut short. After HEADERS,
    // the streaming reader must also distinguish a partial frame from EOF.
    for (after_head, partial) in [
        (false, &[0x40][..]),
        (false, &[FRAME_HEADERS as u8]),
        (false, &[0x21, 2, 0]),
        (false, blocked.as_slice()),
        (true, &[FRAME_DATA as u8, 0x40]),
        (true, &[FRAME_DATA as u8, 4, 1, 2, 3]),
        (true, &[0x21, 4, 1, 2, 3]),
        (true, &[FRAME_HEADERS as u8, 3, 0, 0]),
    ] {
        let (addr, client_config, server_task) = start_server(RequestBodyUnderflowHandler).await?;
        let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
        open_client_control_stream(&connection).await?;
        open_client_qpack_streams(&connection).await?;
        let authority = format!("localhost:{}", addr.port());
        let (mut send, _recv) = connection.open_bi().await?;
        if after_head {
            write_frame_raw(
                &mut send,
                FRAME_HEADERS,
                &build_head_request_headers(&authority),
            )
            .await?;
        }
        send.write_all(partial).await?;
        send.finish()?;

        let close = timeout(TEST_TIMEOUT, connection.closed()).await?;
        server_task.abort();
        let _ = server_task.await;
        match close {
            quinn::ConnectionError::ApplicationClosed(reason) => {
                assert_eq!(u64::from(reason.error_code), H3_FRAME_ERROR);
            }
            other => {
                return Err(anyhow!(
                    "expected H3_FRAME_ERROR connection close, got {other:?}"
                ));
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_content_length_underflow_at_fin_resets_with_h3_message_error() -> Result<()> {
    let (addr, client_config, server_task) = start_server(RequestBodyUnderflowHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    let authority = format!("localhost:{}", addr.port());
    let mut headers = Vec::new();
    encode_prefixed_int(&mut headers, 8, 0, 0);
    encode_prefixed_int(&mut headers, 7, 0, 0);
    encode_prefixed_int(&mut headers, 6, 0b11, 20); // Static :method POST.
    headers.extend_from_slice(&build_head_request_headers(&authority)[3..]);
    encode_prefixed_int(&mut headers, 4, 0b0101, 4); // Static content-length name.
    encode_string(&mut headers, 8, 0, b"4");

    // Include the headers-only HEADERS+FIN shape as well as a partial DATA
    // body; both must be rejected as malformed when the body reader reaches EOF.
    for (case, body) in [("headers-only", None), ("partial body", Some(&b"abc"[..]))] {
        let (mut send, mut recv) = connection.open_bi().await?;
        write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
        if let Some(body) = body {
            write_frame_raw(&mut send, FRAME_DATA, body).await?;
        }
        send.finish()?;

        let response = timeout(TEST_TIMEOUT, recv.read_chunk(usize::MAX, true)).await;
        match response? {
            Err(quinn::ReadError::Reset(code)) => {
                assert_eq!(u64::from(code), H3_MESSAGE_ERROR);
            }
            other => {
                return Err(anyhow!(
                    "expected H3_MESSAGE_ERROR reset for {case} request, got {other:?}"
                ));
            }
        }
    }
    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[derive(Clone, Default)]
struct DrainAndRespondHandler;

impl RequestHandler for DrainAndRespondHandler {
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
        mut stream: RequestStream,
    ) -> H3Result<()> {
        while stream.recv_data().await?.is_some() {}
        let response = http::Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body(())?;
        stream.send_response_head(&response).await?;
        stream.finish().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_content_length_overflow_with_open_send_resets_with_h3_message_error() -> Result<()>
{
    let (addr, client_config, server_task) = start_server(DrainAndRespondHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    let authority = format!("localhost:{}", addr.port());
    let mut headers = Vec::new();
    encode_prefixed_int(&mut headers, 8, 0, 0);
    encode_prefixed_int(&mut headers, 7, 0, 0);
    encode_prefixed_int(&mut headers, 6, 0b11, 20); // Static :method POST.
    headers.extend_from_slice(&build_head_request_headers(&authority)[3..]);
    encode_prefixed_int(&mut headers, 4, 0b0101, 4); // Static content-length name.
    encode_string(&mut headers, 8, 0, b"4");

    let (mut send, mut recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    write_frame_raw(&mut send, FRAME_DATA, b"abcde").await?;
    // Keep the send half open: the decoded overrun must still abort the
    // message stream instead of waiting for a FIN or closing the connection.
    match timeout(TEST_TIMEOUT, recv.read_chunk(usize::MAX, true)).await? {
        Err(quinn::ReadError::Reset(code)) => {
            assert_eq!(u64::from(code), H3_MESSAGE_ERROR);
        }
        other => return Err(anyhow!("expected H3_MESSAGE_ERROR reset, got {other:?}")),
    }
    let stopped = timeout(TEST_TIMEOUT, send.stopped()).await??;
    assert_eq!(
        stopped.map(u64::from),
        Some(H3_MESSAGE_ERROR),
        "open request must observe H3_MESSAGE_ERROR STOP_SENDING"
    );
    assert!(
        connection.close_reason().is_none(),
        "stream overflow must not close the connection"
    );

    let (mut next_send, mut next_recv) = connection.open_bi().await?;
    let next_headers = build_head_request_headers(&authority);
    write_frame_raw(&mut next_send, FRAME_HEADERS, &next_headers).await?;
    next_send.finish()?;
    let (frame_type, _) = read_frame_raw(&mut next_recv, "response after overflow").await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

type TrailerObservation = std::result::Result<(Vec<u8>, String), String>;

enum TrailerRecv<'a> {
    Combined(&'a mut RequestStream),
    Split(&'a mut qpx_h3::RequestRecvStream),
}

impl TrailerRecv<'_> {
    async fn recv_data(&mut self) -> H3Result<Option<Bytes>> {
        match self {
            Self::Combined(stream) => stream.recv_data().await,
            Self::Split(recv) => recv.recv_data().await,
        }
    }

    async fn recv_trailers(&mut self) -> H3Result<Option<http::HeaderMap>> {
        match self {
            Self::Combined(stream) => stream.recv_trailers().await,
            Self::Split(recv) => recv.recv_trailers().await,
        }
    }
}

#[derive(Clone)]
struct TrailerBodyHandler {
    split: bool,
    observed: Arc<Mutex<Option<oneshot::Sender<TrailerObservation>>>>,
}

async fn drain_body_and_read_trailers(
    mut recv: TrailerRecv<'_>,
    observed: &Arc<Mutex<Option<oneshot::Sender<TrailerObservation>>>>,
) -> H3Result<()> {
    let outcome: anyhow::Result<(Vec<u8>, String)> = async {
        let mut body = Vec::new();
        while body.len() < 3 {
            match recv
                .recv_data()
                .await
                .map_err(|err| anyhow!(err.to_string()))?
            {
                Some(chunk) => body.extend_from_slice(&chunk),
                None => break,
            }
        }
        let trailers = recv
            .recv_trailers()
            .await
            .map_err(|err| anyhow!(err.to_string()))?
            .ok_or_else(|| anyhow!("missing trailing HEADERS"))?;
        let value = trailers
            .get("x-end")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| anyhow!("missing x-end trailer"))?;
        if body.as_slice() != b"abc" {
            return Err(anyhow!("unexpected request body: {body:?}"));
        }
        if value != "ok" {
            return Err(anyhow!("unexpected x-end trailer: {value}"));
        }
        Ok((body, value.to_string()))
    }
    .await;

    if let Some(tx) = observed.lock().await.take() {
        let _ = tx.send(
            outcome
                .as_ref()
                .map(|(body, value)| (body.clone(), value.clone()))
                .map_err(|err| err.to_string()),
        );
    }
    outcome.map(|_| ()).map_err(Into::into)
}

impl RequestHandler for TrailerBodyHandler {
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
        assert_eq!(request.head.method(), http::Method::POST);
        assert_eq!(request.head.uri().path(), "/");
        let response = http::Response::builder().status(204).body(())?;
        if self.split {
            let (mut send, mut recv) = stream.split();
            drain_body_and_read_trailers(TrailerRecv::Split(&mut recv), &self.observed).await?;
            send.send_response_head(&response).await?;
            send.finish().await
        } else {
            drain_body_and_read_trailers(TrailerRecv::Combined(&mut stream), &self.observed)
                .await?;
            stream.send_response_head(&response).await?;
            stream.finish().await
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_frame_after_request_trailers_is_ignored() -> Result<()> {
    for split in [false, true] {
        let (observed_tx, observed_rx) = oneshot::channel();
        let handler = TrailerBodyHandler {
            split,
            observed: Arc::new(Mutex::new(Some(observed_tx))),
        };
        let (addr, client_config, server_task) = start_server(handler).await?;
        let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
        open_client_control_stream(&connection).await?;
        open_client_qpack_streams(&connection).await?;

        let authority = format!("localhost:{}", addr.port());
        let mut headers = Vec::new();
        encode_prefixed_int(&mut headers, 8, 0, 0);
        encode_prefixed_int(&mut headers, 7, 0, 0);
        encode_prefixed_int(&mut headers, 6, 0b11, 20); // Static :method POST.
        headers.extend_from_slice(&build_head_request_headers(&authority)[3..]);
        encode_prefixed_int(&mut headers, 4, 0b0101, 4); // Static content-length name.
        encode_string(&mut headers, 8, 0, b"3");

        let mut trailers = Vec::new();
        encode_prefixed_int(&mut trailers, 8, 0, 0);
        encode_prefixed_int(&mut trailers, 7, 0, 0);
        encode_string(&mut trailers, 4, 0b0010, b"x-end");
        encode_string(&mut trailers, 8, 0, b"ok");

        let (mut send, mut recv) = connection.open_bi().await?;
        write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
        write_frame_raw(&mut send, FRAME_DATA, b"abc").await?;
        write_frame_raw(&mut send, FRAME_HEADERS, &trailers).await?;
        write_frame_raw(&mut send, 0x21, b"grease").await?;
        send.finish()?;

        let (body, trailer) = timeout(TEST_TIMEOUT, observed_rx)
            .await
            .map_err(|_| anyhow!("timed out waiting for trailer handler (split={split})"))?
            .map_err(|_| anyhow!("trailer handler dropped its result (split={split})"))?
            .map_err(|err| anyhow!("trailer handler failed (split={split}): {err}"))?;
        assert_eq!(body.as_slice(), b"abc");
        assert_eq!(trailer, "ok");

        let (frame_type, _) = read_frame_raw(&mut recv, "response after request trailers").await?;
        assert_eq!(frame_type, FRAME_HEADERS);
        let end = timeout(TEST_TIMEOUT, recv.read_chunk(4096, true))
            .await
            .map_err(|_| anyhow!("timed out waiting for clean response end"))?;
        assert!(end?.is_none(), "unexpected response bytes after HEADERS");

        server_task.abort();
        let _ = server_task.await;
    }
    Ok(())
}

#[derive(Clone)]
struct BodyCollectHandler {
    observed: Arc<Mutex<Option<oneshot::Sender<Vec<u8>>>>>,
}

impl RequestHandler for BodyCollectHandler {
    fn settings(&self) -> Settings {
        Settings {
            read_timeout: TEST_TIMEOUT,
            max_request_body_bytes: 4,
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        mut stream: RequestStream,
    ) -> H3Result<()> {
        let mut body = Vec::new();
        while let Some(chunk) = stream.recv_data().await? {
            body.extend_from_slice(&chunk);
        }
        if let Some(tx) = self.observed.lock().await.take() {
            let _ = tx.send(body);
        }
        let response = http::Response::builder().status(204).body(())?;
        stream.send_response_head(&response).await?;
        stream.finish().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_frame_between_data_frames_is_not_counted_as_body() -> Result<()> {
    // Regression shape of CVE-2026-95101: skipped unknown-frame bytes must
    // never enter DATA accounting, even when the unknown frame is split
    // across writes between two DATA frames at the body-size boundary.
    let (observed_tx, observed_rx) = oneshot::channel();
    let handler = BodyCollectHandler {
        observed: Arc::new(Mutex::new(Some(observed_tx))),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    let authority = format!("localhost:{}", addr.port());
    let mut headers = Vec::new();
    encode_prefixed_int(&mut headers, 8, 0, 0);
    encode_prefixed_int(&mut headers, 7, 0, 0);
    encode_prefixed_int(&mut headers, 6, 0b11, 20); // Static :method POST.
    headers.extend_from_slice(&build_head_request_headers(&authority)[3..]);
    encode_prefixed_int(&mut headers, 4, 0b0101, 4); // Static content-length name.
    encode_string(&mut headers, 8, 0, b"4");

    let (mut send, mut recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    write_frame_raw(&mut send, FRAME_DATA, b"ab").await?;

    let mut unknown_head = Vec::new();
    push_varint(&mut unknown_head, 0x21);
    push_varint(&mut unknown_head, 13);
    unknown_head.extend_from_slice(b"grease-");
    send.write_all(&unknown_head).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    send.write_all(b"grease").await?;

    write_frame_raw(&mut send, FRAME_DATA, b"cd").await?;
    send.finish()?;

    let body = timeout(TEST_TIMEOUT, observed_rx)
        .await
        .map_err(|_| anyhow!("timed out waiting for body collection"))?
        .map_err(|_| anyhow!("body collector dropped its result"))?;
    assert_eq!(body.as_slice(), b"abcd");

    let (frame_type, _) = read_frame_raw(&mut recv, "response after unknown frame").await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_qpack_request_reaches_handler() -> Result<()> {
    let (seen_tx, seen_rx) = oneshot::channel();
    let handler = DynamicHeaderHandler {
        seen: Arc::new(Mutex::new(Some(seen_tx))),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;

    send_dynamic_qpack_request(&connection, &format!("localhost:{}", addr.port())).await?;

    let header = timeout(TEST_TIMEOUT, seen_rx)
        .await
        .map_err(|_| anyhow!("timed out waiting for dynamic QPACK request"))??;
    assert_eq!(header, "dynamic-value");

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_qpack_insert_during_headers_completion_wakes_request() -> Result<()> {
    let (seen_tx, seen_rx) = oneshot::channel();
    let handler = DynamicHeaderHandler {
        seen: Arc::new(Mutex::new(Some(seen_tx))),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;

    let mut encoder = connection.open_uni().await?;
    encoder.write_all(&[STREAM_QPACK_ENCODER as u8]).await?;
    let mut _decoder = connection.open_uni().await?;
    _decoder.write_all(&[STREAM_QPACK_DECODER as u8]).await?;

    let authority = format!("localhost:{}", addr.port());
    let headers = build_dynamic_request_headers(&authority);
    let mut frame_prefix = Vec::new();
    push_varint(&mut frame_prefix, FRAME_HEADERS);
    push_varint(&mut frame_prefix, headers.len() as u64);
    frame_prefix.extend_from_slice(&headers[..2]);
    let (mut send, _) = connection.open_bi().await?;
    send.write_all(&frame_prefix).await?;

    // The blocked prefix is now waiting for the rest of the field section.
    // Insert the referenced entry before those bytes complete the frame.
    tokio::time::sleep(Duration::from_millis(100)).await;
    encoder
        .write_all(&build_dynamic_encoder_instructions("dynamic-value"))
        .await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    send.write_all(&headers[2..]).await?;
    send.finish()?;

    let header = timeout(TEST_TIMEOUT, seen_rx)
        .await
        .map_err(|_| anyhow!("timed out after QPACK insert during HEADERS completion"))??;
    assert_eq!(header, "dynamic-value");

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_response_data_is_rejected_by_server_stream() -> Result<()> {
    let (addr, client_config, server_task) = start_server(HeadBodyAttemptHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    let (mut send, mut recv) = connection.open_bi().await?;

    let headers = build_head_request_headers(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    let mut frame_buf = Vec::new();
    let (frame_type, _) =
        read_frame_raw_buffered(&mut recv, "HEAD response", &mut frame_buf).await?;
    assert_eq!(frame_type, FRAME_HEADERS);

    let next = loop {
        if !frame_buf.is_empty() {
            let (frame_type, _) =
                read_frame_raw_buffered(&mut recv, "HEAD response end", &mut frame_buf).await?;
            break Some(frame_type);
        }
        let next = timeout(TEST_TIMEOUT, recv.read_chunk(4096, true)).await;
        match next {
            Ok(Ok(Some(chunk))) if !chunk.bytes.is_empty() => {
                frame_buf.extend_from_slice(chunk.bytes.as_ref());
            }
            Ok(Ok(Some(_))) => continue,
            Ok(Ok(None)) => break None,
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => return Err(anyhow!("timed out waiting for HEAD response end")),
        }
    };
    if let Some(frame_type) = next {
        assert_ne!(frame_type, FRAME_DATA, "HEAD response must not send DATA");
    }

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn data_before_request_headers_closes_connection_with_h3_frame_unexpected() -> Result<()> {
    let (addr, client_config, server_task) = start_server(ExtendedEchoHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    let (mut send, _recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, FRAME_DATA, &[]).await?;
    match timeout(TEST_TIMEOUT, connection.closed()).await? {
        quinn::ConnectionError::ApplicationClosed(reason) => {
            assert_eq!(u64::from(reason.error_code), H3_FRAME_UNEXPECTED);
        }
        other => return Err(anyhow!("expected H3_FRAME_UNEXPECTED close, got {other:?}")),
    }

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_fin_before_initial_headers_resets_with_h3_request_incomplete() -> Result<()> {
    let (addr, client_config, server_task) = start_server(ExtendedEchoHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    send.finish()?;
    match timeout(TEST_TIMEOUT, recv.read_chunk(usize::MAX, true)).await? {
        Err(quinn::ReadError::Reset(code)) => {
            assert_eq!(u64::from(code), H3_REQUEST_INCOMPLETE);
        }
        other => {
            return Err(anyhow!(
                "expected H3_REQUEST_INCOMPLETE reset, got {other:?}"
            ));
        }
    }
    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extended_connect_is_rejected_when_server_setting_disabled() -> Result<()> {
    let (addr, client_config, server_task) = start_server(ExtendedConnectDisabledHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    let (mut send, mut recv) = connection.open_bi().await?;

    let headers = build_extended_connect_headers(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    match recv.read_chunk(usize::MAX, true).await {
        Err(quinn::ReadError::Reset(code)) => {
            assert_eq!(u64::from(code), H3_SETTINGS_ERROR);
        }
        other => {
            return Err(anyhow!("expected H3_SETTINGS_ERROR reset, got {other:?}"));
        }
    }

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extended_connect_rejects_malformed_content_length() -> Result<()> {
    let (addr, client_config, server_task) = start_server(ExtendedEchoHandler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    let (mut send, mut recv) = connection.open_bi().await?;

    let headers =
        build_extended_connect_headers_with_content_lengths(&format!("localhost:{}", addr.port()));
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    match recv.read_chunk(usize::MAX, true).await {
        Err(quinn::ReadError::Reset(code)) => {
            assert_eq!(u64::from(code), H3_MESSAGE_ERROR);
        }
        other => {
            return Err(anyhow!("expected H3_MESSAGE_ERROR reset, got {other:?}"));
        }
    }

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[derive(Clone)]
struct OwnedIngressHandler {
    seen: Arc<Mutex<Option<oneshot::Sender<qpx_core::http_message::Request<()>>>>>,
}

impl RequestHandler for OwnedIngressHandler {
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
        if let Some(tx) = self.seen.lock().await.take() {
            let _ = tx.send(request.head);
        }
        stream
            .send_response_head(&http::Response::builder().status(204).body(())?)
            .await?;
        stream.finish().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn literal_empty_final_header_reaches_handler() -> Result<()> {
    use qpx_core::http_message::OrdinaryHeaderName;

    let (seen_tx, seen_rx) = oneshot::channel();
    let handler = OwnedIngressHandler {
        seen: Arc::new(Mutex::new(Some(seen_tx))),
    };
    let (addr, client_config, server_task) = start_server(handler).await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    let authority = format!("localhost:{}", addr.port());
    let mut headers = build_head_request_headers(&authority);
    encode_string(&mut headers, 4, 0b0010, b"x-empty");
    encode_string(&mut headers, 8, 0, b"");
    let (mut send, mut recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;

    assert_eq!(
        read_frame_raw(&mut recv, "empty literal response").await?.0,
        FRAME_HEADERS
    );
    let head = timeout(TEST_TIMEOUT, seen_rx).await??;
    let name = OrdinaryHeaderName::try_from("x-empty")?;
    assert_eq!(
        head.headers()
            .get_all(&name)
            .map(|value| value.as_bytes())
            .collect::<Vec<_>>(),
        vec![b"".as_slice()]
    );

    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decoded_qpack_fields_reach_owned_handler_without_coalescing() -> Result<()> {
    use qpx_core::http_message::OrdinaryHeaderName;

    // Exercise literal names, static name references, and both relative and
    // post-base dynamic name references, with per-occurrence never-index bits.
    for base in [0, 1] {
        let (seen_tx, seen_rx) = oneshot::channel();
        let handler = OwnedIngressHandler {
            seen: Arc::new(Mutex::new(Some(seen_tx))),
        };
        let (addr, client_config, server_task) = start_server(handler).await?;
        let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
        open_client_control_stream(&connection).await?;

        let mut encoder = connection.open_uni().await?;
        let mut instructions = vec![];
        push_varint(&mut instructions, STREAM_QPACK_ENCODER);
        instructions.extend_from_slice(&build_dynamic_encoder_instructions("table-value"));
        encoder.write_all(&instructions).await?;

        let authority = format!("localhost:{}", addr.port());
        let mut headers = vec![];
        encode_header_prefix(&mut headers, 1, base);
        // Reuse HEAD pseudo-fields, but replace its empty dynamic prefix.
        headers.extend_from_slice(&build_head_request_headers(&authority)[2..]);
        // Literal Cookie name with N=1, then both static name N values.
        encode_string(&mut headers, 4, 0b0011, b"cookie");
        encode_string(&mut headers, 8, 0, b"a=1");
        encode_prefixed_int(&mut headers, 4, if base == 0 { 0b0111 } else { 0b0101 }, 5);
        encode_string(&mut headers, 8, 0, b"b=2");
        // Duplicate Content-Length values must survive this boundary as fields.
        for value in [b"000".as_slice(), b"0".as_slice()] {
            encode_prefixed_int(&mut headers, 4, 0b0101, 4);
            encode_string(&mut headers, 8, 0, value);
        }
        for (value, sensitive) in [(b" first ".as_slice(), false), (b"second".as_slice(), true)] {
            if base == 0 {
                encode_prefixed_int(&mut headers, 3, u8::from(sensitive), 0);
            } else {
                encode_prefixed_int(&mut headers, 4, 0b0100 | (u8::from(sensitive) << 1), 0);
            }
            encode_string(&mut headers, 8, 0, value);
        }
        let (mut send, mut recv) = connection.open_bi().await?;
        write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
        send.finish()?;
        let head = timeout(TEST_TIMEOUT, seen_rx).await??;
        assert_eq!(head.version(), http::Version::HTTP_3);
        assert_eq!(head.method(), http::Method::HEAD);
        assert_eq!(head.uri().authority().unwrap().as_str(), authority);
        assert_eq!(head.uri().path(), "/");
        assert_eq!(head.headers().field_count(), 6);
        assert_eq!(head.headers().declared_content_length(), Ok(Some(0)));
        for (name, expected) in [
            (
                "cookie",
                vec![(b"a=1".as_slice(), true), (b"b=2".as_slice(), base == 0)],
            ),
            (
                "x-dynamic",
                vec![(b" first ".as_slice(), false), (b"second".as_slice(), true)],
            ),
        ] {
            let name = OrdinaryHeaderName::try_from(name)?;
            assert_eq!(
                head.headers()
                    .get_all(&name)
                    .map(|v| (v.as_bytes(), v.is_sensitive()))
                    .collect::<Vec<_>>(),
                expected
            );
        }
        assert_eq!(
            read_frame_raw(&mut recv, "owned ingress response").await?.0,
            FRAME_HEADERS
        );
        server_task.abort();
        let _ = server_task.await;
    }
    Ok(())
}

const AGE_CAP_DURATION: Duration = Duration::from_secs(2);
const AGE_CAP_REQUEST_LEAD: Duration = Duration::from_millis(800);
const AGE_CAP_RESPONSE_DELAY: Duration = Duration::from_millis(900);

#[derive(Clone)]
struct AgeCapHandler {
    response_delay: Duration,
    age_started: Option<Arc<OnceLock<Instant>>>,
}

impl RequestHandler for AgeCapHandler {
    fn settings(&self) -> Settings {
        if let Some(age_started) = &self.age_started {
            let _ = age_started.set(Instant::now());
        }
        Settings {
            read_timeout: TEST_TIMEOUT,
            max_connection_duration: Some(AGE_CAP_DURATION),
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        mut stream: RequestStream,
    ) -> H3Result<()> {
        if !self.response_delay.is_zero() {
            tokio::time::sleep(self.response_delay).await;
        }
        let response = http::Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body(())?;
        stream.send_response_head(&response).await?;
        stream.finish().await
    }
}

async fn age_cap_head_request(
    connection: &quinn::Connection,
    authority: &str,
) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let headers = build_head_request_headers(authority);
    let (mut send, recv) = connection.open_bi().await?;
    write_frame_raw(&mut send, FRAME_HEADERS, &headers).await?;
    send.finish()?;
    Ok((send, recv))
}

fn assert_graceful_no_error(err: quinn::ConnectionError) -> Result<()> {
    match err {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                u64::from(close.error_code),
                0x100,
                "age expiry must close gracefully with H3_NO_ERROR"
            );
            Ok(())
        }
        other => Err(anyhow!(
            "expected graceful H3_NO_ERROR close, got {other:?}"
        )),
    }
}

// Opt-in `Settings::max_connection_duration`: expiry never interrupts an
// in-flight stream; no new stream is accepted and the connection then closes
// gracefully with H3_NO_ERROR.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_age_cap_drains_in_flight_then_closes() -> Result<()> {
    let age_started = Arc::new(OnceLock::new());
    let (addr, client_config, server_task) = start_server(AgeCapHandler {
        response_delay: AGE_CAP_RESPONSE_DELAY,
        age_started: Some(age_started.clone()),
    })
    .await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    // Send 800 ms before the accept-side deadline. Its 900 ms response
    // completes about 100 ms into the server's one-second drain grace, while
    // leaving over a second for handshake and critical-stream setup.
    let age_started = age_started
        .get()
        .copied()
        .ok_or_else(|| anyhow!("age-cap clock was not started"))?;
    let request_at = age_started + AGE_CAP_DURATION - AGE_CAP_REQUEST_LEAD;
    tokio::time::sleep_until(tokio::time::Instant::from_std(request_at)).await;

    let authority = format!("localhost:{}", addr.port());
    let (_send, mut recv) = age_cap_head_request(&connection, &authority).await?;
    let (frame_type, _) = timeout(
        TEST_TIMEOUT,
        read_frame_raw(&mut recv, "slow age-cap response"),
    )
    .await
    .map_err(|_| anyhow!("timed out waiting for slow age-cap response"))??;
    assert_eq!(frame_type, FRAME_HEADERS);

    // No new stream may be served after expiry: the second stream must never
    // receive a response. The graceful close may already have landed (open
    // fails) or may land while the stream is pending (read fails); both prove
    // the stream was not served.
    match age_cap_head_request(&connection, &authority).await {
        Err(_) => {}
        Ok((_send2, mut recv2)) => {
            let second = timeout(
                Duration::from_secs(5),
                read_frame_raw(&mut recv2, "post-expiry stream"),
            )
            .await;
            if let Ok(Ok((frame_type, _))) = second {
                return Err(anyhow!(
                    "expired connection accepted a new stream (frame {frame_type:#x})"
                ));
            }
        }
    }

    let err = timeout(TEST_TIMEOUT, connection.closed())
        .await
        .map_err(|_| anyhow!("timed out waiting for age-cap close"))?;
    assert_graceful_no_error(err)?;
    timeout(TEST_TIMEOUT, server_task)
        .await
        .map_err(|_| anyhow!("timed out waiting for age-cap server return"))?
        .map_err(|err| anyhow!("age-cap server task failed: {err}"))??;
    Ok(())
}

// Idle connections close at the age cap without a new request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_age_cap_closes_idle() -> Result<()> {
    let (addr, client_config, server_task) = start_server(AgeCapHandler {
        response_delay: Duration::ZERO,
        age_started: None,
    })
    .await?;
    let (_client_endpoint, connection) = connect_client(addr, client_config).await?;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;

    let authority = format!("localhost:{}", addr.port());
    let (_send, mut recv) = age_cap_head_request(&connection, &authority).await?;
    let (frame_type, _) = timeout(
        TEST_TIMEOUT,
        read_frame_raw(&mut recv, "idle age-cap response"),
    )
    .await
    .map_err(|_| anyhow!("timed out waiting for idle age-cap response"))??;
    assert_eq!(frame_type, FRAME_HEADERS);

    // Send nothing more: expiry during the idle wait must close gracefully.
    let err = timeout(TEST_TIMEOUT, connection.closed())
        .await
        .map_err(|_| anyhow!("timed out waiting for idle age-cap close"))?;
    assert_graceful_no_error(err)?;
    timeout(TEST_TIMEOUT, server_task)
        .await
        .map_err(|_| anyhow!("timed out waiting for idle age-cap server return"))?
        .map_err(|err| anyhow!("idle age-cap server task failed: {err}"))??;
    Ok(())
}

#[derive(Clone)]
struct HandshakeStallHandler {
    served: Arc<AtomicBool>,
}

impl RequestHandler for HandshakeStallHandler {
    fn settings(&self) -> Settings {
        Settings {
            read_timeout: TEST_TIMEOUT,
            max_connection_duration: Some(CAP_HANDSHAKE_STALL),
            ..Default::default()
        }
    }

    async fn handle_request(
        &self,
        _request: Request,
        _conn: ConnectionInfo,
        mut stream: RequestStream,
    ) -> H3Result<()> {
        self.served.store(true, Ordering::SeqCst);
        let response = http::Response::builder()
            .status(http::StatusCode::NO_CONTENT)
            .body(())?;
        stream.send_response_head(&response).await?;
        stream.finish().await
    }
}

const CAP_HANDSHAKE_STALL: Duration = Duration::from_secs(2);
const STALL_HANDSHAKE: Duration = Duration::from_secs(4);

// Opt-in `Settings::max_connection_duration`: a handshake stalled past the
// cap grants no second full cap. The accept-side deadline fires first, so the
// server drops the handshake and returns without serving anything.
//
// Determinism note: the QUIC handshake cannot be stalled deterministically
// through this harness (no packet-control hooks; retransmit timing is
// quinn-internal), so the stall is simulated by polling the server future
// once -- capturing the accept-side start, arming the absolute deadline and
// driving the handshake to pending -- then withholding further polls well
// past the cap. Pre-fix code computes the remaining time up front but only
// arms the timer after the handshake plus setup, so the stalled handshake
// would grant another full cap and serve the waiting request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_age_cap_handshake_stall_serves_nothing() -> Result<()> {
    let served = Arc::new(AtomicBool::new(false));
    let handler = HandshakeStallHandler {
        served: served.clone(),
    };
    // The constants must match the handler's `Settings::max_connection_duration`.
    assert_eq!(
        handler.settings().max_connection_duration,
        Some(CAP_HANDSHAKE_STALL)
    );
    let (server_config, client_config) = build_tls_configs()?;
    let endpoint = quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let addr = endpoint.local_addr()?;

    // The client starts the handshake immediately so its Initials are in
    // flight before the server future is first polled.
    let mut client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    client_endpoint.set_default_client_config(client_config);
    let client_connecting = client_endpoint.connect(addr, "localhost")?;

    let incoming = timeout(TEST_TIMEOUT, endpoint.accept())
        .await
        .map_err(|_| anyhow!("timed out waiting for inbound QUIC connection"))?
        .ok_or_else(|| anyhow!("server endpoint closed before accept"))?;
    let mut server_task = Box::pin(qpx_h3::serve_connection(
        incoming,
        addr.port(),
        Arc::from("e2e-test"),
        handler,
    ));
    // First poll only: captures the accept-side start, arms the absolute
    // deadline and drives the handshake to pending.
    poll_fn(|cx| {
        let _ = server_task.as_mut().poll(cx);
        Poll::Ready(())
    })
    .await;

    // The client handshake completes against the single server flight while
    // the server future sits unpolled; its request then waits server-side.
    let connection = timeout(TEST_TIMEOUT, client_connecting)
        .await
        .map_err(|_| anyhow!("timed out establishing stalled QUIC client connection"))??;
    open_client_control_stream(&connection).await?;
    open_client_qpack_streams(&connection).await?;
    let authority = format!("localhost:{}", addr.port());
    let (_send, mut recv) = age_cap_head_request(&connection, &authority).await?;

    // Stall the handshake well past the cap without polling the server.
    tokio::time::sleep(STALL_HANDSHAKE).await;

    // Resume: the expired deadline must win at once, and nothing may be
    // served. The read runs concurrently so a regressed server that grants a
    // fresh cap and answers the waiting request is observed.
    let (server_outcome, read_outcome) = tokio::join!(
        timeout(Duration::from_secs(10), server_task),
        timeout(TEST_TIMEOUT, read_frame_raw(&mut recv, "post-stall stream")),
    );
    server_outcome
        .map_err(|_| anyhow!("timed out waiting for stalled age-cap server return"))??;
    assert!(
        !served.load(Ordering::SeqCst),
        "handshake stalled past the cap must serve nothing"
    );
    match read_outcome {
        Err(_) | Ok(Err(_)) => {}
        Ok(Ok((frame_type, _))) => {
            return Err(anyhow!(
                "handshake stalled past the cap was served (frame {frame_type:#x})"
            ));
        }
    }

    client_endpoint.close(0u32.into(), b"done");
    endpoint.close(0u32.into(), b"done");
    Ok(())
}
