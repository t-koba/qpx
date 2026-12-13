use crate::http3::listener::scheduler::PriorityScheduler;
use crate::http3::listener::*;

#[test]
fn classify_h3_connect_kind_rejects_unknown_extended_connect_protocols() {
    assert_eq!(classify_h3_connect_kind(None), H3ConnectKind::Connect);
    assert_eq!(
        classify_h3_connect_kind(Some(::h3::ext::Protocol::CONNECT_UDP)),
        H3ConnectKind::ConnectUdp
    );
    assert_eq!(
        classify_h3_connect_kind(Some(::h3::ext::Protocol::WEB_TRANSPORT)),
        H3ConnectKind::Extended(::h3::ext::Protocol::WEB_TRANSPORT)
    );
}

#[tokio::test]
async fn grpc_deadline_error_response_passes_resolved_budget_to_send_adapter() -> Result<()> {
    let mut streaming = CountLimitSelections(Arc::new(std::sync::atomic::AtomicUsize::new(0)))
        .limits()
        .streaming;
    streaming.body_read_timeout_ms = 1_234;
    streaming.body_send_timeout_ms = 7_654;

    let response = crate::http::rpc::build_grpc_deadline_exceeded_response("grpc", None)?;
    let observed_timeout = Arc::new(std::sync::Mutex::new(None));
    let recorded_timeout = observed_timeout.clone();
    send_grpc_deadline_error_response(
        response,
        http::Method::POST,
        1024,
        streaming,
        move |response, method, max_body_bytes, send_timeout| async move {
            assert_eq!(response.status(), http::StatusCode::OK);
            assert_eq!(method, http::Method::POST);
            assert_eq!(max_body_bytes, 1024);
            *recorded_timeout.lock().unwrap() = Some(send_timeout);
            Ok(())
        },
    )
    .await?;

    assert_eq!(
        *observed_timeout.lock().unwrap(),
        Some(Duration::from_millis(7_654)),
    );
    Ok(())
}

#[test]
fn request_priority_combines_repeated_priority_fields() {
    use crate::http3::listener::scheduler::request_priority;

    let mut headers = http::HeaderMap::new();
    headers.append("priority", http::HeaderValue::from_static("u=1"));
    headers.append("priority", http::HeaderValue::from_static("i"));

    assert_eq!(
        request_priority(&headers),
        crate::http3::priority::StreamPriority {
            urgency: 1,
            incremental: true,
        }
    );
}

#[test]
fn request_priority_defaults_for_absent_or_invalid_dictionary() {
    use crate::http3::listener::scheduler::request_priority;

    let empty = http::HeaderMap::new();
    assert_eq!(
        request_priority(&empty),
        crate::http3::priority::StreamPriority::default()
    );

    let mut invalid = http::HeaderMap::new();
    invalid.append(
        "priority",
        http::HeaderValue::from_static("u=not-an-integer"),
    );
    assert_eq!(
        request_priority(&invalid),
        crate::http3::priority::StreamPriority::default()
    );
}

#[test]
fn priority_scheduler_prioritizes_urgency_and_non_incremental_work() {
    let mut scheduler = PriorityScheduler::new();
    scheduler.enqueue(
        "low",
        crate::http3::priority::StreamPriority {
            urgency: 7,
            incremental: false,
        },
    );
    scheduler.enqueue(
        "high-incremental",
        crate::http3::priority::StreamPriority {
            urgency: 0,
            incremental: true,
        },
    );
    scheduler.enqueue(
        "high",
        crate::http3::priority::StreamPriority {
            urgency: 0,
            incremental: false,
        },
    );

    assert_eq!(scheduler.next_task(), Some("high"));
    assert_eq!(scheduler.next_task(), Some("high-incremental"));
    assert_eq!(scheduler.next_task(), Some("low"));
    assert_eq!(scheduler.next_task(), None);
}

#[test]
fn priority_scheduler_orders_incremental_work_by_urgency() {
    let mut scheduler = PriorityScheduler::new();
    scheduler.enqueue(
        "u0-a",
        crate::http3::priority::StreamPriority {
            urgency: 0,
            incremental: true,
        },
    );
    scheduler.enqueue(
        "u0-b",
        crate::http3::priority::StreamPriority {
            urgency: 0,
            incremental: true,
        },
    );
    scheduler.enqueue(
        "u7",
        crate::http3::priority::StreamPriority {
            urgency: 7,
            incremental: true,
        },
    );

    assert_eq!(scheduler.next_task(), Some("u0-a"));
    assert_eq!(scheduler.next_task(), Some("u0-b"));
    assert_eq!(scheduler.next_task(), Some("u7"));
    assert_eq!(scheduler.next_task(), None);
}

#[tokio::test]
async fn priority_scheduler_selects_at_permit_release() -> Result<()> {
    use crate::http3::listener::scheduler::{
        ScheduledH3Stream, request_priority, run_priority_scheduler,
    };
    use bytes::Bytes;

    #[derive(Clone)]
    struct RecordPaths(tokio::sync::mpsc::UnboundedSender<String>);

    #[async_trait]
    impl H3RequestHandler for RecordPaths {
        type Response = Response<Body>;

        fn limits(&self) -> H3Limits {
            let mut limits =
                CountLimitSelections(Arc::new(std::sync::atomic::AtomicUsize::new(0))).limits();
            limits.max_concurrent_streams_per_connection = 1;
            limits
        }

        async fn handle_http(&self, req: Request<Body>, _: H3ConnInfo) -> Self::Response {
            self.0
                .send(req.uri().path().to_string())
                .expect("path recorder must stay open");
            Response::new(Body::empty())
        }

        async fn handle_connect(
            &self,
            _: Request<()>,
            _: H3ServerRequestStream,
            _: H3ConnInfo,
            _: H3ConnectKind,
            _: Option<H3StreamDatagrams>,
        ) -> Result<()> {
            panic!("ordinary request must not enter CONNECT handling")
        }
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let (endpoint, _client, server_conn, client_conn) = h3_loopback().await?;
        let info = H3ConnInfo {
            remote_addr: server_conn.remote_address(),
            dst_port: endpoint.local_addr()?.port(),
            tls_sni: None,
            peer_certificates: None,
            connection_age_limit: None,
        };
        let (resolved_tx, mut resolved_rx) = tokio::sync::mpsc::channel(2);
        let server_task = tokio::spawn(async move {
            let mut connection = ::h3::server::builder()
                .build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(server_conn))
                .await
                .unwrap();
            while let Ok(Some(resolver)) = connection.accept().await {
                let (head, stream) = resolver.resolve_request().await.unwrap();
                let path = head.uri().path().to_string();
                let priority = request_priority(head.headers());
                resolved_tx
                    .send((
                        path,
                        ScheduledH3Stream {
                            req_head: head,
                            req_stream: stream,
                            datagrams: None,
                            disabled_datagram_registration: None,
                            priority,
                        },
                    ))
                    .await
                    .unwrap();
            }
        });

        let (mut h3_client, mut sender) = ::h3::client::builder()
            .build::<_, _, Bytes>(crate::http3::quinn_adapter::Connection::new(client_conn))
            .await?;
        let client_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_client.poll_close(cx)).await;
        });
        for (path, urgency) in [("/low", "u=7"), ("/high", "u=0")] {
            let mut stream = sender
                .send_request(
                    ::http::Request::get(format!("https://localhost{path}"))
                        .header("priority", urgency)
                        .body(())?,
                )
                .await?;
            stream.finish().await?;
        }

        let mut low = None;
        let mut high = None;
        for _ in 0..2 {
            let (path, task) = resolved_rx.recv().await.expect("resolved H3 request");
            match path.as_str() {
                "/low" => low = Some(task),
                "/high" => high = Some(task),
                other => panic!("unexpected H3 request path: {other}"),
            }
        }
        let low = low.expect("/low request");
        let high = high.expect("/high request");
        assert_eq!(low.priority.urgency, 7);
        assert_eq!(high.priority.urgency, 0);

        let (path_tx, mut path_rx) = tokio::sync::mpsc::unbounded_channel();
        let handler = RecordPaths(path_tx);
        let limits = handler.limits();
        let (scheduler_tx, scheduler_rx) = tokio::sync::mpsc::channel(2);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let held_permit = semaphore.clone().acquire_owned().await?;

        scheduler_tx.send(low).await?;
        let mut scheduler = Box::pin(run_priority_scheduler(
            scheduler_rx,
            semaphore.clone(),
            handler,
            info,
            limits,
        ));
        assert!(
            futures_util::poll!(&mut scheduler).is_pending(),
            "scheduler must wait while the only stream permit is held"
        );

        scheduler_tx.send(high).await?;
        drop(scheduler_tx);
        drop(held_permit);
        scheduler.await;

        let first = path_rx.recv().await.expect("first handled request path");
        assert_eq!(
            first, "/high",
            "a request arriving while the permit is held must be considered first"
        );
        server_task.abort();
        client_task.abort();
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[test]
fn h3_field_section_cap_matches_edge_caps() {
    assert_eq!(
        super::connection::H3_MAX_FIELD_SECTION_SIZE as usize,
        crate::http::codec::h1_common::MAX_HEADER_BYTES,
        "H3 pre-decode cap must stay aligned with the H1 edge cap",
    );
    assert_eq!(
        super::connection::H3_MAX_FIELD_SECTION_SIZE,
        crate::http::codec::h2::H2_MAX_HEADER_LIST_SIZE as u64,
        "H3 pre-decode cap must stay aligned with the H2 transport cap",
    );
}

#[derive(Clone)]
struct CountLimitSelections(Arc<std::sync::atomic::AtomicUsize>);

#[async_trait]
impl H3RequestHandler for CountLimitSelections {
    type Response = Response<Body>;

    fn limits(&self) -> H3Limits {
        H3Limits {
            listener_name: "preflight-test".into(),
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
            max_connection_duration: None,
        }
    }

    fn request_streaming_limits(
        &self,
        _: &Request<()>,
        _: &H3ConnInfo,
        fallback: ResolvedStreamingLimits,
    ) -> ResolvedStreamingLimits {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        fallback
    }

    async fn handle_http(&self, _: Request<Body>, _: H3ConnInfo) -> Self::Response {
        Response::new(Body::empty())
    }

    async fn handle_connect(
        &self,
        _: Request<()>,
        _: H3ServerRequestStream,
        _: H3ConnInfo,
        _: H3ConnectKind,
        _: Option<H3StreamDatagrams>,
    ) -> Result<()> {
        panic!("ordinary request must not enter CONNECT handling")
    }
}

// Keep both endpoints alive for the caller's streams; callers own background tasks.
async fn h3_loopback() -> Result<(
    quinn::Endpoint,
    quinn::Endpoint,
    quinn::Connection,
    quinn::Connection,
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
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(der)?;
    let mut tls = quinn::rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )));
    let (server_conn, client_conn) = tokio::try_join!(
        async {
            Ok::<_, anyhow::Error>(
                endpoint
                    .accept()
                    .await
                    .expect("incoming connection")
                    .await?,
            )
        },
        async { Ok::<_, anyhow::Error>(client.connect(addr, "localhost")?.await?) },
    )?;
    Ok((endpoint, client, server_conn, client_conn))
}

#[tokio::test]
async fn invalid_authority_rejected_before_streaming_limit_selection() -> Result<()> {
    use bytes::Bytes;
    use std::sync::atomic::{AtomicUsize, Ordering};

    tokio::time::timeout(Duration::from_secs(5), async {
        let (endpoint, _client, conn, client_conn) = h3_loopback().await?;
        let dst_port = endpoint.local_addr()?.port();
        let mut tasks = tokio::task::JoinSet::new();
        let selections = Arc::new(AtomicUsize::new(0));
        let handler = CountLimitSelections(selections.clone());
        tasks.spawn(async move {
            let info = H3ConnInfo {
                remote_addr: conn.remote_address(),
                dst_port,
                tls_sni: None,
                peer_certificates: None,
                connection_age_limit: None,
            };
            let mut h3_conn = ::h3::server::builder()
                .build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(conn))
                .await
                .unwrap();
            while let Some(resolver) = h3_conn.accept().await.unwrap() {
                let (head, stream) = resolver.resolve_request().await.unwrap();
                handle_stream(
                    head,
                    stream,
                    info.clone(),
                    handler.clone(),
                    handler.limits(),
                    None,
                    None,
                )
                .await;
            }
        });
        let (mut connection, mut sender) = ::h3::client::builder()
            .build::<_, _, Bytes>(crate::http3::quinn_adapter::Connection::new(client_conn))
            .await?;
        tasks.spawn(async move {
            let _ = std::future::poll_fn(|cx| connection.poll_close(cx)).await;
        });

        // http::Uri (and the H3 decoder) accept userinfo, but qpx must stop it
        // before the handler can inspect request-specific rules/routes.
        let mut stream = sender
            .send_request(::http::Request::get("https://user@localhost/").body(())?)
            .await?;
        stream.finish().await?;
        let response = stream.recv_response().await;
        assert_eq!(selections.load(Ordering::SeqCst), 0);
        let err = response.expect_err("malformed authority");
        assert!(
            matches!(err, ::h3::error::StreamError::RemoteTerminate { code, .. }
                if code == ::h3::error::Code::H3_MESSAGE_ERROR),
            "expected H3_MESSAGE_ERROR, got {err:?}"
        );

        // A valid request on the same connection does reach limit selection.
        let mut stream = sender
            .send_request(::http::Request::get("https://localhost/").body(())?)
            .await?;
        stream.finish().await?;
        assert_eq!(stream.recv_response().await?.status(), http::StatusCode::OK);
        assert_eq!(selections.load(Ordering::SeqCst), 1);
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn standard_h3_request_content_length_mismatches_fail_reads_and_drains() -> Result<()> {
    use bytes::Bytes;

    tokio::time::timeout(Duration::from_secs(5), async {
        let (_endpoint, _client, server_conn, conn) = h3_loopback().await?;
        let mut tasks = tokio::task::JoinSet::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tasks.spawn(async move {
            let mut connection = ::h3::server::builder()
                .build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(server_conn))
                .await
                .unwrap();
            while let Some(resolver) = connection.accept().await.unwrap() {
                tx.send(resolver.resolve_request().await.unwrap())
                    .await
                    .unwrap();
            }
        });
        // Raw Quinn exposes STOP_SENDING via stopped(), unlike h3's client API.
        // Keep an empty SETTINGS control stream open for the connection.
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;

        for drain in [false, true] {
            for (overflow, expected_error) in [
                (
                    false,
                    "HTTP/3 request Content-Length mismatch: expected 4, got 3",
                ),
                (true, "HTTP/3 request body exceeds Content-Length"),
            ] {
                let (mut remote, _response) = conn.open_bi().await?;
                // Static-only QPACK: POST, https, /, :authority localhost,
                // and content-length: 4 (literal using static name index 4).
                let headers = b"\x00\x00\xd4\xd7\xc1\x50\x09localhost\x54\x014";
                remote.write_all(&[0x01, headers.len() as u8]).await?;
                remote.write_all(headers).await?;
                remote.write_all(b"\x00\x03abc").await?;
                let (head, stream) = rx.recv().await.expect("decoded standard H3 request");
                assert_eq!(head.headers()[http::header::CONTENT_LENGTH], "4");
                let (_send, recv) = stream.split();
                let (mut body, completion) = h3_incoming_body(
                    recv,
                    H3IncomingBodyOptions {
                        read_timeout: Duration::from_secs(1),
                        max_body_bytes: 1024,
                        declared_content_length: Some(
                            head.headers()[http::header::CONTENT_LENGTH]
                                .to_str()?
                                .parse()?,
                        ),
                        grpc_observer: None,
                        listener_name: Arc::from("length-test"),
                        grpc_stream_deadline: None,
                        observe_grpc_messages: false,
                        drain_control: H3RequestBodyDrainControl {
                            config: Default::default(),
                            semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
                        },
                    },
                );
                // Defer FIN/overrun until the prefix is consumed so the drain
                // also has to preserve the partially read body's byte count.
                assert_eq!(body.data().await.expect("body prefix")?, b"abc".as_slice());
                if overflow {
                    remote.write_all(b"\x00\x02de").await?;
                }
                remote.finish()?;
                // Wait for FIN acknowledgement before polling the body again.
                // Open-send overflow currently panics in h3-quinn 0.0.10's
                // stop_sending after its lookahead leaves a pending read.
                // This test covers fully received mismatches, not that defect.
                assert_eq!(remote.stopped().await?, None, "request FIN acknowledged");
                if drain {
                    drop(body);
                } else {
                    // The h3 codec delivers the mismatched wire body to qpx:
                    // these are qpx's length errors, not a codec error wrapper.
                    assert_eq!(
                        body.data()
                            .await
                            .expect("body error")
                            .unwrap_err()
                            .to_string(),
                        expected_error,
                    );
                    assert!(
                        body.data().await.is_none(),
                        "body must stay terminal after its error"
                    );
                }
                assert_eq!(
                    completion.finish().await.unwrap_err().to_string(),
                    expected_error
                );
                // The body abort cannot expose a STOP_SENDING code once FIN
                // and all request bytes have been received by Quinn.
                assert_eq!(
                    remote.stopped().await?,
                    None,
                    "finished request (drain={drain})"
                );
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn standard_h3_open_send_overflow_aborts_without_panicking() -> Result<()> {
    use bytes::Bytes;

    #[derive(Clone)]
    struct ReadOverflow;

    #[async_trait]
    impl H3RequestHandler for ReadOverflow {
        type Response = Response<Body>;

        fn limits(&self) -> H3Limits {
            let mut limits =
                CountLimitSelections(Arc::new(std::sync::atomic::AtomicUsize::new(0))).limits();
            limits.streaming.max_request_body_bytes = 1024;
            limits
        }

        async fn handle_http(&self, mut req: Request<Body>, _: H3ConnInfo) -> Self::Response {
            if req.method() == http::Method::POST {
                // h3 keeps a trailing-frame lookahead pending while exposing the
                // decoded DATA body. Rejecting its overrun must safely abort
                // that in-flight transport read, despite the missing FIN.
                let err = req
                    .body_mut()
                    .data()
                    .await
                    .expect("oversized request must fail")
                    .expect_err("oversized request must not yield body data");
                assert_eq!(
                    err.to_string(),
                    "HTTP/3 request body exceeds Content-Length"
                );
            }
            Response::new(Body::empty())
        }

        async fn handle_connect(
            &self,
            _: Request<()>,
            _: H3ServerRequestStream,
            _: H3ConnInfo,
            _: H3ConnectKind,
            _: Option<H3StreamDatagrams>,
        ) -> Result<()> {
            panic!("ordinary request must not enter CONNECT handling")
        }
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        let (endpoint, _client, server_conn, conn) = h3_loopback().await?;
        let info = H3ConnInfo {
            remote_addr: server_conn.remote_address(),
            dst_port: endpoint.local_addr()?.port(),
            tls_sni: None,
            peer_certificates: None,
            connection_age_limit: None,
        };
        let mut connection_tasks = tokio::task::JoinSet::new();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        connection_tasks.spawn(async move {
            let mut connection = ::h3::server::builder()
                .build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(server_conn))
                .await
                .unwrap();
            while let Some(resolver) = connection.accept().await.unwrap() {
                tx.send(resolver.resolve_request().await.unwrap())
                    .await
                    .unwrap();
            }
        });
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;
        let (mut remote, _response) = conn.open_bi().await?;
        // Static-only QPACK: POST, https, /, :authority localhost, CL: 4.
        let headers = b"\x00\x00\xd4\xd7\xc1\x50\x09localhost\x54\x014";
        remote.write_all(&[0x01, headers.len() as u8]).await?;
        remote.write_all(headers).await?;
        remote.write_all(b"\x00\x05abcde").await?;
        // Keep the send half open: the decoded overrun must still abort its
        // pending trailing-frame lookahead with the H3 message error code.
        let (head, stream) = rx.recv().await.expect("decoded standard H3 request");
        assert_eq!(head.headers()[http::header::CONTENT_LENGTH], "4");
        let mut request_tasks = tokio::task::JoinSet::new();
        let handler = ReadOverflow;
        request_tasks.spawn(handle_stream(
            head,
            stream,
            info.clone(),
            handler,
            ReadOverflow.limits(),
            None,
            None,
        ));
        let result = request_tasks.join_next().await.expect("request task");
        assert!(
            result.is_ok(),
            "standard H3 request task panicked: {result:?}"
        );
        assert_eq!(
            remote.stopped().await?,
            Some(
                quinn::VarInt::from_u64(::h3::error::Code::H3_MESSAGE_ERROR.value())
                    .expect("valid H3 error code"),
            ),
            "open request must receive STOP_SENDING with H3_MESSAGE_ERROR"
        );
        assert!(conn.close_reason().is_none(), "connection must stay open");

        // A second request must still complete on this same connection.
        let (mut next, mut response) = conn.open_bi().await?;
        let headers = b"\x00\x00\xd1\xd7\xc1\x50\x09localhost";
        next.write_all(&[0x01, headers.len() as u8]).await?;
        next.write_all(headers).await?;
        next.finish()?;
        let (head, stream) = rx.recv().await.expect("second standard H3 request");
        request_tasks.spawn(handle_stream(
            head,
            stream,
            info,
            ReadOverflow,
            ReadOverflow.limits(),
            None,
            None,
        ));
        let result = request_tasks
            .join_next()
            .await
            .expect("second request task");
        assert!(result.is_ok(), "second request task panicked: {result:?}");
        let response = response.read_to_end(1024).await?;
        assert_eq!(response.first(), Some(&0x01), "response HEADERS frame");
        assert!(conn.close_reason().is_none(), "connection must stay open");
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

// The origin response-abort path calls stop_sending(H3_REQUEST_CANCELLED)
// while h3 may still have a trailing-frame read pending. Exercise that exact
// adapter state on a real QUIC stream: a pending read must not own the stream.
#[tokio::test]
async fn origin_h3_request_cancelled_stops_pending_adapter_read() -> Result<()> {
    use bytes::Bytes;
    use h3::quic::{OpenStreams as _, RecvStream as _};

    tokio::time::timeout(Duration::from_secs(5), async {
        let (_endpoint, _client, origin_conn, client_conn) = h3_loopback().await?;
        let mut qpx_conn = crate::http3::quinn_adapter::Connection::new(client_conn);
        let stream: crate::http3::quinn_adapter::BidiStream<Bytes> =
            std::future::poll_fn(|cx| qpx_conn.poll_open_bidi(cx)).await?;
        let (mut send, mut recv) = ::h3::quic::BidiStream::split(stream);
        // QUIC publishes a stream to the peer once it carries a frame or FIN.
        std::future::poll_fn(|cx| ::h3::quic::SendStream::poll_finish(&mut send, cx)).await?;
        let (origin_send, _origin_recv) = origin_conn.accept_bi().await?;

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                std::future::poll_fn(|cx| recv.poll_data(cx)),
            )
            .await
            .is_err(),
            "origin response read must be pending before cancellation"
        );
        let code = ::h3::error::Code::H3_REQUEST_CANCELLED;
        recv.stop_sending(code.value());
        assert_eq!(
            origin_send.stopped().await?,
            Some(quinn::VarInt::from_u64(code.value())?),
            "origin send half must observe the exact H3_REQUEST_CANCELLED code"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

// Cancelling a read future must not swallow the peer's later data: a fresh
// borrowing read_chunk future has to wake and deliver it unchanged.
#[tokio::test]
async fn h3_pending_adapter_read_wakes_when_origin_resumes() -> Result<()> {
    use bytes::Bytes;
    use h3::quic::{OpenStreams as _, RecvStream as _};

    tokio::time::timeout(Duration::from_secs(5), async {
        let (_endpoint, _client, origin_conn, client_conn) = h3_loopback().await?;
        let mut qpx_conn = crate::http3::quinn_adapter::Connection::new(client_conn);
        let stream: crate::http3::quinn_adapter::BidiStream<Bytes> =
            std::future::poll_fn(|cx| qpx_conn.poll_open_bidi(cx)).await?;
        let (mut send, mut recv) = ::h3::quic::BidiStream::split(stream);
        // QUIC publishes a stream to the peer once it carries a frame or FIN.
        std::future::poll_fn(|cx| ::h3::quic::SendStream::poll_finish(&mut send, cx)).await?;
        let (mut origin_send, _origin_recv) = origin_conn.accept_bi().await?;

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                std::future::poll_fn(|cx| recv.poll_data(cx)),
            )
            .await
            .is_err(),
            "read must be pending before the origin sends"
        );
        origin_send.write_all(b"resumed").await?;
        let chunk = tokio::time::timeout(
            Duration::from_secs(1),
            std::future::poll_fn(|cx| recv.poll_data(cx)),
        )
        .await
        .expect("pending read must wake")?
        .expect("origin data");
        assert_eq!(chunk, Bytes::from_static(b"resumed"));
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
