use super::*;

#[test]
fn http_uri_to_http1_uri_preserves_absolute_request_target() {
    let uri = "https://example.test/path?q=1"
        .parse::<::http::Uri>()
        .expect("valid URI");
    let converted =
        http_uri_to_http1_uri(&uri, "test URI").expect("valid HTTP/2 URI converts to HTTP/1 URI");
    assert_eq!(converted, uri);
}

#[test]
fn send_slice_cap_fair_shares_connection_window_and_preserves_single_stream_throughput() {
    // Fair-share slice cap, not a queue-ahead allowance: each stream reserves
    // at most this much window-backed capacity per slice.
    assert_eq!(h2_send_pipeline_budget(0), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(1), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(2), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(16), 1024 * 1024);
    assert_eq!(h2_send_pipeline_budget(100), 16 * 1024 * 1024 / 100);
    assert_eq!(h2_send_pipeline_budget(256), 64 * 1024);
    assert_eq!(h2_send_pipeline_budget(1000), 64 * 1024);
}

#[test]
fn upstream_read_ahead_is_bounded_to_one_transport_frame() {
    assert_eq!(
        h2_upstream_response_frame_size(),
        H2_MAX_FRAME_SIZE as usize
    );
}

#[tokio::test]
async fn send_h2_response_waits_for_peer_flow_control_capacity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    let (completed_tx, mut completed_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        let (request, respond) = conn
            .accept()
            .await
            .expect("request")
            .expect("valid request");
        assert!(request.body().is_end_stream());
        tokio::spawn(async move {
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, 256 * 1024)
                .body(Body::from(Bytes::from(vec![b'x'; 256 * 1024])))
                .expect("response");
            send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &[],
                &hyper::Method::GET,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect("send response");
            completed_tx.send(()).expect("completion receiver");
        });
        poll_fn(|cx| conn.poll_closed(cx))
            .await
            .expect("server connection");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(1024);
    builder.initial_connection_window_size(1024);
    let (client, connection) = builder
        .handshake::<_, Bytes>(socket)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/flow-controlled")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    // Window-backed hand-off never queues beyond the peer window: the sender
    // must stay parked until the small-window peer consumes and releases
    // capacity.
    assert!(
        timeout(Duration::from_millis(50), &mut completed_rx)
            .await
            .is_err(),
        "response sender completed before the peer released capacity"
    );

    let response = h2_response_to_hyper(response).expect("convert response");
    let body = to_bytes(response.into_body()).await.expect("response body");
    assert_eq!(body.len(), 256 * 1024);
    timeout(Duration::from_secs(1), completed_rx)
        .await
        .expect("response sender completion timeout")
        .expect("response sender completion");
}

#[tokio::test]
async fn send_h2_response_sends_large_body_against_small_window_peer() {
    // Regression for the tiny-slice park loop: a 1 MiB single-stream response
    // must arrive intact against a 1 KiB window peer. Slices are window-backed
    // so the sender progresses as the peer releases capacity.
    let body_len = 1024 * 1024;
    let expected = Bytes::from(vec![b'y'; body_len]);
    let expected_clone = expected.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut conn = h2::server::handshake(socket).await.expect("handshake");
        let (request, respond) = conn
            .accept()
            .await
            .expect("request")
            .expect("valid request");
        assert!(request.body().is_end_stream());
        tokio::spawn(async move {
            let response = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_LENGTH, body_len)
                .body(Body::from(expected_clone))
                .expect("response");
            send_h2_response_with_interim(
                respond,
                OwnerResponse::from_http(response),
                &[],
                &hyper::Method::GET,
                false,
                H2_BODY_IDLE_TIMEOUT,
                1,
            )
            .await
            .expect("send response");
        });
        poll_fn(|cx| conn.poll_closed(cx))
            .await
            .expect("server connection");
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(1024);
    builder.initial_connection_window_size(1024);
    let (client, connection) = builder
        .handshake::<_, Bytes>(socket)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    let mut client = client.ready().await.expect("ready");
    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/large-body")
        .body(())
        .expect("request");
    let (response_future, _) = client.send_request(request, true).expect("send");
    let response = response_future.await.expect("response");
    let response = h2_response_to_hyper(response).expect("convert response");
    let body = to_bytes(response.into_body()).await.expect("response body");
    assert_eq!(body.len(), body_len);
    assert_eq!(body.as_ref(), expected.as_ref());
}

#[tokio::test]
async fn send_h2_responses_stay_window_backed_across_concurrent_streams() {
    // Regression for the queue-ahead send path: with many concurrent large
    // bodies and a constrained peer, `send_data` must never be handed bytes
    // beyond the peer window. Pre-fix each stream queued up to its
    // fair-share allowance (plus a stale capacity snapshot) into h2
    // `pending_send` without awaiting window updates, so all senders
    // completed before the peer consumed anything and total queued-ahead
    // memory grew with stream count. Window-backed sends stay parked until
    // the peer consumes and then progress at window-release rate.
    let streams: usize = 32;
    let body_len: usize = 256 * 1024;
    let completed = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn({
        let completed = Arc::clone(&completed);
        async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut conn = h2::server::handshake(socket).await.expect("handshake");
            while let Some(result) = conn.accept().await {
                let (request, respond) = result.expect("valid request");
                assert!(request.body().is_end_stream());
                let completed = Arc::clone(&completed);
                tokio::spawn(async move {
                    let response = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, body_len)
                        .body(Body::from(Bytes::from(vec![b'x'; body_len])))
                        .expect("response");
                    send_h2_response_with_interim(
                        respond,
                        OwnerResponse::from_http(response),
                        &[],
                        &hyper::Method::GET,
                        false,
                        H2_BODY_IDLE_TIMEOUT,
                        streams,
                    )
                    .await
                    .expect("send response");
                    completed.fetch_add(1, Ordering::SeqCst);
                });
            }
            poll_fn(|cx| conn.poll_closed(cx))
                .await
                .expect("server connection");
        }
    });

    let socket = TcpStream::connect(addr).await.expect("connect");
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(16 * 1024);
    builder.initial_connection_window_size(64 * 1024);
    let (client, connection) = builder
        .handshake::<_, Bytes>(socket)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        connection.await.expect("client connection");
    });

    // Open all streams and wait for response headers, but do not consume
    // bodies yet so the peer releases no flow-control window.
    let mut bodies = Vec::new();
    for i in 0..streams {
        let mut ready = client.clone().ready().await.expect("ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri(format!("https://reverse_edges.test/concurrent-{i}"))
            .body(())
            .expect("request");
        let (response_future, _) = ready.send_request(request, true).expect("send");
        let response = response_future.await.expect("response headers");
        bodies.push(h2_response_to_hyper(response).expect("convert").into_body());
    }
    // No body bytes consumed: window-backed senders must all still be parked.
    // Queue-ahead senders complete here without any WINDOW_UPDATE.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        completed.load(Ordering::SeqCst),
        0,
        "concurrent senders queued bodies beyond the peer window"
    );

    // Now consume at window-release rate: everything must finish intact.
    let mut handles = Vec::new();
    for body in bodies {
        handles.push(tokio::spawn(async move {
            let bytes = to_bytes(body).await.expect("response body");
            assert_eq!(bytes.len(), body_len);
        }));
    }
    timeout(Duration::from_secs(20), async {
        for handle in handles {
            handle.await.expect("body task");
        }
    })
    .await
    .expect("concurrent bodies completion timeout");
    assert_eq!(completed.load(Ordering::SeqCst), streams);
}
