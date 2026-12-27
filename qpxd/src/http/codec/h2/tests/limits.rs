use super::*;

#[test]
fn h2_and_h3_header_caps_match_h1_edge_cap() {
    let h1_cap = crate::http::codec::h1_common::MAX_HEADER_BYTES;
    assert_eq!(
        H2_MAX_HEADER_LIST_SIZE as usize, h1_cap,
        "H2 pre-decode cap must stay aligned with the H1 edge cap",
    );
    assert_eq!(
        qpx_h3::Settings::default().max_field_section_size as usize,
        h1_cap,
        "H3 field-section cap must stay aligned with the H1 edge cap",
    );
    assert_eq!(
        qpx_core::config::RuntimeConfig::default().h3_max_field_section_size_bytes as usize,
        h1_cap,
        "H3 field-section config default must stay aligned with the H1 edge cap",
    );
}

#[tokio::test]
async fn h2_server_refuses_requests_over_the_edge_caps() {
    // Each case stays under the byte cap except where it targets it, so a
    // servable request would prove the cap is not wired. The transport
    // refuses an oversized header block before it surfaces a request; the
    // semantic boundary refuses the field-count cases after it does.
    // (case label, request builder, whether the semantic boundary converts it)
    type Case = (&'static str, fn() -> ::http::Request<()>, bool);
    let cases: [Case; 3] = [
        (
            "oversized header list",
            || {
                ::http::Request::builder()
                    .method("GET")
                    .uri("https://reverse_edges.test/oversize")
                    // Over the 128 KiB transport cap, well under the 16 MiB
                    // h2-crate default.
                    .header("x-big", "a".repeat(200 * 1024))
                    .body(())
                    .expect("request")
            },
            false,
        ),
        (
            "many tiny fields",
            || {
                // 200 distinct tiny headers total ~2 KiB: far under the byte
                // cap, over the 128-field edge cap.
                let mut builder = ::http::Request::builder()
                    .method("GET")
                    .uri("https://reverse_edges.test/many-tiny");
                for i in 0..200 {
                    builder = builder.header(format!("x-tiny-{i:04}"), "b");
                }
                builder.body(()).expect("request")
            },
            true,
        ),
        (
            "cookie split",
            || {
                // 200 tiny `cookie` fields total ~800B: far under the byte
                // cap, over the 128-field edge cap.
                let mut builder = ::http::Request::builder()
                    .method("GET")
                    .uri("https://reverse_edges.test/many-cookie");
                for i in 0..200 {
                    builder = builder.header("cookie", format!("a{i:04}=b"));
                }
                builder.body(()).expect("request")
            },
            true,
        ),
    ];
    for (case, build, convert) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let mut builder = h2::server::Builder::new();
            tune_h2_server_builder_with(&mut builder, H2ServerTuning::default());
            let mut conn = builder
                .handshake::<_, bytes::Bytes>(socket)
                .await
                .expect("handshake");
            match conn.accept().await {
                None => "closed".to_string(),
                Some(Ok((request, _respond))) => {
                    if convert {
                        match h2_request_to_hyper(request, H2_BODY_IDLE_TIMEOUT) {
                            Ok(_) => "accepted".to_string(),
                            Err(err) => format!("convert-err: {err}"),
                        }
                    } else {
                        "accepted".to_string()
                    }
                }
                Some(Err(err)) => format!("accept-err: {err}"),
            }
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (client, connection) = h2::client::handshake(socket).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut client = client.ready().await.expect("ready");
        let (response_future, _) = client.send_request(build(), true).expect("send");
        let client_outcome = match response_future.await {
            Ok(_) => "accepted".to_string(),
            Err(err) => format!("client-err: {err}"),
        };
        let server_outcome = server.await.expect("server");
        assert_ne!(
            server_outcome.as_str(),
            "accepted",
            "{case} must be refused at the edge cap, got server={server_outcome} client={client_outcome}",
        );
    }
}

#[test]
fn h2_reset_flood_caps_pin_counts_and_record_reset_duration() {
    // Count ceilings are qpx policy; the 5s reset-stream retention is a
    // deliberate adoption of h2 0.4.21's fix for spurious connection resets
    // after ordinary client cancellation (h2#1010). If either drifts, this
    // test forces a deliberate review. Tuning itself is exercised by the
    // tuned-builder handshake tests below.
    assert_eq!(H2_MAX_PENDING_ACCEPT_RESET_STREAMS, 20);
    assert_eq!(H2_MAX_LOCAL_ERROR_RESET_STREAMS, 1024);
    assert_eq!(H2_MAX_CONCURRENT_RESET_STREAMS, 50);
    let mut builder = h2::server::Builder::new();
    tune_h2_server_builder_with(&mut builder, H2ServerTuning::default());
    assert!(
        format!("{builder:?}").contains("reset_stream_duration: 5s"),
        "h2 0.4.21 reset-stream retention must stay a deliberate documented default"
    );
}

#[test]
fn h2_header_count_cap_matches_h1_edge_cap() {
    assert_eq!(
        H2_MAX_HEADER_COUNT, 128,
        "H2 decoded-field cap must stay aligned with the H1 edge cap",
    );
}
