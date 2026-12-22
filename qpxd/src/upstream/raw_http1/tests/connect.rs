use super::*;

#[tokio::test]
async fn streaming_connect_closes_origin_hop_and_never_recycles_rejection() {
    let (stream, mut peer) = tokio::io::duplex(4096);
    peer.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri("origin.example:443")
        .header("connection", "keep-alive")
        .body(Body::from("early data"))
        .unwrap();
    let recycler = Http1ConnectionRecycler::new(|_, _, _| panic!("recycled CONNECT hop"));
    let response =
        super::super::send_http1_request_with_interim_reusable_with_response_body_timeout(
            stream,
            BytesMut::new(),
            BytesMut::new(),
            request,
            recycler,
            RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            super::super::Http1ReadLimits::new(
                RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
                MAX_HEADER_BYTES,
            ),
        )
        .await
        .unwrap();
    assert_eq!(response.response.status(), StatusCode::FORBIDDEN);
    let mut wire = String::new();
    peer.read_to_string(&mut wire).await.unwrap();
    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
    assert!(
        head.lines()
            .any(|line| line.eq_ignore_ascii_case("connection: close"))
    );
    assert!(body.contains("early data"));
}

#[tokio::test]
async fn idle_connection_probe_sees_eof_without_coop_budget() {
    let (mut idle, peer) = tokio::io::duplex(1);
    drop(peer);

    while tokio::task::coop::has_budget_remaining() {
        tokio::task::coop::consume_budget().await;
    }

    assert!(
        super::super::idle_connection_closed_or_dirty(&mut idle).await,
        "a closed peer must not be reused just because the cooperative budget is exhausted"
    );
}
