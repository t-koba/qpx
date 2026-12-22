use super::*;

#[tokio::test]
async fn tcp_owned_halves_serve_prefetched_http1_request() {
    let (listener, addr) = bind_loopback().await;
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        serve_http1_tcp_with_interim_and_capacity(
            socket,
            Bytes::from_static(
                b"GET /asset HTTP/1.1\r\nHost: reverse_edges.test\r\nConnection: close\r\n\r\n",
            ),
            StaticInterimService,
            Http1ReadLimits::new(Duration::from_secs(1), MAX_HEADER_BYTES),
            Duration::from_secs(30),
            16,
            None,
        )
        .await
        .expect("serve");
    });

    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.contains("HTTP/1.1 103"));
    assert!(text.contains("HTTP/1.1 200"));
    assert!(text.ends_with("OK"));
}
