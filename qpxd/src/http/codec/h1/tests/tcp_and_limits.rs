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

async fn read_http1_response_text(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("response read timed out")
            .expect("response read");
        assert_ne!(read, 0, "connection closed before a full response");
        raw.extend_from_slice(&chunk[..read]);
        if raw.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    // CountingService always sends Content-Length: 2.
    while !raw.ends_with(b"OK") {
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("response body timed out")
            .expect("response body read");
        assert_ne!(read, 0, "connection closed mid-body");
        raw.extend_from_slice(&chunk[..read]);
    }
    String::from_utf8(raw).expect("utf8")
}

/// Read until the peer closes, tolerating the Windows abrupt-close kinds

#[tokio::test]
async fn serve_http1_tcp_connection_age_cap_bounds_connection_lifetime() {
    enum Client {
        /// An already-expired connection processes nothing: the first request
        /// head is parsed, then the connection closes without a single
        /// response byte.
        ExpiredBeforeRequest,
        /// A live connection serves requests until the cap passes, then closes
        /// instead of looping: the in-flight request completes, the next one
        /// does not.
        SecondRequestAfterCap,
        /// Idle keep-alive must expire at the cap without any further client
        /// bytes.
        IdleKeepAlive,
        /// A trickled partial head must not extend the age cap: the inner
        /// per-read timeout is rearmed on every byte, so without an absolute
        /// outer deadline the connection would stay open indefinitely.
        TrickledHead,
    }

    struct Case {
        client: Client,
        /// Header read timeout; far above the cap for the idle and trickle rows
        /// so only the age cap can close the connection.
        header_timeout: Duration,
        /// How long before "now" the connection is considered to have started.
        started_ago: Duration,
        max_duration: Duration,
    }

    let cases = [
        Case {
            client: Client::ExpiredBeforeRequest,
            header_timeout: Duration::from_secs(1),
            started_ago: Duration::from_secs(60),
            max_duration: Duration::from_millis(1),
        },
        Case {
            client: Client::SecondRequestAfterCap,
            header_timeout: Duration::from_secs(1),
            started_ago: Duration::ZERO,
            max_duration: Duration::from_millis(50),
        },
        Case {
            client: Client::IdleKeepAlive,
            header_timeout: Duration::from_secs(30),
            started_ago: Duration::ZERO,
            max_duration: Duration::from_millis(100),
        },
        Case {
            client: Client::TrickledHead,
            header_timeout: Duration::from_secs(30),
            started_ago: Duration::ZERO,
            max_duration: Duration::from_millis(150),
        },
    ];

    for Case {
        client,
        header_timeout,
        started_ago,
        max_duration,
    } in cases
    {
        let (service, hits) = CountingService::new();
        let (listener, addr) = bind_loopback().await;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            serve_http1_tcp_with_interim_and_capacity(
                socket,
                Bytes::new(),
                service,
                Http1ReadLimits::new(header_timeout, MAX_HEADER_BYTES),
                Duration::from_secs(30),
                16,
                Some(ConnectionAgeLimit {
                    started: std::time::Instant::now() - started_ago,
                    max_duration,
                }),
            )
            .await
            .expect("serve");
        });

        let first = b"GET /first HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n";
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        match client {
            Client::ExpiredBeforeRequest => {
                stream
                    .write_all(
                        b"GET / HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .await
                    .expect("write request");
                let raw = read_to_close(&mut stream).await;
                assert!(raw.is_empty(), "expired connection must not respond");
            }
            Client::SecondRequestAfterCap => {
                stream.write_all(first).await.expect("write first");
                let text = read_http1_response_text(&mut stream).await;
                assert!(text.contains("HTTP/1.1 200"), "{text}");
                tokio::time::sleep(Duration::from_millis(300)).await;
                // Generous margin over the 50 ms cap; well under the 1 s idle
                // timeout, so only the age cap can close this connection.
                stream
                    .write_all(
                        b"GET /second HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .await
                    .expect("write second");
                let raw = read_to_close(&mut stream).await;
                assert!(
                    !raw.windows(9).any(|window| window == b"HTTP/1.1 "),
                    "expired connection must not serve another request: {raw:?}"
                );
            }
            Client::IdleKeepAlive => {
                stream.write_all(first).await.expect("write first");
                let text = read_http1_response_text(&mut stream).await;
                assert!(text.contains("HTTP/1.1 200"), "{text}");
                // Send nothing more: the server must close on its own at the
                // age cap (asserted within ~2 s), well before the 30 s header
                // timeout.
                tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .expect("idle keep-alive must expire at the age cap")
                    .expect("server task");
                // The peer closed: further reads observe EOF.
                let mut buf = [0u8; 1];
                let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
                    .await
                    .expect("close read timed out")
                    .expect("read");
                assert_eq!(n, 0, "idle connection must be closed at the cap");
            }
            Client::TrickledHead => {
                stream.write_all(first).await.expect("write first");
                let text = read_http1_response_text(&mut stream).await;
                assert!(text.contains("HTTP/1.1 200"), "{text}");
                assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

                // Trickle a second head one byte at a time; each write is well
                // under both the header timeout and the remaining cap, so only
                // an absolute deadline can close the connection.
                let partial =
                    b"GET /second HTTP/1.1\r\nHost: age.test\r\nConnection: keep-alive\r\n\r\n";
                let trickle = tokio::spawn(async move {
                    for byte in partial.iter() {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        if stream.write_all(std::slice::from_ref(byte)).await.is_err() {
                            break;
                        }
                    }
                });
                tokio::time::timeout(Duration::from_secs(2), server)
                    .await
                    .expect("trickled head must not extend the age cap")
                    .expect("server task");
                trickle.abort();
                assert_eq!(
                    hits.load(std::sync::atomic::Ordering::Relaxed),
                    1,
                    "partial trickled request must never be dispatched"
                );
            }
        }
    }
}
