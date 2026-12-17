use super::*;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;

const BOUND: Duration = Duration::from_secs(2);
const HINT: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\nContent-Length: invalid\r\nTransfer-Encoding: chunked\r\nTrailer: x-trailer\r\nConnection: x-private\r\nX-Private: secret\r\n\r\n";
const FINAL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nBODY";
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: reverse.test\r\nConnection: close\r\n\r\n";

async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 8192);
        head.push(stream.read_u8().await.expect("complete response head"));
    }
    String::from_utf8(head).unwrap()
}

// The reverse runtime also opens TCP health probes. They carry no request and
// must not be mistaken for the retried HTTP exchange.
async fn accept_request(listener: &TcpListener) -> TcpStream {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0; 1024];
        crate::test_util::read_request_head(&mut stream, &mut head, &mut buf).await;
        if !head.is_empty() {
            assert!(head.ends_with(b"\r\n\r\n"));
            return stream;
        }
    }
}

async fn start_reverse(origin: &TcpListener) -> (TcpStream, tokio::task::JoinHandle<Result<()>>) {
    let reverse = super::super::tests::build_reloadable_reverse(origin.local_addr().unwrap());
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
    // This regression must exercise Prepared, not the generic fallback codec.
    let mut cache = RawHttp1ConnectionCache::default();
    assert!(matches!(
        try_prepare_request(MAX_HEADER_BYTES, REQUEST, &reverse, &conn, &mut cache),
        FastParse::Prepared { .. }
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let task = tokio::spawn(serve_raw_or_fallback(
        server,
        Bytes::new(),
        reverse,
        conn,
        BOUND,
        None,
    ));
    (client, task)
}

#[derive(Clone, Copy)]
enum FinalHead {
    Immediate,
    Delayed,
    Closed,
}

async fn incremental_case(final_head: FinalHead) {
    timeout(BOUND, async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, reverse) = start_reverse(&origin).await;
        let (observed, wait_observed) = oneshot::channel();
        let upstream = tokio::spawn(async move {
            let mut stream = accept_request(&origin).await;
            stream.write_all(HINT).await.unwrap();
            stream.flush().await.unwrap();
            if matches!(final_head, FinalHead::Closed) {
                // Close immediately: even heads still queued when parsing fails
                // must drain before the listener emits its final error response.
                return;
            }
            // No final response can be written (or parsed) before the CLIENT
            // sees 103. The timeout fails the old buffer-until-final design.
            wait_observed.await.unwrap();
            if matches!(final_head, FinalHead::Delayed) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            stream
                .write_all(b"HTTP/1.1 102 Processing\r\n\r\n")
                .await
                .unwrap();
            stream.write_all(FINAL).await.unwrap();
        });
        client.write_all(REQUEST).await.unwrap();
        let hint = timeout(Duration::from_secs(1), read_head(&mut client))
            .await
            .unwrap();
        assert!(hint.starts_with("HTTP/1.1 103 "), "{hint}");
        assert!(
            hint.contains("link: </style.css>; rel=preload\r\n"),
            "{hint}"
        );
        let lower = hint.to_ascii_lowercase();
        for removed in [
            "content-length:",
            "transfer-encoding:",
            "trailer:",
            "connection:",
            "x-private:",
        ] {
            assert!(!lower.contains(removed), "{hint}");
        }
        if matches!(final_head, FinalHead::Closed) {
            let error = read_head(&mut client).await;
            assert!(error.starts_with("HTTP/1.1 502 "), "{error}");
        } else {
            observed.send(()).unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 102 "));
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));
            let mut body = [0; 4];
            client.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"BODY");
        }
        upstream.await.unwrap();
        reverse.await.unwrap().unwrap();
    })
    .await
    .expect("incremental relay must finish without hanging");
}

#[tokio::test]
async fn early_hints_reach_downstream_before_origin_releases_final_head() {
    incremental_case(FinalHead::Immediate).await;
}

#[tokio::test]
async fn early_hints_precede_a_delayed_final_head() {
    incremental_case(FinalHead::Delayed).await;
}

#[tokio::test]
async fn early_hints_survive_final_head_failure_without_hanging() {
    incremental_case(FinalHead::Closed).await;
}

#[tokio::test]
async fn reused_connection_retry_does_not_duplicate_incremental_interim() {
    for first_has_interim in [true, false] {
        timeout(BOUND, async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, reverse) = start_reverse(&origin).await;
            let (observed, wait_observed) = oneshot::channel();
            let upstream = tokio::spawn(async move {
                let mut stream = accept_request(&origin).await;
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                // Accept a second request on the same stream, proving reuse.
                read_head(&mut stream).await;
                if first_has_interim {
                    stream.write_all(HINT).await.unwrap();
                    wait_observed.await.unwrap();
                }
                drop(stream);
                let mut retry = accept_request(&origin).await;
                retry.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </retry>\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n").await.unwrap();
                retry.write_all(FINAL).await.unwrap();
            });
            client.write_all(b"GET / HTTP/1.1\r\nHost: reverse.test\r\n\r\n").await.unwrap();
            assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));
            client.write_all(REQUEST).await.unwrap();
            let hint = read_head(&mut client).await;
            assert!(hint.starts_with("HTTP/1.1 103 "), "{hint}");
            if first_has_interim {
                assert!(hint.contains("</style.css>"));
                observed.send(()).unwrap();
            } else {
                assert!(hint.contains("</retry>"));
                assert!(read_head(&mut client).await.starts_with("HTTP/1.1 102 "));
            }
            // If a head from the retry were duplicated, this would be 103/102.
            let final_head = read_head(&mut client).await;
            assert!(final_head.starts_with("HTTP/1.1 200 "), "first_has_interim={first_has_interim}: {final_head}");
            let mut body = [0; 4];
            client.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"BODY");
            upstream.await.unwrap();
            reverse.await.unwrap().unwrap();
        }).await.expect("stale-connection retry must finish");
    }
}

#[tokio::test]
async fn raw_http1_idle_keep_alive_expires_at_age_cap() {
    // Same idle-expiry scenario as the H1 codec: cap ~100 ms, header timeout
    // 30 s; serve one keep-alive request, send nothing more, and assert the
    // server closes within ~2 s with EOF on the client.
    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let reverse = super::super::tests::build_reloadable_reverse(origin_addr);
        let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (server, _) = listener.accept().await.unwrap();
            serve_raw_or_fallback(
                server,
                Bytes::new(),
                reverse,
                conn,
                Duration::from_secs(30),
                Some(ConnectionAgeLimit {
                    started: std::time::Instant::now(),
                    max_duration: Duration::from_millis(100),
                }),
            )
            .await
            .expect("serve");
        });
        let upstream = tokio::spawn(async move {
            let mut stream = accept_request(&origin).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK",
                )
                .await
                .unwrap();
            // Hold the upstream open; the downstream must still expire idle.
            tokio::time::sleep(Duration::from_secs(4)).await;
            drop(stream);
        });
        let mut client = tokio::net::TcpStream::connect(client_addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: reverse.test\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let mut body = [0u8; 2];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"OK");
        // No further request: the idle connection must expire at the cap,
        // well before the 30 s header timeout.
        timeout(Duration::from_secs(2), server)
            .await
            .expect("idle keep-alive must expire at the age cap")
            .expect("server task");
        let mut buf = [0u8; 1];
        let n = timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("close read timed out")
            .expect("read");
        assert_eq!(n, 0, "idle connection must be closed at the cap");
        upstream.abort();
    })
    .await
    .expect("idle expiry must finish");
}

#[tokio::test]
async fn raw_http1_trickled_head_does_not_extend_age_cap() {
    // The raw fast path recomputes the effective timeout before every pending
    // wait from the remaining cap, so each trickled byte shrinks the next
    // deadline and the whole head stays bounded by the cap. Cap ~150 ms,
    // trickle 1 byte every ~60 ms after one completed request; the server must
    // close within ~2 s without dispatching the partial head upstream.
    timeout(Duration::from_secs(5), async {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let reverse = super::super::tests::build_reloadable_reverse(origin_addr);
        let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 12345).into(), 80);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (server, _) = listener.accept().await.unwrap();
            serve_raw_or_fallback(
                server,
                Bytes::new(),
                reverse,
                conn,
                Duration::from_secs(30),
                Some(ConnectionAgeLimit {
                    started: std::time::Instant::now(),
                    max_duration: Duration::from_millis(150),
                }),
            )
            .await
            .expect("serve");
        });
        let upstream = tokio::spawn(async move {
            // First request is served; the trickled second head must never
            // arrive as a complete upstream request.
            let mut stream = accept_request(&origin).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK",
                )
                .await
                .unwrap();
            // No second upstream head should complete before the downstream
            // cap closes the connection.
            let second = timeout(Duration::from_secs(2), accept_request(&origin)).await;
            assert!(
                second.is_err(),
                "trickled partial head must not reach the origin"
            );
        });
        let mut client = tokio::net::TcpStream::connect(client_addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: reverse.test\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let mut body = [0u8; 2];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"OK");
        let partial =
            b"GET /second HTTP/1.1\r\nHost: reverse.test\r\nConnection: keep-alive\r\n\r\n";
        let trickle = tokio::spawn(async move {
            for byte in partial.iter() {
                tokio::time::sleep(Duration::from_millis(60)).await;
                if client.write_all(std::slice::from_ref(byte)).await.is_err() {
                    break;
                }
            }
        });
        timeout(Duration::from_secs(2), server)
            .await
            .expect("trickled head must not extend the age cap")
            .expect("server task");
        trickle.abort();
        upstream.abort();
    })
    .await
    .expect("trickle expiry must finish");
}
