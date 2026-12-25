use super::*;

#[tokio::test]
async fn finalized_raw_head_cache_preserves_upstream_via_protocol() {
    for downstream_version in [Version::HTTP_11, Version::HTTP_2] {
        for (wire, upstream_version, expected_via) in [
            (
                &b"HTTP/1.0 200 OK\r\nContent-Length: 4\r\nVia: 1.0 first\r\nVia: 1.1 second\r\n\r\nBODY"[..],
                Version::HTTP_10,
                "1.0 via-cache-test",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nVia: 1.0 first\r\nVia: 1.1 second\r\n\r\nBODY"[..],
                Version::HTTP_11,
                "1.1 via-cache-test",
            ),
        ] {
            let context = super::super::RawHttp1ResponseContext::new(
                &Method::GET,
                downstream_version,
                "via-cache-test",
                MAX_HEADER_BYTES,
            );
            let mut stream = wire;
            let (interim, parsed, remainder) = read_finalized_raw_response_head_with_interim(
                &mut stream,
                BytesMut::new(),
                context,
                RawResponseHeadDeadline::PerReadIdleTimeout,
                None,
            )
            .await
            .expect("read finalized upstream head");
            assert!(interim.is_empty());
            assert_eq!(parsed.upstream_version(), upstream_version);
            assert_eq!(remainder.as_ref(), b"BODY");
            let headers = parsed.materialized_headers().expect("headers");
            let via: Vec<_> = headers
                .get_all("via")
                .iter()
                .map(|value| value.to_str().expect("Via value"))
                .collect();
            assert_eq!(via, ["1.0 first", "1.1 second", expected_via]);

            // The external-deadline reader used by direct reverse relay must
            // reuse the same finalized head for an identical cache key.
            let mut stream = wire;
            let (_, cached, remainder) =
                super::super::response::read_finalized_raw_response_head_with_interim(
                    &mut stream,
                    BytesMut::new(),
                    context,
                    RawResponseHeadDeadline::CallerManaged,
                    None,
                )
                .await
                .expect("read cached upstream head");
            assert!(Arc::ptr_eq(&parsed, &cached), "finalized cache hit");
            assert_eq!(cached.upstream_version(), upstream_version);
            assert_eq!(cached.materialized_headers().expect("cached headers"), headers);
            assert_eq!(remainder.as_ref(), b"BODY");
        }
    }
}

#[tokio::test]
async fn raw_direct_relay_finalization_preserves_upstream_via_protocol() {
    let headers = [
        httparse::Header {
            name: "Content-Length",
            value: b"0",
        },
        httparse::Header {
            name: "Via",
            value: b"1.1 earlier",
        },
    ];
    let raw = Arc::new(
        RawHttp1ResponseHead::from_parsed(&headers, &Method::GET, StatusCode::OK, Version::HTTP_10)
            .expect("upstream HTTP/1.0 head"),
    );
    let (stream, _peer) = tokio::io::duplex(64);
    let mut relay = super::super::RawHttp1ResponseRelay {
        interim: Vec::new(),
        raw: raw.clone(),
        max_header_bytes: MAX_HEADER_BYTES,
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(stream),
        read_buf: BytesMut::new(),
        write_buf: BytesMut::new(),
        recycler: None,
        active_permit: None,
    };
    assert!(relay.supports_direct_relay(0));
    relay.finalize("qpx");
    relay.finalize("qpx");
    assert!(
        !raw.is_finalized(),
        "relay finalized a clone of the shared head"
    );
    let serialized = relay.raw.serialized_http11_head();
    let wire = std::str::from_utf8(&serialized).expect("ASCII response");
    assert!(wire.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(wire.find("Via: 1.1 earlier\r\n").unwrap() < wire.find("Via: 1.0 qpx\r\n").unwrap());
    assert_eq!(wire.matches("Via: 1.0 qpx\r\n").count(), 1);
}

#[tokio::test]
async fn finalized_raw_head_cache_key_coheres_across_versions() {
    // The wire head carries the upstream protocol, so H1.0 and H1.1 wires
    // must never share a cache entry, while the downstream version
    // partition must not change the received-protocol.
    async fn via_for(wire: &[u8], downstream: Version) -> Vec<String> {
        let mut stream = wire;
        let (_, parsed, _) = read_finalized_raw_response_head_with_interim(
            &mut stream,
            BytesMut::new(),
            super::super::RawHttp1ResponseContext::new(
                &Method::GET,
                downstream,
                "via-coherence",
                MAX_HEADER_BYTES,
            ),
            RawResponseHeadDeadline::PerReadIdleTimeout,
            None,
        )
        .await
        .expect("read finalized head");
        parsed
            .materialized_headers()
            .expect("headers")
            .get_all("via")
            .iter()
            .map(|value| value.to_str().expect("Via value").to_owned())
            .collect()
    }

    let http10_wire = &b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"[..];
    let http11_wire = &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..];

    // Same downstream, different upstream versions: cache key must
    // distinguish the wire head.
    assert_eq!(
        via_for(http10_wire, Version::HTTP_11).await,
        vec!["1.0 via-coherence".to_owned()]
    );
    assert_eq!(
        via_for(http11_wire, Version::HTTP_11).await,
        vec!["1.1 via-coherence".to_owned()]
    );
    // Same upstream wire across downstream versions: received-protocol stays
    // upstream-derived regardless of cache hit or re-parse.
    assert_eq!(
        via_for(http10_wire, Version::HTTP_11).await,
        via_for(http10_wire, Version::HTTP_2).await
    );
    assert_eq!(
        via_for(http11_wire, Version::HTTP_11).await,
        via_for(http11_wire, Version::HTTP_2).await
    );
}

#[tokio::test]
async fn aborted_request_body_never_recycles_upstream_connection() {
    // Mirrors the H3 relay calling Sender::abort() on a Content-Length mismatch.
    assert_short_request_body_never_recycles(|| {
        let (mut sender, body) = qpx_http::body::Body::channel();
        sender.abort();
        body
    })
    .await;
}

#[tokio::test]
async fn underlength_request_body_never_recycles_upstream_connection() {
    // Mirrors a body that reaches FIN with fewer bytes than declared.
    assert_short_request_body_never_recycles(|| {
        qpx_http::body::Body::replay_chunks(vec![Bytes::from_static(b"OK")], None)
    })
    .await;
}

#[tokio::test]
async fn complete_request_body_still_recycles_upstream_connection() {
    // Positive control: proves the recycler above is wired to the normal path,
    // so the two short-body assertions are not vacuous.
    let (stream, mut peer) = tokio::io::duplex(4096);
    let origin = tokio::spawn(async move {
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut peer, &mut raw, &mut buf).await;
        let _ = peer
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK")
            .await;
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, "5")
        .body(qpx_http::body::Body::replay_chunks(
            vec![Bytes::from_static(b"HELLO")],
            None,
        ))
        .expect("request");

    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let recycler = Http1ConnectionRecycler::new(move |_stream, _read_buf, _write_buf| {
        recycled_in_closure.fetch_add(1, Ordering::SeqCst);
    });

    let mut response = tokio::time::timeout(
        Duration::from_secs(2),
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
        ),
    )
    .await
    .expect("complete-body upstream send must not hang")
    .expect("complete body must be accepted");
    assert_eq!(response.response.status(), StatusCode::OK);
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            to_bytes(response.response.body_mut())
        )
        .await
        .expect("response body must not hang")
        .expect("response body"),
        Bytes::from_static(b"OK")
    );
    assert_eq!(
        recycled.load(Ordering::SeqCst),
        1,
        "a fully-satisfied body must allow the reusable connection to be pooled"
    );
    origin.await.expect("origin task");
}

#[tokio::test]
async fn early_response_during_upload_is_returned_without_recycling_connection() {
    let (stream, mut peer) = tokio::io::duplex(4096);
    let origin = tokio::spawn(async move {
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        crate::test_util::read_request_head(&mut peer, &mut raw, &mut buf).await;
        peer.write_all(
            b"HTTP/1.1 413 Payload Too Large\r\ncontent-length: 3\r\nconnection: keep-alive\r\n\r\nERR",
        )
        .await
        .expect("write early response");
        raw
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.example.test")
        .header(CONTENT_LENGTH, "65536")
        .body(qpx_http::body::Body::from(vec![b'x'; 65_536]))
        .expect("request");

    let recycled = Arc::new(AtomicUsize::new(0));
    let recycled_in_closure = recycled.clone();
    let recycler = Http1ConnectionRecycler::new(move |_stream, _read_buf, _write_buf| {
        recycled_in_closure.fetch_add(1, Ordering::SeqCst);
    });

    let mut response = tokio::time::timeout(
        Duration::from_secs(2),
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
        ),
    )
    .await
    .expect("early response must not wait for the unfinished upload")
    .expect("valid early response");

    assert_eq!(response.response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(2),
            to_bytes(response.response.body_mut()),
        )
        .await
        .expect("early response body must not hang")
        .expect("early response body"),
        Bytes::from_static(b"ERR")
    );
    assert_eq!(
        recycled.load(Ordering::SeqCst),
        0,
        "a partially written request must never return its upstream connection to the pool"
    );
    let head = origin.await.expect("origin task");
    assert!(
        String::from_utf8_lossy(&head)
            .to_ascii_lowercase()
            .contains("content-length: 65536"),
        "the origin must have received the declared upload head"
    );
}
