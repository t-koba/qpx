use super::*;

#[test]
fn raw_cache_hit_headers_reject_authorization_case_insensitively() {
    let host = httparse::Header {
        name: "Host",
        value: b"bench.local",
    };
    assert!(raw_cache_hit_headers_eligible(&[host]));
    for name in ["Authorization", "authorization"] {
        let headers = [
            host,
            httparse::Header {
                name,
                value: b"Bearer x",
            },
        ];
        assert!(
            !raw_cache_hit_headers_eligible(&headers),
            "{name} must use the generic lookup chain"
        );
    }
}

#[test]
fn in_memory_response_fast_path_takes_only_a_trailerless_frame() {
    let mut response =
        OwnerResponse::from_http(Response::new(Body::from(Bytes::from_static(b"body"))));
    let body = take_in_memory_body(&[], &mut response).expect("single body frame");
    assert_eq!(body, Bytes::from_static(b"body"));
    assert!(take_in_memory_body(&[], &mut response).is_none());
}

#[test]
fn raw_cache_hit_headers_eligibility_rejects_directives_and_ranges() {
    let eligible = [httparse::Header {
        name: "Host",
        value: b"bench.local",
    }];
    assert!(raw_cache_hit_headers_eligible(&eligible));
    for name in [
        "If-None-Match",
        "if-match",
        "IF-MATCH",
        "iF-nOnE-mAtCh",
        "IF-MODIFIED-SINCE",
        "iF-uNmOdIfIeD-sInCe",
        "If-Range",
        "iF-rAnGe",
        "Range",
        "rAnGe",
        "Cache-Control",
        "cAcHe-CoNtRoL",
        "pragma",
        "PRAGMA",
    ] {
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"bench.local",
            },
            httparse::Header { name, value: b"1" },
        ];
        assert!(
            !raw_cache_hit_headers_eligible(&headers),
            "{name} must disqualify the fast path"
        );
    }
}

/// Differential test: the fast path must serve exactly what the generic
/// chain would serve for the same cached entry.
#[tokio::test]
async fn raw_cache_hit_fast_path_matches_generic_lookup_responses() {
    const BODY: &str = "fast-path-payload";
    let upstream_addr = crate::test_util::spawn_static_http_server(
        "200 OK",
        vec![
            ("ETag", "\"v1\"".to_string()),
            ("X-Duplicate", "one".to_string()),
            ("X-Duplicate", "two".to_string()),
            ("Cache-Control", "max-age=600".to_string()),
            ("CDN-Cache-Control", "no-store".to_string()),
        ],
        BODY.to_string(),
        4,
    )
    .await;
    let cache_dir = tempfile::tempdir().expect("cache dir");
    // On macOS /var is a symlink to /private/var and the disk backend
    // refuses symlinked path components, so resolve the real path first.
    let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
    let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);

    let conn = ReverseConnInfo::plain(std::net::SocketAddr::from(([127, 0, 0, 1], 4242)), 18080);
    let mut connection_cache = RawHttp1ConnectionCache::default();
    let prepared = prepared_raw_request(&reverse, &conn, &mut connection_cache);
    assert!(
        prepared.cache_hit.is_some(),
        "a pure cache route with an unconditional GET must qualify for the fast path"
    );

    let pending_timer = tokio::time::sleep(std::time::Duration::ZERO);
    tokio::pin!(pending_timer);
    let mut pending_timeout = ReusablePendingTimeout::new(pending_timer.as_mut());
    let mut session = crate::upstream::origin::PreparedPlainHttp1Session::default();

    // First dispatch is a MISS served by the generic chain; it also stores
    // the response in the background. The miss response body streams
    // through the relay, so it arrives as a generic response.
    let miss = dispatch_prepared(
        prepared,
        &reverse,
        &conn,
        &mut session,
        &mut pending_timeout,
    )
    .await;
    let (miss_status, miss_body) = match miss {
        PreparedRawHttp1Response::InMemory(response) => (
            response.status(),
            Bytes::copy_from_slice(response.body().as_ref()),
        ),
        PreparedRawHttp1Response::Generic(_, response) => {
            let status = response.status();
            let (_, body) = response.into_head_and_body();
            let body = qpx_http::body::to_bytes(body).await.expect("miss body");
            (status, body)
        }
        PreparedRawHttp1Response::Direct(_) => {
            panic!("cache MISS must not take the direct relay path")
        }
    };
    assert_eq!(miss_status, StatusCode::OK);
    assert_eq!(miss_body.as_ref(), BODY.as_bytes());

    // Wait for the background writeback to publish the hot entry.
    let fast = prepared.cache_hit.as_ref().expect("fast path data");
    let hit_response = wait_for_published_raw_cache_hit(fast)
        .await
        .expect("background writeback never published the hot entry");
    let (hit_status, hit_headers, hit_body) = {
        let (parts, body) = hit_response.into_http_for_library().into_parts();
        let body = qpx_http::body::to_bytes(body).await.expect("hit body");
        (parts.status, parts.headers, body)
    };

    // Reference: the generic lookup on the same key.
    let snapshot_request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("/bench-1")
            .header(
                http::header::HOST,
                http::HeaderValue::from_static("bench.local"),
            )
            .body(())
            .expect("snapshot request"),
    );
    let reference_policy = qpx_core::config::CachePolicyConfig {
        enabled: true,
        backend: "disk".to_string(),
        namespace: Some("ns".to_string()),
        default_ttl_secs: Some(600),
        max_object_bytes: 1024 * 1024,
        allow_set_cookie_store: false,
        allow_authorization_without_vary_store: false,
        target_cdn_cache_control: false,
        enable_cache_groups: false,
        enable_partial_responses: false,
    };
    let reference = qpxd_cache::lookup(
        &snapshot_request,
        &fast.key,
        &reference_policy,
        &prepared.state.cache.backends,
        &prepared.state.cache.background_revalidations,
    )
    .await
    .expect("reference lookup");

    let (ref_status, ref_headers, ref_body) = match reference {
        qpxd_cache::LookupOutcome::Hit(response) => {
            let (parts, body) = response.into_http_for_library().into_parts();
            let body = qpx_http::body::to_bytes(body)
                .await
                .expect("reference body");
            (parts.status, parts.headers, body)
        }
        outcome => panic!("generic lookup did not HIT: {outcome:?}"),
    };

    let in_memory = prepared
        .try_serving_cache_hit()
        .expect("hot InMemory response");
    let PreparedRawHttp1Response::InMemory(response) = in_memory else {
        panic!("hot single-frame response should serialize InMemory");
    };
    assert_eq!(response.status(), hit_status);
    assert_eq!(response.body(), &hit_body);
    let headers = response.headers();
    assert_eq!(
        headers.declared_content_length().expect("declaration"),
        Some(BODY.len() as u64)
    );
    assert_eq!(
        headers
            .ordinary_values(&"x-duplicate".try_into().expect("ordinary name"))
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["one", "two"]
    );
    assert_eq!(hit_status, ref_status);
    assert_eq!(hit_body.as_ref(), ref_body.as_ref());
    assert_eq!(
        hit_headers.get(http::header::ETAG),
        ref_headers.get(http::header::ETAG),
        "etag must match between fast path and generic lookup"
    );
    assert_eq!(
        hit_headers.get(http::header::CONTENT_LENGTH),
        ref_headers.get(http::header::CONTENT_LENGTH)
    );
    assert!(
        hit_headers
            .get(http::header::CACHE_STATUS)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("qpx; hit"))
    );
    assert_eq!(hit_headers["cdn-cache-control"], "no-store");
    assert_eq!(ref_headers["cdn-cache-control"], "no-store");
    assert!(hit_headers.contains_key(http::header::AGE));
    assert_eq!(hit_body.as_ref(), BODY.as_bytes());

    // A warm cache entry still has to apply the generic chain's request
    // preconditions and cache directives regardless of field-name casing.
    for (header_name, header_value, expected_status, expected_body) in [
        (
            "IF-NONE-MATCH",
            "\"v1\"",
            StatusCode::NOT_MODIFIED,
            Some(&b""[..]),
        ),
        (
            "iF-mAtCh",
            "\"missing\"",
            StatusCode::PRECONDITION_FAILED,
            None,
        ),
        (
            "cAcHe-CoNtRoL",
            "no-cache",
            StatusCode::OK,
            Some(BODY.as_bytes()),
        ),
    ] {
        let raw_head = format!(
            "GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\n{header_name}: {header_value}\r\n\r\n"
        );
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"bench.local",
            },
            httparse::Header {
                name: header_name,
                value: header_value.as_bytes(),
            },
        ];
        let view = RawHttp1RequestView {
            raw_head: raw_head.as_bytes(),
            method: "GET",
            target: "/bench-1",
            version: 1,
            headers: &headers,
        };
        let mut connection_cache = RawHttp1ConnectionCache::default();
        let prepared = prepare_raw_http1_request(&reverse, &conn, view, &mut connection_cache)
            .expect("prepared warm-cache request");
        assert!(
            prepared.cache_hit.is_none(),
            "{header_name} must use the generic lookup chain"
        );
        let mut conditional_session = crate::upstream::origin::PreparedPlainHttp1Session::default();
        let response = dispatch_prepared(
            prepared,
            &reverse,
            &conn,
            &mut conditional_session,
            &mut pending_timeout,
        )
        .await;
        let (status, body) = match response {
            PreparedRawHttp1Response::Generic(_, response) => {
                let status = response.status();
                let (_, body) = response.into_head_and_body();
                (
                    status,
                    qpx_http::body::to_bytes(body)
                        .await
                        .expect("generic response body"),
                )
            }
            PreparedRawHttp1Response::InMemory { .. } => {
                panic!("{header_name} must not use the raw cache-hit fast path")
            }
            PreparedRawHttp1Response::Direct(_) => {
                panic!("cache request must not use the direct relay path")
            }
        };
        assert_eq!(status, expected_status, "{header_name}: {header_value}");
        if let Some(expected_body) = expected_body {
            assert_eq!(
                body.as_ref(),
                expected_body,
                "{header_name}: {header_value}"
            );
        }
    }

    // Credentials must use the full lookup chain even for a warm Vary-less entry.
    let headers = [
        httparse::Header {
            name: "Host",
            value: b"bench.local",
        },
        httparse::Header {
            name: "Authorization",
            value: b"Bearer x",
        },
    ];
    let view = RawHttp1RequestView {
        raw_head: b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\nAuthorization: Bearer x\r\n\r\n",
        method: "GET",
        target: "/bench-1",
        version: 1,
        headers: &headers,
    };
    let prepared = prepare_raw_http1_request(&reverse, &conn, view, &mut connection_cache)
        .expect("prepared authenticated request");
    assert!(
        prepared.cache_hit.is_none(),
        "Authorization must use the generic lookup chain"
    );
}

/// The cache-hit promotion must carry the owner head into the static
/// writer: a declared Content-Length has to reach the wire through the
/// owner, not be dropped when the body is moved into the fast path.
#[tokio::test]
async fn cache_hit_in_memory_response_writes_declared_content_length() {
    use tokio::io::AsyncReadExt;

    const BODY: &str = "fast-path-payload";
    let upstream_addr = crate::test_util::spawn_static_http_server(
        "200 OK",
        vec![("Cache-Control", "max-age=600".to_string())],
        BODY.to_string(),
        2,
    )
    .await;
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
    let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 4242).into(), 18080);
    let mut connection_cache = RawHttp1ConnectionCache::default();
    let prepared = prepared_raw_request(&reverse, &conn, &mut connection_cache);

    // Populate the cache through the generic miss path.
    let pending_timer = tokio::time::sleep(std::time::Duration::ZERO);
    tokio::pin!(pending_timer);
    let mut pending_timeout = ReusablePendingTimeout::new(pending_timer.as_mut());
    let mut session = crate::upstream::origin::PreparedPlainHttp1Session::default();
    let miss = dispatch_prepared(
        prepared,
        &reverse,
        &conn,
        &mut session,
        &mut pending_timeout,
    )
    .await;
    // The miss body is the primary side of the cache writeback tee. Drain
    // it so the mirrored writeback is fully fed before we wait for the hot
    // entry; dropping the primary closes its sender and can abort the
    // mirror under load, leaving the entry unpublished.
    match miss {
        PreparedRawHttp1Response::InMemory(_) => {}
        PreparedRawHttp1Response::Generic(_, response) => {
            let (_, body) = response.into_head_and_body();
            let _ = qpx_http::body::to_bytes(body).await.expect("miss body");
        }
        PreparedRawHttp1Response::Direct(_) => {
            panic!("cache MISS must not take the direct relay path")
        }
    }
    let fast = prepared.cache_hit.as_ref().expect("fast path data");
    assert!(
        wait_for_published_raw_cache_hit(fast).await.is_some(),
        "background writeback never published the hot entry"
    );

    let PreparedRawHttp1Response::InMemory(response) =
        prepared.try_serving_cache_hit().expect("hot in-memory hit")
    else {
        panic!("hot cache hit must take the in-memory fast path");
    };
    assert_eq!(
        response
            .headers()
            .declared_content_length()
            .expect("declaration"),
        Some(BODY.len() as u64)
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) =
        tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let mut head_buf = bytes::BytesMut::new();
    let keep_alive = crate::http::codec::h1::send_static_http1_response(
        &mut server,
        &http::Method::GET,
        response,
        true,
        tokio::time::Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("serialize in-memory response");
    assert!(keep_alive);

    drop(server);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.expect("read wire");
    let wire = String::from_utf8(wire).expect("ASCII wire");
    assert_eq!(
        content_length_lines(&wire),
        vec![format!("content-length: {}", BODY.len())]
    );
    assert!(wire.ends_with(BODY));
}

/// Conditional and HEAD requests must keep using the generic chain.
#[tokio::test]
async fn raw_cache_hit_fast_path_skips_conditional_and_head_requests() {
    let upstream_addr = crate::test_util::spawn_static_http_server(
        "200 OK",
        vec![("Cache-Control", "max-age=600".to_string())],
        "payload".to_string(),
        1,
    )
    .await;
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
    let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);
    let conn = ReverseConnInfo::plain(std::net::SocketAddr::from(([127, 0, 0, 1], 4242)), 18080);

    // A conditional GET disqualifies the fast path at prepare time.
    let conditional_head = [
        httparse::Header {
            name: "Host",
            value: b"bench.local",
        },
        httparse::Header {
            name: "If-None-Match",
            value: b"\"x\"",
        },
    ];
    let conditional_raw: &[u8] =
        b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\nIf-None-Match: \"x\"\r\n\r\n";
    let conditional_view = RawHttp1RequestView {
        raw_head: conditional_raw,
        method: "GET",
        target: "/bench-1",
        version: 1,
        headers: &conditional_head,
    };
    let mut conditional_cache = RawHttp1ConnectionCache::default();
    let prepared =
        prepare_raw_http1_request(&reverse, &conn, conditional_view, &mut conditional_cache)
            .expect("prepared conditional request");
    assert!(
        prepared.cache_hit.is_none(),
        "conditional requests must not take the fast path"
    );

    // HEAD requests are also out of scope for the fast path.
    let head_view_headers = [httparse::Header {
        name: "Host",
        value: b"bench.local",
    }];
    let head_raw: &[u8] = b"HEAD /bench-1 HTTP/1.1\r\nHost: bench.local\r\n\r\n";
    let head_view = RawHttp1RequestView {
        raw_head: head_raw,
        method: "HEAD",
        target: "/bench-1",
        version: 1,
        headers: &head_view_headers,
    };
    let mut head_cache = RawHttp1ConnectionCache::default();
    let prepared = prepare_raw_http1_request(&reverse, &conn, head_view, &mut head_cache)
        .expect("prepared head request");
    assert!(
        prepared.cache_hit.is_none(),
        "HEAD requests must not take the fast path"
    );
}
