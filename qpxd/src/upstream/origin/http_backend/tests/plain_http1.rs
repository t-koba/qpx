use super::*;

async fn proxy_http_with_interim(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<Http1ResponseWithInterim> {
    let (proxied, _) = proxy_http_with_interim_timeout(
        pools,
        req,
        origin,
        proxy_name,
        trust,
        HttpOriginOptions::default(),
    )
    .await?;
    Ok(proxied)
}

#[test]
fn proxy_http1_request_regenerates_host_from_selected_origin() -> Result<()> {
    let request = Request::builder()
        .method(http::Method::GET)
        .uri("http://target.test:8443/path?query=1")
        .header(HOST, "received.test")
        .body(Body::empty())?;
    let prepared = prepare_proxy_http1_request(
        OwnerRequest::from_http(request),
        "target.test:8443",
        "qpx-test",
    )?;

    assert_eq!(
        prepared.uri().path_and_query().map(|value| value.as_str()),
        Some("/path?query=1")
    );
    let host = OrdinaryHeaderName::try_from(HOST).expect("host is an ordinary field");
    assert_eq!(
        prepared.headers().get(&host).map(HeaderValue::as_bytes),
        Some(b"target.test:8443".as_slice())
    );
    Ok(())
}

#[test]
fn origin_authority_header_values_are_reused() {
    let first = cached_origin_authority("example.test:8080").expect("first");
    let second = cached_origin_authority("example.test:8080").expect("second");
    assert_eq!(first.as_bytes().as_ptr(), second.as_bytes().as_ptr());
}

#[tokio::test]
async fn proxy_http_keeps_owned_response_and_ordered_early_hints() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        let mut buf = [0; 1024];
        crate::test_util::read_request_head(&mut stream, &mut head, &mut buf).await;
        stream
            .write_all(
                concat!(
                    "HTTP/1.1 103 Early Hints\r\nLink: </first>\r\n\r\n",
                    "HTTP/1.1 103 Early Hints\r\nLink: </second>\r\n\r\n",
                    "HTTP/1.1 203 Non-Authoritative Information\r\n",
                    "Content-Length: 02\r\nContent-Length: 2\r\n",
                    "Set-Cookie: first=1\r\nSet-Cookie: second=2\r\n\r\nOK",
                )
                .as_bytes(),
            )
            .await
            .expect("response");
    });
    let pools = crate::pool::PoolRegistry::default();
    let origin = OriginEndpoint::direct(format!("http://{addr}"));
    let mut request = OwnerRequest::new(Body::empty());
    *request.uri_mut() = format!("http://{addr}/hints").parse()?;
    let response: OwnerResponse<Body> =
        proxy_http(&pools, request, &origin, "qpx-test", None).await?;
    assert_eq!(response.status(), StatusCode::NON_AUTHORITATIVE_INFORMATION);
    assert_eq!(response.version(), http::Version::HTTP_11);
    let hints = response
        .extensions()
        .get::<Vec<crate::upstream::raw_http1::InterimResponseHead>>()
        .expect("interim extension");
    assert_eq!(hints.len(), 2);
    for (hint, link) in hints.iter().zip(["</first>", "</second>"]) {
        assert_eq!(hint.status.as_u16(), 103);
        assert_eq!(hint.headers_for_egress()["link"], link);
    }
    // Library export is inspection only, not codec canonicalization: ingress
    // must retain equal, noncanonical length bytes and duplicate field order.
    let response = response.into_http_for_library();
    assert_eq!(
        response
            .headers()
            .get_all(http::header::CONTENT_LENGTH)
            .iter()
            .map(|v| v.as_bytes())
            .collect::<Vec<_>>(),
        [b"02".as_slice(), b"2"]
    );
    assert_eq!(
        response
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.as_bytes())
            .collect::<Vec<_>>(),
        [b"first=1".as_slice(), b"second=2"]
    );
    assert_eq!(to_bytes(response.into_body()).await?, "OK");
    server.await?;
    Ok(())
}

#[tokio::test]
async fn proxy_http_forwards_early_rejection_while_upload_remains_open() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        let mut buf = [0; 1024];
        crate::test_util::read_request_head(&mut stream, &mut head, &mut buf).await;
        stream
            .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("write early rejection");
        let mut body = [0; 1024];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if stream.read(&mut body).await.expect("read request body") == 0 {
                    return;
                }
            }
        })
        .await
        .expect("incomplete origin connection must be retired");
    });

    let (mut sender, body) = Body::channel();
    sender
        .send_data(Bytes::from_static(b"partial upload"))
        .await?;
    let mut request = OwnerRequest::new(body);
    *request.uri_mut() = format!("http://{addr}/upload").parse()?;
    let pools = crate::pool::PoolRegistry::default();
    let origin = OriginEndpoint::direct(format!("http://{addr}"));

    let response = tokio::time::timeout(
        Duration::from_secs(2),
        proxy_http_with_interim(&pools, request, &origin, "qpx-test", None),
    )
    .await
    .expect("origin rejection must not wait for upload EOF")?;
    assert_eq!(response.response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        sender.is_closed(),
        "the unfinished request body must be cancelled"
    );
    origin_task.await?;
    Ok(())
}

async fn spawn_counting_http1_origin(scheme: &str) -> Result<(OriginEndpoint, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.expect("accept");
            accepts_task.fetch_add(1, Ordering::SeqCst);
            let service = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"OK")).boxed())
                        .expect("response"),
                )
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Ok((
        OriginEndpoint::direct(format!("{scheme}://127.0.0.1:{}", addr.port())),
        accepts,
    ))
}

#[tokio::test]
async fn proxy_plain_http_reuses_direct_origin_connection() -> Result<()> {
    let (origin, accepts) = spawn_counting_http1_origin("http").await?;
    let pools = crate::pool::PoolRegistry::new();

    let first = proxy_http_with_interim(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("http://reverse_edges.test/one")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        None,
    )
    .await?;
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    yield_now().await;

    let second = proxy_http_with_interim(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("http://reverse_edges.test/two")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        None,
    )
    .await?;
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn proxy_plain_http_reuses_connection_below_age_cap() -> Result<()> {
    let (origin, accepts) = spawn_counting_http1_origin("http").await?;
    let pools = crate::pool::PoolRegistry::new();
    pools
        .direct_origin
        .max_connection_age
        .store(Some(std::time::Duration::from_secs(60)));

    for path in ["/one", "/two"] {
        let response = proxy_http_with_interim(
            &pools,
            OwnerRequest::from_http(
                Request::builder()
                    .uri(format!("http://reverse_edges.test{path}"))
                    .body(Body::empty())?,
            ),
            &origin,
            "qpx-test",
            None,
        )
        .await?;
        assert_eq!(
            to_bytes(response.response.into_head_and_body().1).await?,
            "OK"
        );
        yield_now().await;
    }

    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn proxy_plain_http_rotates_connection_beyond_age_cap() -> Result<()> {
    let (origin, accepts) = spawn_counting_http1_origin("http").await?;
    let pools = crate::pool::PoolRegistry::new();
    pools
        .direct_origin
        .max_connection_age
        .store(Some(std::time::Duration::from_millis(50)));

    let first = proxy_http_with_interim(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("http://reverse_edges.test/one")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        None,
    )
    .await?;
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let second = proxy_http_with_interim(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("http://reverse_edges.test/two")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        None,
    )
    .await?;
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn connection_local_pool_keeps_reusable_origins_isolated() -> Result<()> {
    let (origin, accepts) = spawn_counting_http1_origin("http").await?;
    let pools = crate::pool::PoolRegistry::new();
    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority_ref(default_port)?;
    let host_authority = origin.host_header_authority_ref(default_port)?;
    let first_connection = PreparedPlainHttp1ConnectionAffinity::default();
    let second_connection = PreparedPlainHttp1ConnectionAffinity::default();

    for (connection, path) in [
        (&first_connection, "/first"),
        (&second_connection, "/second"),
        (&first_connection, "/third"),
    ] {
        let request = prepare_proxy_http1_request(
            OwnerRequest::from_http(
                Request::builder()
                    .method(http::Method::GET)
                    .uri(path)
                    .body(Body::empty())?,
            ),
            host_authority.as_ref(),
            "qpx-test",
        )?;
        let request = request.into_http_for_codec()?;
        let response = proxy_direct_plain_http1_raw_response_with_interim(
            &pools,
            request,
            connect_authority.as_ref(),
            host_authority.as_ref(),
            crate::upstream::raw_http1::RawHttp1RequestContext::new(
                http::Version::HTTP_2,
                "qpx-test",
                crate::upstream::raw_http1::RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            ),
            Some(connection),
        )
        .await?;
        assert_eq!(
            to_bytes(response.response.into_head_and_body().1).await?,
            "OK"
        );
    }

    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    let slot = first_connection
        .target
        .load_full()
        .expect("first connection pool target")
        .slot
        .clone();
    assert_eq!(slot.idle_connection_count(), 2);
    drop(first_connection);
    drop(second_connection);
    assert_eq!(slot.idle_connection_count(), 0);
    Ok(())
}

#[tokio::test]
async fn proxy_plain_http_discards_closed_idle_connection_on_pop() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = OriginEndpoint::direct(format!("http://{addr}"));
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    let (close_first, allow_close) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for allow_close in [Some(allow_close), None] {
            let (mut stream, _) = listener.accept().await.expect("accept");
            accepts_task.fetch_add(1, Ordering::SeqCst);
            let mut raw = Vec::new();
            let mut buf = [0_u8; 1024];
            crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .expect("write response");
            if let Some(allow_close) = allow_close {
                allow_close.await.expect("allow first connection close");
            }
            drop(stream);
        }
    });
    let pools = crate::pool::PoolRegistry::new();
    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority_ref(default_port)?;
    let host_authority = origin.host_header_authority_ref(default_port)?;
    let slot = pools.direct_origin.plain_slot_for(
        connect_authority.as_ref(),
        host_authority.as_ref(),
        None,
    );

    let first = proxy_http_with_interim(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("http://reverse_edges.test/one")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        None,
    )
    .await?;
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    let connection = slot.pop_idle().expect("first connection was pooled");
    // A server-side close alone does not establish that the client's idle
    // probe can observe EOF. Hold the pooled connection until it is readable.
    close_first.send(()).expect("signal first connection close");
    loop {
        connection.stream.readable().await?;
        match connection.stream.try_read(&mut [0_u8; 1]) {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Ok(read) => return Err(anyhow::anyhow!("expected EOF, read {read} byte")),
            Err(error) => return Err(error.into()),
        }
    }
    slot.recycle_idle(connection);

    let second = proxy_http_with_interim(
        &pools,
        OwnerRequest::from_http(
            Request::builder()
                .uri("http://reverse_edges.test/two")
                .body(Body::empty())?,
        ),
        &origin,
        "qpx-test",
        None,
    )
    .await?;
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    server.await?;
    Ok(())
}

#[tokio::test]
async fn bodyless_raw_response_discards_pending_data_and_retries_stale_connection() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = OriginEndpoint::direct(format!("http://{addr}"));
    let pools = crate::pool::PoolRegistry::new();
    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority_ref(default_port)?;
    let host_authority = origin.host_header_authority_ref(default_port)?;
    let slot = pools.direct_origin.plain_slot_for(
        connect_authority.as_ref(),
        host_authority.as_ref(),
        None,
    );

    // Make pending bytes observable before checkout, independent of TCP scheduling.
    let dirty = open_plain_http_origin_stream(None, connect_authority.as_ref()).await?;
    let (mut peer, _) = listener.accept().await?;
    peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
    assert_eq!(dirty.stream.peek(&mut [0]).await?, 1);
    slot.recycle_idle(dirty);

    let server = tokio::spawn(async move {
        let mut raw = Vec::new();
        let mut buf = [0; 1024];
        for first in [true, false] {
            let (mut stream, _) = listener.accept().await?;
            raw.clear();
            crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await?;
            if first {
                // Close only after reuse so the retry cannot be skipped by the probe.
                raw.clear();
                crate::test_util::read_request_head(&mut stream, &mut raw, &mut buf).await;
                assert!(raw.starts_with(b"GET /two "));
            }
        }
        Ok::<_, std::io::Error>(())
    });

    let get = async |path: &'static str| {
        let request = prepare_proxy_http1_request(
            OwnerRequest::from_http(Request::builder().uri(path).body(Body::empty())?),
            host_authority.as_ref(),
            "qpx-test",
        )?;
        proxy_direct_plain_http1_raw_response_with_interim(
            &pools,
            request.into_http_for_codec()?,
            connect_authority.as_ref(),
            host_authority.as_ref(),
            crate::upstream::raw_http1::RawHttp1RequestContext::new(
                http::Version::HTTP_2,
                "qpx-test",
                crate::upstream::raw_http1::RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            ),
            None,
        )
        .await
    };
    let first = get("/one").await?;
    assert_eq!(to_bytes(first.response.into_head_and_body().1).await?, "OK");
    // Give the stale socket a distinct age without wall-clock sleeps.
    let mut stale = slot.pop_idle().expect("first connection was pooled");
    stale.birth -= std::time::Duration::from_secs(10);
    slot.recycle_idle(stale);

    let second = tokio::time::timeout(std::time::Duration::from_secs(5), get("/two")).await??;
    assert!(second.response_finalized);
    assert!(
        second
            .response
            .extensions()
            .get::<Arc<crate::upstream::raw_http1::RawHttp1ResponseHead>>()
            .is_none()
    );
    assert_eq!(
        second
            .response
            .headers()
            .get(&qpx_core::http_message::OrdinaryHeaderName::try_from(
                http::header::VIA
            )?)
            .and_then(|value| value.to_str().ok()),
        Some("1.1 qpx-test"),
        "response Via records the HTTP/1.1 origin protocol, not the HTTP/2 downstream version"
    );
    assert_eq!(
        to_bytes(second.response.into_head_and_body().1).await?,
        "OK"
    );

    server.await??;
    pools
        .direct_origin
        .max_connection_age
        .store(Some(std::time::Duration::from_secs(5)));
    assert!(
        slot.pop_idle().is_some(),
        "replacement must not inherit the stale connection's age"
    );
    Ok(())
}
