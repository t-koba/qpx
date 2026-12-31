use super::*;
use hyper::header::{HOST, VIA};
use qpx_core::http_message::OrdinaryHeaderName;
use std::{future::poll_fn, task::Poll};

#[test]
fn h2_request_preparation_keeps_proxy_headers_out_of_internal_path() -> Result<()> {
    let request = || -> Result<OwnerRequest<Body>> {
        Ok(OwnerRequest::from_http(
            Http1Request::builder()
                .method("GET")
                .uri("http://incoming.invalid/path?x=1")
                .header(HOST, "incoming.invalid")
                .body(Body::empty())?,
        ))
    };

    let host = OrdinaryHeaderName::try_from(HOST).expect("host is an ordinary field");
    let via = OrdinaryHeaderName::try_from(VIA).expect("via is an ordinary field");
    let proxy = prepare_proxy_h2_request(request()?, "https", "proxy.invalid", "qpx-test")?;
    assert_eq!(proxy.version(), http::Version::HTTP_2);
    assert_eq!(proxy.uri().to_string(), "https://proxy.invalid/path?x=1");
    assert!(!proxy.headers().contains_key(&host));
    assert_eq!(
        proxy
            .headers()
            .get(&via)
            .and_then(|value| value.to_str().ok()),
        Some("1.1 qpx-test")
    );

    let internal = prepare_h2_request(request()?, "https", "internal.invalid", None)?;
    assert_eq!(internal.version(), http::Version::HTTP_2);
    assert_eq!(
        internal.uri().to_string(),
        "https://internal.invalid/path?x=1"
    );
    assert!(!internal.headers().contains_key(&host));
    assert!(!internal.headers().contains_key(&via));
    Ok(())
}

#[tokio::test]
async fn recv_h2_response_with_interim_keeps_buffered_early_hints() -> Result<()> {
    async fn drive_to_idle<F>(connection: &mut F)
    where
        F: Future<Output = std::result::Result<(), h2::Error>> + Unpin,
    {
        if let Some(result) = futures_util::future::poll_immediate(&mut *connection).await {
            result.expect("h2 connection stays open");
        }
    }

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (mut client, mut client_connection) = h2::client::handshake(client_io).await?;
    let mut server_connection = h2::server::handshake(server_io).await?;
    drive_to_idle(&mut client_connection).await;

    let request = ::http::Request::builder()
        .method("GET")
        .uri("https://origin.test/preload")
        .body(())
        .expect("request");
    let (mut response_future, _send_stream) = client.send_request(request, true)?;
    drive_to_idle(&mut client_connection).await;

    let (request, mut respond) = server_connection.accept().await.expect("accept request")?;
    assert_eq!(request.method(), ::http::Method::GET);

    let hints = ::http::Response::builder()
        .status(::http::StatusCode::EARLY_HINTS)
        .header(::http::header::LINK, "</app.css>; rel=preload")
        .body(())
        .expect("informational response");
    respond.send_informational(hints)?;
    let final_response = ::http::Response::builder()
        .status(::http::StatusCode::OK)
        .body(())
        .expect("final response");
    respond.send_response(final_response, true)?;

    // Flush both heads and let the client process them before the receive
    // helper runs: the 103 must already be queued behind the final 200.
    for _ in 0..2 {
        poll_fn(|cx| {
            if let Poll::Ready(result) = server_connection.poll_closed(cx) {
                result.expect("h2 server connection stays open");
            }
            Poll::Ready(())
        })
        .await;
    }
    drive_to_idle(&mut client_connection).await;

    let (interim, response) = recv_h2_response_with_interim(&mut response_future).await?;
    assert_eq!(response.status(), ::http::StatusCode::OK);
    assert_eq!(
        interim.len(),
        1,
        "buffered 103 must survive an already-buffered final response"
    );
    assert_eq!(interim[0].status, ::http::StatusCode::EARLY_HINTS);
    assert_eq!(
        interim[0]
            .headers_for_egress()
            .get(::http::header::LINK)
            .and_then(|value| value.to_str().ok()),
        Some("</app.css>; rel=preload")
    );
    Ok(())
}

#[tokio::test]
async fn final_h2_response_does_not_wait_for_request_upload() -> Result<()> {
    use std::future::Future;
    use std::time::Duration;
    use tokio::time::timeout;

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (client, client_connection) = h2::client::handshake(client_io).await?;
    tokio::spawn(async move {
        let _ = client_connection.await;
    });

    let server_task = tokio::spawn(async move {
        let mut server_connection = h2::server::handshake(server_io).await?;
        let (mut request, mut respond) =
            server_connection.accept().await.expect("accept request")?;
        assert_eq!(
            request.headers().get(::http::header::CONTENT_LENGTH),
            Some(&::http::HeaderValue::from_static("65536"))
        );
        let mut request_data = Box::pin(request.body_mut().data());
        let partial = timeout(
            Duration::from_secs(2),
            poll_fn(|cx| {
                if let Poll::Ready(data) = request_data.as_mut().poll(cx) {
                    return Poll::Ready(data);
                }
                match server_connection.poll_closed(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(None),
                    Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
                    Poll::Pending => request_data.as_mut().poll(cx),
                }
            }),
        )
        .await
        .expect("partial upload must reach the origin")
        .expect("request stream stays open after partial data")?;
        drop(request_data);
        assert_eq!(partial.as_ref(), b"partial");
        request
            .body_mut()
            .flow_control()
            .release_capacity(partial.len())?;
        let response = ::http::Response::builder()
            .status(::http::StatusCode::FORBIDDEN)
            .body(())
            .expect("final response");
        let mut send_stream = respond.send_response(response, false)?;
        send_stream.send_data(Bytes::from_static(b"denied"), true)?;
        poll_fn(|cx| match server_connection.poll_closed(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(()),
            Poll::Ready(Err(err)) => panic!("server connection failed: {err}"),
            Poll::Pending => Poll::Pending,
        })
        .await;
        Ok::<_, anyhow::Error>(())
    });

    let (mut upload_sender, body) = Body::channel();
    upload_sender
        .send_data(Bytes::from_static(b"partial"))
        .await?;
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/upload")
        .header(::http::header::CONTENT_LENGTH, "65536")
        .body(body)?;
    let exchange = timeout(
        Duration::from_secs(2),
        send_h2_request_with_stream_reservation(
            request,
            client,
            None,
            InflightCounterGuard::reserve(None),
        ),
    )
    .await
    .expect("final response must arrive before upload EOF")?;
    assert_eq!(exchange.response.status(), ::http::StatusCode::FORBIDDEN);
    let bytes = timeout(
        Duration::from_secs(2),
        qpx_http::body::to_bytes(exchange.response.into_head_and_body().1),
    )
    .await
    .expect("response body must be readable before upload EOF")?;
    assert_eq!(bytes.as_ref(), b"denied");

    drop(upload_sender);
    server_task.await??;
    Ok(())
}

#[tokio::test]
async fn h2_early_final_response_aborts_upload_when_body_dropped() -> Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::timeout;

    struct DropMarker(Arc<AtomicBool>);
    impl Drop for DropMarker {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (client, client_connection) = h2::client::handshake(client_io).await?;
    tokio::spawn(async move {
        let _ = client_connection.await;
    });
    tokio::spawn(async move {
        let mut server_connection = h2::server::handshake(server_io).await?;
        let (_request, mut respond) = server_connection.accept().await.expect("accept")?;
        let response = ::http::Response::builder()
            .status(::http::StatusCode::FORBIDDEN)
            .body(())
            .expect("final response");
        respond.send_response(response, true)?;
        poll_fn(|cx| {
            if let Poll::Ready(result) = server_connection.poll_closed(cx) {
                result.expect("server connection stays open");
            }
            Poll::Ready(())
        })
        .await;
        Ok::<_, anyhow::Error>(())
    });

    let dropped = Arc::new(AtomicBool::new(false));
    let (upload_sender, mut body) = Body::channel();
    body.retain_resource(DropMarker(dropped.clone()));
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/upload")
        .body(body)?;
    let exchange = timeout(
        std::time::Duration::from_secs(2),
        send_h2_request_with_stream_reservation(
            request,
            client,
            None,
            InflightCounterGuard::reserve(None),
        ),
    )
    .await
    .expect("final response")?;
    drop(exchange.response);
    let _ = timeout(std::time::Duration::from_millis(200), async {
        while !dropped.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        dropped.load(Ordering::Acquire),
        "ending the exchange must abort the request upload"
    );
    drop(upload_sender);
    Ok(())
}

#[tokio::test]
async fn h2_response_error_aborts_upload() -> Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::time::timeout;

    struct DropMarker(Arc<AtomicBool>);
    impl Drop for DropMarker {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (client, client_connection) = h2::client::handshake(client_io).await?;
    tokio::spawn(async move {
        let _ = client_connection.await;
    });
    tokio::spawn(async move {
        let mut server_connection = h2::server::handshake(server_io).await?;
        let (_request, mut respond) = server_connection.accept().await.expect("accept")?;
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        Ok::<_, anyhow::Error>(())
    });

    let dropped = Arc::new(AtomicBool::new(false));
    let (upload_sender, mut body) = Body::channel();
    body.retain_resource(DropMarker(dropped.clone()));
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/upload")
        .body(body)?;
    let result = timeout(
        std::time::Duration::from_secs(2),
        send_h2_request_with_stream_reservation(
            request,
            client,
            None,
            InflightCounterGuard::reserve(None),
        ),
    )
    .await
    .expect("origin reset must fail the exchange");
    assert!(result.is_err(), "origin reset must fail the exchange");
    let _ = timeout(std::time::Duration::from_millis(200), async {
        while !dropped.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        dropped.load(Ordering::Acquire),
        "a failed exchange must abort the request upload"
    );
    drop(upload_sender);
    Ok(())
}

#[tokio::test]
async fn h2_upload_failure_is_returned_while_response_is_pending() -> Result<()> {
    use std::time::Duration;
    use tokio::time::timeout;

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (client, client_connection) = h2::client::handshake(client_io).await?;
    tokio::spawn(async move {
        let _ = client_connection.await;
    });
    let server_task = tokio::spawn(async move {
        let mut server_connection = h2::server::handshake(server_io).await?;
        let (_request, _respond) = server_connection.accept().await.expect("accept request")?;
        poll_fn(|cx| match server_connection.poll_closed(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => Poll::Pending,
        })
        .await?;
        Ok::<_, anyhow::Error>(())
    });

    let (mut upload_sender, body) = Body::channel();
    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/upload")
        .body(body)?;
    let exchange = send_h2_request_with_stream_reservation(
        request,
        client,
        None,
        InflightCounterGuard::reserve(None),
    );
    upload_sender.abort();
    let result = timeout(Duration::from_secs(2), exchange)
        .await
        .expect("a failed upload must end the exchange while response is pending");
    assert!(
        result.is_err(),
        "the aborted upload must be returned, not waited on"
    );
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn h2_upload_waits_for_origin_flow_control_window() -> Result<()> {
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::sync::Notify;
    use tokio::time::timeout;

    const FRAME: usize = 16 * 1024;
    const FRAMES: usize = 64;
    const TOTAL: usize = FRAME * FRAMES;

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (client, client_connection) = h2::client::handshake(client_io).await?;
    tokio::spawn(async move {
        let _ = client_connection.await;
    });

    let stalled = Arc::new(AtomicBool::new(false));
    let release_gate = Arc::new(Notify::new());
    let server_task = {
        let stalled = stalled.clone();
        let release_gate = release_gate.clone();
        tokio::spawn(async move {
            let mut server_connection = h2::server::handshake(server_io).await?;
            let (mut request, mut respond) =
                server_connection.accept().await.expect("accept request")?;
            // Read without releasing flow-control capacity: the origin
            // withholds WINDOW_UPDATE, so the client must stall inside its
            // initial window instead of buffering the whole body.
            // Recreate the data future each round: a completed `data()`
            // future must never be polled again.
            let mut stalled_at = 0usize;
            loop {
                let mut request_data = Box::pin(request.body_mut().data());
                let next = timeout(
                    Duration::from_secs(1),
                    poll_fn(|cx| {
                        if let Poll::Ready(data) = request_data.as_mut().poll(cx) {
                            return Poll::Ready(data);
                        }
                        match server_connection.poll_closed(cx) {
                            Poll::Ready(Ok(())) => Poll::Ready(None),
                            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
                            Poll::Pending => Poll::Pending,
                        }
                    }),
                )
                .await;
                match next {
                    Err(_elapsed) => break,
                    Ok(Some(Ok(chunk))) => stalled_at += chunk.len(),
                    Ok(None) => break,
                    Ok(Some(Err(err))) => return Err(err.into()),
                }
            }
            assert!(
                stalled_at > 0 && stalled_at < TOTAL,
                "upload must stall inside the peer window, origin saw {stalled_at} of {TOTAL} bytes"
            );
            stalled.store(true, Ordering::Release);
            release_gate.notified().await;
            request
                .body_mut()
                .flow_control()
                .release_capacity(stalled_at)?;

            let mut received = stalled_at;
            loop {
                // Recreate the data future each round: holding it would
                // keep the mutable borrow of `request` that
                // `release_capacity` needs between rounds.
                let chunk = {
                    let mut data = Box::pin(request.body_mut().data());
                    poll_fn(|cx| {
                        if let Poll::Ready(ready) = data.as_mut().poll(cx) {
                            return Poll::Ready(ready);
                        }
                        match server_connection.poll_closed(cx) {
                            Poll::Ready(Ok(())) => Poll::Ready(None),
                            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
                            Poll::Pending => Poll::Pending,
                        }
                    })
                    .await
                };
                match chunk {
                    None => break,
                    Some(Ok(chunk)) => {
                        received += chunk.len();
                        request
                            .body_mut()
                            .flow_control()
                            .release_capacity(chunk.len())?;
                    }
                    Some(Err(err)) => return Err(err.into()),
                }
            }
            assert_eq!(received, TOTAL, "origin must receive the whole upload");
            let response = ::http::Response::builder()
                .status(::http::StatusCode::OK)
                .body(())
                .expect("final response");
            let mut send_stream = respond.send_response(response, false)?;
            send_stream.send_data(Bytes::from_static(b"done"), true)?;
            poll_fn(|cx| match server_connection.poll_closed(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(()),
                Poll::Ready(Err(err)) => panic!("server connection failed: {err}"),
                Poll::Pending => Poll::Pending,
            })
            .await;
            Ok::<_, anyhow::Error>(())
        })
    };

    // A counting producer: how many frames it has handed to the body
    // channel bounds how much the upload consumed. The old unbounded
    // `send_data` drained every frame into h2's pending-send buffer, so
    // the producer finished immediately even while the origin stalled.
    let sent_frames = Arc::new(AtomicUsize::new(0));
    let (mut upload_sender, body) = Body::channel();
    let producer = {
        let sent_frames = sent_frames.clone();
        tokio::spawn(async move {
            for _ in 0..FRAMES {
                upload_sender
                    .send_data(Bytes::from(vec![b'x'; FRAME]))
                    .await?;
                sent_frames.fetch_add(1, Ordering::Relaxed);
            }
            Ok::<_, anyhow::Error>(())
        })
    };

    let request = hyper::Request::builder()
        .method("POST")
        .uri("https://origin.test/upload")
        .body(body)?;
    let mut exchange = Box::pin(send_h2_request_with_stream_reservation(
        request,
        client,
        None,
        InflightCounterGuard::reserve(None),
    ));
    let stall_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !stalled.load(Ordering::Acquire) {
        tokio::select! {
            result = &mut exchange => match result {
                Ok(_) => anyhow::bail!("exchange completed before the origin stalled"),
                Err(err) => return Err(err),
            },
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        if tokio::time::Instant::now() > stall_deadline {
            anyhow::bail!("origin never stalled the upload");
        }
    }
    let sent = sent_frames.load(Ordering::Relaxed);
    assert!(
        sent < FRAMES,
        "producer must stay blocked while the origin withholds capacity, sent {sent} of {FRAMES} frames"
    );
    assert!(
        sent <= 32,
        "producer ran ahead of the window plus the 16-frame channel buffer: {sent} frames"
    );
    release_gate.notify_one();

    let exchange = timeout(Duration::from_secs(10), exchange)
        .await
        .expect("exchange completes once the origin releases capacity")?;
    assert_eq!(exchange.response.status(), ::http::StatusCode::OK);
    let bytes = timeout(
        Duration::from_secs(2),
        qpx_http::body::to_bytes(exchange.response.into_head_and_body().1),
    )
    .await
    .expect("response body readable")?;
    assert_eq!(bytes.as_ref(), b"done");
    assert_eq!(
        sent_frames.load(Ordering::Relaxed),
        FRAMES,
        "producer completes once capacity flows again"
    );

    producer.await??;
    server_task.await??;
    Ok(())
}
