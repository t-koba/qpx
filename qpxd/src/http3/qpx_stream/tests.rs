use super::*;
use futures_util::{StreamExt as _, stream};
use http::{Method, Response, StatusCode, header};
use http_body::Frame;
use http_body_util::StreamBody;
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use tokio::sync::{mpsc, oneshot};

use super::request_body::{RequestBodyDeadlineControl, RequestBodySendEvent, RequestBodySendProbe};

use super::test_support::qpx_loopback;

#[tokio::test]
async fn qpx_content_length_mismatches_reset_response_stream_with_message_error() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        // JoinSet aborts the background tasks on success, failure or timeout.
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let (mut connection, mut sender) = ::h3::client::builder()
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
            .await?;
        tasks.spawn(async move {
            let _ = std::future::poll_fn(|cx| connection.poll_close(cx)).await;
        });

        for (overflow, expected_error) in [
            (
                false,
                "qpx-h3 response Content-Length mismatch: expected 4, got 3",
            ),
            (true, "qpx-h3 response body exceeds Content-Length"),
        ] {
            let mut remote = sender
                .send_request(http::Request::get("https://localhost/").body(())?)
                .await?;
            remote.finish().await?;
            let mut local = rx.recv().await.expect("captured QPX request stream");
            let (resume, received_prefix) = oneshot::channel();
            // Do not trigger the mismatch until the prefix is read remotely:
            // QUIC reset is allowed to discard data not yet delivered.
            let tail = stream::once(async move {
                received_prefix.await.expect("client received prefix");
                overflow.then(|| {
                    Ok::<_, qpx_http::body::BodyError>(Frame::data(Bytes::from_static(b"de")))
                })
            })
            .filter_map(std::future::ready);
            let frames = stream::iter([Ok(Frame::data(Bytes::from_static(b"abc")))]).chain(tail);
            let response = OwnerResponse::from_http(
                Response::builder()
                    .header(header::CONTENT_LENGTH, "4")
                    .body(Body::wrap(StreamBody::new(frames)))?,
            );
            let (sent, received) = tokio::join!(
                send_qpx_response_stream_observed(
                    &mut local,
                    response,
                    &Method::GET,
                    H3ResponseSendOptions::unobserved_with_timeouts(
                        1024,
                        Duration::from_secs(1),
                        Duration::from_secs(1),
                    ),
                ),
                async {
                    let response = remote.recv_response().await?;
                    assert_eq!(response.status(), StatusCode::OK);
                    assert_eq!(response.headers()[header::CONTENT_LENGTH], "4");
                    let mut prefix = remote.recv_data().await?.expect("in-range prefix");
                    assert_eq!(bytes::Buf::copy_to_bytes(&mut prefix, 3), b"abc".as_slice());
                    assert_eq!(bytes::Buf::remaining(&prefix), 0);
                    resume.send(()).unwrap();
                    // A clean FIN (underflow) or any bytes from the overrun
                    // chunk (including its in-range 'd') must fail this check.
                    let err = remote.recv_data().await.err().expect("remote stream reset");
                    assert!(
                        matches!(err, ::h3::error::StreamError::RemoteTerminate { code, .. }
                            if code == ::h3::error::Code::H3_MESSAGE_ERROR),
                        "expected H3_MESSAGE_ERROR, got {err:?}"
                    );
                    Ok::<_, anyhow::Error>(())
                }
            );
            received?;
            assert_eq!(
                sent.expect_err("mismatched Content-Length must fail")
                    .into_inner()
                    .to_string(),
                expected_error
            );
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

async fn open_post(conn: &quinn::Connection) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, recv) = conn.open_bi().await?;
    // Static QPACK POST https://localhost/ without Content-Length. Length
    // mismatch tests inject their own declaration at the relay boundary.
    let headers = b"\x00\x00\xd4\xd7\xc1\x50\x09localhost";
    send.write_all(&[0x01, headers.len() as u8]).await?;
    send.write_all(headers).await?;
    Ok((send, recv))
}

#[tokio::test]
async fn tunnel_preserves_partial_data_header_across_reverse_traffic() -> Result<()> {
    use crate::tunnel::{TunnelPolicy, relay_tunnel};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;
        let (mut upload, mut response) = open_post(&conn).await?;
        let (mut send, recv) = rx.recv().await.expect("captured request").split();
        send.send_response_head(&Response::new(())).await?;
        let (socket, mut peer) = tokio::io::duplex(64);
        let (read, write) = tokio::io::split(socket);
        let relay = relay_tunnel(
            recv,
            send,
            read,
            write,
            TunnelPolicy::h3(None, "test", "test"),
        );
        let traffic = async {
            // Leave the next frame waiting for its length. Make both a
            // reverse write and a half-close win before supplying it.
            upload.write_all(b"\x00\x01x\x00").await?;
            assert_eq!(peer.read_u8().await?, b'x');
            peer.write_all(b"reply").await?;
            peer.shutdown().await?;
            assert!(response.read_to_end(4096).await?.ends_with(b"reply"));
            upload.write_all(b"\x01y").await?;
            upload.finish()?;
            assert_eq!(peer.read_u8().await?, b'y');
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(relay, traffic)?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn response_trailers_finish_while_upload_remains_open() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;
        let (_upload, mut response) = open_post(&conn).await?;
        let (mut send, _recv) = rx.recv().await.expect("captured request").split();
        let (mut tx, body) = Body::channel();
        let mut trailers = HeaderMap::new();
        trailers.insert("x-end", "done".parse()?);
        tx.try_send_trailers(trailers)?;
        drop(tx);
        send_qpx_response_stream_observed_to_send(
            &mut send,
            OwnerResponse::new(body),
            &Method::POST,
            H3ResponseSendOptions::unobserved_with_timeouts(
                1024,
                Duration::from_secs(1),
                Duration::from_secs(1),
            ),
        )
        .await
        .map_err(H3ResponseSendError::into_inner)?;
        // Read through QUIC FIN before dropping the server's send half.
        assert!(!response.read_to_end(4096).await?.is_empty());
        drop(send);
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn qpx_request_content_length_mismatches_abort_body_relay() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        // JoinSet aborts the background tasks on success, failure or timeout.
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        // Keep the control stream open with empty SETTINGS. Use raw Quinn for
        // the request: h3::client::RequestStream does not expose stopped(), and
        // a receive-half abort sends STOP_SENDING, not a response RESET_STREAM.
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;

        for (prefix, overflow, expected_error) in [
            (
                &b""[..],
                false,
                "qpx-h3 request Content-Length mismatch: expected 4, got 0",
            ),
            (
                &b"abc"[..],
                false,
                "qpx-h3 request Content-Length mismatch: expected 4, got 3",
            ),
            (
                &b"abc"[..],
                true,
                "qpx-h3 request body exceeds Content-Length",
            ),
        ] {
            let (mut remote, _response_recv) = open_post(&conn).await?;
            // QPX passes parsed Content-Length separately to this relay. An empty
            // prefix models H3 HEADERS+FIN with no DATA.
            if !prefix.is_empty() {
                let mut frame = vec![0x00, prefix.len() as u8];
                frame.extend_from_slice(prefix);
                remote.write_all(&frame).await?;
            }
            let local = rx.recv().await.expect("captured QPX request stream");
            let (_response_send, mut local) = local.split();
            let (body_sender, mut body) = Body::channel();
            let (relayed, consumed) = tokio::join!(
                relay_qpx_request_body_observed_from_recv(
                    &mut local,
                    body_sender,
                    QpxRequestBodyRelayOptions {
                        read_timeout: Duration::from_secs(1),
                        max_body_bytes: 1024,
                        declared_content_length: Some(4),
                        drain_mode: qpx_core::config::H3RequestBodyDrainMode::default(),
                        drain_timeout: Duration::from_secs(30),
                        drain_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
                        grpc_observer: None,
                        listener_name: None,
                        grpc_stream_deadline: None,
                        request_body_deadline: None,
                        observe_grpc_messages: false,
                        send_probe: None,
                    }
                ),
                async {
                    if prefix.is_empty() {
                        remote.finish()?;
                    } else {
                        assert_eq!(body.data().await.expect("relayed prefix")?, prefix);
                        if overflow {
                            // Leave the send side open so STOP_SENDING is observable.
                            remote.write_all(b"\x00\x02de").await?;
                        } else {
                            remote.finish()?;
                        }
                    }
                    // Neither a clean body EOF nor any part of the overrun
                    // chunk (even the in-range 'd') is an acceptable outcome.
                    assert!(body.data().await.expect("body abort").is_err());
                    let stopped = remote.stopped().await?;
                    if overflow {
                        assert_eq!(
                            stopped.map(u64::from),
                            Some(::h3::error::Code::H3_MESSAGE_ERROR.value()),
                            "expected H3_MESSAGE_ERROR STOP_SENDING"
                        );
                    } else {
                        // Quinn cannot stop a receive stream after reading its
                        // FIN: all data has been acknowledged, so no remote
                        // reset/stop code is available for this underflow.
                        assert_eq!(stopped, None, "underflow request was fully received");
                    }
                    Ok::<_, anyhow::Error>(())
                }
            );
            consumed?;
            assert_eq!(
                relayed
                    .expect_err("mismatched Content-Length must fail")
                    .to_string(),
                expected_error
            );
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_relay_deadline_stops_trickle_after_consumer_closes() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;

        let (mut remote, _response_recv) = open_post(&conn).await?;

        let local = rx.recv().await.expect("captured QPX request stream");
        let (_response_send, mut local) = local.split();
        let (body_sender, mut body) = Body::channel();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let relay = tokio::spawn(async move {
            relay_qpx_request_body_observed_from_recv(
                &mut local,
                body_sender,
                QpxRequestBodyRelayOptions {
                    read_timeout: Duration::from_secs(2),
                    max_body_bytes: 1024,
                    declared_content_length: None,
                    drain_mode: qpx_core::config::H3RequestBodyDrainMode::default(),
                    drain_timeout: Duration::from_secs(30),
                    drain_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
                    grpc_observer: None,
                    listener_name: None,
                    grpc_stream_deadline: None,
                    request_body_deadline: Some(deadline),
                    observe_grpc_messages: false,
                    send_probe: None,
                },
            )
            .await
        });

        // Prime the relay and drop its consumer, as when an upstream response
        // closes the request-body channel before the client finishes uploading.
        remote.write_all(b"\x00\x01x").await?;
        assert_eq!(
            timeout(Duration::from_secs(1), body.data())
                .await?
                .expect("initial relayed data")?,
            Bytes::from_static(b"x")
        );
        drop(body);

        // Keep trickling inside the 2s idle timeout. The shorter absolute body
        // deadline must win and abort the H3 message stream anyway.
        for _ in 0..6 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if remote.write_all(b"\x00\x01x").await.is_err() {
                break;
            }
        }
        let error = timeout(Duration::from_secs(2), relay)
            .await??
            .expect_err("absolute request-body deadline must stop the trickle");
        assert_eq!(
            error.to_string(),
            "qpx-h3 request body duration exceeded configured limit"
        );
        assert_eq!(
            remote.stopped().await?.map(u64::from),
            Some(::h3::error::Code::H3_MESSAGE_ERROR.value())
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
#[tokio::test]
async fn request_body_relay_deadline_stops_blocked_send() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;

        let (mut remote, _response_recv) = open_post(&conn).await?;

        let local = rx.recv().await.expect("captured QPX request stream");
        let (_response_send, mut local) = local.split();
        // Keep the consumer alive but never drain it. With capacity 1, the
        // first forwarded DATA frame fills the channel and the second blocks
        // in sender.send_data, so only the configured request-body deadline
        // can end the relay; the read-side idle/deadline path is not waiting
        // here. The test drives the injected timer in the production deadline
        // arm after observing backpressure, and asserts the recorded Instant
        // below instead of racing a wall-clock deadline.
        let (body_sender, _undrained_body) = Body::channel_with_capacity(1);
        let (probe_tx, mut events) = mpsc::unbounded_channel();
        let deadline = Instant::now() + Duration::from_secs(3600);
        let control = RequestBodyDeadlineControl::new();
        let control_for_relay = control.clone();
        let relay = tokio::spawn(async move {
            relay_qpx_request_body_observed_from_recv(
                &mut local,
                body_sender,
                QpxRequestBodyRelayOptions {
                    read_timeout: Duration::from_secs(3),
                    max_body_bytes: 1024,
                    declared_content_length: None,
                    drain_mode: qpx_core::config::H3RequestBodyDrainMode::default(),
                    drain_timeout: Duration::from_secs(30),
                    drain_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
                    grpc_observer: None,
                    listener_name: None,
                    grpc_stream_deadline: None,
                    request_body_deadline: Some(deadline),
                    observe_grpc_messages: false,
                    send_probe: Some(RequestBodySendProbe {
                        events: probe_tx,
                        deadline_control: Some(control_for_relay),
                    }),
                },
            )
            .await
        });

        remote.write_all(b"\x00\x01x").await?;
        assert_eq!(
            timeout(Duration::from_secs(1), events.recv())
                .await?
                .expect("send probe alive"),
            RequestBodySendEvent::DataAccepted
        );
        remote.write_all(b"\x00\x01y").await?;
        assert_eq!(
            timeout(Duration::from_secs(1), events.recv())
                .await?
                .expect("send probe alive"),
            RequestBodySendEvent::DataSendPending
        );
        // Negative control: the relay is blocked on the full body channel and
        // must still be running before the configured deadline can fire.
        assert!(
            !relay.is_finished(),
            "relay finished before the blocked-send deadline fired"
        );

        // The blocked send is observed and still running; fire the injected
        // production deadline-arm timer now, without waiting for the far-future Instant.
        control.fire();
        let error = timeout(Duration::from_secs(3), relay)
            .await??
            .expect_err("absolute deadline must stop a blocked body send");
        assert_eq!(
            error.to_string(),
            "qpx-h3 request body duration exceeded configured limit"
        );
        control.assert_recorded(Some(deadline));
        assert_eq!(
            remote.stopped().await?.map(u64::from),
            Some(::h3::error::Code::H3_MESSAGE_ERROR.value())
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
#[tokio::test]
async fn request_body_relay_deadline_stops_blocked_trailer_send() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;

        let (mut remote, _response_recv) = open_post(&conn).await?;

        let local = rx.recv().await.expect("captured QPX request stream");
        let (_response_send, mut local) = local.split();
        // Keep the consumer alive but undrained so the single data frame fills
        // the channel and the subsequent trailer send blocks. QPACK literal
        // "x-end: done": header prefix 00 00, literal name len 5 then name,
        // literal value len 4 then value.
        let trailers = b"\x00\x00\x25x-end\x04done";
        let (body_sender, _undrained_body) = Body::channel_with_capacity(1);
        let (probe_tx, mut events) = mpsc::unbounded_channel();
        // Far-future real deadline: only the injected production deadline-arm
        // timer can release the blocked trailer send in this test.
        let deadline = Instant::now() + Duration::from_secs(3600);
        let control = RequestBodyDeadlineControl::new();
        let control_for_relay = control.clone();
        let relay = tokio::spawn(async move {
            relay_qpx_request_body_observed_from_recv(
                &mut local,
                body_sender,
                QpxRequestBodyRelayOptions {
                    read_timeout: Duration::from_secs(3),
                    max_body_bytes: 1024,
                    declared_content_length: None,
                    drain_mode: qpx_core::config::H3RequestBodyDrainMode::default(),
                    drain_timeout: Duration::from_secs(30),
                    drain_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
                    grpc_observer: None,
                    listener_name: None,
                    grpc_stream_deadline: None,
                    request_body_deadline: Some(deadline),
                    observe_grpc_messages: false,
                    send_probe: Some(RequestBodySendProbe {
                        events: probe_tx,
                        deadline_control: Some(control_for_relay),
                    }),
                },
            )
            .await
        });

        remote.write_all(b"\x00\x01x").await?;
        assert_eq!(
            timeout(Duration::from_secs(1), events.recv())
                .await?
                .expect("send probe alive"),
            RequestBodySendEvent::DataAccepted
        );
        // A second HEADERS frame (0x01) carries trailer fields, then FIN ends data.
        remote.write_all(&[0x01, trailers.len() as u8]).await?;
        remote.write_all(trailers).await?;
        remote.finish()?;
        assert_eq!(
            timeout(Duration::from_secs(1), events.recv())
                .await?
                .expect("send probe alive"),
            RequestBodySendEvent::TrailerSendPending
        );
        // Negative control: the relay is blocked on the full body channel and
        // must still be running before the configured deadline can fire.
        assert!(
            !relay.is_finished(),
            "relay finished before the blocked-trailer deadline fired"
        );

        control.fire();
        let error = timeout(Duration::from_secs(3), relay)
            .await??
            .expect_err("absolute deadline must stop a blocked trailer send");
        assert_eq!(
            error.to_string(),
            "qpx-h3 request body duration exceeded configured limit"
        );
        control.assert_recorded(Some(deadline));
        // The client has already FIN'd this stream, so STOP_SENDING is not
        // observable here; the blocked-send deadline error is the assertion.
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_relay_without_deadline_stays_blocked_on_full_channel() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) = qpx_loopback(&mut tasks, None).await?;
        let mut control = conn.open_uni().await?;
        control.write_all(&[0x00, 0x04, 0x00]).await?;

        let (mut remote, _response_recv) = open_post(&conn).await?;

        let local = rx.recv().await.expect("captured QPX request stream");
        let (_response_send, mut local) = local.split();
        // Same undrained body channel and backpressure as the positive
        // blocked-send test, but neither deadline is configured. Driving the
        // same in-memory control must not release the blocked send: with no
        // deadline there is no production deadline arm to drive.
        let (body_sender, _undrained_body) = Body::channel_with_capacity(1);
        let (probe_tx, mut events) = mpsc::unbounded_channel();
        let control = RequestBodyDeadlineControl::new();
        let control_for_relay = control.clone();
        let relay = tokio::spawn(async move {
            relay_qpx_request_body_observed_from_recv(
                &mut local,
                body_sender,
                QpxRequestBodyRelayOptions {
                    read_timeout: Duration::from_secs(3),
                    max_body_bytes: 1024,
                    declared_content_length: None,
                    drain_mode: qpx_core::config::H3RequestBodyDrainMode::default(),
                    drain_timeout: Duration::from_secs(30),
                    drain_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
                    grpc_observer: None,
                    listener_name: None,
                    grpc_stream_deadline: None,
                    request_body_deadline: None,
                    observe_grpc_messages: false,
                    send_probe: Some(RequestBodySendProbe {
                        events: probe_tx,
                        deadline_control: Some(control_for_relay),
                    }),
                },
            )
            .await
        });

        remote.write_all(b"\x00\x01x").await?;
        assert_eq!(
            timeout(Duration::from_secs(1), events.recv())
                .await?
                .expect("send probe alive"),
            RequestBodySendEvent::DataAccepted
        );
        remote.write_all(b"\x00\x01y").await?;
        assert_eq!(
            timeout(Duration::from_secs(1), events.recv())
                .await?
                .expect("send probe alive"),
            RequestBodySendEvent::DataSendPending
        );
        control.fire();
        tokio::task::yield_now().await;
        assert!(
            !relay.is_finished(),
            "firing the control released a send with no deadline configured"
        );
        control.assert_recorded(None);
        relay.abort();
        let _ = relay.await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

// Drain-policy scenarios: the consumer is dropped after one relayed byte,
// as when a handler produces its response without reading the whole body.
struct PrimedRelay {
    _client: quinn::Endpoint,
    _control: quinn::SendStream,
    remote: quinn::SendStream,
    relay: tokio::task::JoinHandle<Result<(u64, Option<crate::http::rpc::FramedBodySummary>)>>,
}

async fn prime_relay(
    tasks: &mut tokio::task::JoinSet<()>,
    drain_mode: qpx_core::config::H3RequestBodyDrainMode,
    drain_timeout: Duration,
    drain_semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    request_body_deadline: Option<tokio::time::Instant>,
    read_timeout: Duration,
) -> Result<(PrimedRelay, Body)> {
    let (_client, conn, mut rx) = qpx_loopback(tasks, None).await?;
    let mut control = conn.open_uni().await?;
    control.write_all(&[0x00, 0x04, 0x00]).await?;
    let (mut remote, _response_recv) = open_post(&conn).await?;
    let local = rx.recv().await.expect("captured QPX request stream");
    let (_response_send, mut local) = local.split();
    let (body_sender, mut body) = Body::channel();
    let relay = tokio::spawn(async move {
        relay_qpx_request_body_observed_from_recv(
            &mut local,
            body_sender,
            QpxRequestBodyRelayOptions {
                read_timeout,
                max_body_bytes: 1024,
                declared_content_length: None,
                drain_mode,
                drain_timeout,
                drain_semaphore,
                grpc_observer: None,
                listener_name: Some("drain-test"),
                grpc_stream_deadline: None,
                request_body_deadline,
                observe_grpc_messages: false,
                send_probe: None,
            },
        )
        .await
    });
    // Send the next DATA type together with the first frame. When the
    // consumer closes, the relay is waiting for the length, not the type.
    remote.write_all(b"\x00\x01x\x00").await?;
    assert_eq!(
        timeout(Duration::from_secs(1), body.data())
            .await?
            .expect("initial relayed data")?,
        Bytes::from_static(b"x")
    );
    Ok((
        PrimedRelay {
            _client,
            _control: control,
            remote,
            relay,
        },
        body,
    ))
}

#[tokio::test]
async fn request_body_drain_abort_mode_stops_sending() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::Abort,
            Duration::from_secs(30),
            std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
            None,
            Duration::from_secs(2),
        )
        .await?;
        drop(body);
        let (bytes, summary) = timeout(Duration::from_secs(2), primed.relay)
            .await
            .expect("abort-mode drain must return promptly")??;
        assert_eq!(bytes, 1);
        assert!(summary.is_none());
        assert_eq!(
            primed.remote.stopped().await?.map(u64::from),
            Some(::h3::error::Code::H3_NO_ERROR.value())
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_drain_bounded_limited_by_semaphore() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let _permit = semaphore
            .clone()
            .try_acquire_owned()
            .expect("the single drain permit is free");
        let (primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::Bounded,
            Duration::from_secs(30),
            semaphore,
            None,
            Duration::from_secs(2),
        )
        .await?;
        drop(body);
        let (bytes, summary) = timeout(Duration::from_secs(2), primed.relay)
            .await
            .expect("limited drain must return promptly")??;
        assert_eq!(bytes, 1);
        assert!(summary.is_none());
        assert_eq!(
            primed.remote.stopped().await?.map(u64::from),
            Some(::h3::error::Code::H3_NO_ERROR.value())
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_drain_absorbs_client_reset_before_request_deadline() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let request_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let (mut primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::BestEffort,
            Duration::from_secs(60),
            std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            Some(request_deadline),
            Duration::from_secs(2),
        )
        .await?;
        drop(body);
        // Let the relay observe the closed consumer and enter drain mode before
        // injecting the request-side reset.
        tokio::task::yield_now().await;
        assert!(tokio::time::Instant::now() < request_deadline);
        primed.remote.reset(quinn::VarInt::from_u32(0x10c))?;
        let (bytes, summary) = timeout(Duration::from_secs(2), primed.relay)
            .await
            .expect("a request-side reset during drain must not reset the response")??;
        assert_eq!(bytes, 1);
        assert!(summary.is_none());
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_drain_absorbs_idle_read_timeout_before_request_deadline() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let request_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let (primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::BestEffort,
            Duration::from_secs(60),
            std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            Some(request_deadline),
            Duration::from_millis(500),
        )
        .await?;
        drop(body);
        tokio::task::yield_now().await;
        assert!(tokio::time::Instant::now() < request_deadline);
        let (bytes, summary) = timeout(Duration::from_secs(2), primed.relay)
            .await
            .expect("idle timeout must end an admitted drain")??;
        assert_eq!(bytes, 1);
        assert!(summary.is_none());
        assert_eq!(
            primed.remote.stopped().await?.map(u64::from),
            Some(::h3::error::Code::H3_NO_ERROR.value())
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_drain_bounded_completes_when_client_finishes() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (mut primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::Bounded,
            Duration::from_secs(5),
            std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            None,
            Duration::from_secs(2),
        )
        .await?;
        drop(body);
        primed.remote.write_all(b"\x01y").await?;
        primed.remote.finish()?;
        let (bytes, _summary) = timeout(Duration::from_secs(2), primed.relay)
            .await
            .expect("bounded drain must finish with the body")??;
        assert_eq!(bytes, 2);
        assert_eq!(
            timeout(Duration::from_millis(300), primed.remote.stopped())
                .await
                .expect("stopped() resolves once the client finished")?
                .map(u64::from),
            None,
            "a completed drain must not stop the client's sending side"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_drain_best_effort_ignores_semaphore() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let _permit = semaphore
            .clone()
            .try_acquire_owned()
            .expect("the single drain permit is free");
        let (mut primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::BestEffort,
            Duration::from_secs(5),
            semaphore,
            None,
            Duration::from_secs(2),
        )
        .await?;
        drop(body);
        primed.remote.write_all(b"\x01y").await?;
        primed.remote.finish()?;
        let (bytes, _summary) = timeout(Duration::from_secs(2), primed.relay)
            .await
            .expect("best-effort drain must finish with the body")??;
        assert_eq!(bytes, 2);
        assert_eq!(
            timeout(Duration::from_millis(300), primed.remote.stopped())
                .await
                .expect("stopped() resolves once the client finished")?
                .map(u64::from),
            None,
            "best-effort drain must not stop the client's sending side"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test]
async fn request_body_drain_timeout_stops_trickle() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let mut tasks = tokio::task::JoinSet::new();
        let (mut primed, body) = prime_relay(
            &mut tasks,
            qpx_core::config::H3RequestBodyDrainMode::Bounded,
            Duration::from_millis(300),
            std::sync::Arc::new(tokio::sync::Semaphore::new(1024)),
            None,
            Duration::from_secs(2),
        )
        .await?;
        drop(body);
        let relay = primed.relay;
        tokio::pin!(relay);
        let started = tokio::time::Instant::now();
        let joined = loop {
            tokio::select! {
                joined = &mut relay => break joined,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    let _ = primed.remote.write_all(b"\x01x\x00").await;
                }
            }
        };
        let (bytes, summary) = joined??;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "drain timeout must bound the trickle, elapsed {:?}",
            started.elapsed()
        );
        assert!(
            bytes >= 1,
            "primed byte is counted before the drain timeout"
        );
        assert!(summary.is_none());
        assert_eq!(
            primed.remote.stopped().await?.map(u64::from),
            Some(::h3::error::Code::H3_NO_ERROR.value())
        );
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
