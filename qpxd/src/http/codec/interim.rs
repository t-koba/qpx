use super::conn_age::ConnectionAgeLimit;
use crate::http::codec::h2::{H2ServerTuning, send_h2_response_with_interim};
use crate::upstream::raw_http1::InterimResponseHead;
use anyhow::Result;
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use h2::Reason;
use http::Request;
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_observability::RequestHandler;
use std::convert::Infallible;
use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use tokio::io::AsyncReadExt;
use tokio::time::{Duration, timeout};
use tokio_util::sync::ReusableBoxFuture;
use tracing::{debug, warn};

pub(crate) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
// Release response buffers promptly without letting a continuously ready completion queue
// postpone admission until every previously admitted stream has finished.
const H2_COMPLETION_BURST: usize = 8;

enum H2ConnectionEvent {
    ConcurrentStreamCompleted,
    PrimaryStreamCompleted,
    Accepted,
    ConnectionClosed,
    IdleTimeout,
    AgeExpired,
}

type AcceptedH2Stream =
    std::result::Result<(Request<h2::RecvStream>, h2::server::SendResponse<Bytes>), h2::Error>;

enum H2ConnectionDrive {
    Accepted(Box<AcceptedH2Stream>),
    Closed(std::result::Result<(), h2::Error>),
}

fn prioritize_h2_admission(completions_since_admission: usize) -> bool {
    completions_since_admission >= H2_COMPLETION_BURST
}

#[cfg(test)]
pub(crate) async fn serve_h2_with_interim<I, S>(
    io: I,
    service: S,
    enable_connect_protocol: bool,
    idle_timeout: Duration,
) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
{
    serve_h2_with_interim_and_capacity_and_tuning(
        io,
        service,
        enable_connect_protocol,
        idle_timeout,
        H2ServerTuning::default(),
        None,
    )
    .await
}

pub(crate) async fn serve_h2_with_interim_and_capacity_and_tuning<I, S>(
    io: I,
    service: S,
    enable_connect_protocol: bool,
    idle_timeout: Duration,
    h2_tuning: H2ServerTuning,
    age_limit: Option<ConnectionAgeLimit>,
) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
{
    // Bound queued handlers by the same effective ceiling advertised to the peer.
    let accept_backlog = h2_tuning.max_concurrent_streams as usize;
    let mut builder = h2::server::Builder::new();
    crate::http::codec::h2::tune_h2_server_builder_with(&mut builder, h2_tuning);
    if enable_connect_protocol {
        builder.enable_connect_protocol();
    }
    let mut conn = timeout(idle_timeout, builder.handshake(io)).await??;
    let active_streams = AtomicUsize::new(0);
    let mut reusable_primary_stream: Option<ReusableBoxFuture<'_, ()>> = None;
    let mut primary_stream = None;
    let mut concurrent_streams = FuturesUnordered::new();
    let mut connection_closed = false;
    let mut completions_since_admission = 0usize;
    let idle_timer = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_timer);
    // The age cap is a one-shot deadline, not a recurring timer: nothing is
    // armed when the cap is unset, and firing once only starts the graceful
    // GOAWAY drain below.
    let mut age_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> =
        age_limit.map(|limit| Box::pin(tokio::time::sleep(limit.remaining())));
    let mut age_drained = false;
    loop {
        let accept_backlog_available = concurrent_streams.len() < accept_backlog;
        let drive_accepts = !connection_closed && !age_drained && accept_backlog_available;
        // Keep the connection driven across the await below. h2's poll_accept calls
        // poll_closed internally, so one future both admits work when there is room
        // and keeps stream DATA, flow control and resets moving when the handler
        // backlog is full. A one-shot poll here would miss socket wakes while the
        // select! waits only on handlers and the idle timer.
        let mut connection_drive = poll_fn(|cx| {
            if drive_accepts {
                match conn.poll_accept(cx) {
                    Poll::Ready(Some(result)) => {
                        Poll::Ready(H2ConnectionDrive::Accepted(Box::new(result)))
                    }
                    Poll::Ready(None) => {
                        Poll::Ready(H2ConnectionDrive::Closed(std::result::Result::Ok(())))
                    }
                    Poll::Pending => Poll::Pending,
                }
            } else {
                Poll::Ready(H2ConnectionDrive::Closed(match conn.poll_closed(cx) {
                    Poll::Ready(result) => result,
                    Poll::Pending => return Poll::Pending,
                }))
            }
        });
        // Reap completed streams first to release response buffers. The reusable primary
        // future sits outside FuturesUnordered, so poll it before the concurrent completion
        // queue to give it the same bounded progress guarantee. After a bounded completion
        // burst, prefer a ready admission so multiplexed requests cannot starve.
        let mut accepted_stream = None;
        let mut closed_result = None;
        let age_armed = age_deadline.is_some();
        let event = if prioritize_h2_admission(completions_since_admission) {
            tokio::select! {
                biased;
                driven = &mut connection_drive, if !connection_closed => match driven {
                    H2ConnectionDrive::Accepted(result) => {
                        accepted_stream = Some(*result);
                        H2ConnectionEvent::Accepted
                    }
                    H2ConnectionDrive::Closed(result) => {
                        closed_result = Some(result);
                        H2ConnectionEvent::ConnectionClosed
                    }
                },
                completed = poll_optional_h2_stream(&mut primary_stream), if primary_stream.is_some() => {
                    let () = completed;
                    H2ConnectionEvent::PrimaryStreamCompleted
                }
                Some(()) = concurrent_streams.next(), if !concurrent_streams.is_empty() => {
                    H2ConnectionEvent::ConcurrentStreamCompleted
                }
                () = idle_timer.as_mut() => H2ConnectionEvent::IdleTimeout,
                () = async {
                    match age_deadline.as_mut() {
                        Some(deadline) => deadline.as_mut().await,
                        None => std::future::pending::<()>().await,
                    }
                }, if age_armed => H2ConnectionEvent::AgeExpired,
            }
        } else {
            tokio::select! {
                biased;
                completed = poll_optional_h2_stream(&mut primary_stream), if primary_stream.is_some() => {
                    let () = completed;
                    H2ConnectionEvent::PrimaryStreamCompleted
                }
                Some(()) = concurrent_streams.next(), if !concurrent_streams.is_empty() => {
                    H2ConnectionEvent::ConcurrentStreamCompleted
                }
                driven = &mut connection_drive, if !connection_closed => match driven {
                    H2ConnectionDrive::Accepted(result) => {
                        accepted_stream = Some(*result);
                        H2ConnectionEvent::Accepted
                    }
                    H2ConnectionDrive::Closed(result) => {
                        closed_result = Some(result);
                        H2ConnectionEvent::ConnectionClosed
                    }
                },
                () = idle_timer.as_mut() => H2ConnectionEvent::IdleTimeout,
                () = async {
                    match age_deadline.as_mut() {
                        Some(deadline) => deadline.as_mut().await,
                        None => std::future::pending::<()>().await,
                    }
                }, if age_armed => H2ConnectionEvent::AgeExpired,
            }
        };
        match event {
            H2ConnectionEvent::ConcurrentStreamCompleted => {
                completions_since_admission = completions_since_admission.saturating_add(1);
                drive_h2_connection_now(&mut conn).await?;
                if primary_stream.is_none() && concurrent_streams.is_empty() {
                    if age_drained {
                        return Ok(());
                    }
                    if connection_closed {
                        break;
                    }
                    idle_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle_timeout);
                }
            }
            H2ConnectionEvent::PrimaryStreamCompleted => {
                completions_since_admission = completions_since_admission.saturating_add(1);
                reusable_primary_stream = primary_stream.take();
                drive_h2_connection_now(&mut conn).await?;
                if age_drained && concurrent_streams.is_empty() {
                    return Ok(());
                }
                if connection_closed && concurrent_streams.is_empty() {
                    break;
                }
                if concurrent_streams.is_empty() {
                    idle_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + idle_timeout);
                }
            }
            H2ConnectionEvent::Accepted => {
                let result = accepted_stream.ok_or_else(|| {
                    anyhow::anyhow!("accepted stream event is missing its result")
                })?;
                completions_since_admission = 0;
                let (request, respond) = result?;
                let active_stream = ActiveH2Stream::new(&active_streams);
                let stream = tokio::task::unconstrained(serve_h2_stream(
                    request,
                    respond,
                    &service,
                    idle_timeout,
                    active_stream,
                ));
                if primary_stream.is_none() && concurrent_streams.is_empty() {
                    let reusable = if let Some(mut reusable) = reusable_primary_stream.take() {
                        reusable.set(stream);
                        reusable
                    } else {
                        ReusableBoxFuture::new(stream)
                    };
                    primary_stream = Some(reusable);
                } else {
                    concurrent_streams.push(stream);
                }
            }
            H2ConnectionEvent::ConnectionClosed => {
                let result = closed_result.ok_or_else(|| {
                    anyhow::anyhow!("connection closed event is missing its result")
                })?;
                connection_closed = true;
                result?;
                if primary_stream.is_none() && concurrent_streams.is_empty() {
                    break;
                }
            }
            H2ConnectionEvent::AgeExpired => {
                // Envoy-style drain: a graceful GOAWAY tells the peer to stop
                // opening streams while in-flight streams run to completion.
                // `graceful_shutdown` only queues the RFC 7540 GOAWAY
                // sequence; the drives below keep flushing it while streams
                // finish, and the completion arms close once they drain.
                conn.graceful_shutdown();
                age_deadline = None;
                age_drained = true;
                drive_h2_connection_now(&mut conn).await?;
                if primary_stream.is_none() && concurrent_streams.is_empty() {
                    return Ok(());
                }
            }
            H2ConnectionEvent::IdleTimeout => {
                if primary_stream.is_none() && concurrent_streams.is_empty() {
                    return Ok(());
                }
                idle_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + idle_timeout);
            }
        }
    }
    drop(reusable_primary_stream);
    drop(primary_stream);
    drop(concurrent_streams);
    poll_fn(|cx| conn.poll_closed(cx)).await?;
    Ok(())
}

async fn poll_optional_h2_stream<T>(stream: &mut Option<ReusableBoxFuture<'_, T>>) -> T {
    poll_fn(|cx| match stream.as_mut() {
        Some(stream) => stream.poll(cx),
        None => std::task::Poll::Pending,
    })
    .await
}

async fn drive_h2_connection_now<I>(conn: &mut h2::server::Connection<I, Bytes>) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if let Some(result) = poll_fn(|cx| {
        Poll::Ready(match conn.poll_closed(cx) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        })
    })
    .await
    {
        result?;
    }
    Ok(())
}

async fn serve_h2_stream<S>(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    service: &S,
    idle_timeout: Duration,
    active_stream: ActiveH2Stream<'_>,
) where
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
{
    let request = match crate::http::codec::h2::h2_request_to_hyper(request, idle_timeout) {
        Ok(request) => request,
        Err(err) => {
            warn!(error = ?err, "invalid HTTP/2 request");
            respond.send_reset(Reason::PROTOCOL_ERROR);
            return;
        }
    };
    let request_method = request.method().clone();
    let allow_successful_connect_body = request.extensions().get::<h2::ext::Protocol>().is_some();

    let mut service_call = service.call_pinned(request);
    let mut response = tokio::select! {
        biased;
        response = &mut service_call => match response {
            Ok(response) => response,
            Err(impossible) => match impossible {},
        },
        reset = poll_fn(|cx| respond.poll_reset(cx)) => {
            match reset {
                Ok(reason) => debug!(?reason, "HTTP/2 request cancelled before response headers"),
                Err(err) => {
                    let err = anyhow::Error::from(err);
                    if crate::http::codec::is_expected_peer_disconnect(&err) {
                        debug!(error = ?err, "HTTP/2 response reset watch closed by peer");
                    } else {
                        warn!(error = ?err, "HTTP/2 response reset watch failed");
                    }
                }
            }
            return;
        }
    };
    let interim = take_interim_response_heads(response.extensions_mut());
    if let Err(err) = send_h2_response_with_interim(
        respond,
        response,
        &interim,
        &request_method,
        allow_successful_connect_body,
        idle_timeout,
        active_stream.count(),
    )
    .await
    {
        if crate::http::codec::is_expected_peer_disconnect(&err) {
            debug!(error = ?err, "HTTP/2 response stream closed by peer");
        } else {
            warn!(error = ?err, "HTTP/2 stream failed");
        }
    }
}

struct ActiveH2Stream<'a> {
    active: &'a AtomicUsize,
}

impl<'a> ActiveH2Stream<'a> {
    fn new(active: &'a AtomicUsize) -> Self {
        active.fetch_add(1, Ordering::Relaxed);
        Self { active }
    }

    fn count(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
}

impl Drop for ActiveH2Stream<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) async fn sniff_h2_preface<S>(stream: &mut S, timeout_dur: Duration) -> Result<Bytes>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let deadline = crate::runtime::tokio_deadline_after(timeout_dur);
    let mut prefix = Vec::new();
    let mut one = [0u8; 1];
    loop {
        if prefix.len() >= H2_PREFACE.len() {
            return Ok(Bytes::from(prefix));
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let n = match timeout(remaining, stream.read(&mut one)).await {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => return Ok(Bytes::from(prefix)),
        };
        if n == 0 {
            return Ok(Bytes::from(prefix));
        }
        prefix.push(one[0]);
        if !H2_PREFACE.starts_with(prefix.as_slice()) {
            return Ok(Bytes::from(prefix));
        }
    }
}

pub(crate) fn take_interim_response_heads(
    extensions: &mut http::Extensions,
) -> Vec<InterimResponseHead> {
    extensions
        .remove::<Vec<InterimResponseHead>>()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{H2_COMPLETION_BURST, H2_PREFACE, prioritize_h2_admission, serve_h2_with_interim};
    use h2::Reason;
    use http::{Request, Response};
    use qpx_core::http_message::Response as OwnerResponse;
    use qpx_http::body::Body;
    use qpx_observability::handler_fn;
    use std::convert::Infallible;
    use std::future::pending;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    use tokio::io::duplex;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;
    use tokio::time::{Duration, sleep, timeout};

    #[tokio::test]
    async fn h2_server_advertises_compiled_runtime_limits() -> anyhow::Result<()> {
        use tokio::io::AsyncReadExt;

        for (runtime, expected_headers, expected_streams) in [
            ("", 128 * 1024, 256),
            (
                "h2_server_max_header_list_size_bytes: 12345\nh2_server_max_concurrent_streams: 7",
                12345,
                7,
            ),
        ] {
            let mut config: qpx_core::config::Config = serde_yaml::from_str("edges: []")?;
            if !runtime.is_empty() {
                config.runtime = serde_yaml::from_str(runtime)?;
            }
            let plan = crate::runtime::RuntimeState::compile_plan(config)?;
            let (mut client_io, server_io) = duplex(1024);
            let server = tokio::spawn(super::serve_h2_with_interim_and_capacity_and_tuning(
                server_io,
                handler_fn(|_: Request<Body>| async {
                    pending::<Result<OwnerResponse<Body>, Infallible>>().await
                }),
                false,
                Duration::from_secs(5),
                super::H2ServerTuning::from(plan.limits.h2),
                None,
            ));
            // Observe the real listener's initial SETTINGS rather than a copy of
            // the tuning inputs or a Debug representation of the builder.
            let settings = timeout(Duration::from_secs(5), async {
                client_io.write_all(H2_PREFACE).await?;
                client_io.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await?;
                let mut frame = [0_u8; 9];
                client_io.read_exact(&mut frame).await?;
                assert_eq!(frame[3], 4, "initial frame must be SETTINGS");
                assert_eq!(&frame[4..], &[0, 0, 0, 0, 0]);
                let len = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
                let mut payload = vec![0; len];
                client_io.read_exact(&mut payload).await?;
                Ok::<_, std::io::Error>(payload)
            })
            .await;
            server.abort();
            let _ = server.await;
            let settings = settings??;
            let mut header_limit = None;
            let mut stream_limit = None;
            assert_eq!(settings.len() % 6, 0);
            for setting in settings.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([setting[0], setting[1]]);
                let value = u32::from_be_bytes(setting[2..].try_into()?);
                match id {
                    3 => stream_limit = Some(value),
                    6 => header_limit = Some(value),
                    _ => {}
                }
            }
            assert_eq!(header_limit, Some(expected_headers));
            assert_eq!(stream_limit, Some(expected_streams));
        }
        Ok(())
    }

    #[test]
    fn h2_admission_priority_starts_after_a_bounded_completion_burst() {
        assert!(!prioritize_h2_admission(H2_COMPLETION_BURST - 1));
        assert!(prioritize_h2_admission(H2_COMPLETION_BURST));
        assert!(prioritize_h2_admission(H2_COMPLETION_BURST + 1));
    }

    #[test]
    fn interim_extraction_preserves_order_and_unrelated_extensions_for_both_carriers() {
        let mut response = Response::new(Body::empty());
        response.extensions_mut().insert(42_u32);
        response.extensions_mut().insert(vec![
            crate::upstream::raw_http1::InterimResponseHead::new(
                http::StatusCode::EARLY_HINTS,
                http::HeaderMap::new(),
            ),
            crate::upstream::raw_http1::InterimResponseHead::new(
                http::StatusCode::CONTINUE,
                http::HeaderMap::new(),
            ),
        ]);
        let mut owner = OwnerResponse::from_http(response);
        let interim = super::take_interim_response_heads(owner.extensions_mut());
        assert_eq!(
            interim
                .iter()
                .map(|head| head.status.as_u16())
                .collect::<Vec<_>>(),
            [103, 100]
        );
        assert_eq!(owner.extensions().get::<u32>(), Some(&42));
        assert!(super::take_interim_response_heads(owner.extensions_mut()).is_empty());
        // H3 still carries a standard response; extraction only consumes the extension.
        let mut standard = Response::new(Body::empty());
        standard.extensions_mut().insert(interim);
        assert_eq!(
            super::take_interim_response_heads(standard.extensions_mut()).len(),
            2
        );
        assert!(super::take_interim_response_heads(standard.extensions_mut()).is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_server_advertises_extended_connect_when_enabled() {
        let (client_io, server_io) = duplex(1024);
        let service = handler_fn(|_req: Request<Body>| async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(200)
                    .body(Body::from(""))
                    .map(OwnerResponse::from_http)
                    .expect("static response"),
            )
        });

        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, true, Duration::from_secs(5))
                .await
                .expect("serve h2");
        });

        let (client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        let _ = client.clone().ready().await.expect("client ready");
        for _ in 0..20 {
            if client.is_extended_connect_protocol_enabled() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(client.is_extended_connect_protocol_enabled());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_server_omits_extended_connect_when_disabled() {
        let (client_io, server_io) = duplex(1024);
        let service = handler_fn(|_req: Request<Body>| async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(200)
                    .body(Body::from(""))
                    .map(OwnerResponse::from_http)
                    .expect("static response"),
            )
        });

        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, false, Duration::from_secs(5))
                .await
                .expect("serve h2");
        });

        let (client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        let _ = client.clone().ready().await.expect("client ready");
        assert!(!client.is_extended_connect_protocol_enabled());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_preface_only_connection_times_out() {
        let (mut client_io, server_io) = duplex(1024);
        client_io
            .write_all(H2_PREFACE)
            .await
            .expect("write h2 preface");
        let service = handler_fn(|_req: Request<Body>| async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(200)
                    .body(Body::from(""))
                    .map(OwnerResponse::from_http)
                    .expect("static response"),
            )
        });

        let result = tokio::time::timeout(
            Duration::from_millis(500),
            serve_h2_with_interim(server_io, service, false, Duration::from_millis(20)),
        )
        .await;
        assert!(result.is_ok(), "preface-only H2 must not stay open");
        drop(client_io);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn h2_idle_timeout_starts_after_stream_completion() {
        let (client_io, server_io) = duplex(4096);
        let service = handler_fn(|_req: Request<Body>| async move {
            sleep(Duration::from_millis(500)).await;
            Ok::<_, Infallible>(
                Response::builder()
                    .status(200)
                    .body(Body::empty())
                    .map(OwnerResponse::from_http)
                    .expect("response"),
            )
        });
        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, false, Duration::from_millis(600))
                .await
                .expect("serve h2");
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        client = client.ready().await.expect("first ready");
        let first = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/first")
            .body(())
            .expect("first request");
        let (first_response, _) = client.send_request(first, true).expect("send first");
        assert_eq!(
            first_response.await.expect("first response").status(),
            ::http::StatusCode::OK
        );

        sleep(Duration::from_millis(200)).await;
        client = client
            .ready()
            .await
            .expect("connection must remain idle after stream completion");
        let second = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/second")
            .body(())
            .expect("second request");
        let (second_response, _) = client.send_request(second, true).expect("send second");
        assert_eq!(
            second_response.await.expect("second response").status(),
            ::http::StatusCode::OK
        );
    }

    #[tokio::test]
    async fn h2_idle_timeout_resets_when_a_worker_stream_finishes_last() {
        let (client_io, server_io) = duplex(4096);
        let primary_started = Arc::new(Notify::new());
        let worker_started = Arc::new(Notify::new());
        let release_primary = Arc::new(Notify::new());
        let release_worker = Arc::new(Notify::new());
        let service = handler_fn({
            let primary_started = Arc::clone(&primary_started);
            let worker_started = Arc::clone(&worker_started);
            let release_primary = Arc::clone(&release_primary);
            let release_worker = Arc::clone(&release_worker);
            move |req: Request<Body>| {
                let primary_started = Arc::clone(&primary_started);
                let worker_started = Arc::clone(&worker_started);
                let release_primary = Arc::clone(&release_primary);
                let release_worker = Arc::clone(&release_worker);
                async move {
                    match req.uri().path() {
                        "/primary" => {
                            primary_started.notify_one();
                            release_primary.notified().await;
                        }
                        "/worker" => {
                            worker_started.notify_one();
                            release_worker.notified().await;
                        }
                        _ => {}
                    }
                    Ok::<_, Infallible>(OwnerResponse::new(Body::empty()))
                }
            }
        });
        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, false, Duration::from_millis(500))
                .await
                .expect("serve h2");
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        client = client.ready().await.expect("primary ready");
        let primary = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/primary")
            .body(())
            .expect("primary request");
        let (primary_response, _) = client.send_request(primary, true).expect("send primary");
        primary_started.notified().await;

        client = client.ready().await.expect("worker ready");
        let worker = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/worker")
            .body(())
            .expect("worker request");
        let (worker_response, _) = client.send_request(worker, true).expect("send worker");
        worker_started.notified().await;

        release_primary.notify_one();
        assert_eq!(
            primary_response.await.expect("primary response").status(),
            ::http::StatusCode::OK
        );
        sleep(Duration::from_millis(350)).await;
        release_worker.notify_one();
        assert_eq!(
            worker_response.await.expect("worker response").status(),
            ::http::StatusCode::OK
        );

        sleep(Duration::from_millis(250)).await;
        client = client
            .ready()
            .await
            .expect("connection must remain idle after worker completion");
        let final_request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/final")
            .body(())
            .expect("final request");
        let (final_response, _) = client
            .send_request(final_request, true)
            .expect("send final request");
        assert_eq!(
            final_response.await.expect("final response").status(),
            ::http::StatusCode::OK
        );
    }

    #[tokio::test]
    async fn h2_server_processes_a_second_stream_while_the_first_is_pending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("listener address");
        let first_started = Arc::new(Notify::new());
        let release_first = Arc::new(Notify::new());
        let server_first_started = first_started.clone();
        let server_release_first = release_first.clone();
        let service = handler_fn(move |req: Request<Body>| {
            let first_started = server_first_started.clone();
            let release_first = server_release_first.clone();
            async move {
                if req.uri().path() == "/first" {
                    first_started.notify_one();
                    release_first.notified().await;
                }
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(200)
                        .body(Body::from(req.uri().path().to_owned()))
                        .map(OwnerResponse::from_http)
                        .expect("response"),
                )
            }
        });
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            serve_h2_with_interim(socket, service, false, Duration::from_secs(5))
                .await
                .expect("serve h2");
        });

        let socket = TcpStream::connect(addr).await.expect("connect");
        let (mut client, connection) = h2::client::handshake(socket).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });

        client = client.ready().await.expect("first ready");
        let first = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/first")
            .body(())
            .expect("first request");
        let (first_response, _) = client.send_request(first, true).expect("send first");
        first_started.notified().await;

        client = client.ready().await.expect("second ready");
        let second = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/second")
            .body(())
            .expect("second request");
        let (second_response, _) = client.send_request(second, true).expect("send second");
        let second_response = tokio::time::timeout(Duration::from_secs(1), second_response)
            .await
            .expect("second response must not wait for first")
            .expect("second response");
        assert_eq!(second_response.status(), ::http::StatusCode::OK);

        release_first.notify_one();
        let first_response = first_response.await.expect("first response");
        assert_eq!(first_response.status(), ::http::StatusCode::OK);
    }

    /// With the handler backlog full, the connection must still be driven so
    /// a queued handler waiting for request DATA can complete. The idle timer
    /// (5s here) must not be what unblocks it.
    #[tokio::test]
    async fn h2_full_backlog_still_processes_incoming_body_data() {
        let primary_started = Arc::new(Notify::new());
        let release_primary = Arc::new(Notify::new());
        let parked_started = Arc::new(Notify::new());
        let data_started = Arc::new(Notify::new());
        let (server_primary, server_release, server_parked, server_data) = (
            primary_started.clone(),
            release_primary.clone(),
            parked_started.clone(),
            data_started.clone(),
        );
        let service = handler_fn(move |req: Request<Body>| {
            let primary_started = server_primary.clone();
            let release_primary = server_release.clone();
            let parked_started = server_parked.clone();
            let data_started = server_data.clone();
            async move {
                match req.uri().path() {
                    "/primary" => {
                        primary_started.notify_one();
                        release_primary.notified().await;
                        Ok::<_, Infallible>(OwnerResponse::new(Body::empty()))
                    }
                    "/parked" => {
                        parked_started.notify_one();
                        pending::<Result<OwnerResponse<Body>, Infallible>>().await
                    }
                    "/data" => {
                        data_started.notify_one();
                        let body = qpx_http::body::to_bytes(req.into_body())
                            .await
                            .expect("request body");
                        Ok::<_, Infallible>(OwnerResponse::new(Body::from(body)))
                    }
                    other => panic!("unexpected path: {other}"),
                }
            }
        });
        let (client_io, server_io) = duplex(1024 * 1024);
        let server = tokio::spawn(async move {
            super::serve_h2_with_interim_and_capacity_and_tuning(
                server_io,
                service,
                false,
                Duration::from_secs(5),
                super::H2ServerTuning {
                    max_concurrent_streams: 2,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("serve h2");
        });
        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let send = |client: &mut h2::client::SendRequest<bytes::Bytes>, path: &str, end| {
            let request = ::http::Request::builder()
                .method(if path == "/data" {
                    ::http::Method::POST
                } else {
                    ::http::Method::GET
                })
                .uri(format!("https://reverse_edges.test{path}"))
                .body(())
                .expect("request");
            client.send_request(request, end).expect("send request")
        };

        client = client.ready().await.expect("primary ready");
        let (primary_response, _) = send(&mut client, "/primary", true);
        primary_started.notified().await;

        client = client.ready().await.expect("parked ready");
        let (_parked_response, _) = send(&mut client, "/parked", true);
        parked_started.notified().await;

        // Free the primary so the parked handler is the only queued worker;
        // the data stream then fills the backlog to exactly two.
        release_primary.notify_one();
        let primary_response = timeout(Duration::from_secs(1), primary_response)
            .await
            .expect("primary response")
            .expect("primary response");
        assert_eq!(primary_response.status(), ::http::StatusCode::OK);

        client = client.ready().await.expect("data ready");
        let (data_response, mut data_stream) = send(&mut client, "/data", false);
        data_started.notified().await;
        data_stream
            .send_data(bytes::Bytes::from_static(b"payload"), true)
            .expect("send data");
        let data_response = timeout(Duration::from_secs(1), data_response)
            .await
            .expect("body data must be processed with a full handler backlog")
            .expect("data response");
        assert_eq!(data_response.status(), ::http::StatusCode::OK);
        server.abort();
    }

    #[tokio::test]
    async fn h2_scheduler_completes_a_multiplexed_request_batch() {
        const REQUESTS: usize = 128;
        let (client_io, server_io) = duplex(1024 * 1024);
        let service = handler_fn(|_req: Request<Body>| async move {
            Ok::<_, Infallible>(OwnerResponse::new(Body::from("ok")))
        });
        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, false, Duration::from_secs(5))
                .await
                .expect("serve h2");
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        // Send and consume concurrently: responses are polled while the send
        // loop continues, so the upstream small-DATA-frame overhead budget is
        // replenished as frames leave internal buffering instead of piling up.
        let (pending_tx, mut pending_rx) = tokio::sync::mpsc::channel(REQUESTS);
        let send_loop = tokio::spawn(async move {
            for request_id in 0..REQUESTS {
                client = client.ready().await.expect("client ready");
                let request = ::http::Request::builder()
                    .method("GET")
                    .uri(format!("https://reverse_edges.test/{request_id}"))
                    .body(())
                    .expect("request");
                let (response, _) = client.send_request(request, true).expect("send request");
                pending_tx
                    .send(response)
                    .await
                    .expect("send response future");
            }
        });
        for _ in 0..REQUESTS {
            let response = pending_rx.recv().await.expect("response future queued");
            let response = timeout(Duration::from_secs(1), response)
                .await
                .expect("multiplexed response timed out")
                .expect("multiplexed response");
            assert_eq!(response.status(), ::http::StatusCode::OK);
        }
        send_loop.await.expect("send loop completes");
    }

    #[tokio::test]
    async fn h2_client_reset_cancels_pending_service_work() {
        struct DropSignal(Arc<Notify>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        let (client_io, server_io) = duplex(4096);
        let started = Arc::new(Notify::new());
        let dropped = Arc::new(Notify::new());
        let service_started = started.clone();
        let service_dropped = dropped.clone();
        let service = handler_fn(move |_req: Request<Body>| {
            let started = service_started.clone();
            let dropped = service_dropped.clone();
            async move {
                let _drop_signal = DropSignal(dropped);
                started.notify_one();
                pending::<()>().await;
                Ok::<_, Infallible>(OwnerResponse::new(Body::empty()))
            }
        });
        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, false, Duration::from_secs(5))
                .await
                .expect("serve h2");
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        client = client.ready().await.expect("client ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/cancel")
            .body(())
            .expect("request");
        let (_response, mut request_stream) =
            client.send_request(request, true).expect("send request");
        started.notified().await;
        request_stream.send_reset(Reason::CANCEL);

        timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("service future must be cancelled after reset");
    }

    #[tokio::test]
    async fn h2_client_reset_drops_pending_response_body() {
        let (client_io, server_io) = duplex(4096);
        let body_closed = Arc::new(Notify::new());
        let service_body_closed = body_closed.clone();
        let service = handler_fn(move |_req: Request<Body>| {
            let body_closed = service_body_closed.clone();
            async move {
                let (sender, body) = Body::channel_with_capacity(1);
                tokio::spawn(async move {
                    sender.closed().await;
                    body_closed.notify_one();
                });
                Ok::<_, Infallible>(OwnerResponse::new(body))
            }
        });
        tokio::spawn(async move {
            serve_h2_with_interim(server_io, service, false, Duration::from_secs(5))
                .await
                .expect("serve h2");
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            connection.await.expect("client connection");
        });
        client = client.ready().await.expect("client ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/cancel-response")
            .body(())
            .expect("request");
        let (response, mut request_stream) =
            client.send_request(request, true).expect("send request");
        let response = response.await.expect("response headers");
        assert_eq!(response.status(), ::http::StatusCode::OK);
        request_stream.send_reset(Reason::CANCEL);

        timeout(Duration::from_secs(1), body_closed.notified())
            .await
            .expect("response body must be dropped after reset");
    }

    #[tokio::test]
    async fn h2_connection_close_cancels_pending_service_work() {
        struct DropSignal(Arc<Notify>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        let (client_io, server_io) = duplex(4096);
        let started = Arc::new(Notify::new());
        let dropped = Arc::new(Notify::new());
        let service_started = started.clone();
        let service_dropped = dropped.clone();
        let service = handler_fn(move |_req: Request<Body>| {
            let started = service_started.clone();
            let dropped = service_dropped.clone();
            async move {
                let _drop_signal = DropSignal(dropped);
                started.notify_one();
                pending::<()>().await;
                Ok::<_, Infallible>(OwnerResponse::new(Body::empty()))
            }
        });
        tokio::spawn(async move {
            let _ = serve_h2_with_interim(server_io, service, false, Duration::from_secs(5)).await;
        });

        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        let connection_task = tokio::spawn(connection);
        client = client.ready().await.expect("client ready");
        let request = ::http::Request::builder()
            .method("GET")
            .uri("https://reverse_edges.test/disconnect")
            .body(())
            .expect("request");
        let (response, request_stream) = client.send_request(request, true).expect("send request");
        started.notified().await;
        drop(response);
        drop(request_stream);
        drop(client);
        connection_task.abort();

        timeout(Duration::from_secs(1), dropped.notified())
            .await
            .expect("service future must be cancelled after connection close");
    }
}

#[cfg(test)]
mod age_cap_tests {
    use super::super::conn_age::ConnectionAgeLimit;
    use super::*;
    use qpx_observability::handler_fn;
    use std::convert::Infallible;
    use tokio::io::duplex;

    /// The age cap drains an H2 connection the Envoy way: a graceful GOAWAY
    /// stops new streams while the in-flight stream runs to completion, then
    /// the connection closes instead of lingering for the idle timeout.
    #[tokio::test]
    async fn h2_connection_age_cap_drains_gracefully_after_expiry() {
        let service = handler_fn(|req: Request<Body>| async move {
            if req.uri().path() == "/slow" {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Ok::<_, Infallible>(OwnerResponse::new(Body::from("done")))
        });
        let (client_io, server_io) = duplex(1024 * 1024);
        let server = tokio::spawn(serve_h2_with_interim_and_capacity_and_tuning(
            server_io,
            service,
            false,
            Duration::from_secs(5),
            H2ServerTuning::default(),
            Some(ConnectionAgeLimit {
                started: std::time::Instant::now(),
                max_duration: Duration::from_millis(100),
            }),
        ));
        let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });

        // In flight when the 100 ms cap passes: still completes normally.
        client = client.ready().await.expect("ready");
        let slow = ::http::Request::builder()
            .method("GET")
            .uri("https://age.test/slow")
            .body(())
            .expect("slow request");
        let (slow_response, _) = client.send_request(slow, true).expect("send slow");
        assert_eq!(
            slow_response.await.expect("slow response").status(),
            ::http::StatusCode::OK
        );

        // Past the cap no new stream is processed: the peer either sees the
        // closed connection or its stream is refused/never answered. The only
        // failure is a real response, which would mean the cap did not bite.
        match client.ready().await {
            Err(_) => {}
            Ok(mut client) => {
                let next = ::http::Request::builder()
                    .method("GET")
                    .uri("https://age.test/next")
                    .body(())
                    .expect("next request");
                match client.send_request(next, true) {
                    Err(_) => {}
                    Ok((response, _)) => match timeout(Duration::from_secs(2), response).await {
                        Err(_) | Ok(Err(_)) => {}
                        Ok(Ok(response)) => panic!(
                            "expired H2 connection processed a new stream: {}",
                            response.status()
                        ),
                    },
                }
            }
        }

        // The drain closes promptly once the in-flight stream finishes; it
        // must not wait out the 5 s idle timeout.
        timeout(Duration::from_secs(3), server)
            .await
            .expect("server must close after the drain")
            .expect("server task")
            .expect("serve h2");
    }
}
