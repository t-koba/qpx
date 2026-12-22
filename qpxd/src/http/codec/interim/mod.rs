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
mod tests;

#[cfg(test)]
mod age_cap_tests;
