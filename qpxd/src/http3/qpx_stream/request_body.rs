use crate::http3::metrics;
use crate::http3::stream_limits::{TimeoutOrDeadlineError, timeout_or_deadline};
use anyhow::{Result, anyhow};
use qpx_core::config::H3RequestBodyDrainMode;
use qpx_http::body::{BodyError, Sender};
use std::future::Future;
use std::sync::Arc;
#[cfg(test)]
use std::task::Poll;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Duration, Instant, sleep_until};

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestBodySendEvent {
    DataAccepted,
    DataSendPending,
    TrailerSendPending,
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct RequestBodySendProbe {
    pub(crate) events: tokio::sync::mpsc::UnboundedSender<RequestBodySendEvent>,
    pub(crate) deadline_control: Option<RequestBodyDeadlineControl>,
}

// Test-only timer for the send deadline. It replaces only the timer future in
// the production select arm, records the exact Instant the production arm
// would sleep to, and lets the test fire it after observing backpressure.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct RequestBodyDeadlineControl {
    recorded: std::sync::Arc<std::sync::Mutex<Vec<Option<Instant>>>>,
    fired: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(test)]
impl RequestBodyDeadlineControl {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn record(&self, deadline: Option<Instant>) {
        self.recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(deadline);
    }

    pub(crate) fn assert_recorded(&self, expected: Option<Instant>) {
        let recorded = self
            .recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            !recorded.is_empty() && recorded.iter().all(|deadline| *deadline == expected),
            "send deadline records {recorded:?}, expected {expected:?}"
        );
    }

    async fn fired(&self) {
        self.fired.notified().await;
    }

    pub(crate) fn fire(&self) {
        // notify_one keeps the wake even if the test fires before the select
        // has polled its control branch.
        self.fired.notify_one();
    }
}

// Test-only observation of a send's first poll outcome. It reports state
// without awaiting anything extra, changing the send future, or polling it a
// second time; production builds compile none of this.
#[cfg(test)]
async fn observed_send<F>(
    future: F,
    probe: Option<&RequestBodySendProbe>,
    pending_event: RequestBodySendEvent,
    accepted_event: Option<RequestBodySendEvent>,
) -> F::Output
where
    F: Future,
{
    let mut future = std::pin::pin!(future);
    let mut reported = false;
    std::future::poll_fn(|cx| {
        let poll = future.as_mut().poll(cx);
        if !reported {
            let event = match poll {
                Poll::Pending => Some(pending_event),
                Poll::Ready(_) => accepted_event,
            };
            if let Some(event) = event
                && let Some(probe) = probe
            {
                let _ = probe.events.send(event);
            }
            reported = true;
        }
        poll
    })
    .await
}

pub(crate) struct QpxRequestBodyRelayOptions<'a> {
    pub(crate) read_timeout: Duration,
    pub(crate) max_body_bytes: usize,
    pub(crate) declared_content_length: Option<u64>,
    // Drain policy applied when the handler abandons the body before it was
    // fully read (runtime.h3_request_body_drain): abort stops sending at
    // once, bounded drains under the semaphore, best_effort drains under
    // the timeout only. drain_timeout bounds a drain in every mode that
    // drains; drain_semaphore is the bounded mode's concurrency budget,
    // shared from RuntimeState so reloads reconstruct it with the plan.
    pub(crate) drain_mode: H3RequestBodyDrainMode,
    pub(crate) drain_timeout: Duration,
    pub(crate) drain_semaphore: Arc<Semaphore>,
    pub(crate) grpc_observer: Option<crate::http::rpc::streaming::StreamingRpcObserver>,
    pub(crate) listener_name: Option<&'a str>,
    pub(crate) grpc_stream_deadline: Option<Instant>,
    pub(crate) request_body_deadline: Option<Instant>,
    pub(crate) observe_grpc_messages: bool,
    #[cfg(test)]
    pub(crate) send_probe: Option<RequestBodySendProbe>,
}

struct Drain {
    started: Instant,
    deadline: Instant,
    // Bounded-mode concurrency permit, held until the drain ends.
    _permit: Option<OwnedSemaphorePermit>,
}

enum DrainAdmission {
    Admitted(Drain),
    // The stream was aborted at admission; the relay returns this byte count.
    Finished(u64),
}

// Use the earlier drain or stream deadline to bound reads. Read errors during
// an admitted drain are absorbed; only a stream-budget deadline that actually
// wins the read race is propagated to the handler wrapper.
fn drain_deadline_binding(drain: &Drain, stream_deadline: Option<Instant>) -> bool {
    stream_deadline.is_none_or(|deadline| drain.deadline < deadline)
}

fn body_incomplete(declared_content_length: Option<u64>, bytes_read: usize) -> bool {
    declared_content_length.is_none_or(|declared| (bytes_read as u64) < declared)
}

// Decide the fate of an unread request body at the moment the handler
// abandons it. Abort and exhausted-bounded stop the stream sending at once;
// admitted modes drain-discarding until END_STREAM or the drain deadline.
fn admit_drain(
    req_stream: &mut qpx_h3::RequestRecvStream,
    mode: H3RequestBodyDrainMode,
    drain_timeout: Duration,
    semaphore: &Arc<Semaphore>,
    listener: &str,
    bytes_read: usize,
) -> DrainAdmission {
    let timeout = drain_timeout.max(Duration::from_millis(1));
    match mode {
        H3RequestBodyDrainMode::Abort => {
            req_stream.stop_receiving_unneeded_request_body();
            metrics::h3_request_body_drain_aborted(listener, "abort_mode");
            DrainAdmission::Finished(bytes_read as u64)
        }
        H3RequestBodyDrainMode::Bounded => match semaphore.clone().try_acquire_owned() {
            Ok(permit) => {
                metrics::h3_request_body_drain_started(listener);
                let started = Instant::now();
                DrainAdmission::Admitted(Drain {
                    started,
                    deadline: started + timeout,
                    _permit: Some(permit),
                })
            }
            Err(_) => {
                req_stream.stop_receiving_unneeded_request_body();
                metrics::h3_request_body_drain_limited(listener);
                DrainAdmission::Finished(bytes_read as u64)
            }
        },
        H3RequestBodyDrainMode::BestEffort => {
            metrics::h3_request_body_drain_started(listener);
            let started = Instant::now();
            DrainAdmission::Admitted(Drain {
                started,
                deadline: started + timeout,
                _permit: None,
            })
        }
    }
}

const SEND_DEADLINE_ERROR: &str = "qpx-h3 request body duration exceeded configured limit";

// The timer for the deadline arm of the production select. Production always
// sleeps until the configured Instant; a test with a control drives that same
// arm deterministically and asserts the recorded Instant separately.
async fn deadline_sleep(
    deadline: Instant,
    #[cfg(test)] control: Option<&RequestBodyDeadlineControl>,
) {
    #[cfg(test)]
    if let Some(control) = control {
        control.fired().await;
        return;
    }
    sleep_until(deadline).await;
}

async fn send_before_deadline<F>(
    future: F,
    deadline: Option<Instant>,
    #[cfg(test)] deadline_control: Option<&RequestBodyDeadlineControl>,
) -> Result<std::result::Result<(), BodyError>>
where
    F: Future<Output = std::result::Result<(), BodyError>>,
{
    #[cfg(test)]
    if let Some(control) = deadline_control {
        control.record(deadline);
    }
    let mut future = std::pin::pin!(future);
    match deadline {
        Some(deadline) => tokio::select! {
            _ = deadline_sleep(deadline, #[cfg(test)] deadline_control) => Err(anyhow!(SEND_DEADLINE_ERROR)),
            result = &mut future => Ok(result),
        },
        None => Ok(future.await),
    }
}

pub(crate) async fn relay_qpx_request_body_observed_from_recv(
    req_stream: &mut qpx_h3::RequestRecvStream,
    mut sender: Sender,
    options: QpxRequestBodyRelayOptions<'_>,
) -> Result<(u64, Option<crate::http::rpc::FramedBodySummary>)> {
    let listener_label = options.listener_name.unwrap_or("unknown");
    let mut grpc_observer = options.grpc_observer;
    let (stream_deadline, deadline_message) = match options.request_body_deadline {
        Some(deadline) => (
            Some(deadline),
            "qpx-h3 request body duration exceeded configured limit",
        ),
        None => (
            options.grpc_stream_deadline,
            "qpx-h3 gRPC stream duration exceeded configured limit",
        ),
    };
    let mut bytes_read = 0usize;
    let mut receiver_open = true;
    let mut drain: Option<Drain> = None;
    loop {
        // The handler abandoned the body (its channel receiver closed) while
        // bytes remain unread: decide its fate once, then discard under the
        // drain deadline. Failures from here on cannot reset the response
        // the handler already produced, so they finish the relay as Ok.
        if !receiver_open
            && drain.is_none()
            && body_incomplete(options.declared_content_length, bytes_read)
        {
            match admit_drain(
                req_stream,
                options.drain_mode,
                options.drain_timeout,
                &options.drain_semaphore,
                listener_label,
                bytes_read,
            ) {
                DrainAdmission::Admitted(admitted) => drain = Some(admitted),
                DrainAdmission::Finished(bytes) => return Ok((bytes, None)),
            }
        }
        let drain_deadline_is_binding = drain
            .as_ref()
            .is_some_and(|draining| drain_deadline_binding(draining, stream_deadline));
        let (read_deadline, read_deadline_message) = match &drain {
            Some(draining) if drain_deadline_is_binding => (
                Some(draining.deadline),
                "qpx-h3 request body drain timed out",
            ),
            _ => (stream_deadline, deadline_message),
        };
        let read = timeout_or_deadline(
            req_stream.recv_data(),
            options.read_timeout,
            read_deadline,
            "qpx-h3 request body read timed out",
            read_deadline_message,
        );
        let chunk = if receiver_open {
            tokio::select! {
                _ = sender.closed() => {
                    receiver_open = false;
                    continue;
                }
                chunk = read => chunk,
            }
        } else {
            read.await
        };
        let chunk = match chunk {
            Ok(Ok(chunk)) => chunk,
            Ok(Err(err)) => {
                sender.abort();
                if drain.is_some() {
                    req_stream.stop_receiving_unneeded_request_body();
                    metrics::h3_request_body_drain_aborted(listener_label, "error");
                    return Ok((bytes_read as u64, None));
                }
                req_stream.abort_message_stream();
                return Err(err.into());
            }
            Err(err) => {
                sender.abort();
                let drain_timeout_ended = drain.is_some()
                    && match &err {
                        TimeoutOrDeadlineError::OperationTimeout(_) => true,
                        TimeoutOrDeadlineError::Deadline(_) => drain_deadline_is_binding,
                    };
                if drain_timeout_ended {
                    req_stream.stop_receiving_unneeded_request_body();
                    metrics::h3_request_body_drain_aborted(listener_label, "timeout");
                    return Ok((bytes_read as u64, None));
                }
                req_stream.abort_message_stream();
                return Err(err.into());
            }
        };
        let Some(chunk) = chunk else {
            break;
        };
        let next = match bytes_read.checked_add(chunk.len()) {
            Some(next) => next,
            None => {
                sender.abort();
                req_stream.abort_message_stream();
                if drain.is_some() {
                    metrics::h3_request_body_drain_aborted(listener_label, "error");
                    return Ok((bytes_read as u64, None));
                }
                return Err(anyhow!("qpx-h3 request body length overflow"));
            }
        };
        if next > options.max_body_bytes {
            sender.abort();
            req_stream.abort_message_stream();
            if drain.is_some() {
                metrics::h3_request_body_drain_aborted(listener_label, "error");
                return Ok((bytes_read as u64, None));
            }
            return Err(anyhow!(
                "qpx-h3 request body exceeds configured limit: {} bytes",
                options.max_body_bytes
            ));
        }
        if let Some(content_length) = options.declared_content_length
            && next as u64 > content_length
        {
            sender.abort();
            req_stream.abort_message_stream();
            if drain.is_some() {
                metrics::h3_request_body_drain_aborted(listener_label, "error");
                return Ok((bytes_read as u64, None));
            }
            return Err(anyhow!("qpx-h3 request body exceeds Content-Length"));
        }
        if let Some(observer) = grpc_observer.as_mut()
            && let Err(err) = observer.feed(chunk.as_ref())
        {
            sender.abort();
            req_stream.abort_message_stream();
            if drain.is_some() {
                metrics::h3_request_body_drain_aborted(listener_label, "error");
                return Ok((bytes_read as u64, None));
            }
            return Err(anyhow!(err));
        }
        bytes_read = next;
        if receiver_open {
            let send = sender.send_data(chunk);
            #[cfg(test)]
            let send = observed_send(
                send,
                options.send_probe.as_ref(),
                RequestBodySendEvent::DataSendPending,
                Some(RequestBodySendEvent::DataAccepted),
            );
            let send_result = send_before_deadline(
                send,
                options.request_body_deadline,
                #[cfg(test)]
                options
                    .send_probe
                    .as_ref()
                    .and_then(|probe| probe.deadline_control.as_ref()),
            )
            .await;
            match send_result {
                Ok(Ok(())) => {}
                Ok(Err(_)) => receiver_open = false,
                Err(err) => {
                    sender.abort();
                    req_stream.abort_message_stream();
                    return Err(err);
                }
            }
        }
    }

    if let Some(content_length) = options.declared_content_length
        && content_length != bytes_read as u64
    {
        sender.abort();
        req_stream.abort_message_stream();
        if drain.is_some() {
            metrics::h3_request_body_drain_aborted(listener_label, "error");
            return Ok((bytes_read as u64, None));
        }
        return Err(anyhow!(
            "qpx-h3 request Content-Length mismatch: expected {content_length}, got {bytes_read}"
        ));
    }

    // The handler may abandon the body after the last data frame but before
    // trailers: the same admission decides here, with no data left to read.
    if !receiver_open
        && drain.is_none()
        && body_incomplete(options.declared_content_length, bytes_read)
    {
        match admit_drain(
            req_stream,
            options.drain_mode,
            options.drain_timeout,
            &options.drain_semaphore,
            listener_label,
            bytes_read,
        ) {
            DrainAdmission::Admitted(admitted) => drain = Some(admitted),
            DrainAdmission::Finished(bytes) => return Ok((bytes, None)),
        }
    }
    let drain_deadline_is_binding = drain
        .as_ref()
        .is_some_and(|draining| drain_deadline_binding(draining, stream_deadline));
    let (trailer_deadline, trailer_deadline_message) = match &drain {
        Some(draining) if drain_deadline_is_binding => (
            Some(draining.deadline),
            "qpx-h3 request body drain timed out",
        ),
        _ => (stream_deadline, deadline_message),
    };
    let trailers = timeout_or_deadline(
        req_stream.recv_trailers(),
        options.read_timeout,
        trailer_deadline,
        "qpx-h3 request trailers read timed out",
        trailer_deadline_message,
    )
    .await;
    receiver_open &= !sender.is_closed();
    let trailers = match trailers {
        Ok(Ok(trailers)) => trailers,
        Ok(Err(err)) => {
            sender.abort();
            if drain.is_some() {
                req_stream.stop_receiving_unneeded_request_body();
                metrics::h3_request_body_drain_aborted(listener_label, "error");
                return Ok((bytes_read as u64, None));
            }
            req_stream.abort_message_stream();
            return Err(err.into());
        }
        Err(err) => {
            sender.abort();
            let drain_timeout_ended = drain.is_some()
                && match &err {
                    TimeoutOrDeadlineError::OperationTimeout(_) => true,
                    TimeoutOrDeadlineError::Deadline(_) => drain_deadline_is_binding,
                };
            if drain_timeout_ended {
                req_stream.stop_receiving_unneeded_request_body();
                metrics::h3_request_body_drain_aborted(listener_label, "timeout");
                return Ok((bytes_read as u64, None));
            }
            req_stream.abort_message_stream();
            return Err(err.into());
        }
    };
    if let Some(trailers) = trailers {
        if let Err(err) = qpx_http::protocol::semantics::validate_request_trailers(&trailers) {
            sender.abort();
            req_stream.abort_message_stream();
            if drain.is_some() {
                metrics::h3_request_body_drain_aborted(listener_label, "error");
                return Ok((bytes_read as u64, None));
            }
            return Err(anyhow!("invalid qpx-h3 request trailers: {err}"));
        }
        if receiver_open {
            let send = sender.send_trailers(trailers);
            #[cfg(test)]
            let send = observed_send(
                send,
                options.send_probe.as_ref(),
                RequestBodySendEvent::TrailerSendPending,
                None,
            );
            let send_result = send_before_deadline(
                send,
                options.request_body_deadline,
                #[cfg(test)]
                options
                    .send_probe
                    .as_ref()
                    .and_then(|probe| probe.deadline_control.as_ref()),
            )
            .await;
            if let Err(err) = send_result {
                sender.abort();
                req_stream.abort_message_stream();
                return Err(err);
            }
        }
    }
    let summary = if let Some(observer) = grpc_observer {
        let protocol = observer.protocol().to_string();
        let summary = match observer.finish().map_err(|err| anyhow!(err)) {
            Ok(summary) => summary,
            Err(err) => {
                sender.abort();
                req_stream.abort_message_stream();
                return Err(err);
            }
        };
        if options.observe_grpc_messages
            && let Some(listener) = options.listener_name
        {
            crate::http::rpc::emit_rpc_body_metrics(
                "request",
                listener,
                protocol.as_str(),
                &summary,
            );
        }
        Some(summary)
    } else {
        None
    };
    if let Some(draining) = &drain {
        metrics::h3_request_body_drain_completed(
            listener_label,
            draining.started.elapsed().as_secs_f64(),
        );
    }
    Ok((bytes_read as u64, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;

    #[tokio::test(start_paused = true)]
    async fn send_before_deadline_production_timer_binds_supplied_instant() {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut send = std::pin::pin!(send_before_deadline(
            pending::<std::result::Result<(), BodyError>>(),
            Some(deadline),
            None,
        ));

        // With paused time, the runtime auto-advances to the nearest timer.
        // The outer bound sits safely past the deadline, so completion means
        // the production timer fired. Comparing the completion Instant (not
        // just pending/alive) detects a timer bound early or late.
        let error = tokio::time::timeout(Duration::from_secs(60), &mut send)
            .await
            .expect("send deadline did not fire")
            .expect_err("deadline must stop the pending send");
        let completed_at = Instant::now();
        assert_eq!(error.to_string(), SEND_DEADLINE_ERROR);
        assert!(
            completed_at >= deadline,
            "deadline fired early at {completed_at:?}, expected {deadline:?}"
        );
        assert!(
            completed_at <= deadline + Duration::from_millis(100),
            "deadline fired late at {completed_at:?}, expected {deadline:?}"
        );
    }
}
