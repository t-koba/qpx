use anyhow::{Result, anyhow};
use bytes::Bytes;
use std::future::poll_fn;

use h2::RecvStream;

use http_body::Frame;

use qpx_http::body::BodyError;

use std::pin::Pin;

use std::task::{Context, Poll};
use tokio::time::{Duration, Sleep, timeout};
use tracing::{debug, warn};

use super::{
    H2_ABANDONED_REQUEST_DRAIN_LIMIT, H2_BODY_IDLE_TIMEOUT, InflightCounterGuard,
    h1_headers_to_http,
};

enum H2RecvBodyKind {
    Request { seen: u64, tunnel: bool },
    Response { _inflight: InflightCounterGuard },
}

enum H2RecvBodyState {
    Data,
    Trailers,
    Done,
}

pub(super) struct H2RecvBody {
    body: Option<RecvStream>,
    kind: H2RecvBodyKind,
    state: H2RecvBodyState,
    idle_timeout: Duration,
    read_timer: Option<Pin<Box<Sleep>>>,
}

impl H2RecvBody {
    pub(super) fn request(body: RecvStream, tunnel: bool, idle_timeout: Duration) -> Self {
        Self {
            body: Some(body),
            kind: H2RecvBodyKind::Request { seen: 0, tunnel },
            state: H2RecvBodyState::Data,
            idle_timeout,
            read_timer: None,
        }
    }

    pub(super) fn response(
        body: RecvStream,
        inflight: InflightCounterGuard,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            idle_timeout,
            body: Some(body),
            kind: H2RecvBodyKind::Response {
                _inflight: inflight,
            },
            state: H2RecvBodyState::Data,
            read_timer: None,
        }
    }

    fn error(message: impl Into<String>) -> BodyError {
        BodyError::new(message)
    }

    fn clear_timer(&mut self) {
        self.read_timer = None;
    }

    fn body_mut(&mut self) -> Result<&mut RecvStream, BodyError> {
        self.body
            .as_mut()
            .ok_or_else(|| Self::error("HTTP/2 body stream is unavailable"))
    }
}

impl Drop for H2RecvBody {
    fn drop(&mut self) {
        if matches!(self.state, H2RecvBodyState::Done) {
            return;
        }
        let idle_timeout = match &self.kind {
            H2RecvBodyKind::Request { tunnel: true, .. } => H2_BODY_IDLE_TIMEOUT,
            H2RecvBodyKind::Request { .. } => self.idle_timeout,
            H2RecvBodyKind::Response { .. } => return,
        };
        let Some(body) = self.body.take() else {
            return;
        };
        if body.is_end_stream() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            warn!("cannot drain abandoned HTTP/2 request body outside a Tokio runtime");
            return;
        };
        runtime.spawn(drain_abandoned_h2_request(body, idle_timeout));
    }
}

impl http_body::Body for H2RecvBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        loop {
            match this.state {
                H2RecvBodyState::Data => match poll_h2_data(this, cx) {
                    Poll::Ready(Ok(Some(chunk))) => {
                        if let H2RecvBodyKind::Request {
                            seen,
                            tunnel: false,
                        } = &mut this.kind
                        {
                            *seen = match seen.checked_add(chunk.len() as u64) {
                                Some(seen) => seen,
                                None => {
                                    this.state = H2RecvBodyState::Done;
                                    return Poll::Ready(Some(Err(Self::error(
                                        "HTTP/2 request body length overflow",
                                    ))));
                                }
                            };
                        }
                        let len = chunk.len();
                        let release = this.body_mut().and_then(|body| {
                            body.flow_control()
                                .release_capacity(len)
                                .map_err(|err| Self::error(err.to_string()))
                        });
                        if let Err(err) = release {
                            this.state = H2RecvBodyState::Done;
                            return Poll::Ready(Some(Err(Self::error(format!(
                                "HTTP/2 body flow control release failed: {err}"
                            )))));
                        }
                        if chunk.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    Poll::Ready(Ok(None)) => {
                        this.state = H2RecvBodyState::Trailers;
                        continue;
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = H2RecvBodyState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                H2RecvBodyState::Trailers => match poll_h2_trailers(this, cx) {
                    Poll::Ready(Ok(Some(trailers))) => {
                        this.state = H2RecvBodyState::Done;
                        let trailers = match h1_headers_to_http(&trailers) {
                            Ok(trailers) => trailers,
                            Err(err) => {
                                return Poll::Ready(Some(Err(Self::error(err.to_string()))));
                            }
                        };
                        if matches!(this.kind, H2RecvBodyKind::Request { .. })
                            && let Err(err) =
                                qpx_http::protocol::semantics::validate_request_trailers(&trailers)
                        {
                            return Poll::Ready(Some(Err(Self::error(format!(
                                "invalid HTTP/2 request trailers: {err:?}"
                            )))));
                        }
                        return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                    }
                    Poll::Ready(Ok(None)) => {
                        this.state = H2RecvBodyState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = H2RecvBodyState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                H2RecvBodyState::Done => return Poll::Ready(None),
            }
        }
    }
}

fn poll_h2_data(
    body: &mut H2RecvBody,
    cx: &mut Context<'_>,
) -> Poll<Result<Option<Bytes>, BodyError>> {
    ensure_h2_read_timer(body);
    let poll = match body.body_mut() {
        Ok(stream) => stream.poll_data(cx),
        Err(err) => return Poll::Ready(Err(err)),
    };
    match poll {
        Poll::Ready(Some(Ok(chunk))) => {
            body.clear_timer();
            Poll::Ready(Ok(Some(chunk)))
        }
        Poll::Ready(Some(Err(err))) => {
            body.clear_timer();
            Poll::Ready(Err(BodyError::new(err.to_string())))
        }
        Poll::Ready(None) => {
            body.clear_timer();
            Poll::Ready(Ok(None))
        }
        Poll::Pending => poll_h2_idle_timeout(body, cx, "HTTP/2 body stream timed out while idle"),
    }
}

fn poll_h2_trailers(
    body: &mut H2RecvBody,
    cx: &mut Context<'_>,
) -> Poll<Result<Option<::http::HeaderMap>, BodyError>> {
    ensure_h2_read_timer(body);
    let poll = match body.body_mut() {
        Ok(stream) => stream.poll_trailers(cx),
        Err(err) => return Poll::Ready(Err(err)),
    };
    match poll {
        Poll::Ready(Ok(trailers)) => {
            body.clear_timer();
            Poll::Ready(Ok(trailers))
        }
        Poll::Ready(Err(err)) => {
            body.clear_timer();
            Poll::Ready(Err(BodyError::new(err.to_string())))
        }
        Poll::Pending => poll_h2_idle_timeout(body, cx, "HTTP/2 trailers timed out while idle"),
    }
}

async fn drain_abandoned_h2_request(mut body: RecvStream, idle_timeout: Duration) {
    let drain = async {
        let mut drained = 0usize;
        while let Some(chunk) = body.data().await {
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(err) => {
                    debug!(error = ?err, "abandoned HTTP/2 request body drain failed");
                    return;
                }
            };
            drained = match drained.checked_add(chunk.len()) {
                Some(drained) => drained,
                None => {
                    debug!("abandoned HTTP/2 request body drain size overflow");
                    return;
                }
            };
            if drained > H2_ABANDONED_REQUEST_DRAIN_LIMIT {
                debug!(
                    limit = H2_ABANDONED_REQUEST_DRAIN_LIMIT,
                    "abandoned HTTP/2 request body drain reached its limit"
                );
                return;
            }
            if let Err(err) = body.flow_control().release_capacity(chunk.len()) {
                warn!(error = ?err, "abandoned HTTP/2 request body flow control release failed");
                return;
            }
        }
        if let Err(err) = body.trailers().await {
            debug!(error = ?err, "abandoned HTTP/2 request trailer drain failed");
        }
    };

    if timeout(idle_timeout, drain).await.is_err() {
        debug!("abandoned HTTP/2 request body drain timed out");
    }
}

fn ensure_h2_read_timer(body: &mut H2RecvBody) {
    // CONNECT tunnels use their shared bidirectional idle policy, not a separate
    // HTTP-body deadline that could close an active tunnel.
    if !matches!(body.kind, H2RecvBodyKind::Request { tunnel: true, .. })
        && body.read_timer.is_none()
    {
        body.read_timer = Some(Box::pin(tokio::time::sleep(body.idle_timeout)));
    }
}

fn poll_h2_idle_timeout<T>(
    body: &mut H2RecvBody,
    cx: &mut Context<'_>,
    message: &'static str,
) -> Poll<Result<Option<T>, BodyError>> {
    if let Some(timer) = body.read_timer.as_mut()
        && timer.as_mut().poll(cx).is_ready()
    {
        body.clear_timer();
        return Poll::Ready(Err(BodyError::new(message)));
    }
    Poll::Pending
}

pub(crate) async fn recv_h2_response_with_interim(
    response: &mut h2::client::ResponseFuture,
) -> Result<(
    Vec<crate::upstream::raw_http1::InterimResponseHead>,
    http::Response<h2::RecvStream>,
)> {
    let mut interim = Vec::new();
    let mut budget =
        qpx_http::protocol::semantics::InterimHeadBudget(super::H2_MAX_HEADER_LIST_SIZE as usize);
    loop {
        enum H2ResponseEvent {
            Informational(http::Response<()>),
            Final(http::Response<h2::RecvStream>),
        }

        // h2 documents that informational responses must be polled before the
        // main response: polling the final future first skips (and discards)
        // any 1xx heads already queued on the stream.
        let event = poll_fn(|cx| match response.poll_informational(cx) {
            Poll::Ready(Some(Ok(response))) => {
                Poll::Ready(Ok(H2ResponseEvent::Informational(response)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(anyhow!(err))),
            Poll::Ready(None) | Poll::Pending => match Pin::new(&mut *response).poll(cx) {
                Poll::Ready(Ok(response)) => Poll::Ready(Ok(H2ResponseEvent::Final(response))),
                Poll::Ready(Err(err)) => Poll::Ready(Err(anyhow!(err))),
                Poll::Pending => Poll::Pending,
            },
        })
        .await?;

        match event {
            H2ResponseEvent::Informational(response) => {
                let status = qpx_http::protocol::semantics::validate_http_status_class(
                    response.status(),
                    "HTTP/2 upstream interim response",
                )?;
                if status == http::StatusCode::SWITCHING_PROTOCOLS {
                    return Err(anyhow!("HTTP/2 upstream must not send 101"));
                }
                budget.charge_fields(response.headers())?;
                let (parts, ()) = response.into_parts();
                interim.push(crate::upstream::raw_http1::InterimResponseHead::new(
                    status,
                    parts.headers,
                ));
            }
            H2ResponseEvent::Final(response) => return Ok((interim, response)),
        }
    }
}
