use anyhow::{Result, anyhow};
use bytes::BytesMut;
use hyper::{Request, StatusCode};
use qpx_core::http_message::Response as OwnerResponse;
// Keep raw HTTP/1 on qpx-core's shared Content-Length parser.
use qpx_core::http_content_length::declared_content_length as parse_declared_content_length;
use qpx_core::tls::UpstreamCertificateInfo;
use qpx_http::body::Body;
use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use tokio::io::ReadBuf;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;

mod body;
mod interim;
mod interim_sink;
mod io;
mod raw_head;
mod request;
mod response;
#[cfg(test)]
mod tests;

use crate::http::codec::h1_common::Http1ReadLimits;
#[cfg(test)]
use crate::http::codec::h1_common::MAX_HEADER_BYTES;
pub(crate) use request::{
    BodylessHttp1Request, classify_bodyless_http1_request, serialize_bodyless_http1_request,
};

const INITIAL_READ_BUF_SIZE: usize = 2 * 1024;
pub(crate) const READ_BUF_SIZE: usize = 512 * 1024;
const MAX_EMITTED_BODY_FRAME_SIZE: usize = READ_BUF_SIZE;
/// Raw HTTP/1 response-body and request-write idle fallback for paths without
/// a plan timeout; deployment policy is passed in by callers (see
/// `runtime::DEFAULT_IDLE_TIMEOUT`).
pub(crate) const RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT: tokio::time::Duration =
    crate::runtime::DEFAULT_IDLE_TIMEOUT;

#[derive(Debug)]
pub(crate) struct UpstreamConnectionClosed;

impl fmt::Display for UpstreamConnectionClosed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("upstream connection closed unexpectedly")
    }
}

impl std::error::Error for UpstreamConnectionClosed {}

pub(crate) use raw_head::{RawHttp1BodyFraming, RawHttp1ResponseHead};

pub(crate) use interim::InterimResponseHead;
pub(crate) use interim_sink::InterimResponseSink;

pub(crate) struct Http1ResponseWithInterim {
    pub(crate) interim: Vec<InterimResponseHead>,
    pub(crate) response: OwnerResponse<Body>,
    pub(crate) upstream_cert: Option<UpstreamCertificateInfo>,
    pub(crate) response_finalized: bool,
}

pub(crate) struct RawHttp1ResponseRelay<S> {
    pub(crate) interim: Vec<InterimResponseHead>,
    pub(crate) raw: Arc<RawHttp1ResponseHead>,
    pub(crate) max_header_bytes: usize,
    pub(crate) response_body_read_timeout: tokio::time::Duration,
    pub(crate) stream: Option<S>,
    pub(crate) read_buf: BytesMut,
    pub(crate) write_buf: BytesMut,
    pub(crate) recycler: Option<Http1ConnectionRecycler<S>>,
    pub(crate) active_permit: Option<OwnedSemaphorePermit>,
}

#[derive(Clone, Copy)]
pub(crate) struct RawHttp1ResponseContext<'a> {
    request_method: &'a http::Method,
    request_version: http::Version,
    proxy_name: &'a str,
    max_header_bytes: usize,
}

impl<'a> RawHttp1ResponseContext<'a> {
    pub(crate) fn new(
        request_method: &'a http::Method,
        request_version: http::Version,
        proxy_name: &'a str,
        max_header_bytes: usize,
    ) -> Self {
        Self {
            request_method,
            request_version,
            proxy_name,
            max_header_bytes,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RawHttp1RequestContext<'a> {
    pub(crate) request_version: http::Version,
    pub(crate) proxy_name: &'a str,
    pub(crate) write_idle_timeout: tokio::time::Duration,
}

impl<'a> RawHttp1RequestContext<'a> {
    pub(crate) fn new(
        request_version: http::Version,
        proxy_name: &'a str,
        write_idle_timeout: tokio::time::Duration,
    ) -> Self {
        Self {
            request_version,
            proxy_name,
            write_idle_timeout,
        }
    }
}

pub(crate) struct ReusableRawHttp1Connection<S> {
    pub(crate) stream: S,
    pub(crate) read_buf: BytesMut,
    pub(crate) write_buf: BytesMut,
}

pub(crate) fn retain_active_permit(body: &mut Body, permit: Option<OwnedSemaphorePermit>) {
    let Some(permit) = permit else {
        return;
    };
    if body.is_materialized() {
        return;
    }
    body.retain_semaphore_permit(permit);
}

pub(crate) struct SerializedHttp1HeadSendError {
    error: anyhow::Error,
    write_buf: BytesMut,
}

impl SerializedHttp1HeadSendError {
    pub(crate) fn into_parts(self) -> (anyhow::Error, BytesMut) {
        (self.error, self.write_buf)
    }
}

impl<S> RawHttp1ResponseRelay<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub(crate) fn status(&self) -> StatusCode {
        self.raw.status()
    }

    pub(crate) fn content_length(&self) -> Option<u64> {
        match self.raw.framing() {
            RawHttp1BodyFraming::Empty => Some(0),
            RawHttp1BodyFraming::ContentLength(length) => Some(length),
            RawHttp1BodyFraming::Chunked | RawHttp1BodyFraming::CloseDelimited => None,
        }
    }

    pub(crate) fn take_reusable_connection(&mut self) -> Option<ReusableRawHttp1Connection<S>> {
        if !self.read_buf.is_empty() || !self.raw.upstream_keep_alive() {
            return None;
        }
        Some(ReusableRawHttp1Connection {
            stream: self.stream.take()?,
            read_buf: std::mem::take(&mut self.read_buf),
            write_buf: std::mem::take(&mut self.write_buf),
        })
    }

    pub(crate) fn supports_direct_relay(&self, max_response_body_bytes: usize) -> bool {
        self.raw.status() != StatusCode::SWITCHING_PROTOCOLS
            && match self.raw.framing() {
                RawHttp1BodyFraming::Empty => true,
                RawHttp1BodyFraming::ContentLength(length) => {
                    length <= max_response_body_bytes as u64
                }
                RawHttp1BodyFraming::Chunked | RawHttp1BodyFraming::CloseDelimited => false,
            }
    }

    pub(crate) fn finalize(&mut self, proxy_name: &str) {
        if self.raw.is_finalized() {
            return;
        }
        Arc::make_mut(&mut self.raw).finalize(proxy_name);
    }

    pub(crate) fn into_http_response(self) -> Result<Http1ResponseWithInterim> {
        self.into_http_response_inner(false, MAX_EMITTED_BODY_FRAME_SIZE)
    }

    pub(crate) fn into_materialized_http_response(
        self,
        max_body_frame_size: usize,
    ) -> Result<Http1ResponseWithInterim> {
        self.into_http_response_inner(true, max_body_frame_size)
    }

    fn into_http_response_inner(
        self,
        materialize_headers: bool,
        max_body_frame_size: usize,
    ) -> Result<Http1ResponseWithInterim> {
        let Self {
            interim,
            raw,
            response_body_read_timeout,
            max_header_bytes,
            stream,
            read_buf,
            write_buf,
            recycler,
            active_permit,
        } = self;
        let stream = stream.ok_or_else(|| anyhow!("raw HTTP/1 relay stream is unavailable"))?;
        let headers = materialize_headers
            .then(|| raw.materialized_headers())
            .transpose()?;
        let mut response = response::build_raw_response_inner(
            stream,
            raw,
            read_buf,
            write_buf,
            recycler,
            response::RawResponseBuildOptions {
                materialized_headers: headers,
                max_body_frame_size,
                read_limits: Http1ReadLimits::new(response_body_read_timeout, max_header_bytes),
            },
        );
        retain_active_permit(response.body_mut(), active_permit);
        Ok(Http1ResponseWithInterim {
            interim,
            response: OwnerResponse::from_http(response),
            upstream_cert: None,
            response_finalized: materialize_headers,
        })
    }
}

pub(crate) trait Http1RecycleTarget<S>: Send + Sync {
    fn recycle(&self, stream: S, read_buf: BytesMut, write_buf: BytesMut);
}

impl<S, F> Http1RecycleTarget<S> for F
where
    F: Fn(S, BytesMut, BytesMut) + Send + Sync,
{
    fn recycle(&self, stream: S, read_buf: BytesMut, write_buf: BytesMut) {
        self(stream, read_buf, write_buf);
    }
}

pub(crate) struct Http1ConnectionRecycler<S> {
    target: Arc<dyn Http1RecycleTarget<S>>,
}

impl<S> Clone for Http1ConnectionRecycler<S> {
    fn clone(&self) -> Self {
        Self {
            target: Arc::clone(&self.target),
        }
    }
}

impl<S> Http1ConnectionRecycler<S> {
    pub(crate) fn new<F>(recycle: F) -> Self
    where
        F: Fn(S, BytesMut, BytesMut) + Send + Sync + 'static,
    {
        Self {
            target: Arc::new(recycle),
        }
    }

    pub(crate) fn recycle(&self, stream: S, read_buf: BytesMut, write_buf: BytesMut) {
        self.target.recycle(stream, read_buf, write_buf);
    }
}

#[derive(Clone, Copy)]
struct Http1ExchangeTimeouts {
    head_idle: tokio::time::Duration,
    request_write_idle: tokio::time::Duration,
    response_body: Http1ReadLimits,
}

pub(crate) async fn idle_connection_closed_or_dirty<S>(stream: &mut S) -> bool
where
    S: AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    let mut read_buf = ReadBuf::new(&mut byte);
    // A poll cancelled for cooperative-budget exhaustion is not a quiet
    // stream: report only a real Pending from the socket as reusable.
    tokio::task::unconstrained(poll_fn(|cx| {
        match Pin::new(&mut *stream).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(true),
            Poll::Ready(Err(_)) => Poll::Ready(true),
            Poll::Pending => Poll::Ready(false),
        }
    }))
    .await
}

pub(crate) async fn send_http1_request_with_interim<S>(
    max_header_bytes: usize,
    stream: S,
    req: Request<Body>,
    head_idle_timeout: tokio::time::Duration,
    response_body_read_timeout: tokio::time::Duration,
) -> Result<Http1ResponseWithInterim>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    send_http1_request_with_interim_inner(
        stream,
        BytesMut::with_capacity(INITIAL_READ_BUF_SIZE),
        BytesMut::with_capacity(512),
        req,
        Http1ExchangeTimeouts {
            head_idle: head_idle_timeout,
            request_write_idle: head_idle_timeout,
            response_body: Http1ReadLimits::new(response_body_read_timeout, max_header_bytes),
        },
        None,
    )
    .await
}

pub(crate) async fn send_http1_request_with_interim_reusable_with_response_body_timeout<S>(
    stream: S,
    read_buf: BytesMut,
    write_buf: BytesMut,
    req: Request<Body>,
    recycler: Http1ConnectionRecycler<S>,
    request_write_idle_timeout: tokio::time::Duration,
    response_body: Http1ReadLimits,
) -> Result<Http1ResponseWithInterim>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    send_http1_request_with_interim_inner(
        stream,
        read_buf,
        write_buf,
        req,
        Http1ExchangeTimeouts {
            head_idle: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            request_write_idle: request_write_idle_timeout,
            response_body,
        },
        Some(recycler),
    )
    .await
}

pub(crate) async fn send_prepared_http1_head_with_interim_reusable_raw_response_under_external_deadline<
    S,
>(
    mut stream: S,
    read_buf: BytesMut,
    write_buf: BytesMut,
    request_head: &[u8],
    response_context: RawHttp1ResponseContext<'_>,
    recycler: Option<Http1ConnectionRecycler<S>>,
    interim_sink: Option<&mut InterimResponseSink>,
) -> Result<RawHttp1ResponseRelay<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream.write_all(request_head).await?;
    // The reverse raw path wraps the full upstream exchange in the route deadline.
    // A second timer for the same response-head wait only adds per-request work.
    let (interim, final_head, buffered_body) =
        response::read_finalized_raw_response_head_with_interim(
            &mut stream,
            read_buf,
            response_context,
            response::RawResponseHeadDeadline::CallerManaged,
            interim_sink,
        )
        .await?;
    Ok(RawHttp1ResponseRelay {
        interim,
        raw: final_head,
        max_header_bytes: response_context.max_header_bytes,
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(stream),
        read_buf: buffered_body,
        write_buf,
        recycler,
        active_permit: None,
    })
}

pub(crate) async fn send_serialized_http1_head_with_interim_reusable_raw_response<S>(
    mut stream: S,
    read_buf: BytesMut,
    mut write_buf: BytesMut,
    response_context: RawHttp1ResponseContext<'_>,
    recycler: Http1ConnectionRecycler<S>,
) -> std::result::Result<RawHttp1ResponseRelay<S>, SerializedHttp1HeadSendError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Err(error) = stream.write_all(&write_buf).await {
        return Err(SerializedHttp1HeadSendError {
            error: error.into(),
            write_buf,
        });
    }
    // The reverse fast path wraps this entire operation in the route deadline.
    // Avoid registering a second timer for the same response-head wait.
    let result = response::read_finalized_raw_response_head_with_interim(
        &mut stream,
        read_buf,
        response_context,
        response::RawResponseHeadDeadline::CallerManaged,
        None,
    )
    .await;
    let (interim, final_head, buffered_body) = match result {
        Ok(response) => response,
        Err(error) => {
            return Err(SerializedHttp1HeadSendError { error, write_buf });
        }
    };
    write_buf.clear();
    Ok(RawHttp1ResponseRelay {
        interim,
        raw: final_head,
        max_header_bytes: response_context.max_header_bytes,
        response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
        stream: Some(stream),
        read_buf: buffered_body,
        write_buf,
        recycler: Some(recycler),
        active_permit: None,
    })
}

async fn send_http1_request_with_interim_inner<S>(
    stream: S,
    read_buf: BytesMut,
    mut write_buf: BytesMut,
    req: Request<Body>,
    timeouts: Http1ExchangeTimeouts,
    recycler: Option<Http1ConnectionRecycler<S>>,
) -> Result<Http1ResponseWithInterim>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request_method = req.method().clone();
    let (mut read_stream, mut write_stream) = tokio::io::split(stream);
    let (interim, final_head, buffered_body, request_write_completed) = {
        let write_request = request::write_http1_request(
            &mut write_stream,
            req,
            &mut write_buf,
            timeouts.request_write_idle,
        );
        // The reader starts its per-read idle timeout only when this writer
        // signals completion, while still observing any earlier final response.
        let (request_write_complete_tx, request_write_complete_rx) =
            tokio::sync::oneshot::channel();
        let read_response = response::read_response_head_with_interim(
            &mut read_stream,
            read_buf,
            &request_method,
            timeouts.head_idle,
            timeouts.response_body.max_header_bytes,
            Some(request_write_complete_rx),
        );
        tokio::pin!(write_request);
        tokio::pin!(read_response);
        tokio::select! {
            biased;
            write_result = &mut write_request => match write_result {
                Ok(()) => {
                    let _ = request_write_complete_tx.send(());
                    let (interim, final_head, buffered_body) = read_response.await?;
                    (interim, final_head, buffered_body, true)
                }
                Err(write_error) if write_error.is::<std::io::Error>() => {
                    let _ = request_write_complete_tx.send(());
                    match read_response.await {
                        Ok((interim, final_head, buffered_body)) => {
                            (interim, final_head, buffered_body, false)
                        }
                        Err(_) => return Err(write_error),
                    }
                }
                Err(write_error) => return Err(write_error),
            },
            response_result = &mut read_response => {
                let (interim, final_head, buffered_body) = response_result?;
                (interim, final_head, buffered_body, false)
            }
        }
    };
    let stream = read_stream.unsplit(write_stream);
    let recycler =
        recycler.filter(|_| request_write_completed && request_method != http::Method::CONNECT);
    let response = response::build_response_with_timeout(
        stream,
        final_head,
        buffered_body,
        write_buf,
        recycler,
        timeouts.response_body,
    );
    Ok(Http1ResponseWithInterim {
        interim,
        response: OwnerResponse::from_http(response),
        upstream_cert: None,
        response_finalized: false,
    })
}

pub(crate) async fn send_http1_request_with_interim_reusable_raw_response<S>(
    mut stream: S,
    read_buf: BytesMut,
    mut write_buf: BytesMut,
    req: Request<Body>,
    request_context: RawHttp1RequestContext<'_>,
    recycler: Http1ConnectionRecycler<S>,
    max_header_bytes: usize,
) -> Result<Http1ResponseWithInterim>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request_method = req.method().clone();
    request::write_prepared_bodyless_http1_request(
        &mut stream,
        req,
        &mut write_buf,
        request_context.write_idle_timeout,
    )
    .await?;
    let (interim, final_head, buffered_body) =
        response::read_finalized_raw_response_head_with_interim(
            &mut stream,
            read_buf,
            RawHttp1ResponseContext::new(
                &request_method,
                request_context.request_version,
                request_context.proxy_name,
                max_header_bytes,
            ),
            response::RawResponseHeadDeadline::PerReadIdleTimeout,
            None,
        )
        .await?;
    let response = response::build_raw_response(
        max_header_bytes,
        stream,
        final_head,
        buffered_body,
        write_buf,
        Some(recycler),
    );
    Ok(Http1ResponseWithInterim {
        interim,
        response: OwnerResponse::from_http(response),
        upstream_cert: None,
        response_finalized: false,
    })
}
