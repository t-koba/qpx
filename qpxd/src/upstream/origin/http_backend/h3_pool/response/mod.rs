use super::{H3PooledConnection, UploadTaskAbort};
use crate::upstream::raw_http1::InterimResponseHead;
use anyhow::{Result, anyhow};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_h3::RequestRecvStream;
use qpx_http::body::{Body, BodyError, Sender};
use qpx_http::protocol::semantics::join_cookie_fields;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::time::{Duration, timeout};
use tracing::warn;

pub(super) async fn recv_h3_response_with_interim(
    req_recv: &mut RequestRecvStream,
    timeout_dur: Duration,
) -> Result<(Vec<InterimResponseHead>, ::http::Response<()>)> {
    let (interim, response) = timeout(timeout_dur, req_recv.recv_response_with_interim())
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream response timed out"))??;
    let interim = interim
        .into_iter()
        .map(|response| {
            let (parts, ()) = response.into_parts();
            InterimResponseHead::new(parts.status, parts.headers)
        })
        .collect();
    Ok((interim, response))
}

pub(super) fn h3_response_to_owner(
    response: ::http::Response<()>,
    upstream: RequestRecvStream,
    inflight_guard: InflightStreamGuard,
    timeout_dur: Duration,
    upload: Option<UploadTaskAbort>,
) -> Result<OwnerResponse<Body>> {
    let response = own_h3_response_head(response)?;
    let (sender, body) = Body::channel();
    tokio::spawn(relay_h3_response_body(
        upstream,
        inflight_guard,
        timeout_dur,
        upload,
        sender,
    ));
    Ok(response.map_body(|()| body))
}

fn own_h3_response_head(mut response: ::http::Response<()>) -> Result<OwnerResponse<()>> {
    let status = qpx_http::protocol::semantics::validate_http_status_class(
        response.status(),
        "HTTP/3 response",
    )?;
    join_cookie_fields(response.headers_mut())?;
    *response.status_mut() = status;
    *response.version_mut() = http::Version::HTTP_3;
    // The former reconstructed response did not retain library extensions.
    response.extensions_mut().clear();
    Ok(OwnerResponse::from_http(response))
}

async fn relay_h3_response_body(
    mut upstream: RequestRecvStream,
    _inflight_guard: InflightStreamGuard,
    timeout_dur: Duration,
    _upload: Option<UploadTaskAbort>,
    mut sender: Sender,
) {
    // The stream was opened with the head budget. A DATA frame split across
    // packets must get the same idle budget as the wait between frames.
    upstream.set_payload_read_timeout(timeout_dur);
    // RequestRecvStream enforces the declared length before exposing DATA and at FIN.
    loop {
        let read = tokio::select! {
            biased;
            _ = sender.closed() => {
                upstream.abort_message_stream();
                return;
            }
            result = timeout(timeout_dur, upstream.recv_data()) => result,
        };
        let data = match read {
            Ok(Ok(data)) => data,
            Ok(Err(err)) => {
                warn!(error = ?err, "HTTP/3 upstream response body failed");
                fail_h3_response_body(
                    &mut sender,
                    &mut upstream,
                    format!("HTTP/3 upstream response body failed: {err}"),
                );
                return;
            }
            Err(_) => {
                warn!("HTTP/3 upstream response body timed out");
                fail_h3_response_body(
                    &mut sender,
                    &mut upstream,
                    "HTTP/3 upstream response body timed out".to_string(),
                );
                return;
            }
        };
        let Some(chunk) = data else {
            break;
        };
        if sender.send_data(chunk).await.is_err() {
            upstream.abort_message_stream();
            return;
        }
    }
    let trailers = tokio::select! {
        _ = sender.closed() => {
            upstream.abort_message_stream();
            return;
        }
        result = timeout(timeout_dur, upstream.recv_trailers()) => result,
    };
    match trailers {
        Ok(Ok(Some(trailers))) => {
            let _ = sender.send_trailers(trailers).await;
        }
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            warn!(error = ?err, "HTTP/3 upstream trailers failed");
            fail_h3_response_body(
                &mut sender,
                &mut upstream,
                format!("HTTP/3 upstream trailers failed: {err}"),
            );
        }
        Err(_) => {
            warn!("HTTP/3 upstream response trailers timed out");
            fail_h3_response_body(
                &mut sender,
                &mut upstream,
                "HTTP/3 upstream response trailers timed out".to_string(),
            );
        }
    }
}

fn fail_h3_response_body(sender: &mut Sender, upstream: &mut RequestRecvStream, message: String) {
    upstream.abort_message_stream();
    sender.abort_with(BodyError::new(message));
}

pub(super) struct InflightStreamGuard(pub(super) Arc<H3PooledConnection>);

impl InflightStreamGuard {
    pub(super) fn reserve(pooled: Arc<H3PooledConnection>) -> Self {
        pooled.inflight_streams.fetch_add(1, Ordering::Relaxed);
        super::metrics::inflight_opened();
        Self(pooled)
    }
}

impl Drop for InflightStreamGuard {
    fn drop(&mut self) {
        self.0.inflight_streams.fetch_sub(1, Ordering::Relaxed);
        super::metrics::inflight_closed();
        self.0.inflight_below_threshold.notify_waiters();
    }
}

#[cfg(test)]
mod tests;
