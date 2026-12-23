use super::{H3PooledConnection, H3RequestRelayJoin};
use crate::http3::codec::h1_headers_to_http;
use crate::upstream::raw_http1::InterimResponseHead;
use anyhow::{Result, anyhow};
use hyper::{Method, StatusCode};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_h3::RequestRecvStream;
use qpx_http::body::{Body, BodyError, Sender};
use qpx_http::protocol::semantics::response_status_has_no_body;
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
    request_method: &Method,
    upstream: RequestRecvStream,
    inflight_guard: InflightStreamGuard,
    timeout_dur: Duration,
    request_relay: Option<H3RequestRelayJoin>,
) -> Result<OwnerResponse<Body>> {
    let (response, declared_length) = own_h3_response_head(response, request_method)?;
    Ok(response.map_body(|()| {
        body_from_h3_stream(
            upstream,
            inflight_guard,
            timeout_dur,
            request_relay,
            declared_length,
        )
    }))
}

fn own_h3_response_head(
    mut response: ::http::Response<()>,
    request_method: &Method,
) -> Result<(OwnerResponse<()>, Option<u64>)> {
    let status = qpx_http::protocol::semantics::validate_http_status_class(
        response.status(),
        "HTTP/3 response",
    )?;
    let headers = h1_headers_to_http(response.headers())?;
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    *response.version_mut() = http::Version::HTTP_3;
    // The former reconstructed response did not retain library extensions.
    response.extensions_mut().clear();
    let head = OwnerResponse::from_http(response);
    let declared_length = declared_h3_response_body_length(request_method, &head)?;
    Ok((head, declared_length))
}

pub(super) fn declared_h3_response_body_length(
    request_method: &Method,
    head: &OwnerResponse<()>,
) -> Result<Option<u64>> {
    let status = head.status();
    if *request_method == Method::CONNECT && status.is_success() {
        // RFC 9110 §9.3.6: ignore Content-Length for every successful
        // CONNECT response, including when its status is 205.
        return Ok(Some(0));
    }
    let declared = head.headers().declared_content_length()?;
    if status == StatusCode::RESET_CONTENT {
        // 205 forbids content, but unlike HEAD/204/304 its Content-Length
        // describes this message's (empty) content, not a representation.
        if declared.is_some_and(|length| length != 0) {
            return Err(anyhow!(
                "HTTP/3 upstream 205 response has nonzero Content-Length"
            ));
        }
        return Ok(Some(0));
    }
    if *request_method == Method::HEAD || response_status_has_no_body(status, false) {
        Ok(Some(0))
    } else {
        Ok(declared)
    }
}

fn body_from_h3_stream(
    upstream: RequestRecvStream,
    inflight_guard: InflightStreamGuard,
    timeout_dur: Duration,
    request_relay: Option<H3RequestRelayJoin>,
    declared_content_length: Option<u64>,
) -> Body {
    let (sender, body) = Body::channel();
    tokio::spawn(relay_h3_response_body(
        upstream,
        inflight_guard,
        timeout_dur,
        request_relay,
        declared_content_length,
        sender,
    ));
    body
}

async fn relay_h3_response_body(
    mut upstream: RequestRecvStream,
    _inflight_guard: InflightStreamGuard,
    timeout_dur: Duration,
    mut request_relay: Option<H3RequestRelayJoin>,
    declared_content_length: Option<u64>,
    mut sender: Sender,
) {
    let mut received_body_bytes = 0u64;
    loop {
        if sender.is_closed() {
            upstream.abort_message_stream();
            abort_h3_request_relay(request_relay.take());
            return;
        }
        let data = match timeout(timeout_dur, upstream.recv_data()).await {
            Ok(Ok(data)) => data,
            Ok(Err(err)) => {
                warn!(error = ?err, "HTTP/3 upstream response body failed");
                fail_h3_response_body(
                    &mut sender,
                    &mut upstream,
                    request_relay.take(),
                    format!("HTTP/3 upstream response body failed: {err}"),
                );
                return;
            }
            Err(_) => {
                warn!("HTTP/3 upstream response body timed out");
                fail_h3_response_body(
                    &mut sender,
                    &mut upstream,
                    request_relay.take(),
                    "HTTP/3 upstream response body timed out".to_string(),
                );
                return;
            }
        };
        let Some(chunk) = data else {
            break;
        };
        if let Err(err) = record_h3_body_content_length(
            declared_content_length,
            &mut received_body_bytes,
            chunk.len(),
            "response",
        ) {
            warn!(error = ?err, "HTTP/3 upstream response body length mismatch");
            fail_h3_response_body(
                &mut sender,
                &mut upstream,
                request_relay.take(),
                err.to_string(),
            );
            return;
        }
        if sender.send_data(chunk).await.is_err() {
            upstream.abort_message_stream();
            abort_h3_request_relay(request_relay.take());
            return;
        }
    }
    if let Err(err) = enforce_h3_body_content_length_complete(
        declared_content_length,
        received_body_bytes,
        "response",
    ) {
        warn!(error = ?err, "HTTP/3 upstream response body length mismatch");
        fail_h3_response_body(
            &mut sender,
            &mut upstream,
            request_relay.take(),
            err.to_string(),
        );
        return;
    }
    match timeout(timeout_dur, upstream.recv_trailers()).await {
        Ok(Ok(Some(trailers))) => match h1_headers_to_http(&trailers) {
            Ok(trailers) => {
                let _ = sender.send_trailers(trailers).await;
            }
            Err(err) => {
                warn!(error = ?err, "HTTP/3 upstream trailers were invalid");
                sender.abort_with(BodyError::new(err.to_string()));
            }
        },
        Ok(Ok(None)) => {}
        Ok(Err(err)) => {
            warn!(error = ?err, "HTTP/3 upstream trailers failed");
            fail_h3_response_body(
                &mut sender,
                &mut upstream,
                request_relay.take(),
                format!("HTTP/3 upstream trailers failed: {err}"),
            );
            return;
        }
        Err(_) => {
            warn!("HTTP/3 upstream response trailers timed out");
            fail_h3_response_body(
                &mut sender,
                &mut upstream,
                request_relay.take(),
                "HTTP/3 upstream response trailers timed out".to_string(),
            );
            return;
        }
    }
    complete_h3_request_relay(&mut request_relay);
}

fn fail_h3_response_body(
    sender: &mut Sender,
    upstream: &mut RequestRecvStream,
    request_relay: Option<H3RequestRelayJoin>,
    message: String,
) {
    abort_h3_request_relay(request_relay);
    upstream.abort_message_stream();
    sender.abort_with(BodyError::new(message));
}

pub(super) fn record_h3_body_content_length(
    declared_content_length: Option<u64>,
    received_body_bytes: &mut u64,
    next_len: usize,
    direction: &'static str,
) -> Result<()> {
    *received_body_bytes = received_body_bytes
        .checked_add(next_len as u64)
        .ok_or_else(|| anyhow!("HTTP/3 upstream {direction} body length overflow"))?;
    if let Some(declared) = declared_content_length
        && *received_body_bytes > declared
    {
        return Err(anyhow!(
            "HTTP/3 upstream {direction} body exceeds Content-Length: Content-Length={declared}, received={}",
            *received_body_bytes
        ));
    }
    Ok(())
}

pub(super) fn enforce_h3_body_content_length_complete(
    declared_content_length: Option<u64>,
    received_body_bytes: u64,
    direction: &'static str,
) -> Result<()> {
    if let Some(declared) = declared_content_length
        && received_body_bytes != declared
    {
        return Err(anyhow!(
            "HTTP/3 upstream {direction} body length mismatch: Content-Length={declared}, received={received_body_bytes}"
        ));
    }
    Ok(())
}

pub(super) async fn join_h3_request_relay(relay: H3RequestRelayJoin) -> Result<()> {
    relay
        .await
        .map_err(|err| anyhow!("HTTP/3 upstream request body relay task failed: {err}"))?
}

pub(super) fn abort_h3_request_relay(relay: Option<H3RequestRelayJoin>) {
    if let Some(relay) = relay {
        relay.abort();
    }
}

fn complete_h3_request_relay(request_relay: &mut Option<H3RequestRelayJoin>) {
    if request_relay
        .as_ref()
        .is_some_and(|relay| !relay.is_finished())
    {
        abort_h3_request_relay(request_relay.take());
        return;
    }
    request_relay.take();
}

pub(super) struct InflightStreamGuard(Option<Arc<H3PooledConnection>>);

impl InflightStreamGuard {
    pub(super) fn new(pooled: Arc<H3PooledConnection>) -> Self {
        Self(Some(pooled))
    }
}

impl Drop for InflightStreamGuard {
    fn drop(&mut self) {
        if let Some(pooled) = self.0.take() {
            let previous = pooled.inflight_streams.fetch_sub(1, Ordering::Relaxed);
            let current = previous.saturating_sub(1);
            super::metrics::inflight(pooled.origin_label.as_str(), current);
            pooled.inflight_below_threshold.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests;
