use crate::upstream::pool::ConnectionPool;
use anyhow::{Result, anyhow};
use hyper::{Response, StatusCode};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use qpx_core::config::ActionConfig;
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

/// Trims only HTTP optional whitespace (SP and HTAB).
pub(crate) fn trim_http_ows(value: &str) -> &str {
    let (start, end) = http_ows_bounds(value.as_bytes());
    &value[start..end]
}

/// Counts the bytes left after trimming HTTP optional whitespace.
#[cfg(test)]
pub(crate) fn trim_http_ows_len(value: &[u8]) -> usize {
    let (start, end) = http_ows_bounds(value);
    end - start
}

fn http_ows_bounds(value: &[u8]) -> (usize, usize) {
    let start = value
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index + 1);
    (start, end)
}

pub(crate) fn blocked_response(message: &str) -> qpx_core::http_message::Response<Body> {
    forbidden_response(message)
}

pub(crate) fn forbidden_response(message: &str) -> qpx_core::http_message::Response<Body> {
    let mut response = qpx_core::http_message::Response::new(Body::from(message.to_owned()));
    *response.status_mut() = StatusCode::FORBIDDEN;
    response
}

pub(crate) fn bad_request_response(message: impl Into<String>) -> OwnerResponse<Body> {
    let mut response = OwnerResponse::new(Body::from(message.into()));
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

pub(crate) fn connect_established_response() -> OwnerResponse<Body> {
    let mut response = OwnerResponse::new(Body::empty());
    *response.status_mut() = StatusCode::OK;
    qpx_http::protocol::semantics::strip_message_body_headers(response.headers_mut());
    response
}

pub(crate) fn too_many_requests_response(retry_after: Option<Duration>) -> OwnerResponse<Body> {
    let mut response = OwnerResponse::new(Body::from("too many requests"));
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    if let Ok(name) = http::header::CONTENT_TYPE.try_into() {
        response.headers_mut().insert(
            name,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    if let Some(retry_after) = retry_after {
        let secs = retry_after.as_secs().max(1);
        if let (Ok(name), Ok(value)) = (
            http::header::RETRY_AFTER.try_into(),
            http::HeaderValue::from_str(&secs.to_string()),
        ) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

pub(crate) fn http_version_label(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2",
        http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

/// hyper rejects a connection buffer smaller than its 8 KiB initial buffer.
const SHARED_HTTP_CLIENT_MIN_BUF_SIZE: usize = 8 * 1024;

/// Shared HTTP/1 client for one header limit.
///
/// hyper-util's legacy builder exposes no `max_header_size`, but an unset
/// header limit falls back to the connection buffer bound, so
/// `http1_max_buf_size` is the available way to make the configured HTTP/1
/// header limit govern this client. The client is rebuilt when the configured
/// limit changes (config reload).
pub(crate) fn shared_http_client(max_header_bytes: usize) -> Client<HttpConnector, Body> {
    type Cached = (usize, Client<HttpConnector, Body>);
    static CLIENT: OnceLock<RwLock<Option<Cached>>> = OnceLock::new();
    let cache = CLIENT.get_or_init(|| RwLock::new(None));
    // A panic while holding the cache lock cannot corrupt the cached client, so
    // a poisoned lock is recovered rather than failing the request.
    let read = cache
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((limit, client)) = read.as_ref()
        && *limit == max_header_bytes
    {
        return client.clone();
    }
    drop(read);
    let mut slot = cache
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((limit, client)) = slot.as_ref()
        && *limit == max_header_bytes
    {
        return client.clone();
    }
    let client = Client::builder(TokioExecutor::new())
        .http1_max_buf_size(max_header_bytes.max(SHARED_HTTP_CLIENT_MIN_BUF_SIZE))
        .build(HttpConnector::new());
    *slot = Some((max_header_bytes, client.clone()));
    client
}

pub(crate) async fn request_with_shared_client(
    mut req: http::Request<Body>,
    max_header_bytes: usize,
) -> Result<Response<Body>, hyper_util::client::legacy::Error> {
    qpx_core::http_content_length::canonicalize_content_length(req.headers_mut());
    Ok(shared_http_client(max_header_bytes)
        .request(req)
        .await?
        .map(Body::from))
}

pub(crate) fn resolve_named_upstream(
    action: &ActionConfig,
    state: &Arc<crate::runtime::RuntimeState>,
    listener_upstream_proxy: Option<&str>,
) -> Result<Option<crate::upstream::pool::ResolvedUpstreamProxy>> {
    if matches!(action.kind, qpx_core::config::ActionKind::Direct) {
        return Ok(None);
    }

    if let Some(upstream_name) = action.upstream.as_deref().or(listener_upstream_proxy) {
        if upstream_name.contains("://") {
            return Ok(Some(crate::upstream::pool::ResolvedUpstreamProxy::direct(
                upstream_name,
            )?));
        }
        // Keep validation and runtime behavior aligned: bare "host:port" (and "[::1]:port")
        // is treated as a direct upstream proxy endpoint.
        if (upstream_name.contains(':') || upstream_name.starts_with('['))
            && upstream_name.parse::<http::uri::Authority>().is_ok()
        {
            let direct = if upstream_name.contains('@') {
                format!("http://{}", upstream_name)
            } else {
                upstream_name.to_string()
            };
            return Ok(Some(crate::upstream::pool::ResolvedUpstreamProxy::direct(
                direct.as_str(),
            )?));
        }
        if let Some(cluster) = state.resources.upstream_proxies.get(upstream_name) {
            return Ok(Some(cluster.acquire_connection(())?));
        }
        return Err(anyhow!(
            "unknown upstream reference: {} (define it in top-level upstreams[])",
            upstream_name
        ));
    }

    match action.kind {
        qpx_core::config::ActionKind::Proxy | qpx_core::config::ActionKind::Tunnel => Err(anyhow!(
            "{:?} action requires an upstream reference (set action.upstream or forward_edges[].upstream_proxy)",
            action.kind
        )),
        // Inspect can be direct (e.g. transparent/forward MITM); upstream proxy chaining remains optional.
        qpx_core::config::ActionKind::Inspect => Ok(None),
        qpx_core::config::ActionKind::Direct
        | qpx_core::config::ActionKind::Block
        | qpx_core::config::ActionKind::Respond => Ok(None),
    }
}

#[cfg(test)]
mod tests;
