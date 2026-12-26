use super::{HttpOriginOptions, OriginEndpoint, UploadTaskAbort};
use crate::http::codec::h2::parse_declared_content_length;
use crate::http::protocol::l7::prepare_request_with_headers_in_place;
use crate::http3::codec::http_headers_to_h1;
use crate::http3::quic::{
    build_h3_client_config, enforce_h3_connection_trust, extract_h3_connection_certificate_info,
    upstream_client_bind_addr,
};
use anyhow::{Result, anyhow};
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use qpx_h3::{ClientRequestStream, ClientSession, RequestSendStream, Settings};
use qpx_http::body::Body;
use qpx_http::protocol::semantics::validate_request_trailers;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::net::lookup_host;
use tokio::sync::{Mutex, Notify};
use tokio::time::{Duration, Instant, timeout};

mod alt_svc;
mod metrics;
mod pool;
mod response;

pub(super) use self::alt_svc::{
    cached_alt_svc_h3_endpoint, forget_alt_svc_h3_endpoint, record_h3_alt_svc,
    request_can_use_alt_svc_h3,
};

use self::response::{InflightStreamGuard, h3_response_to_owner, recv_h3_response_with_interim};

const DEFAULT_MAX_CONNECTIONS_PER_ORIGIN: usize = 4;
const DEFAULT_MAX_INFLIGHT_STREAMS_PER_CONNECTION: usize = 128;
const H3_ORIGIN_POOL_SHARDS: usize = 64;
const MAX_H3_ORIGIN_POOL_KEYS: usize = 1024;

type H3ClientRequestStream = ClientRequestStream;
type H3ClientSendStream = RequestSendStream;

pub(crate) struct H3OriginPool {
    shards: Vec<H3OriginPoolShard>,
    max_connections_per_origin: AtomicUsize,
    max_inflight_streams_per_connection: AtomicUsize,
    max_connection_age_ms: AtomicU64,
    pooled_connection_count: AtomicUsize,
}

struct H3OriginPoolShard {
    connections: Mutex<HashMap<OriginKey, H3OriginEntry>>,
    connecting: crate::pool::SingleFlight<OriginKey>,
}

#[derive(Default)]
struct H3OriginEntry {
    connections: Vec<Arc<H3PooledConnection>>,
    cursor: usize,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct OriginKey {
    connect_authority: String,
    connect_addrs: Option<std::sync::Arc<[std::net::SocketAddr]>>,
    server_name: String,
    trust_key: Option<String>,
    verify_upstream_cert: bool,
}

struct H3PooledConnection {
    session: ClientSession,
    inflight_streams: AtomicUsize,
    inflight_below_threshold: Notify,
    created_at: Instant,
    upstream_cert: UpstreamCertificateInfo,
    _endpoint: quinn::Endpoint,
}

/// Sentinel for "no upstream pooled-connection age cap" (`None`).
pub(super) const H3_MAX_CONNECTION_AGE_UNSET_MILLIS: u64 = u64::MAX;

pub(super) fn h3_max_connection_age(pool: &H3OriginPool) -> Option<Duration> {
    let millis = pool.max_connection_age_ms.load(Ordering::Relaxed);
    (millis != H3_MAX_CONNECTION_AGE_UNSET_MILLIS).then(|| Duration::from_millis(millis))
}

pub(super) fn h3_connection_expired(created_at: Instant, max_age: Option<Duration>) -> bool {
    max_age.is_some_and(|max| created_at.elapsed() >= max)
}

impl H3OriginPool {
    fn pooled_connections_removed(&self, count: usize) {
        if count > 0 {
            self.pooled_connection_count
                .fetch_sub(count, Ordering::Relaxed);
            metrics::connections_closed(count);
        }
    }

    pub(crate) fn set_limits(
        &self,
        max_connections_per_origin: usize,
        max_inflight_streams_per_connection: usize,
    ) {
        self.max_connections_per_origin
            .store(max_connections_per_origin.max(1), Ordering::Relaxed);
        self.max_inflight_streams_per_connection.store(
            max_inflight_streams_per_connection.max(1),
            Ordering::Relaxed,
        );
    }

    pub(crate) fn set_max_connection_age(&self, max_age: Option<Duration>) {
        let millis = max_age.map(|age| {
            u64::try_from(age.as_millis()).unwrap_or(H3_MAX_CONNECTION_AGE_UNSET_MILLIS - 1)
        });
        self.max_connection_age_ms.store(
            millis.unwrap_or(H3_MAX_CONNECTION_AGE_UNSET_MILLIS),
            Ordering::Relaxed,
        );
    }

    pub(crate) fn max_connection_age(&self) -> Option<Duration> {
        h3_max_connection_age(self)
    }

    pub(crate) fn max_connections_per_origin(&self) -> usize {
        self.max_connections_per_origin.load(Ordering::Relaxed)
    }

    pub(crate) fn max_inflight_streams_per_connection(&self) -> usize {
        self.max_inflight_streams_per_connection
            .load(Ordering::Relaxed)
    }
}

impl Drop for H3OriginPool {
    fn drop(&mut self) {
        let remaining = self.pooled_connection_count.swap(0, Ordering::Relaxed);
        metrics::connections_closed(remaining);
    }
}

impl H3PooledConnection {
    async fn open_request(
        &self,
        request: ::http::Request<()>,
        timeout_dur: Duration,
    ) -> Result<H3ClientRequestStream> {
        let started = Instant::now();
        let result = self
            .session
            .open_request_stream(request, timeout_dur)
            .await
            .map_err(anyhow::Error::from);
        metrics::request_open(
            started.elapsed(),
            if result.is_ok() { "success" } else { "error" },
        );
        result
    }

    async fn wait_for_inflight_below(&self, threshold: usize, timeout_dur: Duration) -> bool {
        timeout(
            timeout_dur,
            wait_until_notified(&self.inflight_below_threshold, || {
                self.inflight_streams.load(Ordering::Relaxed) < threshold
            }),
        )
        .await
        .is_ok()
    }
}

/// Capacity-wait bound for a saturated pooled connection: the sooner of
/// the remaining checkout timeout and the remaining age of the waited
/// connection. Zero when either budget is already spent. `None` max age
/// reduces to the remaining checkout timeout.
fn h3_saturated_wait_duration(
    waited: &H3PooledConnection,
    max_age: Option<Duration>,
    overall_deadline: Instant,
    now: Instant,
) -> Duration {
    let remaining_checkout = overall_deadline.saturating_duration_since(now);
    match max_age {
        Some(max) => {
            let age_deadline = waited.created_at + max;
            remaining_checkout.min(age_deadline.saturating_duration_since(now))
        }
        None => remaining_checkout,
    }
}

async fn wait_until_notified(notify: &Notify, mut ready: impl FnMut() -> bool) {
    loop {
        // Install the wait first: a capacity release between the check and the
        // wait would otherwise be lost and strand this checkout until timeout.
        let notified = notify.notified();
        if ready() {
            return;
        }
        notified.await;
    }
}

fn origin_key(
    origin: &OriginEndpoint,
    trust: Option<&CompiledUpstreamTlsTrust>,
    verify_upstream_cert: bool,
) -> Result<OriginKey> {
    Ok(OriginKey {
        connect_authority: origin.connect_authority(origin.default_port_hint())?,
        connect_addrs: origin.connect_addrs().map(Arc::from),
        server_name: origin.tls_server_name()?,
        trust_key: trust.map(CompiledUpstreamTlsTrust::pool_key),
        verify_upstream_cert,
    })
}

/// Check fresh QUIC connectivity without consuming traffic pool capacity.
pub(crate) async fn probe_h3_origin(
    origin: &OriginEndpoint,
    trust: Option<&CompiledUpstreamTlsTrust>,
    method: http::Method,
    path: &str,
    budget: Duration,
) -> Result<http::StatusCode> {
    let key = origin_key(origin, trust, true)?;
    let conn = connect_h3_origin(&key, trust, Instant::now() + budget).await?;
    probe_status(&conn.session, origin, method, path, budget).await
}

async fn probe_status(
    session: &ClientSession,
    origin: &OriginEndpoint,
    method: http::Method,
    path: &str,
    budget: Duration,
) -> Result<http::StatusCode> {
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(origin.host_header_authority(origin.default_port_hint())?)
        .path_and_query(path)
        .build()?;
    let request = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_3)
        .body(())?;
    let stream = session.open_request_stream(request, budget).await?;
    let (mut send, mut recv) = stream.request_stream.split();
    send.finish().await?;
    let (_, response) = recv.recv_response_with_interim().await?;
    Ok(response.status())
}

pub(super) async fn proxy_h3_origin(
    pool: &H3OriginPool,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    verify_upstream_cert: bool,
    options: HttpOriginOptions<'_>,
) -> Result<crate::upstream::raw_http1::Http1ResponseWithInterim> {
    let timeout_dur = options.timeout;
    let request_method = req.method().clone();
    let host_authority = origin.host_header_authority(origin.default_port_hint())?;
    let key = origin_key(origin, trust, verify_upstream_cert)?;
    let pooled = pool.acquire(key, trust, timeout_dur).await?;
    let inflight_guard = InflightStreamGuard::new(pooled.clone());

    let (request, body, declared_request_length) =
        prepare_h3_origin_request(req, host_authority.as_str(), proxy_name)?;
    let req_stream = pooled.open_request(request, timeout_dur).await?;
    let (mut req_send, mut req_recv) = req_stream.request_stream.split();
    let upload = tokio::spawn(async move {
        stream_h3_request_body(&mut req_send, body, declared_request_length, timeout_dur).await
    });
    let ((interim, response), upload_abort) = super::response_during_upload(
        upload,
        recv_h3_response_with_interim(&mut req_recv, timeout_dur),
    )
    .await?;
    let response = h3_response_to_owner(
        response,
        &request_method,
        req_recv,
        inflight_guard,
        options.response_body_read_timeout,
        upload_abort,
    )?;
    Ok(crate::upstream::raw_http1::Http1ResponseWithInterim {
        interim,
        response,
        upstream_cert: Some(pooled.upstream_cert.clone()),
        response_finalized: false,
    })
}

pub(super) fn alt_svc_request(
    req: &OwnerRequest<Body>,
    alternative: &OriginEndpoint,
) -> Result<OwnerRequest<Body>> {
    let mut out = OwnerRequest::new(Body::empty());
    *out.method_mut() = req.method().clone();
    *out.uri_mut() = req.uri().clone();
    *out.version_mut() = req.version();
    *out.headers_mut() = req.headers().clone();
    let authority = alternative.connect_authority_ref(443)?;
    out.headers_mut().insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("alt-used")?,
        http::HeaderValue::from_str(&authority)?,
    );
    *out.extensions_mut() = req.extensions().clone();
    Ok(out)
}

fn h3_dial_remaining(deadline: Instant, now: Instant) -> Duration {
    deadline.saturating_duration_since(now)
}

fn h3_dial_phase_remaining(deadline: Instant, timeout_message: &'static str) -> Result<Duration> {
    let remaining = h3_dial_remaining(deadline, Instant::now());
    if remaining.is_zero() {
        return Err(anyhow!(timeout_message));
    }
    Ok(remaining)
}

/// Runs one dial phase bounded by what remains of the shared checkout
/// deadline. Every phase of `connect_h3_origin` goes through here, so time
/// consumed by earlier phases (or by pool waits before dialing) reduces the
/// budget of later ones instead of restarting it.
async fn h3_dial_phase<T, E>(
    deadline: Instant,
    timeout_message: &'static str,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T>
where
    E: std::error::Error + Send + Sync + 'static,
{
    let remaining = h3_dial_phase_remaining(deadline, timeout_message)?;
    timeout(remaining, future)
        .await
        .map_err(|_| anyhow!(timeout_message))?
        .map_err(anyhow::Error::from)
}

/// Dials the origin, trying every address the authority resolves to.
///
/// A first address that fails quickly (an unreachable address family, a
/// refused port) must not hide one that serves, so the next address is tried
/// while the shared deadline still has time; an attempt that consumes the
/// deadline is final and its error is returned.
async fn connect_h3_origin(
    key: &OriginKey,
    trust: Option<&CompiledUpstreamTlsTrust>,
    deadline: Instant,
) -> Result<H3PooledConnection> {
    let addresses = match key.connect_addrs.as_deref() {
        Some(addrs) => addrs.to_vec(),
        None => h3_dial_phase(
            deadline,
            "HTTP/3 upstream DNS resolution timed out",
            lookup_host(key.connect_authority.as_str()),
        )
        .await?
        .collect::<Vec<_>>(),
    };
    match qpx_core::dial::connect_first_staggered(
        addresses,
        qpx_core::dial::CONNECTION_ATTEMPT_DELAY,
        deadline,
        |upstream_addr| connect_h3_origin_at(key, trust, upstream_addr, deadline),
    )
    .await
    {
        Ok(connection) => Ok(connection),
        Err(qpx_core::dial::DialError::Failed(error)) => Err(error),
        Err(qpx_core::dial::DialError::TimedOut(error)) => Err(anyhow::Error::new(error)),
        Err(qpx_core::dial::DialError::NoAddress) => Err(anyhow!("no address to connect to")),
    }
}

async fn connect_h3_origin_at(
    key: &OriginKey,
    trust: Option<&CompiledUpstreamTlsTrust>,
    upstream_addr: SocketAddr,
    deadline: Instant,
) -> Result<H3PooledConnection> {
    let bind_addr = upstream_client_bind_addr(upstream_addr);
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(build_h3_client_config(key.verify_upstream_cert, trust)?);
    let connection = h3_dial_phase(
        deadline,
        "HTTP/3 upstream connect timed out",
        endpoint.connect(upstream_addr, key.server_name.as_str())?,
    )
    .await?;
    let upstream_cert = extract_h3_connection_certificate_info(&connection);
    enforce_h3_connection_trust(&connection, key.server_name.as_str(), trust)?;
    let session = h3_dial_phase(
        deadline,
        "HTTP/3 upstream setup timed out",
        ClientSession::new(
            endpoint.clone(),
            connection,
            Settings::default(),
            h3_dial_remaining(deadline, Instant::now()),
        ),
    )
    .await?;
    Ok(H3PooledConnection {
        session,
        inflight_streams: AtomicUsize::new(0),
        inflight_below_threshold: Notify::new(),
        created_at: Instant::now(),
        upstream_cert,
        _endpoint: endpoint,
    })
}

fn prepare_h3_origin_request(
    mut req: OwnerRequest<Body>,
    authority: &str,
    proxy_name: &str,
) -> Result<(::http::Request<()>, Body, Option<u64>)> {
    prepare_request_with_headers_in_place(&mut req, proxy_name, None, false);
    let req = super::prepare_origin_request_head(req, "https", authority, http::Version::HTTP_3)?;
    let hyper_req = req.into_http_for_codec().map_err(|err| anyhow!("{err}"))?;
    let (parts, body) = hyper_req.into_parts();
    let declared_length = parse_declared_content_length(&parts.headers)?;
    let mut out = ::http::Request::builder()
        .method(parts.method.as_str())
        .uri(parts.uri.to_string())
        .body(())?;
    *out.headers_mut() = http_headers_to_h1(&parts.headers)?;
    // RFC 9110 section 8.6: the value a sender writes is one decimal, so
    // the declaration leaves in the field's canonical form. RFC 9114
    // section 4.1.2 makes a comma list of lengths malformed in HTTP/3, so
    // the field the origin receives is the one the section allows.
    if let Some(length) = declared_length {
        out.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            qpx_core::http_content_length::canonical_content_length_value(length),
        );
    }
    Ok((out, body, declared_length))
}

// RFC 9114 §4.1: an origin can decline the remaining upload without
// cancelling its response. Only classify writes, never errors from Body.
fn upload_write_failure(err: qpx_h3::H3Error) -> Result<()> {
    let write = match &err {
        qpx_h3::H3Error::Io(io) => io.get_ref().and_then(|e| e.downcast_ref()),
        qpx_h3::H3Error::Write(write) => Some(write),
        _ => None,
    };
    const H3_NO_ERROR: u64 = 0x100;
    if matches!(write, Some(quinn::WriteError::Stopped(code)) if code.into_inner() == H3_NO_ERROR) {
        Ok(())
    } else {
        Err(err.into())
    }
}

async fn stream_h3_request_body(
    req_stream: &mut H3ClientSendStream,
    mut body: Body,
    declared_length: Option<u64>,
    timeout_dur: Duration,
) -> Result<()> {
    let mut sent_len = 0u64;
    while let Some(chunk) = timeout(timeout_dur, body.data())
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream request body read timed out"))?
    {
        let chunk = chunk?;
        sent_len = sent_len
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| anyhow!("HTTP/3 upstream request body length overflow"))?;
        if let Some(expected) = declared_length
            && sent_len > expected
        {
            return Err(anyhow!(
                "HTTP/3 upstream request body exceeded declared content-length"
            ));
        }
        if !chunk.is_empty()
            && let Err(err) = timeout(timeout_dur, req_stream.send_data(chunk))
                .await
                .map_err(|_| anyhow!("HTTP/3 upstream request body send timed out"))?
        {
            return upload_write_failure(err);
        }
    }
    let trailers = timeout(timeout_dur, body.trailers())
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream request trailers read timed out"))??;
    if let Some(expected) = declared_length
        && sent_len != expected
    {
        return Err(anyhow!(
            "HTTP/3 upstream request body ended before declared content-length was satisfied"
        ));
    }
    if let Some(trailers) = trailers {
        validate_request_trailers(&trailers)
            .map_err(|err| anyhow!("invalid HTTP/3 request trailers: {err:?}"))?;
        if let Err(err) = timeout(
            timeout_dur,
            req_stream.send_trailers(&http_headers_to_h1(&trailers)?),
        )
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream request trailers send timed out"))?
        {
            return upload_write_failure(err);
        }
    }
    timeout(timeout_dur, req_stream.finish())
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream request finish timed out"))??;
    Ok(())
}

#[cfg(test)]
mod tests;
