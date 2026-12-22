use super::OriginEndpoint;
use crate::http::codec::h2::parse_declared_content_length;
use crate::http::protocol::l7::prepare_request_with_headers_in_place;
use crate::http3::H3_MAX_FIELD_SECTION_SIZE;
use crate::http3::codec::http_headers_to_h1;
use crate::http3::quic::{
    build_h3_client_config, enforce_h3_connection_trust, extract_h3_connection_certificate_info,
};
use anyhow::{Result, anyhow};
use bytes::Bytes;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use qpx_http::body::Body;
use qpx_http::protocol::semantics::validate_request_trailers;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::net::lookup_host;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

mod alt_svc;
mod metrics;
mod pool;
mod response;

pub(super) use self::alt_svc::{
    cached_alt_svc_h3_endpoint, forget_alt_svc_h3_endpoint, record_h3_alt_svc,
    request_can_use_alt_svc_h3,
};
use self::response::{
    InflightStreamGuard, abort_h3_request_relay, h3_response_to_owner, join_h3_request_relay,
    recv_h3_response_with_interim,
};

const DEFAULT_MAX_CONNECTIONS_PER_ORIGIN: usize = 4;
const DEFAULT_MAX_INFLIGHT_STREAMS_PER_CONNECTION: usize = 128;
const H3_ORIGIN_POOL_SHARDS: usize = 64;
const MAX_H3_ORIGIN_POOL_KEYS: usize = 1024;

type H3SendRequest = ::h3::client::SendRequest<crate::http3::quinn_adapter::OpenStreams, Bytes>;
type H3ClientRequestStream =
    ::h3::client::RequestStream<crate::http3::quinn_adapter::BidiStream<Bytes>, Bytes>;
type H3ClientSendStream =
    ::h3::client::RequestStream<crate::http3::quinn_adapter::SendStream<Bytes>, Bytes>;
type H3ClientRecvStream =
    ::h3::client::RequestStream<crate::http3::quinn_adapter::RecvStream, Bytes>;
type H3RequestRelayJoin = JoinHandle<Result<()>>;

pub(crate) struct H3OriginPool {
    shards: Vec<H3OriginPoolShard>,
    max_connections_per_origin: AtomicUsize,
    max_inflight_streams_per_connection: AtomicUsize,
    max_connection_age_ms: AtomicU64,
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
    server_name: String,
    trust_key: Option<String>,
}

struct H3PooledConnection {
    request_open_tx: mpsc::Sender<H3OpenRequest>,
    open_queue_depth: Arc<AtomicUsize>,
    open_queue_capacity: usize,
    inflight_streams: AtomicUsize,
    inflight_below_threshold: Notify,
    origin_label: String,
    created_at: Instant,
    upstream_cert: UpstreamCertificateInfo,
    _endpoint: quinn::Endpoint,
    driver: JoinHandle<()>,
    open_driver: JoinHandle<()>,
}

struct H3OpenRequest {
    request: ::http::Request<()>,
    cancel_token: CancellationToken,
    deadline: Instant,
    response: oneshot::Sender<Result<H3ClientRequestStream>>,
}

struct H3OpenCancellation {
    token: CancellationToken,
}

struct H3OpenQueueDepthGuard<'a> {
    depth: &'a AtomicUsize,
    origin_label: &'a str,
    active: bool,
}

impl Drop for H3OpenCancellation {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

impl<'a> H3OpenQueueDepthGuard<'a> {
    fn new(depth: &'a AtomicUsize, origin_label: &'a str) -> Self {
        let queued = depth.fetch_add(1, Ordering::Relaxed) + 1;
        metrics::open_queue_depth(origin_label, queued);
        Self {
            depth,
            origin_label,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for H3OpenQueueDepthGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let remaining = self.depth.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
        metrics::open_queue_depth(self.origin_label, remaining);
        metrics::open_queue_rejected(self.origin_label);
    }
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

impl H3PooledConnection {
    async fn open_request(
        &self,
        request: ::http::Request<()>,
        timeout_dur: Duration,
    ) -> Result<H3ClientRequestStream> {
        let (response_tx, response_rx) = oneshot::channel();
        let cancel_token = CancellationToken::new();
        let _cancel_on_drop = H3OpenCancellation {
            token: cancel_token.clone(),
        };
        let deadline = Instant::now() + timeout_dur;
        let job = H3OpenRequest {
            request,
            cancel_token,
            deadline,
            response: response_tx,
        };
        send_h3_open_request(
            &self.request_open_tx,
            &self.open_queue_depth,
            self.origin_label.as_str(),
            job,
            deadline,
        )
        .await?;
        timeout_at(deadline, response_rx)
            .await
            .map_err(|_| anyhow!("HTTP/3 upstream request head timed out"))?
            .map_err(|_| anyhow!("HTTP/3 upstream request open actor stopped"))?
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

async fn send_h3_open_request(
    request_open_tx: &mpsc::Sender<H3OpenRequest>,
    open_queue_depth: &AtomicUsize,
    origin_label: &str,
    job: H3OpenRequest,
    deadline: Instant,
) -> Result<()> {
    let mut depth_guard = H3OpenQueueDepthGuard::new(open_queue_depth, origin_label);
    match timeout_at(deadline, request_open_tx.send(job)).await {
        Ok(Ok(())) => {
            depth_guard.disarm();
            Ok(())
        }
        Ok(Err(err)) => Err(anyhow!("HTTP/3 upstream request open actor stopped: {err}")),
        Err(_) => Err(anyhow!("HTTP/3 upstream request open queue timed out")),
    }
}

pub(super) async fn proxy_h3_origin(
    pool: &H3OriginPool,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    timeout_dur: Duration,
) -> Result<crate::upstream::raw_http1::Http1ResponseWithInterim> {
    let request_method = req.method().clone();
    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority(default_port)?;
    let host_authority = origin.host_header_authority(default_port)?;
    let server_name = origin.tls_server_name()?;
    let key = OriginKey {
        connect_authority,
        server_name,
        trust_key: trust.map(CompiledUpstreamTlsTrust::pool_key),
    };
    let pooled = pool.acquire(key, trust, timeout_dur).await?;
    let inflight_guard = InflightStreamGuard::new(pooled.clone());

    let (request, body, declared_request_length) =
        prepare_h3_origin_request(req, host_authority.as_str(), proxy_name)?;
    let req_stream = pooled.open_request(request, timeout_dur).await?;
    let (mut req_send, mut req_recv) = req_stream.split();
    let mut request_relay = Some(tokio::spawn(async move {
        stream_h3_request_body(&mut req_send, body, declared_request_length, timeout_dur).await
    }));
    let (interim, response) = match recv_h3_response_with_interim(&mut req_recv, timeout_dur).await
    {
        Ok(response) => response,
        Err(err) => {
            abort_h3_request_relay(request_relay.take());
            return Err(err);
        }
    };
    if request_relay
        .as_ref()
        .is_some_and(tokio::task::JoinHandle::is_finished)
        && let Some(relay) = request_relay.take()
    {
        join_h3_request_relay(relay).await?;
    }
    let response = h3_response_to_owner(
        response,
        &request_method,
        req_recv,
        inflight_guard,
        timeout_dur,
        request_relay,
    )?;
    Ok(crate::upstream::raw_http1::Http1ResponseWithInterim {
        interim,
        response,
        upstream_cert: Some(pooled.upstream_cert.clone()),
        response_finalized: false,
    })
}

pub(super) fn clone_empty_body_request(req: &OwnerRequest<Body>) -> Result<OwnerRequest<Body>> {
    let mut out = OwnerRequest::new(Body::empty());
    *out.method_mut() = req.method().clone();
    *out.uri_mut() = req.uri().clone();
    *out.version_mut() = req.version();
    *out.headers_mut() = req.headers().clone();
    *out.extensions_mut() = req.extensions().clone();
    Ok(out)
}

/// What remains of the shared checkout deadline at `now`. Zero once the
/// deadline has passed; dial phases treat zero as already timed out instead
/// of starting a fresh budget.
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

async fn connect_h3_origin(
    key: &OriginKey,
    trust: Option<&CompiledUpstreamTlsTrust>,
    deadline: Instant,
    open_queue_capacity: usize,
) -> Result<H3PooledConnection> {
    let upstream_addr = h3_dial_phase(
        deadline,
        "HTTP/3 upstream DNS resolution timed out",
        lookup_host(key.connect_authority.as_str()),
    )
    .await?
    .next()
    .ok_or_else(|| anyhow!("HTTP/3 upstream resolved no addresses"))?;
    let bind_addr = crate::http3::quic::upstream_client_bind_addr(upstream_addr);
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(build_h3_client_config(true, trust)?);
    let connection = h3_dial_phase(
        deadline,
        "HTTP/3 upstream connect timed out",
        endpoint.connect(upstream_addr, key.server_name.as_str())?,
    )
    .await?;
    let upstream_cert = extract_h3_connection_certificate_info(&connection);
    enforce_h3_connection_trust(&connection, key.server_name.as_str(), trust)?;
    let quic_conn = crate::http3::quinn_adapter::Connection::new(connection);
    let mut builder = ::h3::client::builder();
    builder.max_field_section_size(H3_MAX_FIELD_SECTION_SIZE);
    let h3_build = builder.build::<_, _, Bytes>(quic_conn);
    let (mut h3_conn, sender) =
        h3_dial_phase(deadline, "HTTP/3 upstream setup timed out", h3_build).await?;
    let open_queue_depth = Arc::new(AtomicUsize::new(0));
    let (request_open_tx, open_driver) = spawn_h3_request_open_actor(
        sender,
        key.server_name.clone(),
        open_queue_depth.clone(),
        open_queue_capacity,
    );
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
    });
    Ok(H3PooledConnection {
        request_open_tx,
        open_queue_depth,
        open_queue_capacity,
        inflight_streams: AtomicUsize::new(0),
        inflight_below_threshold: Notify::new(),
        origin_label: key.server_name.clone(),
        created_at: Instant::now(),
        upstream_cert,
        _endpoint: endpoint,
        driver,
        open_driver,
    })
}

fn spawn_h3_request_open_actor(
    mut sender: H3SendRequest,
    origin_label: String,
    queue_depth: Arc<AtomicUsize>,
    queue_capacity: usize,
) -> (mpsc::Sender<H3OpenRequest>, JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<H3OpenRequest>(queue_capacity.max(1));
    let driver = tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            if job.cancel_token.is_cancelled() || job.response.is_closed() {
                let remaining = queue_depth
                    .fetch_sub(1, Ordering::Relaxed)
                    .saturating_sub(1);
                metrics::open_queue_depth(origin_label.as_str(), remaining);
                metrics::open_queue_rejected(origin_label.as_str());
                continue;
            }
            let H3OpenRequest {
                request,
                cancel_token,
                deadline,
                response,
            } = job;
            let started = Instant::now();
            let result = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => {
                    Err(anyhow!("HTTP/3 upstream request open cancelled"))
                }
                result = timeout_at(deadline, sender.send_request(request)) => {
                    match result {
                        Ok(Ok(stream)) => Ok(stream),
                        Ok(Err(err)) => Err(anyhow!("failed to open HTTP/3 upstream request stream: {err}")),
                        Err(_) => Err(anyhow!("HTTP/3 upstream request head timed out")),
                    }
                }
            };
            let elapsed = started.elapsed();
            let remaining = queue_depth
                .fetch_sub(1, Ordering::Relaxed)
                .saturating_sub(1);
            metrics::open_queue_depth(origin_label.as_str(), remaining);
            metrics::request_open(origin_label.as_str(), elapsed);
            if cancel_token.is_cancelled() && result.is_ok() {
                metrics::open_queue_rejected(origin_label.as_str());
            }
            let _ = response.send(result);
        }
    });
    (tx, driver)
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
        if !chunk.is_empty() {
            timeout(timeout_dur, req_stream.send_data(chunk))
                .await
                .map_err(|_| anyhow!("HTTP/3 upstream request body send timed out"))??;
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
        timeout(
            timeout_dur,
            req_stream.send_trailers(http_headers_to_h1(&trailers)?),
        )
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream request trailers send timed out"))??;
    }
    timeout(timeout_dur, req_stream.finish())
        .await
        .map_err(|_| anyhow!("HTTP/3 upstream request finish timed out"))??;
    Ok(())
}

#[cfg(test)]
mod tests;
