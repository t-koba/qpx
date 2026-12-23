use anyhow::Result;
use arc_swap::ArcSwapOption;
use hyper::Request;
use hyper::header::{HOST, HeaderValue};
use qpx_core::http_message::{
    Headers, OrdinaryHeaderName, Request as OwnerRequest, Response as OwnerResponse,
};
use qpx_http::body::Body;
use std::cell::RefCell;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::{Duration, Instant};
#[cfg(feature = "http3-backend-h3")]
use tracing::warn;

use crate::http::capture::cache_flow::CacheResponseReceipt;
use crate::http::dispatcher::attach_interim_response_heads;
use crate::http::protocol::l7::prepare_request_for_fixed_authority_in_place;
use crate::upstream::raw_http1::{
    BodylessHttp1Request, Http1ConnectionRecycler, Http1ResponseWithInterim,
    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, RawHttp1ResponseContext, RawHttp1ResponseRelay,
    ReusableRawHttp1Connection, UpstreamConnectionClosed, classify_bodyless_http1_request,
    idle_connection_closed_or_dirty, retain_active_permit,
    send_http1_request_with_interim_reusable_raw_response,
    send_http1_request_with_interim_reusable_with_response_body_timeout,
    send_prepared_http1_head_with_interim_reusable_raw_response_under_external_deadline,
    send_serialized_http1_head_with_interim_reusable_raw_response,
    serialize_bodyless_http1_request,
};
use qpx_core::tls::CompiledUpstreamTlsTrust;

use super::OriginEndpoint;
use super::dispatch::{OriginScheme, origin_scheme};
use super::ipc_backend::proxy_ipc_with_interim;

mod backend_h2;
#[cfg(feature = "http3-backend-h3")]
mod h3_pool;
mod metrics;
mod plain_http1;
mod plain_http1_raw;
pub(crate) use plain_http1_raw::*;
mod pool;
mod shared;
pub(crate) use plain_http1::*;

const MAX_CACHED_ORIGIN_AUTHORITIES: usize = 32;

struct CachedOriginAuthority {
    authority: String,
    value: HeaderValue,
}

thread_local! {
    static ORIGIN_AUTHORITY_VALUES: RefCell<Vec<CachedOriginAuthority>> =
        const { RefCell::new(Vec::new()) };
}

use self::backend_h2::{
    prepare_proxy_h2_request, send_h2_request_with_sender_with_response_body_timeout,
};
#[cfg(feature = "http3-backend-h3")]
pub(crate) use self::h3_pool::H3OriginPool;
pub(crate) use self::pool::DirectOriginPools;
use self::pool::{HttpsConnectionAcquisition, acquire_https_connection, https_origin_pool_key};
pub(crate) use self::shared::shared_reverse_https_request_with_trust;

fn prepare_origin_request_head(
    mut req: OwnerRequest<Body>,
    scheme: &str,
    authority: &str,
    version: http::Version,
) -> Result<OwnerRequest<Body>> {
    let path = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/")
        .to_string();
    req.headers_mut()
        .remove(&OrdinaryHeaderName::try_from(HOST).expect("host is an ordinary field"));
    *req.version_mut() = version;
    *req.uri_mut() = hyper::Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path.as_str())
        .build()?;
    Ok(req)
}

pub(crate) async fn proxy_http(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<OwnerResponse<Body>> {
    let (response, _) =
        proxy_http_with_receipt(pools, req, origin, proxy_name, trust, None).await?;
    Ok(response)
}

pub(crate) async fn proxy_http_with_options(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    options: HttpOriginOptions<'_>,
) -> Result<(OwnerResponse<Body>, Option<CacheResponseReceipt>)> {
    let (mut proxied, receipt) =
        proxy_http_with_interim_timeout(pools, req, origin, proxy_name, trust, options).await?;
    attach_interim_response_heads(&mut proxied.response, proxied.interim);
    Ok((proxied.response, receipt))
}

pub(crate) async fn proxy_http_with_receipt(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    cache_started: Option<Instant>,
) -> Result<(OwnerResponse<Body>, Option<CacheResponseReceipt>)> {
    proxy_http_with_options(
        pools,
        req,
        origin,
        proxy_name,
        trust,
        HttpOriginOptions {
            cache_started,
            ..HttpOriginOptions::default()
        },
    )
    .await
}

#[derive(Clone, Copy)]
pub(crate) struct HttpOriginOptions<'a> {
    pub(crate) timeout: Duration,
    pub(crate) response_body_read_timeout: Duration,
    pub(crate) request_write_idle_timeout: Duration,
    pub(crate) connection_pool: Option<&'a PreparedPlainHttp1ConnectionAffinity>,
    pub(crate) cache_started: Option<Instant>,
}

impl Default for HttpOriginOptions<'_> {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            response_body_read_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            request_write_idle_timeout: RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            connection_pool: None,
            cache_started: None,
        }
    }
}

pub(crate) async fn proxy_http_with_interim_timeout(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    options: HttpOriginOptions<'_>,
) -> Result<(Http1ResponseWithInterim, Option<CacheResponseReceipt>)> {
    let scheme = origin_scheme(origin)?;
    let proxied = match scheme {
        OriginScheme::Http | OriginScheme::Ws => {
            proxy_plain_http(
                pools,
                req,
                origin,
                proxy_name,
                options.connection_pool,
                options.response_body_read_timeout,
                options.request_write_idle_timeout,
            )
            .await
        }
        OriginScheme::Https | OriginScheme::Wss => {
            proxy_https_with_options_with_response_body_timeout(
                pools, req, origin, proxy_name, trust, true, options,
            )
            .await
        }
        OriginScheme::H3 => proxy_h3(pools, req, origin, proxy_name, trust, options.timeout).await,
        OriginScheme::Ipc | OriginScheme::IpcUnix => {
            proxy_ipc_with_interim(pools, req, origin, proxy_name).await
        }
    }?;
    Ok(complete_http_response(
        proxied,
        origin,
        trust,
        options.cache_started,
        qpx_http::now_millis,
        async |headers| {
            #[cfg(feature = "http3-backend-h3")]
            h3_pool::record_h3_alt_svc(origin, headers).await;
            #[cfg(not(feature = "http3-backend-h3"))]
            let _ = headers;
        },
    )
    .await)
}

pub(crate) async fn complete_http_response(
    proxied: Http1ResponseWithInterim,
    origin: &OriginEndpoint,
    trust: Option<&CompiledUpstreamTlsTrust>,
    cache_started: Option<Instant>,
    now_millis: impl FnOnce() -> u64,
    record_h3_alt_svc: impl AsyncFnOnce(&Headers),
) -> (Http1ResponseWithInterim, Option<CacheResponseReceipt>) {
    // Sample both clocks at the response head, before local work such as Alt-Svc recording.
    let receipt =
        cache_started.map(|started| CacheResponseReceipt::capture_at(started, now_millis()));
    #[cfg(not(feature = "http3-backend-h3"))]
    {
        let _ = origin;
        let _ = trust;
        let _ = &record_h3_alt_svc;
    }
    #[cfg(feature = "http3-backend-h3")]
    if origin_scheme(origin)
        .is_ok_and(|scheme| matches!(scheme, OriginScheme::Https | OriginScheme::Wss))
        && trust.is_none()
    {
        // Both automatic H3 and verified HTTPS responses can advertise or withdraw Alt-Svc.
        record_h3_alt_svc(proxied.response.headers()).await;
    }
    (proxied, receipt)
}

async fn proxy_h3(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    timeout_dur: std::time::Duration,
) -> Result<Http1ResponseWithInterim> {
    #[cfg(feature = "http3-backend-h3")]
    {
        h3_pool::proxy_h3_origin(
            &pools.h3_origin,
            req,
            origin,
            proxy_name,
            trust,
            timeout_dur,
        )
        .await
    }
    #[cfg(not(feature = "http3-backend-h3"))]
    {
        let _ = (pools, req, origin, proxy_name, trust, timeout_dur);
        Err(anyhow::anyhow!(
            "h3 upstream origins require the http3-backend-h3 feature"
        ))
    }
}

async fn open_plain_http_origin_stream(
    connect_authority: &str,
) -> Result<pool::PlainHttp1OriginConnection> {
    let stream = TcpStream::connect(connect_authority).await?;
    let _ = stream.set_nodelay(true);
    Ok(pool::PlainHttp1OriginConnection::new(
        stream,
        bytes::BytesMut::new(),
        bytes::BytesMut::new(),
    ))
}

async fn proxy_plain_http(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    connection_pool: Option<&PreparedPlainHttp1ConnectionAffinity>,
    response_body_read_timeout: Duration,
    request_write_idle_timeout: Duration,
) -> Result<Http1ResponseWithInterim> {
    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority_ref(default_port)?;
    let host_authority = origin.host_header_authority_ref(default_port)?;
    let req = prepare_proxy_http1_request(req, host_authority.as_ref(), proxy_name)?;
    proxy_direct_plain_http1_with_interim_inner(
        pools,
        req,
        connect_authority.as_ref(),
        host_authority.as_ref(),
        connection_pool,
        response_body_read_timeout,
        request_write_idle_timeout,
    )
    .await
}

pub(crate) async fn proxy_direct_plain_http1_with_interim(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    connect_authority: &str,
    host_authority: &str,
    response_body_read_timeout: Duration,
    request_write_idle_timeout: Duration,
) -> Result<Http1ResponseWithInterim> {
    proxy_direct_plain_http1_with_interim_inner(
        pools,
        req,
        connect_authority,
        host_authority,
        None,
        response_body_read_timeout,
        request_write_idle_timeout,
    )
    .await
}

fn plain_http1_recycler_for_slot(
    slot: Arc<pool::PlainHttpOriginSlot>,
    birth: std::time::Instant,
) -> Http1ConnectionRecycler<TcpStream> {
    Http1ConnectionRecycler::new(move |stream, read_buf, write_buf| {
        slot.recycle_idle(pool::PlainHttp1OriginConnection::recycled(
            stream, read_buf, write_buf, birth,
        ));
    })
}

fn plain_http1_recycler_for_affinity(
    target: Arc<PreparedPlainHttp1ConnectionAffinityTarget>,
    birth: std::time::Instant,
) -> Http1ConnectionRecycler<TcpStream> {
    Http1ConnectionRecycler::new(move |stream, read_buf, write_buf| {
        target.slot.recycle_idle_preferred(
            pool::PlainHttp1OriginConnection::recycled(stream, read_buf, write_buf, birth),
            target.idle_affinity,
        );
    })
}

fn plain_http1_recycler(
    slot: Arc<pool::PlainHttpOriginSlot>,
    local_target: Option<Arc<PreparedPlainHttp1ConnectionAffinityTarget>>,
    birth: std::time::Instant,
) -> Http1ConnectionRecycler<TcpStream> {
    match local_target {
        Some(target) => plain_http1_recycler_for_affinity(target, birth),
        None => plain_http1_recycler_for_slot(slot, birth),
    }
}

async fn proxy_direct_plain_http1_with_interim_inner(
    pools: &crate::pool::PoolRegistry,
    mut req: OwnerRequest<Body>,
    connect_authority: &str,
    host_authority: &str,
    connection_pool: Option<&PreparedPlainHttp1ConnectionAffinity>,
    response_body_read_timeout: Duration,
    request_write_idle_timeout: Duration,
) -> Result<Http1ResponseWithInterim> {
    let slot = pools
        .direct_origin
        .plain_slot_for(connect_authority, host_authority);
    let active_permit = slot.acquire_active().await?;
    crate::upstream::http1::ensure_origin_form_uri(&mut req)?;
    crate::upstream::http1::ensure_host_header(&mut req, host_authority)?;
    *req.version_mut() = http::Version::HTTP_11;
    let local_target = connection_pool.map(|pool| pool.target_for(&slot));
    let pooled = match local_target.as_ref() {
        Some(target) => take_reusable_plain_http_stream(|| target.pop_idle()).await,
        None => take_reusable_plain_http_stream(|| slot.pop_idle()).await,
    };
    let connection = match pooled {
        Some(connection) => connection,
        None => open_plain_http_origin_stream(connect_authority).await?,
    };
    let recycler = plain_http1_recycler(slot, local_target, connection.birth);
    let hyper_req = crate::upstream::http1::into_http1_for_codec(req)?;
    let mut response = send_http1_request_with_interim_reusable_with_response_body_timeout(
        connection.stream,
        connection.read_buf,
        connection.write_buf,
        hyper_req,
        recycler,
        request_write_idle_timeout,
        crate::http::codec::h1_common::Http1ReadLimits::new(
            response_body_read_timeout,
            pools.direct_origin.http1_max_header_bytes(),
        ),
    )
    .await?;
    retain_active_permit(response.response.body_mut(), Some(active_permit));
    Ok(response)
}

async fn proxy_https_with_options_with_response_body_timeout(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    verify_upstream_cert: bool,
    options: HttpOriginOptions<'_>,
) -> Result<Http1ResponseWithInterim> {
    #[cfg(not(feature = "http3-backend-h3"))]
    let _ = options.timeout;
    #[cfg(feature = "http3-backend-h3")]
    if verify_upstream_cert
        && trust.is_none()
        && h3_pool::request_can_use_alt_svc_h3(&req)
        && let Some(h3_origin) = h3_pool::cached_alt_svc_h3_endpoint(origin).await?
    {
        let h3_req = h3_pool::clone_empty_body_request(&req)?;
        match h3_pool::proxy_h3_origin(
            &pools.h3_origin,
            h3_req,
            &h3_origin,
            proxy_name,
            None,
            options.timeout,
        )
        .await
        {
            Ok(proxied) => return Ok(proxied),
            Err(err) => {
                h3_pool::forget_alt_svc_h3_endpoint(origin).await;
                warn!(error = ?err, "Alt-Svc HTTP/3 upstream attempt failed; falling back to HTTPS");
            }
        }
    }

    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority(default_port)?;
    let host_authority = origin.host_header_authority(default_port)?;
    let server_name = origin.tls_server_name()?;
    let pool_key = https_origin_pool_key(
        connect_authority.as_str(),
        host_authority.as_str(),
        server_name.as_str(),
        verify_upstream_cert,
        trust,
    );
    let slot = pools.direct_origin.https_slot(pool_key);

    match acquire_https_connection(
        &slot,
        connect_authority.as_str(),
        server_name.as_str(),
        verify_upstream_cert,
        trust,
        pools.direct_origin.h2_tuning(),
    )
    .await?
    {
        HttpsConnectionAcquisition::H2Ready { shared, ready } => {
            let req = prepare_proxy_h2_request(req, "https", host_authority.as_str(), proxy_name)?;
            let hyper_req = req
                .into_http_for_codec()
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            let proxied = send_h2_request_with_sender_with_response_body_timeout(
                hyper_req,
                ready,
                Some(shared.upstream_cert.clone()),
                Some(shared.inflight_streams.clone()),
                options.response_body_read_timeout,
            )
            .await;
            if proxied.is_err() {
                slot.remove_h2_connection(&shared);
            }
            proxied
        }
        HttpsConnectionAcquisition::H1(entry) => {
            let req = prepare_proxy_http1_request(req, host_authority.as_str(), proxy_name)?;
            shared::send_tls_http1_with_recycle_with_response_body_timeout(
                slot,
                entry,
                req,
                options.request_write_idle_timeout,
                options.response_body_read_timeout,
            )
            .await
        }
    }
}

pub(crate) fn prepare_proxy_http1_request(
    mut req: OwnerRequest<Body>,
    host_authority: &str,
    proxy_name: &str,
) -> Result<OwnerRequest<Body>> {
    prepare_request_for_fixed_authority_in_place(&mut req, proxy_name);
    *req.version_mut() = http::Version::HTTP_11;
    crate::upstream::http1::ensure_origin_form_uri(&mut req)?;
    let host = OrdinaryHeaderName::try_from(HOST).expect("host is an ordinary field");
    req.headers_mut()
        .insert(host, cached_origin_authority(host_authority)?);
    Ok(req)
}

fn cached_origin_authority(authority: &str) -> Result<HeaderValue> {
    ORIGIN_AUTHORITY_VALUES.with_borrow_mut(|cached| {
        if let Some(entry) = cached.iter().find(|entry| entry.authority == authority) {
            return Ok(entry.value.clone());
        }
        let value = HeaderValue::from_str(authority)?;
        if cached.len() == MAX_CACHED_ORIGIN_AUTHORITIES {
            cached.remove(0);
        }
        cached.push(CachedOriginAuthority {
            authority: authority.to_string(),
            value: value.clone(),
        });
        Ok(value)
    })
}

#[cfg(test)]
mod tests;
