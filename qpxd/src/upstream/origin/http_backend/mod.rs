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
#[cfg(feature = "http3")]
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
mod direct_plain_http1;
mod metrics;
mod plain_http1;
mod plain_http1_raw;
pub(crate) use direct_plain_http1::*;
pub(crate) use plain_http1_raw::*;
#[cfg(feature = "http3")]
mod h3_pool;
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
#[cfg(feature = "http3")]
pub(crate) use self::h3_pool::{H3OriginPool, probe_h3_origin};
pub(crate) use self::pool::DirectOriginPools;
use self::pool::{HttpsConnectionAcquisition, acquire_https_connection, https_origin_pool_key};
pub(crate) use self::shared::{
    shared_reverse_http_request, shared_reverse_https_request_with_trust,
};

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

/// Write a declared length as the single canonical decimal the sender
/// emits. RFC 9110 section 8.6 gives the field that grammar, and HTTP/2
/// (section 8.1.1) and HTTP/3 (section 4.1.2) reject comma lists, so the
/// declaration leaves in canonical form on both origin paths.
pub(super) fn insert_canonical_content_length(
    headers: &mut ::http::HeaderMap,
    declared_length: Option<u64>,
) {
    if let Some(length) = declared_length {
        headers.insert(
            http::header::CONTENT_LENGTH,
            qpx_core::http_content_length::canonical_content_length_value(length),
        );
    }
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
    // Bound Alt-Svc freshness by the time spent establishing the origin response.
    let response_delay_started = Instant::now();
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
        OriginScheme::H3 => proxy_h3(pools, req, origin, proxy_name, trust, options).await,
        OriginScheme::Ipc | OriginScheme::IpcUnix => {
            proxy_ipc_with_interim(pools, req, origin, proxy_name).await
        }
    }?;
    let response_delay = response_delay_started.elapsed();
    Ok(complete_http_response(
        proxied,
        origin,
        trust,
        options.cache_started,
        response_delay,
        qpx_http::now_millis,
        async |headers, response_delay| {
            #[cfg(feature = "http3")]
            h3_pool::record_h3_alt_svc(origin, headers, response_delay).await;
            #[cfg(not(feature = "http3"))]
            let _ = (headers, response_delay);
        },
    )
    .await)
}

pub(crate) async fn complete_http_response(
    proxied: Http1ResponseWithInterim,
    origin: &OriginEndpoint,
    trust: Option<&CompiledUpstreamTlsTrust>,
    cache_started: Option<Instant>,
    response_delay: Duration,
    now_millis: impl FnOnce() -> u64,
    record_h3_alt_svc: impl AsyncFnOnce(&Headers, Duration),
) -> (Http1ResponseWithInterim, Option<CacheResponseReceipt>) {
    // Sample both clocks at the response head, before local work such as Alt-Svc recording.
    let receipt =
        cache_started.map(|started| CacheResponseReceipt::capture_at(started, now_millis()));
    #[cfg(not(feature = "http3"))]
    {
        let _ = origin;
        let _ = trust;
        let _ = response_delay;
        let _ = &record_h3_alt_svc;
    }
    #[cfg(feature = "http3")]
    if origin_scheme(origin)
        .is_ok_and(|scheme| matches!(scheme, OriginScheme::Https | OriginScheme::Wss))
        && trust.is_none()
        && proxied.response.status() != http::StatusCode::MISDIRECTED_REQUEST
    {
        // Both automatic H3 and verified HTTPS responses can advertise or withdraw Alt-Svc.
        record_h3_alt_svc(proxied.response.headers(), response_delay).await;
    }
    (proxied, receipt)
}

struct UploadTaskAbort(tokio::task::AbortHandle);

impl Drop for UploadTaskAbort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// An upload failure must wake an attempt even when the origin withholds
// the head. If the head wins, transfer cancellation to the response body.
async fn response_during_upload<T>(
    upload: tokio::task::JoinHandle<Result<()>>,
    response: impl Future<Output = Result<T>>,
) -> Result<(T, Option<UploadTaskAbort>)> {
    let guard = UploadTaskAbort(upload.abort_handle());
    tokio::pin!(response);
    tokio::select! {
        biased;
        result = upload => {
            result.map_err(|err| anyhow::anyhow!("request upload task failed: {err}"))??;
            Ok((response.await?, None))
        }
        head = &mut response => Ok((head?, Some(guard))),
    }
}

async fn proxy_h3(
    pools: &crate::pool::PoolRegistry,
    req: OwnerRequest<Body>,
    origin: &OriginEndpoint,
    proxy_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
    options: HttpOriginOptions<'_>,
) -> Result<Http1ResponseWithInterim> {
    #[cfg(feature = "http3")]
    {
        h3_pool::proxy_h3_origin(
            &pools.h3_origin,
            req,
            origin,
            proxy_name,
            trust,
            true,
            options,
        )
        .await
    }
    #[cfg(not(feature = "http3"))]
    {
        let _ = (pools, req, origin, proxy_name, trust, options);
        Err(anyhow::anyhow!(
            "h3 upstream origins require the http3 feature"
        ))
    }
}

async fn open_plain_http_origin_stream(
    pinned_addrs: Option<&[std::net::SocketAddr]>,
    connect_authority: &str,
) -> Result<pool::PlainHttp1OriginConnection> {
    let stream = match pinned_addrs {
        Some(addrs) if !addrs.is_empty() => {
            qpx_core::dial::connect_tcp_staggered(addrs.iter().copied(), None).await?
        }
        _ => qpx_core::dial::connect_authority_staggered(connect_authority, None).await?,
    };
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
        origin.connect_addrs(),
        host_authority.as_ref(),
        connection_pool,
        response_body_read_timeout,
        request_write_idle_timeout,
    )
    .await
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
    #[cfg(feature = "http3")]
    if verify_upstream_cert
        && trust.is_none()
        && h3_pool::request_can_use_alt_svc_h3(&req)
        && let Some(h3_origin) = h3_pool::cached_alt_svc_h3_endpoint(origin).await?
    {
        let h3_req = h3_pool::alt_svc_request(&req, &h3_origin)?;
        match h3_pool::proxy_h3_origin(
            &pools.h3_origin,
            h3_req,
            &h3_origin,
            proxy_name,
            None,
            true,
            options,
        )
        .await
        {
            Ok(proxied) if proxied.response.status() != http::StatusCode::MISDIRECTED_REQUEST => {
                return Ok(proxied);
            }
            Ok(_) => {} // RFC 7838 §6: discard the 421, including its advertisements.
            Err(err) => {
                warn!(error = ?err, "Alt-Svc HTTP/3 upstream attempt failed; falling back to HTTPS")
            }
        }
        h3_pool::forget_alt_svc_h3_endpoint(&h3_origin).await;
    }

    let default_port = origin.default_port_hint();
    let connect_authority = origin.connect_authority(default_port)?;
    let host_authority = origin.host_header_authority(default_port)?;
    let server_name = origin.tls_server_name()?;
    let pool_key = https_origin_pool_key(
        connect_authority.as_str(),
        host_authority.as_str(),
        origin.connect_addrs(),
        server_name.as_str(),
        verify_upstream_cert,
        trust,
    );
    let slot = pools.direct_origin.https_slot(pool_key);

    match acquire_https_connection(
        &slot,
        connect_authority.as_str(),
        origin.connect_addrs(),
        server_name.as_str(),
        verify_upstream_cert,
        trust,
        pools.direct_origin.h2_tuning(),
    )
    .await?
    {
        HttpsConnectionAcquisition::H2Ready {
            shared,
            ready,
            stream_reservation,
        } => {
            let req = prepare_proxy_h2_request(req, "https", host_authority.as_str(), proxy_name)?;
            let hyper_req = req
                .into_http_for_codec()
                .map_err(|err| anyhow::anyhow!("{err}"))?;
            send_h2_request_with_sender_with_response_body_timeout(
                hyper_req,
                ready,
                Some(shared.upstream_cert.clone()),
                stream_reservation,
                options.response_body_read_timeout,
            )
            .await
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
