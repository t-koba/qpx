use crate::upstream::origin::OriginEndpoint;
use anyhow::{Result, anyhow};
use hyper::header::HOST;
use hyper::{Request, StatusCode, Uri};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use qpx_http::tls::builder::connect_client_http1;
use std::borrow::Cow;
use url::Url;

use super::HttpHealthCheckRuntime;

pub(in crate::reverse) async fn probe_upstream(
    origin: &OriginEndpoint,
    http: Option<&HttpHealthCheckRuntime>,
    trust: Option<&CompiledUpstreamTlsTrust>,
    max_header_bytes: usize,
) -> Result<()> {
    if let Some(cfg) = http {
        let normalized = if origin.upstream.starts_with("ws://") {
            origin.upstream.replacen("ws://", "http://", 1)
        } else if origin.upstream.starts_with("wss://") {
            origin.upstream.replacen("wss://", "https://", 1)
        } else {
            origin.upstream.clone()
        };
        if normalized.starts_with("http://") || normalized.starts_with("https://") {
            let mut normalized_origin = origin.clone();
            normalized_origin.upstream = normalized;
            return probe_http(&normalized_origin, cfg, trust, max_header_bytes).await;
        }
    }
    let addr = tcp_probe_authority(origin)?;
    let _ = crate::upstream::dial::connect_authority_staggered(addr.as_ref(), None).await?;
    Ok(())
}

/// Active probes speak TCP (with HTTP/1 or HTTP/2 over it). An h3 endpoint is a
/// QUIC alternative to the same origin service: a TCP connect says nothing about
/// whether it can serve, so its health follows the service's TCP endpoints and
/// the h3 pool's passive reports instead of being ejected by a probe that cannot
/// reach it.
pub(in crate::reverse) fn probe_applies(origin: &OriginEndpoint) -> bool {
    !origin.upstream.starts_with("h3://")
}

fn tcp_probe_authority(origin: &OriginEndpoint) -> Result<Cow<'_, str>> {
    origin.connect_authority_ref(443)
}

async fn probe_http(
    origin: &OriginEndpoint,
    cfg: &HttpHealthCheckRuntime,
    trust: Option<&CompiledUpstreamTlsTrust>,
    max_header_bytes: usize,
) -> Result<()> {
    let url = Url::parse(origin.upstream.as_str())?;
    let scheme = url.scheme();
    match scheme {
        "http" => probe_http_plain(origin, &url, cfg, max_header_bytes).await,
        "https" => probe_http_tls(origin, &url, cfg, trust, max_header_bytes).await,
        other => Err(anyhow!("unsupported health check scheme: {}", other)),
    }
}

async fn probe_http_plain(
    origin: &OriginEndpoint,
    _url: &Url,
    cfg: &HttpHealthCheckRuntime,
    max_header_bytes: usize,
) -> Result<()> {
    let connect_authority = origin.connect_authority(80)?;
    let host_header = origin.host_header_authority(80)?;
    let mut sender = crate::upstream::http1::open_http1_sender(
        connect_authority.as_str(),
        None,
        "reverse health check conn",
        max_header_bytes,
    )
    .await?;
    let req = Request::builder()
        .method(cfg.method.clone())
        .version(http::Version::HTTP_11)
        .uri(Uri::builder().path_and_query(cfg.path.as_ref()).build()?)
        .header(HOST, host_header.as_str())
        .body(Body::empty())?;
    let resp = sender.send_request(req).await?;
    validate_probe_status(resp.status(), cfg)
}

async fn probe_http_tls(
    origin: &OriginEndpoint,
    _url: &Url,
    cfg: &HttpHealthCheckRuntime,
    trust: Option<&CompiledUpstreamTlsTrust>,
    max_header_bytes: usize,
) -> Result<()> {
    let authority = origin.host_header_authority(443)?;
    let addr = origin.connect_authority(443)?;
    let server_name = origin.tls_server_name()?;
    let tcp = crate::upstream::dial::connect_authority_staggered(&addr, None).await?;
    let (tls, _cert) = connect_client_http1(server_name.as_str(), tcp, true, trust).await?;
    let (mut sender, conn) =
        qpx_http::protocol::common::handshake_http1(tls, max_header_bytes).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = Uri::builder().path_and_query(cfg.path.as_ref()).build()?;
    let req = Request::builder()
        .method(cfg.method.clone())
        .version(http::Version::HTTP_11)
        .uri(uri)
        .header(HOST, authority.as_str())
        .body(Body::empty())?;
    let resp = sender.send_request(req).await?;
    validate_probe_status(resp.status(), cfg)
}

fn validate_probe_status(status: StatusCode, cfg: &HttpHealthCheckRuntime) -> Result<()> {
    let code = status.as_u16();
    if let Some(expected) = cfg.expected_status.as_ref() {
        if expected.contains(&code) {
            return Ok(());
        }
        return Err(anyhow!("unexpected health check status: {}", code));
    }
    if status.is_success() || status.is_redirection() {
        return Ok(());
    }
    Err(anyhow!("unhealthy status: {}", code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_probe_authority_uses_ws_default_port() {
        let origin = OriginEndpoint::direct("ws://origin.example");
        assert_eq!(tcp_probe_authority(&origin).unwrap(), "origin.example:80");
    }

    #[test]
    fn tcp_probe_does_not_apply_to_h3_origins() {
        assert!(!probe_applies(&OriginEndpoint::direct(
            "h3://origin.example"
        )));
        assert!(probe_applies(&OriginEndpoint::direct(
            "https://origin.example"
        )));
    }

    #[test]
    fn tcp_probe_authority_preserves_explicit_port() {
        let origin = OriginEndpoint::direct("ws://origin.example:8080");
        assert_eq!(tcp_probe_authority(&origin).unwrap(), "origin.example:8080");
    }
}
