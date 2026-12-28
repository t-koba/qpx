use crate::upstream::origin::OriginEndpoint;
use anyhow::{Result, anyhow};
use hyper::header::HOST;
use hyper::{Request, StatusCode, Uri};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use qpx_http::tls::builder::connect_client_http1;
use std::borrow::Cow;

use super::{HealthCheckRuntime, HttpHealthCheckRuntime};

pub(in crate::reverse) async fn probe_upstream(
    origin: &OriginEndpoint,
    policy: &HealthCheckRuntime,
    trust: Option<&CompiledUpstreamTlsTrust>,
    limits: crate::runtime::CompiledRuntimeLimits,
) -> Result<()> {
    if let Some(cfg) = policy.http.as_deref() {
        let status = match origin.upstream.split_once("://").map(|(scheme, _)| scheme) {
            Some("http" | "ws") => {
                probe_http_plain(origin, cfg, limits.http1_max_header_bytes).await?
            }
            Some("https" | "wss") => {
                probe_http_tls(origin, cfg, trust, limits.http1_max_header_bytes).await?
            }
            #[cfg(feature = "http3")]
            Some("h3") => {
                crate::upstream::origin::probe_h3_origin(
                    origin,
                    trust,
                    cfg.method.clone(),
                    &cfg.path,
                    policy.timeout,
                    limits.h3.max_field_section_size,
                )
                .await?
            }
            _ => return probe_tcp(origin).await,
        };
        return validate_probe_status(status, cfg);
    }
    probe_tcp(origin).await
}

async fn probe_tcp(origin: &OriginEndpoint) -> Result<()> {
    let addr = tcp_probe_authority(origin)?;
    let _ = qpx_core::dial::connect_authority_staggered(addr.as_ref(), None).await?;
    Ok(())
}

// A bare TCP connect says nothing about a QUIC endpoint.
pub(in crate::reverse) fn probe_applies(origin: &OriginEndpoint, http: bool) -> bool {
    !origin.upstream.starts_with("h3://") || (cfg!(feature = "http3") && http)
}

fn tcp_probe_authority(origin: &OriginEndpoint) -> Result<Cow<'_, str>> {
    origin.connect_authority_ref(443)
}

async fn probe_http_plain(
    origin: &OriginEndpoint,
    cfg: &HttpHealthCheckRuntime,
    max_header_bytes: usize,
) -> Result<StatusCode> {
    let connect_authority = origin.connect_authority(80)?;
    let host_header = origin.host_header_authority(80)?;
    let mut sender = crate::upstream::http1::open_http1_sender(
        connect_authority.as_str(),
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
    Ok(resp.status())
}

async fn probe_http_tls(
    origin: &OriginEndpoint,
    cfg: &HttpHealthCheckRuntime,
    trust: Option<&CompiledUpstreamTlsTrust>,
    max_header_bytes: usize,
) -> Result<StatusCode> {
    let authority = origin.host_header_authority(443)?;
    let addr = origin.connect_authority(443)?;
    let server_name = origin.tls_server_name()?;
    let tcp = qpx_core::dial::connect_authority_staggered(&addr, None).await?;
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
    Ok(resp.status())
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
        let h3 = OriginEndpoint::direct("h3://origin.example");
        assert!(!probe_applies(&h3, false));
        assert_eq!(probe_applies(&h3, true), cfg!(feature = "http3"));
        assert!(probe_applies(
            &OriginEndpoint::direct("https://origin.example"),
            false
        ));
    }

    #[test]
    fn tcp_probe_authority_preserves_explicit_port() {
        let origin = OriginEndpoint::direct("ws://origin.example:8080");
        assert_eq!(tcp_probe_authority(&origin).unwrap(), "origin.example:8080");
    }
}
