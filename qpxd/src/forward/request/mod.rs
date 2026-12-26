use super::connect;
use crate::http::dispatcher::attach_interim_response_heads;
use crate::http::protocol::base_fields::{BaseRequestContext, extract_base_request_fields};
use crate::http::protocol::common::resolve_named_upstream;
use crate::http::protocol::preflight::{PreflightOptions, PreflightOutcome, preflight_validate};
use crate::runtime::Runtime;
use anyhow::{Result, anyhow};
use hyper::Method;
#[cfg(feature = "auth-basic")]
use hyper::StatusCode;
#[cfg(feature = "auth-basic")]
use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};
use qpx_core::http_message::{Request as OwnerRequest, Response as OwnerResponse};
use qpx_http::body::Body;
use std::sync::Arc;

mod dispatch;

use self::dispatch::dispatch_forward_request;

pub(crate) async fn handle_request_inner(
    mut req: OwnerRequest<Body>,
    runtime: Runtime,
    listener_name: &str,
    remote_addr: std::net::SocketAddr,
    direct_addr: std::net::SocketAddr,
) -> Result<OwnerResponse<Body>> {
    let state = runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let ftp_credentials = crate::ftp::extract_forward_credentials(&mut req);
    let ftp_rejection = ftp_credentials
        .as_ref()
        .err()
        .map(|_| crate::http::protocol::common::bad_request_response("invalid FTP request"));
    let ftp_credentials = ftp_credentials.unwrap_or_default();
    let validated_request = match preflight_validate(
        &req,
        proxy_name,
        PreflightOptions::allow_connect(
            state.plan.limits.general.trace_enabled,
            state.messages.trace_disabled.as_str(),
        ),
        ftp_rejection,
    ) {
        PreflightOutcome::Continue(validated) => validated,
        PreflightOutcome::Reject(response) => return Ok(*response),
    };
    if req.method() == Method::CONNECT {
        return crate::http::protocol::l7::with_trailer_idle_timeout(
            state.plan.limits.timeouts.idle_timeout(),
            connect::handle_connect(req, runtime, listener_name, remote_addr, direct_addr),
        )
        .await;
    }

    let base = extract_base_request_fields(
        &req,
        BaseRequestContext {
            peer_ip: Some(remote_addr.ip()),
            validated_request: Some(validated_request),
            ..Default::default()
        },
    );
    let interim = Vec::new();
    let mut response = match crate::http::protocol::l7::with_trailer_idle_timeout(
        state.plan.limits.timeouts.idle_timeout(),
        dispatch_forward_request(
            req,
            base,
            runtime,
            listener_name,
            remote_addr,
            direct_addr,
            ftp_credentials,
        ),
    )
    .await
    {
        Ok(response) => response,
        Err(err) => err.into_response_result()?,
    };
    attach_interim_response_heads(&mut response, interim);
    Ok(response)
}

#[cfg(feature = "auth-basic")]
pub(crate) fn proxy_auth_required(
    chal: crate::runtime::auth::AuthChallenge,
    message: &str,
) -> OwnerResponse<Body> {
    auth_required(
        chal,
        message,
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        http::header::PROXY_AUTHENTICATE,
    )
}

#[cfg(feature = "auth-basic")]
pub(crate) fn http_auth_required(
    chal: crate::runtime::auth::AuthChallenge,
    message: &str,
) -> OwnerResponse<Body> {
    auth_required(
        chal,
        message,
        StatusCode::UNAUTHORIZED,
        http::header::WWW_AUTHENTICATE,
    )
}

#[cfg(feature = "auth-basic")]
fn auth_required(
    chal: crate::runtime::auth::AuthChallenge,
    message: &str,
    status: StatusCode,
    header: http::header::HeaderName,
) -> OwnerResponse<Body> {
    let mut response = OwnerResponse::new(Body::from(message.to_owned()));
    *response.status_mut() = status;
    let Ok(name) = OrdinaryHeaderName::try_from(header) else {
        return OwnerResponse::new(Body::empty());
    };
    for header in chal.header_values {
        let Ok(value) = http::HeaderValue::try_from(header) else {
            return OwnerResponse::new(Body::empty());
        };
        response.headers_mut().ordinary_append(name.clone(), value);
    }
    response
}

pub(crate) fn resolve_upstream(
    action: &qpx_core::config::ActionConfig,
    state: &Arc<crate::runtime::RuntimeState>,
    listener_name: &str,
) -> Result<Option<crate::upstream::pool::ResolvedUpstreamProxy>> {
    let listener = state
        .ingress_edge_settings(listener_name)
        .ok_or_else(|| anyhow!("listener not found"))?;
    resolve_named_upstream(action, state, listener.upstream_proxy.as_deref())
}

/// Extended CONNECT keeps the configured URL (including any URI template)
/// separate from the selected proxy address and its concurrency permit.
pub(crate) struct ExtendedProxy {
    pub(crate) url: String,
    pub(crate) address: Option<std::net::SocketAddr>,
    pub(crate) selected: Option<crate::upstream::pool::ResolvedUpstreamProxy>,
}

impl ExtendedProxy {
    pub(crate) fn key(&self) -> &str {
        self.selected
            .as_ref()
            .map_or(self.url.as_str(), |proxy| proxy.key())
    }

    pub(crate) fn trust(&self) -> Option<&qpx_core::tls::CompiledUpstreamTlsTrust> {
        self.selected.as_ref()?.trust()
    }
}

pub(in crate::forward) fn prepare_extended_connect_request(
    uri: &http::Uri,
    headers: &qpx_core::http_message::Headers,
    proxy_name: &str,
    version: http::Version,
    upstream: Option<&ExtendedProxy>,
) -> OwnerRequest<()> {
    let mut request = OwnerRequest::new(Body::empty());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = uri.clone();
    *request.version_mut() = version;
    *request.headers_mut() = headers.clone();
    crate::http::protocol::l7::prepare_request_with_headers_in_place(
        &mut request,
        proxy_name,
        None,
        false,
    );
    // Only after removing client hop fields, install credentials for the
    // selected transport peer, never for the authority inside the tunnel.
    let authorization = upstream
        .and_then(|proxy| proxy.selected.as_ref())
        .and_then(|selected| selected.endpoint().proxy_authorization.as_ref());
    crate::http::protocol::header_control::set_proxy_authorization_header(
        request.headers_mut(),
        authorization,
    );
    request.map_body(|_| ())
}

pub(crate) fn resolve_extended_proxy(
    action: &qpx_core::config::ActionConfig,
    state: &crate::runtime::RuntimeState,
    listener_name: &str,
) -> Result<Option<ExtendedProxy>> {
    use crate::http::protocol::common::{ProxyReference, proxy_reference};
    let listener = state
        .ingress_edge_settings(listener_name)
        .ok_or_else(|| anyhow!("listener not found"))?;
    let (url, selected) = match proxy_reference(action, listener.upstream_proxy.as_deref())? {
        None => return Ok(None),
        Some(ProxyReference::Literal(url)) => {
            // Literal proxies have no cluster to supply their hop credentials.
            let selected = url
                .contains('@')
                .then(|| crate::upstream::pool::ResolvedUpstreamProxy::direct(&url))
                .transpose()?;
            (url.into_owned(), selected)
        }
        Some(ProxyReference::Named(name)) => {
            let cfg = state
                .resources
                .upstream_config(name)
                .ok_or_else(|| anyhow!("unknown upstream reference: {name}"))?;
            let selected = match state.resources.upstream_proxies.get(name) {
                Some(cluster) => Some(cluster.select()?),
                None if cfg.discovery.is_some() => {
                    return Err(anyhow!(
                        "extended CONNECT proxy discovery requires an HTTP or HTTPS upstream: {name}"
                    ));
                }
                None => None,
            };
            (cfg.url.clone(), selected)
        }
    };
    let address = selected
        .as_ref()
        .map(|proxy| proxy.endpoint())
        .filter(|endpoint| endpoint.logical_authority.is_some())
        .map(|endpoint| endpoint.authority.parse())
        .transpose()?;
    Ok(Some(ExtendedProxy {
        url,
        address,
        selected,
    }))
}

struct HostPort {
    host: String,
    port: Option<u16>,
}

#[cfg(test)]
mod tests;
