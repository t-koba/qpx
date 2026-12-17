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

pub(crate) fn resolve_upstream_url(
    action: &qpx_core::config::ActionConfig,
    state: &Arc<crate::runtime::RuntimeState>,
    listener_name: &str,
) -> Result<Option<String>> {
    let listener = state
        .ingress_edge_settings(listener_name)
        .ok_or_else(|| anyhow!("listener not found"))?;
    if matches!(action.kind, qpx_core::config::ActionKind::Direct) {
        return Ok(None);
    }
    if let Some(upstream_name) = action
        .upstream
        .as_deref()
        .or(listener.upstream_proxy.as_deref())
    {
        if upstream_name.contains("://") {
            return Ok(Some(upstream_name.to_string()));
        }
        if (upstream_name.contains(':') || upstream_name.starts_with('['))
            && upstream_name.parse::<http::uri::Authority>().is_ok()
        {
            if upstream_name.contains('@') {
                return Ok(Some(format!("http://{}", upstream_name)));
            }
            return Ok(Some(upstream_name.to_string()));
        }
        if let Some(url) = state.upstreams.get(upstream_name) {
            return Ok(Some(url.clone()));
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
        qpx_core::config::ActionKind::Inspect => Ok(None),
        qpx_core::config::ActionKind::Direct
        | qpx_core::config::ActionKind::Block
        | qpx_core::config::ActionKind::Respond => Ok(None),
    }
}

struct HostPort {
    host: String,
    port: Option<u16>,
}

#[cfg(test)]
mod tests;
