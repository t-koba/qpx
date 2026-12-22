use super::admission::{
    ConnectAdmission, ConnectAdmissionInput, ConnectChallengeTarget, ConnectResponseContext,
    admit_connect,
};
use super::audit::ConnectAuditContext;
use super::extended::{
    H2ExtendedConnectUpstream, default_port_for_scheme, open_upstream_h2_extended_connect_stream,
    spawn_h2_connect_tcp_relay, spawn_h2_extended_connect_relay,
};
use super::tcp::{
    is_connect_tcp_protocol_token, open_direct_connect_tcp_stream, parse_connect_tcp_target,
    validate_connect_tcp_capsule_protocol, validate_connect_tcp_scheme,
};
use crate::destination::DestinationInputs;
use crate::forward::request::{resolve_upstream, resolve_upstream_url};
#[cfg(test)]
use crate::http::codec::h2::h1_headers_to_http;
use crate::http::codec::h2::{h2_response_to_owner, own_h2_response};
use crate::http::dispatch::{
    DispatchConnectRuleContextInput, DispatchOutcome, build_dispatch_connect_rule_context,
};
use crate::http::local_response::finalized_local_response;
use crate::http::protocol::common::blocked_response as blocked;
use crate::http::protocol::incremental::incremental_enabled;
use crate::http::protocol::l7::{
    finalize_extended_connect_response_with_headers, finalize_response_for_request,
    finalize_response_with_headers_in_place,
};
use crate::policy_context::{
    IdentityRequestContext, identity_response_for_error, resolve_identity,
    sanitize_headers_for_policy,
};
use crate::rate_limit::RateLimitContext;
use crate::runtime::Runtime;
use crate::upstream::connect::connect_tunnel_target;
use ::http::{Method, StatusCode};
use anyhow::{Result, anyhow};
use h2::ext::Protocol as H2Protocol;
use qpx_core::config::ActionKind;
use qpx_core::http_message::{Request, Response as OwnerResponse};
use qpx_http::body::Body;
use qpx_http::protocol::address::parse_authority_host_port;
use std::net::SocketAddr;
use tokio::time::Duration;
use tracing::warn;

pub(super) async fn handle_h2_extended_connect(
    req: Request<Body>,
    runtime: Runtime,
    listener_name: &str,
    remote_addr: SocketAddr,
    direct_addr: SocketAddr,
) -> Result<OwnerResponse<Body>> {
    let protocol = req
        .extensions()
        .get::<H2Protocol>()
        .cloned()
        .ok_or_else(|| anyhow!("missing HTTP/2 extended CONNECT protocol"))?;
    if is_connect_tcp_protocol_token(protocol.as_str()) {
        return handle_h2_connect_tcp(req, runtime, listener_name, remote_addr, direct_addr).await;
    }
    let websocket_protocols =
        crate::http::protocol::websocket::validate_extended_connect_websocket_request(
            protocol.as_str(),
            req.headers(),
        )?;
    let state = runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let req_version = req.version();
    let listener_cfg = state
        .ingress_edge_settings(listener_name)
        .ok_or_else(|| anyhow!("listener not found"))?;
    let base_plan = state
        .plan
        .ingress_edge_execution_plan(listener_name, None)
        .ok_or_else(|| anyhow!("listener plan not found"))?;
    let effective_policy = base_plan.policy_context.clone();

    let authority = req
        .uri()
        .authority()
        .ok_or_else(|| anyhow!("missing authority"))?
        .as_str()
        .to_string();
    let scheme = req.uri().scheme_str().unwrap_or("https").to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let (host, port) =
        parse_authority_host_port(authority.as_str(), default_port_for_scheme(&scheme))
            .ok_or_else(|| anyhow!("invalid extended CONNECT authority"))?;
    let original_incremental = incremental_enabled(req.headers());
    let mut sanitized_headers = req.headers().clone();
    sanitize_headers_for_policy(
        &state,
        &effective_policy,
        direct_addr.ip(),
        &mut sanitized_headers,
    )?;
    let request_context = IdentityRequestContext::from_request_parts(
        req.method().as_str(),
        req.uri(),
        &sanitized_headers,
        &scheme,
    );
    let mut identity = match resolve_identity(
        &state,
        &effective_policy,
        direct_addr.ip(),
        Some(&sanitized_headers),
        None,
        request_context.as_ref(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            if let Some(response) =
                identity_response_for_error(req.method(), req_version, proxy_name, &error)
            {
                return response;
            }
            return Err(error);
        }
    };
    let destination = state.classify_destination(
        &DestinationInputs {
            host: Some(host.as_str()),
            ip: host.parse().ok(),
            sni: Some(host.as_str()),
            scheme: Some(scheme.as_str()),
            port: Some(port),
            alpn: Some("h2"),
            ..Default::default()
        },
        base_plan.destination_resolution.as_ref(),
    );
    let request_uri = req.uri().to_string();
    let request_query_owned = req
        .uri()
        .path_and_query()
        .and_then(|pq| pq.query())
        .map(str::to_string);
    let ctx = build_dispatch_connect_rule_context(DispatchConnectRuleContextInput {
        remote_ip: remote_addr.ip(),
        port,
        host: host.as_str(),
        path: Some(path.as_str()),
        authority: authority.as_str(),
        query: request_query_owned.as_deref(),
        scheme: Some(scheme.as_str()),
        http_version: req_version,
        alpn: Some("h2"),
        destination: &destination,
        headers: &sanitized_headers,
    });
    let ConnectAdmission {
        action,
        matched_rule,
        mut request_limits,
        response_headers,
        timeout_override,
        decision_service_policy_id,
        log_context,
    } = match admit_connect(
        ConnectAdmissionInput {
            state: &state,
            runtime: &runtime,
            listener_name,
            remote_addr,
            req_version,
            proxy_name,
            effective_policy: &effective_policy,
            policy_headers: &sanitized_headers,
            sanitized_headers: &sanitized_headers,
            ctx,
            host: host.as_str(),
            port,
            path: Some(path.as_str()),
            uri: request_uri.as_str(),
            audit_host: host.as_str(),
            challenge: ConnectChallengeTarget::ProxyAuth,
        },
        &mut identity,
    )
    .await?
    {
        std::ops::ControlFlow::Continue(admission) => admission,
        std::ops::ControlFlow::Break(response) => return Ok(response),
    };
    let matched_rule_name = matched_rule.as_deref();
    let audit = ConnectAuditContext {
        state: &state,
        listener_name,
        remote_ip: remote_addr.ip(),
        audit_host: host.as_str(),
        path: Some(path.as_str()),
        matched_rule: matched_rule_name,
        decision_service_policy_id: decision_service_policy_id.as_deref(),
        log_context: &log_context,
    };
    let responder = ConnectResponseContext {
        audit: &audit,
        response_headers: response_headers.as_deref(),
        req_version,
        proxy_name,
    };
    match action.kind {
        ActionKind::Block | ActionKind::Inspect => {
            return Ok(responder.response(
                blocked(state.messages.blocked.as_str()),
                DispatchOutcome::Block,
            ));
        }
        ActionKind::Respond => {
            let local = action
                .local_response
                .as_ref()
                .ok_or_else(|| anyhow!("respond action requires local_response"))?;
            let mut response = finalized_local_response(
                &Method::CONNECT,
                req_version,
                proxy_name,
                local,
                response_headers.as_deref(),
            )?;
            audit.annotate(&mut response, DispatchOutcome::Respond);
            return Ok(response);
        }
        ActionKind::Tunnel | ActionKind::Direct | ActionKind::Proxy => {}
    }

    let upstream_url = resolve_upstream_url(&action, &state, listener_name)?;
    let rate_limit_ctx = RateLimitContext::from_identity(
        remote_addr.ip(),
        &identity,
        matched_rule_name,
        upstream_url.as_deref(),
    );
    let concurrency = request_limits.acquire_concurrency_with_retry(&rate_limit_ctx);
    let _concurrency_permits = match concurrency.permits {
        Some(permits) => permits,
        None => {
            return Ok(responder.too_many(
                concurrency.retry_after,
                concurrency.connection_limit_reached,
                &mut request_limits,
                original_incremental,
            ));
        }
    };
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    let tunnel_idle_timeout =
        Duration::from_millis(state.plan.limits.timeouts.tunnel_idle_timeout_ms.max(1));
    let declared_request_length = req.headers().declared_content_length()?;
    let upstream = match open_upstream_h2_extended_connect_stream(
        req.uri(),
        &sanitized_headers,
        protocol,
        proxy_name,
        upstream_url.as_deref(),
        upstream_timeout,
        listener_cfg.upstream_tls_trust().as_deref(),
    )
    .await
    {
        Ok(upstream) => upstream,
        Err(err) => {
            warn!(error = ?err, "forward HTTP/2 extended CONNECT establish failed");
            return Ok(responder.proxy_error(&state));
        }
    };

    let H2ExtendedConnectUpstream {
        interim,
        response,
        send_stream,
    } = upstream;
    if let Some(offered) = websocket_protocols.as_deref() {
        crate::http::protocol::websocket::validate_extended_connect_websocket_response(
            response.status(),
            response.headers(),
            offered,
        )?;
    }
    let (_, downstream_body) = req.into_head_and_body();
    if !response.status().is_success() {
        let mut response =
            h2_response_to_owner(state.plan.limits.timeouts.idle_timeout(), response)?;
        finalize_response_with_headers_in_place(
            &Method::CONNECT,
            req_version,
            proxy_name,
            &mut response,
            response_headers.as_deref(),
            false,
        );
        if !interim.is_empty() {
            response.extensions_mut().insert(interim);
        }
        audit.annotate(&mut response, DispatchOutcome::Allow);
        return Ok(response);
    }

    let response = own_h2_extended_connect_response(response)?.map_body(|upstream_body| {
        spawn_h2_extended_connect_relay(
            downstream_body,
            declared_request_length,
            send_stream,
            upstream_body,
            tunnel_idle_timeout,
        )
    });
    let mut response = finalize_extended_connect_response_with_headers(
        req_version,
        proxy_name,
        response,
        response_headers.as_deref(),
        false,
    );
    if !interim.is_empty() {
        response.extensions_mut().insert(interim);
    }
    audit.annotate(&mut response, DispatchOutcome::Allow);
    Ok(response)
}

/// Inbound HTTP/2 CONNECT-TCP (`:protocol=connect-tcp`,
/// `draft-ietf-httpbis-connect-tcp-18`, an Internet-Draft).
///
/// Unlike generic extended CONNECT, `:authority` identifies this proxy; the
/// real destination comes from the URI-template path (`target_host` /
/// `target_port`) and `:scheme`. Authentication uses the ordinary
/// `Authorization` header (401 + `WWW-Authenticate`), never proxy auth.
/// The TCP connection is established before the 2xx; `DATA`/`FINAL_DATA`
/// capsules then relay incrementally in both directions.
#[allow(clippy::too_many_lines)]
async fn handle_h2_connect_tcp(
    req: Request<Body>,
    runtime: Runtime,
    listener_name: &str,
    remote_addr: SocketAddr,
    direct_addr: SocketAddr,
) -> Result<OwnerResponse<Body>> {
    let state = runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let req_version = req.version();
    let listener_cfg = state
        .ingress_edge_settings(listener_name)
        .ok_or_else(|| anyhow!("listener not found"))?;
    // Single transport-independent CONNECT-TCP config (compiled from
    // `connect_tcp`); the same setting governs HTTP/2 and HTTP/3.
    let connect_tcp_cfg = listener_cfg.connect_tcp.clone();

    macro_rules! local_error_response {
        ($status:expr, $message:expr) => {{
            let mut response = OwnerResponse::new(Body::from($message));
            *response.status_mut() = $status;
            finalize_response_for_request(
                &Method::CONNECT,
                req_version,
                proxy_name,
                response,
                false,
            )
        }};
    }
    if !connect_tcp_cfg.enabled {
        return Ok(local_error_response!(
            StatusCode::NOT_IMPLEMENTED,
            "CONNECT-TCP is disabled".to_string()
        ));
    }
    if validate_connect_tcp_capsule_protocol(req.headers()).is_err() {
        return Ok(local_error_response!(
            StatusCode::BAD_REQUEST,
            "invalid Capsule-Protocol for CONNECT-TCP".to_string()
        ));
    }
    let authority = match req.uri().authority() {
        Some(authority) => authority.as_str().to_string(),
        None => {
            return Ok(local_error_response!(
                StatusCode::BAD_REQUEST,
                "missing CONNECT-TCP authority".to_string()
            ));
        }
    };
    if req.uri().path_and_query().is_none() {
        return Ok(local_error_response!(
            StatusCode::BAD_REQUEST,
            "missing CONNECT-TCP :path".to_string()
        ));
    }
    let path = req
        .uri()
        .path_and_query()
        .map(|path| path.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let (target_host, target_port) =
        match parse_connect_tcp_target(req.uri(), connect_tcp_cfg.uri_template.as_deref()) {
            Ok(target) => target,
            Err(_) => {
                return Ok(local_error_response!(
                    StatusCode::BAD_REQUEST,
                    "invalid CONNECT-TCP target".to_string()
                ));
            }
        };
    let scheme =
        match validate_connect_tcp_scheme(req.uri(), connect_tcp_cfg.uri_template.as_deref()) {
            Ok(scheme) => scheme.to_string(),
            Err(_) => {
                let message = if req.uri().scheme_str().is_some() {
                    "invalid CONNECT-TCP :scheme"
                } else {
                    "missing CONNECT-TCP :scheme"
                };
                return Ok(local_error_response!(
                    StatusCode::BAD_REQUEST,
                    message.to_string()
                ));
            }
        };
    if let Err(message) = validate_h2_connect_tcp_proxy_authority(
        req.headers(),
        &authority,
        default_port_for_scheme(&scheme),
    ) {
        return Ok(local_error_response!(StatusCode::BAD_REQUEST, message));
    }

    let base_plan = state
        .plan
        .ingress_edge_execution_plan(listener_name, None)
        .ok_or_else(|| anyhow!("listener plan not found"))?;
    let effective_policy = base_plan.policy_context.clone();

    let original_incremental = incremental_enabled(req.headers());
    let mut sanitized_headers = req.headers().clone();
    sanitize_headers_for_policy(
        &state,
        &effective_policy,
        direct_addr.ip(),
        &mut sanitized_headers,
    )?;
    // Basic authentication remains handled by the proxy's configured authenticator.
    #[cfg(feature = "auth-basic")]
    let auth_headers = super::tcp::connect_tcp_auth_headers(&sanitized_headers)?;
    #[cfg(not(feature = "auth-basic"))]
    let auth_headers = sanitized_headers.clone();
    let request_context = IdentityRequestContext::from_request_parts(
        req.method().as_str(),
        req.uri(),
        &sanitized_headers,
        &scheme,
    );
    let mut identity = match resolve_identity(
        &state,
        &effective_policy,
        direct_addr.ip(),
        Some(&sanitized_headers),
        None,
        request_context.as_ref(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            if let Some(response) =
                identity_response_for_error(req.method(), req_version, proxy_name, &error)
            {
                return response;
            }
            return Err(error);
        }
    };
    let destination = state.classify_destination(
        &DestinationInputs {
            host: Some(target_host.as_str()),
            ip: target_host.parse().ok(),
            sni: Some(target_host.as_str()),
            scheme: Some(scheme.as_str()),
            port: Some(target_port),
            alpn: Some("h2"),
            ..Default::default()
        },
        base_plan.destination_resolution.as_ref(),
    );
    let auth_uri = format!("{scheme}://{authority}{path}");
    let request_query_owned = req
        .uri()
        .path_and_query()
        .and_then(|query| query.query())
        .map(str::to_string);
    let ctx = build_dispatch_connect_rule_context(DispatchConnectRuleContextInput {
        remote_ip: remote_addr.ip(),
        port: target_port,
        host: target_host.as_str(),
        path: Some(path.as_str()),
        authority: authority.as_str(),
        query: request_query_owned.as_deref(),
        scheme: Some(scheme.as_str()),
        http_version: req_version,
        alpn: Some("h2"),
        destination: &destination,
        headers: &sanitized_headers,
    });
    let ConnectAdmission {
        action,
        matched_rule,
        mut request_limits,
        response_headers,
        timeout_override,
        decision_service_policy_id,
        log_context,
    } = match admit_connect(
        ConnectAdmissionInput {
            state: &state,
            runtime: &runtime,
            listener_name,
            remote_addr,
            req_version,
            proxy_name,
            effective_policy: &effective_policy,
            policy_headers: &auth_headers,
            sanitized_headers: &sanitized_headers,
            ctx,
            host: target_host.as_str(),
            port: target_port,
            path: Some(path.as_str()),
            uri: auth_uri.as_str(),
            audit_host: target_host.as_str(),
            challenge: ConnectChallengeTarget::OriginAuth,
        },
        &mut identity,
    )
    .await?
    {
        std::ops::ControlFlow::Continue(admission) => admission,
        std::ops::ControlFlow::Break(response) => return Ok(response),
    };
    let matched_rule_name = matched_rule.as_deref();
    let audit = ConnectAuditContext {
        state: &state,
        listener_name,
        remote_ip: remote_addr.ip(),
        audit_host: target_host.as_str(),
        path: Some(path.as_str()),
        matched_rule: matched_rule_name,
        decision_service_policy_id: decision_service_policy_id.as_deref(),
        log_context: &log_context,
    };
    let responder = ConnectResponseContext {
        audit: &audit,
        response_headers: response_headers.as_deref(),
        req_version,
        proxy_name,
    };
    match action.kind {
        ActionKind::Block | ActionKind::Inspect => {
            return Ok(responder.response(
                blocked(state.messages.blocked.as_str()),
                DispatchOutcome::Block,
            ));
        }
        ActionKind::Respond => {
            let local = action
                .local_response
                .as_ref()
                .ok_or_else(|| anyhow!("respond action requires local_response"))?;
            let mut response = finalized_local_response(
                &Method::CONNECT,
                req_version,
                proxy_name,
                local,
                response_headers.as_deref(),
            )?;
            audit.annotate(&mut response, DispatchOutcome::Respond);
            return Ok(response);
        }
        ActionKind::Tunnel | ActionKind::Direct | ActionKind::Proxy => {}
    }

    let upstream = resolve_upstream(&action, &state, listener_name)?;
    let rate_limit_upstream = connect_tcp_rate_limit_upstream_key(
        upstream.as_ref().map(|upstream| upstream.key()),
        &target_host,
        target_port,
    );
    let rate_limit_ctx = RateLimitContext::from_identity(
        remote_addr.ip(),
        &identity,
        matched_rule_name,
        Some(rate_limit_upstream.as_str()),
    );
    let concurrency = request_limits.acquire_concurrency_with_retry(&rate_limit_ctx);
    let concurrency_permits = match concurrency.permits {
        Some(permits) => permits,
        None => {
            return Ok(responder.too_many(
                concurrency.retry_after,
                concurrency.connection_limit_reached,
                &mut request_limits,
                original_incremental,
            ));
        }
    };
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    let tunnel_idle_timeout = Duration::from_secs(connect_tcp_cfg.idle_timeout_secs);

    // Connect the TCP leg before answering 2xx: a failed dial is a 502,
    // never a half-open capsule stream.
    let tcp = if let Some(upstream) = upstream {
        match connect_tunnel_target(
            &target_host,
            target_port,
            Some(&upstream),
            proxy_name,
            upstream_timeout,
            state.plan.limits.timeouts.connect_handshake_timeout(),
        )
        .await
        {
            Ok(tunnel) => tunnel.io,
            Err(err) => {
                warn!(error = ?err, "forward HTTP/2 CONNECT-TCP upstream tunnel failed");
                return Ok(responder.proxy_error(&state));
            }
        }
    } else {
        match open_direct_connect_tcp_stream(
            &target_host,
            target_port,
            upstream_timeout,
            &connect_tcp_cfg.allowed_destination_cidrs,
        )
        .await
        {
            Ok(Some(stream)) => {
                let io: crate::upstream::connect::TunnelIo = Box::new(stream);
                io
            }
            Ok(None) => {
                return Ok(responder.response(
                    blocked(state.messages.blocked.as_str()),
                    DispatchOutcome::Block,
                ));
            }
            Err(err) => {
                warn!(error = ?err, "forward HTTP/2 direct CONNECT-TCP setup failed");
                return Ok(responder.proxy_error(&state));
            }
        }
    };

    let (_, downstream_body) = req.into_head_and_body();
    let relay_body = spawn_h2_connect_tcp_relay(
        downstream_body,
        tcp,
        tunnel_idle_timeout,
        rate_limit_ctx,
        request_limits,
        concurrency_permits,
    );
    let mut success = OwnerResponse::new(relay_body);
    *success.status_mut() = StatusCode::OK;
    success.headers_mut().insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("capsule-protocol")
            .map_err(|_| anyhow!("CONNECT-TCP capsule-protocol header is not ordinary"))?,
        http::HeaderValue::from_static("?1"),
    );
    let mut response = finalize_extended_connect_response_with_headers(
        req_version,
        proxy_name,
        success,
        response_headers.as_deref(),
        false,
    );
    audit.annotate(&mut response, DispatchOutcome::Allow);
    Ok(response)
}

fn connect_tcp_rate_limit_upstream_key(
    upstream_key: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> String {
    upstream_key.map(str::to_owned).unwrap_or_else(|| {
        if target_host.contains(':') {
            format!("[{target_host}]:{target_port}")
        } else {
            format!("{target_host}:{target_port}")
        }
    })
}

/// The H2 `:authority` of a CONNECT-TCP request identifies this proxy, not the
/// destination. An explicit `Host` header must name the same proxy authority.
fn validate_h2_connect_tcp_proxy_authority(
    headers: &qpx_core::http_message::Headers,
    authority: &str,
    default_port: u16,
) -> Result<(), String> {
    let name = qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::HOST)
        .map_err(|err| err.to_string())?;
    let mut values = headers.get_all(&name);
    let Some(value) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err("multiple Host headers are not allowed".to_string());
    }
    let raw = value
        .to_str()
        .map_err(|_| "invalid Host header".to_string())?
        .trim();
    if raw.is_empty() {
        return Err("Host header must not be empty".to_string());
    }
    let (expected_host, expected_port) = parse_authority_host_port(authority, default_port)
        .ok_or_else(|| "invalid CONNECT-TCP :authority".to_string())?;
    let (host, port) = parse_authority_host_port(raw, default_port)
        .ok_or_else(|| "invalid Host header".to_string())?;
    if port != expected_port || !host.eq_ignore_ascii_case(expected_host.as_str()) {
        return Err("Host header does not match CONNECT authority".to_string());
    }
    Ok(())
}

// Import the successful H2 library response before in-domain relay/finalization.
fn own_h2_extended_connect_response<B>(response: http::Response<B>) -> Result<OwnerResponse<B>> {
    let mut response = own_h2_response(response, "HTTP/2 CONNECT response")?;
    response.extensions_mut().clear();
    Ok(response)
}

#[cfg(test)]
mod tests;
