use crate::destination::DestinationInputs;
use crate::forward::request::resolve_upstream;
use crate::http::dispatch::{
    DispatchConnectRuleContextInput, DispatchOutcome, build_dispatch_connect_rule_context,
};
use crate::http::local_response::finalized_local_response;
use crate::http::protocol::incremental::incremental_enabled;
use crate::policy_context::{
    IdentityRequestContext, identity_response_for_error, resolve_identity,
    sanitize_headers_for_policy,
};
use crate::rate_limit::{AppliedRateLimits, RateLimitContext, TransportScope};
use crate::runtime::Runtime;
use crate::upstream::connect::connect_tunnel_target;
use crate::upstream::io_copy::BandwidthThrottle;
use ::http::Method;
use anyhow::{Result, anyhow};
use h2::ext::Protocol as H2Protocol;
use qpx_core::config::ActionKind;
use qpx_core::http_message::{Request as OwnerRequest, Response as OwnerResponse};
use qpx_http::body::Body;
use qpx_http::protocol::address::parse_authority_host_port;
use std::net::SocketAddr;
use std::time::Duration as StdDuration;
use tokio::task;
use tokio::time::Duration;
use tracing::warn;

mod admission;
mod audit;
mod connect_h2;
pub(in crate::forward) mod decision_service;
mod extended;
mod inspect;
pub(crate) mod target;
pub(crate) mod tcp;
mod tunnel;
#[cfg(feature = "http3")]
pub(in crate::forward) mod udp_upstream;

pub(crate) use self::admission::ConnectChallengeTarget;
use self::admission::{
    ConnectAdmission, ConnectAdmissionInput, ConnectResponseContext, admit_connect,
};
use self::audit::ConnectAuditContext;
use self::connect_h2::handle_h2_extended_connect;
#[cfg(feature = "http3")]
pub(super) use self::inspect::listener_upstream_tls_settings;
pub(super) use self::inspect::{
    ConnectPolicyInput, decide_connect_action_from_client_hello,
    decide_connect_action_from_tls_metadata,
};
use self::tunnel::{TunnelConnectClient, TunnelConnectContext, tunnel_connect};

/// Initial Connect-only plan limits (scope `Connect`, cost 1); the context feeds profile merging.
pub(super) fn acquire_initial_connect_rate_limit(
    rate_limiters: &crate::rate_limit::RateLimiters,
    plan: &crate::rate_limit::CompiledRateLimitPlan,
    remote_ip: std::net::IpAddr,
    identity: &crate::policy_context::ResolvedIdentity,
    matched_rule_name: Option<&str>,
) -> Result<(RateLimitContext, AppliedRateLimits, Option<StdDuration>)> {
    let ctx = RateLimitContext::from_identity(remote_ip, identity, matched_rule_name, None);
    let acquired =
        rate_limiters.collect_checked_plan_request(plan, None, TransportScope::Connect, &ctx, 1)?;
    Ok((ctx, acquired.limits, acquired.retry_after))
}

/// The request pieces the CONNECT identity decision reads.
struct ConnectRequestParts<'a> {
    method: &'a Method,
    version: http::Version,
    uri: &'a http::Uri,
    headers: &'a qpx_core::http_message::Headers,
}

impl<'a> ConnectRequestParts<'a> {
    fn of(req: &'a OwnerRequest<Body>) -> Self {
        Self {
            method: req.method(),
            version: req.version(),
            uri: req.uri(),
            headers: req.headers(),
        }
    }
}

/// The identity decision every CONNECT path makes: sanitize the headers once,
/// resolve the request's identity, and turn an identity error into a response
/// where the protocol allows one.
enum ConnectIdentity {
    Resolved {
        sanitized_headers: qpx_core::http_message::Headers,
        identity: crate::policy_context::ResolvedIdentity,
    },
    Response(Result<OwnerResponse<Body>>),
}

async fn resolve_connect_identity(
    state: &crate::runtime::RuntimeState,
    effective_policy: &crate::policy_context::EffectivePolicyContext,
    direct_ip: std::net::IpAddr,
    parts: ConnectRequestParts<'_>,
    scheme: &str,
) -> Result<ConnectIdentity> {
    let ConnectRequestParts {
        method,
        version,
        uri,
        headers,
    } = parts;
    let mut sanitized_headers = headers.clone();
    sanitize_headers_for_policy(state, effective_policy, direct_ip, &mut sanitized_headers)?;
    let request_context = IdentityRequestContext::from_request_parts(
        method.as_str(),
        uri,
        &sanitized_headers,
        scheme,
    );
    let identity = match resolve_identity(
        state,
        effective_policy,
        direct_ip,
        Some(&sanitized_headers),
        None,
        request_context.as_ref(),
    )
    .await
    {
        Ok(identity) => identity,
        Err(error) => {
            if let Some(response) = identity_response_for_error(
                method,
                version,
                state.plan.identity.proxy_name.as_ref(),
                &error,
            ) {
                return Ok(ConnectIdentity::Response(response));
            }
            return Err(error);
        }
    };
    Ok(ConnectIdentity::Resolved {
        sanitized_headers,
        identity,
    })
}

pub(super) async fn handle_connect(
    req: OwnerRequest<Body>,
    runtime: Runtime,
    listener_name: &str,
    remote_addr: SocketAddr,
    direct_addr: SocketAddr,
) -> Result<OwnerResponse<Body>> {
    if req.version() == http::Version::HTTP_2 && req.extensions().get::<H2Protocol>().is_some() {
        return handle_h2_extended_connect(req, runtime, listener_name, remote_addr, direct_addr)
            .await;
    }
    let state = runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let req_version = req.version();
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
    let (host, port) = parse_authority_host_port(&authority, 443)
        .ok_or_else(|| anyhow!("invalid connect authority"))?;
    let audit_host = host.clone();
    let original_incremental = incremental_enabled(req.headers());
    let (sanitized_headers, mut identity) = match resolve_connect_identity(
        &state,
        &effective_policy,
        direct_addr.ip(),
        ConnectRequestParts::of(&req),
        "https",
    )
    .await?
    {
        ConnectIdentity::Resolved {
            sanitized_headers,
            identity,
        } => (sanitized_headers, identity),
        ConnectIdentity::Response(response) => return response,
    };
    let destination = state.classify_destination(
        &DestinationInputs {
            host: Some(host.as_str()),
            ip: host.parse().ok(),
            sni: Some(host.as_str()),
            scheme: Some("https"),
            port: Some(port),
            ..Default::default()
        },
        base_plan.destination_resolution.as_ref(),
    );

    let ctx = build_dispatch_connect_rule_context(DispatchConnectRuleContextInput {
        remote_ip: remote_addr.ip(),
        port,
        host: host.as_str(),
        path: None,
        authority: authority.as_str(),
        query: None,
        scheme: None,
        http_version: req_version,
        alpn: None,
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
            path: None,
            uri: authority.as_str(),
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
        audit_host: audit_host.as_str(),
        path: None,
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
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    match action.kind {
        ActionKind::Block => Ok(responder.blocked(&state)),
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
            Ok(response)
        }
        ActionKind::Inspect => {
            #[cfg(not(feature = "mitm"))]
            {
                Ok(responder.blocked(&state))
            }

            #[cfg(feature = "mitm")]
            {
                let listener_cfg = state
                    .ingress_edge_settings(listener_name)
                    .ok_or_else(|| anyhow!("listener not found"))?;
                let tls_inspection = listener_cfg.tls_inspection.as_ref();
                if !tls_inspection.map(|t| t.enabled).unwrap_or(false) {
                    return Ok(responder.blocked(&state));
                }
                let verify =
                    state.tls_verify_upstream(Some(listener_cfg), listener_name, host.as_str());
                let upstream = resolve_upstream(&action, &state, listener_name)?;
                let rate_limit_ctx = RateLimitContext::from_identity(
                    remote_addr.ip(),
                    &identity,
                    matched_rule_name,
                    upstream.as_ref().map(|upstream| upstream.key()),
                );
                let concurrency = request_limits.acquire_concurrency_with_retry(&rate_limit_ctx);
                let concurrency_permits = match concurrency.permits {
                    Some(permits) => Some(permits),
                    None => {
                        return Ok(responder.too_many(
                            concurrency.retry_after,
                            concurrency.connection_limit_reached,
                            &mut request_limits,
                            original_incremental,
                        ));
                    }
                };
                let upstream_connected = match connect_tunnel_target(
                    &host,
                    port,
                    upstream.as_ref(),
                    proxy_name,
                    upstream_timeout,
                    state.plan.limits.timeouts.connect_handshake_timeout(),
                )
                .await
                {
                    Ok(stream) => stream,
                    Err(_) => {
                        return Ok(responder.proxy_error(&state));
                    }
                };
                let connection_age_limit = req
                    .extensions()
                    .get::<crate::http::codec::conn_age::ConnectionAgeLimit>()
                    .copied();
                let runtime_for_mitm = runtime.clone();
                let listener_name_owned = listener_name.to_string();
                let authority_for_task = authority.clone();
                let sanitized_headers_for_task = sanitized_headers.clone();
                let action_for_task = action.clone();
                let matched_rule_for_task = matched_rule.as_ref().map(|rule| rule.to_string());
                let mut response = responder.established();
                let client = TunnelConnectClient::new(req, &mut response);
                task::spawn(async move {
                    if let Err(err) = tunnel_connect(
                        client,
                        upstream_connected,
                        runtime_for_mitm,
                        TunnelConnectContext {
                            remote_addr,
                            direct_addr,
                            connection_age_limit,
                            listener_name: listener_name_owned,
                            host,
                            port,
                            authority: authority_for_task,
                            request_version: req_version,
                            sanitized_headers: sanitized_headers_for_task,
                            initial_action: action_for_task,
                            matched_rule: matched_rule_for_task,
                            verify_upstream: verify,
                            _concurrency_permits: concurrency_permits,
                            throttle: None,
                        },
                    )
                    .await
                    {
                        warn!(error = ?err, "mitm tunnel failed");
                    }
                });
                Ok(response)
            }
        }
        ActionKind::Tunnel | ActionKind::Direct | ActionKind::Proxy => {
            let upstream = resolve_upstream(&action, &state, listener_name)?;
            let rate_limit_ctx = RateLimitContext::from_identity(
                remote_addr.ip(),
                &identity,
                matched_rule_name,
                upstream.as_ref().map(|upstream| upstream.key()),
            );
            let concurrency = request_limits.acquire_concurrency_with_retry(&rate_limit_ctx);
            let concurrency_permits = match concurrency.permits {
                Some(permits) => Some(permits),
                None => {
                    return Ok(responder.too_many(
                        concurrency.retry_after,
                        concurrency.connection_limit_reached,
                        &mut request_limits,
                        original_incremental,
                    ));
                }
            };
            let connected = match connect_tunnel_target(
                &host,
                port,
                upstream.as_ref(),
                proxy_name,
                upstream_timeout,
                state.plan.limits.timeouts.connect_handshake_timeout(),
            )
            .await
            {
                Ok(stream) => stream,
                Err(_) => {
                    return Ok(responder.proxy_error(&state));
                }
            };
            let throttle = BandwidthThrottle::with_context(
                rate_limit_ctx,
                request_limits.byte_limiters.clone(),
                request_limits.byte_quota_limiters.clone(),
            );
            let runtime_for_tunnel = runtime.clone();
            let listener_name_owned = listener_name.to_string();
            let authority_for_task = authority.clone();
            let sanitized_headers_for_task = sanitized_headers.clone();
            let action_for_task = action.clone();
            let matched_rule_for_task = matched_rule.as_ref().map(|rule| rule.to_string());
            let connection_age_limit = req
                .extensions()
                .get::<crate::http::codec::conn_age::ConnectionAgeLimit>()
                .copied();
            let mut response = responder.established();
            let client = TunnelConnectClient::new(req, &mut response);
            task::spawn(async move {
                if let Err(err) = tunnel_connect(
                    client,
                    connected,
                    runtime_for_tunnel,
                    TunnelConnectContext {
                        remote_addr,
                        direct_addr,
                        // Only the MITM inner re-serve consumes this; opaque
                        // CONNECT tunnels ignore it and stay exempt.
                        connection_age_limit,
                        listener_name: listener_name_owned,
                        host,
                        port,
                        authority: authority_for_task,
                        request_version: req_version,
                        sanitized_headers: sanitized_headers_for_task,
                        initial_action: action_for_task,
                        matched_rule: matched_rule_for_task,
                        verify_upstream: false,
                        _concurrency_permits: concurrency_permits,
                        throttle,
                    },
                )
                .await
                {
                    warn!(error = ?err, "tunnel failed");
                }
            });
            Ok(response)
        }
    }
}

#[cfg(test)]
mod tests;
