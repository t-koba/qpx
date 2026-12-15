use super::policy::{ForwardPolicyDecision, evaluate_forward_policy};
use crate::destination::DestinationInputs;
#[cfg(feature = "auth-basic")]
use crate::forward::request::proxy_auth_required;
use crate::forward::request::resolve_upstream;
use crate::http::dispatch::limit_response::append_connection_limit_reached;
use crate::http::dispatch::{
    DispatchConnectRuleContextInput, DispatchOutcome, build_dispatch_connect_rule_context,
};
use crate::http::local_response::finalized_local_response;
#[cfg(feature = "auth-basic")]
use crate::http::protocol::common::forbidden_response as forbidden;
use crate::http::protocol::common::{
    blocked_response as blocked, connect_established_response as connect_established,
    too_many_requests_response as too_many_requests,
};
use crate::http::protocol::incremental::incremental_enabled;
use crate::http::protocol::l7::{
    finalize_response_for_request, finalize_response_with_headers_in_place,
};
use crate::policy_context::{
    DecisionServiceInput, DecisionServiceMode, IdentityRequestContext,
    authentication_response_for_error, enforce_decision_service, resolve_identity_for_request,
    sanitize_headers_for_policy,
};
use crate::rate_limit::{AppliedRateLimits, RateLimitContext, TransportScope};
use crate::runtime::Runtime;
use crate::upstream::connect::connect_tunnel_target;
use crate::upstream::io_copy::BandwidthThrottle;
use ::http::{Method, StatusCode};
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

mod audit;
mod connect_h2;
mod decision_service;
mod extended;
mod inspect;
pub(crate) mod tcp;
mod tunnel;
#[cfg(feature = "http3")]
pub(in crate::forward) mod udp_upstream;

use self::audit::ConnectAuditContext;
use self::connect_h2::handle_h2_extended_connect;
pub(super) use self::decision_service::apply_connect_decision_service;
#[cfg(all(feature = "http3", feature = "http3-backend-qpx"))]
pub(super) use self::inspect::listener_upstream_tls_settings;
pub(super) use self::inspect::{
    ConnectPolicyInput, decide_connect_action_from_client_hello,
    decide_connect_action_from_tls_metadata,
};
#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(in crate::forward) use self::tunnel::connect_tls_fingerprints_required;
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
        "https",
    );
    let mut identity = match resolve_identity_for_request(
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
                authentication_response_for_error(req.method(), req_version, proxy_name, &error)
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
        http_version: req_version,
        alpn: None,
        destination: &destination,
        headers: &sanitized_headers,
        identity: &identity,
    });
    #[cfg(feature = "auth-basic")]
    macro_rules! pre_access_response {
        ($base:expr, $log_context:expr, $outcome:expr) => {{
            let mut response = finalize_response_for_request(
                &Method::CONNECT,
                req_version,
                proxy_name,
                $base,
                false,
            );
            ConnectAuditContext {
                state: &state,
                listener_name,
                remote_ip: remote_addr.ip(),
                audit_host: host.as_str(),
                path: None,
                matched_rule: None,
                decision_service_policy_id: None,
                log_context: $log_context,
            }
            .annotate(&mut response, $outcome);
            response
        }};
    }

    let (mut action, matched_rule) = match evaluate_forward_policy(
        &runtime,
        listener_name,
        ctx,
        &sanitized_headers,
        "CONNECT",
        &authority,
    )
    .await?
    {
        ForwardPolicyDecision::Allow(allowed) => {
            identity.supplement_builtin_auth(allowed.authenticated_user.as_ref());
            (allowed.action, allowed.matched_rule)
        }
        #[cfg(feature = "auth-basic")]
        ForwardPolicyDecision::Challenge(chal) => {
            let log_context = identity.to_log_context(None, None, None);
            return Ok(pre_access_response!(
                proxy_auth_required(chal, state.messages.proxy_auth_required.as_str()),
                &log_context,
                DispatchOutcome::Challenge
            ));
        }
        #[cfg(feature = "auth-basic")]
        ForwardPolicyDecision::Forbidden => {
            let log_context = identity.to_log_context(None, None, None);
            return Ok(pre_access_response!(
                forbidden(state.messages.forbidden.as_str()),
                &log_context,
                DispatchOutcome::Forbidden
            ));
        }
    };
    let selected_plan = state
        .plan
        .ingress_edge_execution_plan(listener_name, matched_rule.as_deref())
        .ok_or_else(|| anyhow!("compiled CONNECT listener execution plan not found"))?;
    let matched_rule_name = matched_rule.as_deref();
    let (request_limit_ctx, mut request_limits, retry_after) = acquire_initial_connect_rate_limit(
        &state.policy.rate_limiters,
        &selected_plan.rate_limits,
        remote_addr.ip(),
        &identity,
        matched_rule_name,
    )?;
    if let Some(retry_after) = retry_after {
        let mut response = finalize_response_for_request(
            &Method::CONNECT,
            req_version,
            proxy_name,
            too_many_requests(Some(retry_after)),
            false,
        );
        request_limits.apply_rate_limit_fields(response.headers_mut(), Some(retry_after));
        return Ok(response);
    }
    let decision_service = enforce_decision_service(
        &state,
        &effective_policy,
        DecisionServiceInput {
            mode: DecisionServiceMode::ForwardConnect,
            proxy_kind: crate::http::dispatch::ProxyKind::Forward,
            proxy_name,
            scope_name: listener_name,
            remote_ip: remote_addr.ip(),
            dst_port: Some(port),
            host: Some(host.as_str()),
            sni: Some(host.as_str()),
            method: Some("CONNECT"),
            path: None,
            uri: Some(authority.as_str()),
            matched_rule: matched_rule_name,
            matched_route: None,
            action: Some(&action),
            headers: Some(&sanitized_headers),
            identity: &identity,
        },
    )
    .await?;
    let (decision_service_policy_id, log_context) =
        decision_service.tagged_log_context(&identity, matched_rule_name, None);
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
    let (response_headers, timeout_override) = match apply_connect_decision_service(
        decision_service,
        req_version,
        proxy_name,
        state.messages.forbidden.as_str(),
        &state.policy.rate_limiters,
        &mut request_limits,
        &request_limit_ctx,
        &mut action,
    )? {
        std::ops::ControlFlow::Continue(allow) => (allow.headers, allow.timeout_override),
        std::ops::ControlFlow::Break((mut response, outcome)) => {
            // Preserve the existing H1/H2 behavior for profile-based rate limits.
            if !matches!(outcome, DispatchOutcome::RateLimited) {
                audit.annotate(&mut response, outcome);
            }
            return Ok(response);
        }
    };
    let upstream_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_millis(state.plan.limits.timeouts.upstream_http_timeout_ms)
    });
    macro_rules! connect_response {
        ($base:expr, $outcome:expr) => {{
            let mut response = $base;
            finalize_response_with_headers_in_place(
                &Method::CONNECT,
                req_version,
                proxy_name,
                &mut response,
                response_headers.as_deref(),
                false,
            );
            audit.annotate(&mut response, $outcome);
            response
        }};
    }
    macro_rules! blocked_connect_response {
        () => {
            connect_response!(
                blocked(state.messages.blocked.as_str()),
                DispatchOutcome::Block
            )
        };
    }
    macro_rules! too_many_connect_response {
        ($concurrency:ident) => {{
            let retry_after = $concurrency.retry_after;
            let mut response = connect_response!(
                too_many_requests(retry_after),
                DispatchOutcome::ConcurrencyLimited
            );
            request_limits.apply_rate_limit_fields(response.headers_mut(), retry_after);
            append_connection_limit_reached(
                response.headers_mut(),
                proxy_name,
                original_incremental && $concurrency.connection_limit_reached,
            );
            response
        }};
    }
    macro_rules! proxy_error_connect_response {
        () => {
            connect_response!(
                {
                    let mut response =
                        OwnerResponse::new(Body::from(state.messages.proxy_error.clone()));
                    *response.status_mut() = StatusCode::BAD_GATEWAY;
                    response
                },
                DispatchOutcome::Error
            )
        };
    }
    macro_rules! established_connect_response {
        () => {
            connect_response!(connect_established(), DispatchOutcome::Allow)
        };
    }

    match action.kind {
        ActionKind::Block => Ok(blocked_connect_response!()),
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
                Ok(blocked_connect_response!())
            }

            #[cfg(feature = "mitm")]
            {
                let listener_cfg = state
                    .ingress_edge_settings(listener_name)
                    .ok_or_else(|| anyhow!("listener not found"))?;
                let tls_inspection = listener_cfg.tls_inspection.as_ref();
                if !tls_inspection.map(|t| t.enabled).unwrap_or(false) {
                    return Ok(blocked_connect_response!());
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
                        return Ok(too_many_connect_response!(concurrency));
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
                        return Ok(proxy_error_connect_response!());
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
                let identity_for_task = identity.clone();
                let action_for_task = action.clone();
                let matched_rule_for_task = matched_rule.as_ref().map(|rule| rule.to_string());
                let mut response = established_connect_response!();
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
                            identity: identity_for_task,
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
                    return Ok(too_many_connect_response!(concurrency));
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
                    return Ok(proxy_error_connect_response!());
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
            let identity_for_task = identity.clone();
            let action_for_task = action.clone();
            let matched_rule_for_task = matched_rule.as_ref().map(|rule| rule.to_string());
            let connection_age_limit = req
                .extensions()
                .get::<crate::http::codec::conn_age::ConnectionAgeLimit>()
                .copied();
            let mut response = established_connect_response!();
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
                        identity: identity_for_task,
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
