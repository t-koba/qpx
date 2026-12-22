//! The transport-neutral HTTP/3 CONNECT decision sequence.
//!
//! Both HTTP/3 backends evaluate the same forward policy, acquire the same
//! per-rule rate limits, enforce the same decision service and shape the same
//! local responses. Only sending a response and converting the H3 codec belong
//! to a backend, so the ordered sequence lives here once.

#[cfg(feature = "auth-basic")]
use super::finalize_h3_connect_auth_response;
use super::{
    H3ConnectRuleContextInput, build_h3_connect_rule_context, h3_connect_rate_limited_response,
};
use crate::destination::DestinationMetadata;
use crate::forward::connect::ConnectChallengeTarget;
use crate::forward::connect::decision_service::apply_connect_decision_service;
use crate::forward::policy::{ForwardPolicyDecision, evaluate_forward_policy};
#[cfg(feature = "auth-basic")]
use crate::forward::request::{http_auth_required, proxy_auth_required};
use crate::http::dispatch::{DispatchOutcome, ProxyKind};
use crate::http::local_response::finalized_local_response;
use crate::http::protocol::common::blocked_response;
use crate::http::protocol::l7::finalize_response_with_headers_in_place;
use crate::policy_context::{
    DecisionServiceInput, DecisionServiceMode, EffectivePolicyContext, ResolvedIdentity,
    enforce_decision_service,
};
use crate::rate_limit::RateLimitContext;
use crate::runtime::{Runtime, RuntimeState};
use anyhow::{Result, anyhow};
use qpx_core::config::{ActionConfig, ActionKind};
use qpx_core::http_message::{Headers, Response as OwnerResponse};
use qpx_core::rules::CompiledHeaderControl;
use qpx_http::body::Body;
use qpx_observability::access_log::RequestLogContext;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Duration;

/// Everything both HTTP/3 CONNECT backends know before the shared decision
/// sequence runs. Each backend fills the parts only it can know (its headers,
/// plan label and auth mapping) and keeps the sending afterwards.
pub(crate) struct H3ConnectAdmissionInput<'a> {
    pub(crate) state: &'a RuntimeState,
    pub(crate) runtime: &'a Runtime,
    pub(crate) listener_name: &'a str,
    pub(crate) remote_addr: SocketAddr,
    pub(crate) proxy_name: &'a str,
    pub(crate) effective_policy: &'a EffectivePolicyContext,
    /// Headers the forward policy evaluates (CONNECT-TCP maps Authorization).
    pub(crate) policy_headers: &'a Headers,
    pub(crate) sanitized_headers: &'a Headers,
    pub(crate) req_authority: &'a str,
    pub(crate) destination: &'a DestinationMetadata,
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) path: Option<&'a str>,
    pub(crate) uri: &'a str,
    pub(crate) challenge: ConnectChallengeTarget,
}

/// The request may continue: the action, headers and rate-limit context the
/// rest of the CONNECT path needs after the decision sequence allowed it.
pub(crate) struct H3ConnectAllow {
    pub(crate) action: ActionConfig,
    pub(crate) matched_rule: Option<String>,
    pub(crate) response_headers: Option<Arc<CompiledHeaderControl>>,
    pub(crate) timeout_override: Option<Duration>,
    pub(crate) rate_limit_profile: Option<String>,
    pub(crate) decision_service_policy_id: Option<String>,
    pub(crate) log_context: RequestLogContext,
    pub(crate) rate_limit_context: RateLimitContext,
}

/// A response the decision sequence produced. The backend sends it and keeps
/// its own transport and codec conversion.
pub(crate) struct H3ConnectResponse {
    pub(crate) response: OwnerResponse<Body>,
    pub(crate) outcome: DispatchOutcome,
    pub(crate) matched_rule: Option<String>,
    pub(crate) decision_service_policy_id: Option<String>,
    pub(crate) log_context: RequestLogContext,
}

pub(crate) enum H3ConnectAdmission {
    Allow(Box<H3ConnectAllow>),
    Respond(Box<H3ConnectResponse>),
    /// Forward policy evaluation failed; the backend sends its static error.
    PolicyError(anyhow::Error),
}

pub(crate) async fn admit_h3_connect(
    input: H3ConnectAdmissionInput<'_>,
    identity: &mut ResolvedIdentity,
) -> Result<H3ConnectAdmission> {
    let H3ConnectAdmissionInput {
        state,
        runtime,
        listener_name,
        remote_addr,
        proxy_name,
        effective_policy,
        policy_headers,
        sanitized_headers,
        req_authority,
        destination,
        host,
        port,
        path,
        uri,
        challenge: challenge_target,
    } = input;
    #[cfg(not(feature = "auth-basic"))]
    let _ = challenge_target;

    let ctx = build_h3_connect_rule_context(H3ConnectRuleContextInput {
        remote_ip: remote_addr.ip(),
        port,
        host,
        path,
        authority: req_authority,
        destination,
        headers: sanitized_headers,
    });
    let (mut action, matched_rule) =
        match evaluate_forward_policy(runtime, listener_name, ctx, policy_headers, "CONNECT", uri)
            .await
        {
            Ok(ForwardPolicyDecision::Allow(allowed)) => {
                identity.supplement_builtin_auth(allowed.authenticated_user.as_ref());
                (
                    allowed.action,
                    allowed.matched_rule.map(|rule| rule.to_string()),
                )
            }
            #[cfg(feature = "auth-basic")]
            Ok(ForwardPolicyDecision::Challenge(challenge)) => {
                let base = match challenge_target {
                    ConnectChallengeTarget::ProxyAuth => {
                        proxy_auth_required(challenge, state.messages.proxy_auth_required.as_str())
                    }
                    ConnectChallengeTarget::OriginAuth => {
                        http_auth_required(challenge, state.messages.proxy_auth_required.as_str())
                    }
                };
                let response = finalize_h3_connect_auth_response(proxy_name, base);
                let log_context = identity.to_log_context(None, None, None);
                return Ok(H3ConnectAdmission::Respond(Box::new(H3ConnectResponse {
                    response,
                    outcome: DispatchOutcome::Challenge,
                    matched_rule: None,
                    decision_service_policy_id: None,
                    log_context,
                })));
            }
            Err(err) => return Ok(H3ConnectAdmission::PolicyError(err)),
        };

    let selected_plan = state
        .plan
        .ingress_edge_execution_plan(listener_name, matched_rule.as_deref())
        .ok_or_else(|| anyhow!("compiled HTTP/3 CONNECT listener execution plan not found"))?;
    let matched_rule_name = matched_rule.as_deref();
    let (request_limit_ctx, mut request_limits, retry_after) =
        crate::forward::connect::acquire_initial_connect_rate_limit(
            &state.policy.rate_limiters,
            &selected_plan.rate_limits,
            remote_addr.ip(),
            identity,
            matched_rule_name,
        )?;
    if let Some(retry_after) = retry_after {
        let log_context = identity.to_log_context(matched_rule_name, None, None);
        let response =
            h3_connect_rate_limited_response(proxy_name, None, &request_limits, Some(retry_after));
        return Ok(H3ConnectAdmission::Respond(Box::new(H3ConnectResponse {
            response,
            outcome: DispatchOutcome::RateLimited,
            matched_rule: matched_rule.clone(),
            decision_service_policy_id: None,
            log_context,
        })));
    }

    let decision_service = enforce_decision_service(
        state,
        effective_policy,
        DecisionServiceInput {
            mode: DecisionServiceMode::ForwardConnect,
            proxy_kind: ProxyKind::Forward,
            proxy_name,
            scope_name: listener_name,
            remote_ip: remote_addr.ip(),
            dst_port: Some(port),
            host: Some(host),
            sni: Some(host),
            method: Some("CONNECT"),
            path,
            uri: Some(uri),
            matched_rule: matched_rule_name,
            matched_route: None,
            action: Some(&action),
            headers: Some(sanitized_headers),
            identity,
        },
    )
    .await?;
    let (decision_service_policy_id, log_context) =
        decision_service.tagged_log_context(identity, matched_rule_name, None);
    let (response_headers, timeout_override, rate_limit_profile) =
        match apply_connect_decision_service(
            decision_service,
            http::Version::HTTP_3,
            proxy_name,
            state.messages.forbidden.as_str(),
            &state.policy.rate_limiters,
            &mut request_limits,
            &request_limit_ctx,
            &mut action,
        )? {
            std::ops::ControlFlow::Continue(allow) => (
                allow.headers,
                allow.timeout_override,
                allow.rate_limit_profile,
            ),
            std::ops::ControlFlow::Break((response, outcome)) => {
                return Ok(H3ConnectAdmission::Respond(Box::new(H3ConnectResponse {
                    response,
                    outcome,
                    matched_rule: matched_rule.clone(),
                    decision_service_policy_id,
                    log_context,
                })));
            }
        };

    let local_response = match action.kind {
        ActionKind::Block => {
            let mut response = blocked_response(state.messages.blocked.as_str());
            finalize_response_with_headers_in_place(
                &http::Method::CONNECT,
                http::Version::HTTP_3,
                proxy_name,
                &mut response,
                response_headers.as_deref(),
                false,
            );
            Some((response, DispatchOutcome::Block))
        }
        ActionKind::Respond => {
            let local = action
                .local_response
                .as_ref()
                .ok_or_else(|| anyhow!("respond action requires local_response"))?;
            Some((
                finalized_local_response(
                    &http::Method::CONNECT,
                    http::Version::HTTP_3,
                    proxy_name,
                    local,
                    response_headers.as_deref(),
                )?,
                DispatchOutcome::Respond,
            ))
        }
        _ => None,
    };
    if let Some((response, outcome)) = local_response {
        return Ok(H3ConnectAdmission::Respond(Box::new(H3ConnectResponse {
            response,
            outcome,
            matched_rule: matched_rule.clone(),
            decision_service_policy_id,
            log_context,
        })));
    }

    Ok(H3ConnectAdmission::Allow(Box::new(H3ConnectAllow {
        action,
        matched_rule,
        response_headers,
        timeout_override,
        rate_limit_profile,
        decision_service_policy_id,
        log_context,
        rate_limit_context: request_limit_ctx,
    })))
}
