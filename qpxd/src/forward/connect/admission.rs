use super::acquire_initial_connect_rate_limit;
use super::audit::ConnectAuditContext;
use super::decision_service::apply_connect_decision_service;
use crate::forward::policy::{ForwardPolicyDecision, evaluate_forward_policy};
#[cfg(feature = "auth-basic")]
use crate::forward::request::{http_auth_required, proxy_auth_required};
use crate::http::dispatch::limit_response::append_connection_limit_reached;
use crate::http::dispatch::{DispatchOutcome, ProxyKind};
use crate::http::protocol::common::{
    blocked_response, connect_established_response, too_many_requests_response as too_many_requests,
};
use crate::http::protocol::l7::{
    finalize_response_for_request, finalize_response_with_headers_in_place,
};
use crate::policy_context::{
    DecisionServiceInput, DecisionServiceMode, EffectivePolicyContext, ResolvedIdentity,
    enforce_decision_service,
};
use crate::rate_limit::AppliedRateLimits;
use crate::runtime::{Runtime, RuntimeState};
use ::http::{Method, StatusCode};
use anyhow::{Result, anyhow};
use qpx_core::config::ActionConfig;
use qpx_core::http_message::{Headers, Response as OwnerResponse};
use qpx_core::rules::{CompiledHeaderControl, RuleMatchContext};
use qpx_http::body::Body;
use qpx_observability::access_log::RequestLogContext;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Duration;

/// Transport-independent admission shared by HTTP/2 extended CONNECT and
/// CONNECT-TCP: forward policy, authentication challenge, per-rule rate
/// limits, decision service enforcement, and the audit context that records
/// each of those outcomes.
pub(super) struct ConnectAdmission {
    pub(super) action: ActionConfig,
    pub(super) matched_rule: Option<Arc<str>>,
    pub(super) request_limits: AppliedRateLimits,
    pub(super) response_headers: Option<Arc<CompiledHeaderControl>>,
    pub(super) timeout_override: Option<Duration>,
    pub(super) decision_service_policy_id: Option<String>,
    pub(super) log_context: RequestLogContext,
}

pub(super) struct ConnectAdmissionInput<'a> {
    pub(super) state: &'a RuntimeState,
    pub(super) runtime: &'a Runtime,
    pub(super) listener_name: &'a str,
    pub(super) remote_addr: SocketAddr,
    pub(super) req_version: http::Version,
    pub(super) proxy_name: &'a str,
    pub(super) effective_policy: &'a EffectivePolicyContext,
    pub(super) policy_headers: &'a Headers,
    pub(super) sanitized_headers: &'a Headers,
    pub(super) ctx: RuleMatchContext<'a>,
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) path: Option<&'a str>,
    pub(super) uri: &'a str,
    pub(super) audit_host: &'a str,
    pub(super) challenge: ConnectChallengeTarget,
}

/// Which authentication scheme a CONNECT request challenges with: proxy
/// authentication (407) for tunnel CONNECT, origin authentication (401) for
/// CONNECT-TCP.
pub(super) enum ConnectChallengeTarget {
    ProxyAuth,
    OriginAuth,
}

pub(super) async fn admit_connect(
    input: ConnectAdmissionInput<'_>,
    identity: &mut ResolvedIdentity,
) -> Result<std::ops::ControlFlow<OwnerResponse<Body>, ConnectAdmission>> {
    let ConnectAdmissionInput {
        state,
        runtime,
        listener_name,
        remote_addr,
        req_version,
        proxy_name,
        effective_policy,
        policy_headers,
        sanitized_headers,
        ctx,
        host,
        port,
        path,
        uri,
        audit_host,
        challenge,
    } = input;
    #[cfg(not(feature = "auth-basic"))]
    let _ = challenge;

    let (mut action, matched_rule) =
        match evaluate_forward_policy(runtime, listener_name, ctx, policy_headers, "CONNECT", uri)
            .await?
        {
            ForwardPolicyDecision::Allow(allowed) => {
                identity.supplement_builtin_auth(allowed.authenticated_user.as_ref());
                (allowed.action, allowed.matched_rule)
            }
            #[cfg(feature = "auth-basic")]
            ForwardPolicyDecision::Challenge(chal) => {
                let base = match challenge {
                    ConnectChallengeTarget::ProxyAuth => {
                        proxy_auth_required(chal, state.messages.proxy_auth_required.as_str())
                    }
                    ConnectChallengeTarget::OriginAuth => {
                        http_auth_required(chal, state.messages.proxy_auth_required.as_str())
                    }
                };
                let mut response = finalize_response_for_request(
                    &Method::CONNECT,
                    req_version,
                    proxy_name,
                    base,
                    false,
                );
                let log_context = identity.to_log_context(None, None, None);
                ConnectAuditContext {
                    state,
                    listener_name,
                    remote_ip: remote_addr.ip(),
                    audit_host,
                    path,
                    matched_rule: None,
                    decision_service_policy_id: None,
                    log_context: &log_context,
                }
                .annotate(&mut response, DispatchOutcome::Challenge);
                return Ok(std::ops::ControlFlow::Break(response));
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
        identity,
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
        let log_context = identity.to_log_context(matched_rule_name, None, None);
        ConnectAuditContext {
            state,
            listener_name,
            remote_ip: remote_addr.ip(),
            audit_host,
            path,
            matched_rule: matched_rule_name,
            decision_service_policy_id: None,
            log_context: &log_context,
        }
        .annotate(&mut response, DispatchOutcome::RateLimited);
        return Ok(std::ops::ControlFlow::Break(response));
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
    let audit = ConnectAuditContext {
        state,
        listener_name,
        remote_ip: remote_addr.ip(),
        audit_host,
        path,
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
            audit.annotate(&mut response, outcome);
            return Ok(std::ops::ControlFlow::Break(response));
        }
    };
    Ok(std::ops::ControlFlow::Continue(ConnectAdmission {
        action,
        matched_rule,
        request_limits,
        response_headers,
        timeout_override,
        decision_service_policy_id,
        log_context,
    }))
}

/// Builds the CONNECT responses that carry the audit context and the header
/// controls the decision service produced, so every transport shapes them
/// the same way.
pub(super) struct ConnectResponseContext<'a> {
    pub(super) audit: &'a ConnectAuditContext<'a>,
    pub(super) response_headers: Option<&'a CompiledHeaderControl>,
    pub(super) req_version: http::Version,
    pub(super) proxy_name: &'a str,
}

impl ConnectResponseContext<'_> {
    pub(super) fn response(
        &self,
        base: OwnerResponse<Body>,
        outcome: DispatchOutcome,
    ) -> OwnerResponse<Body> {
        let mut response = base;
        finalize_response_with_headers_in_place(
            &Method::CONNECT,
            self.req_version,
            self.proxy_name,
            &mut response,
            self.response_headers,
            false,
        );
        self.audit.annotate(&mut response, outcome);
        response
    }

    pub(super) fn blocked(&self, state: &RuntimeState) -> OwnerResponse<Body> {
        self.response(
            blocked_response(state.messages.blocked.as_str()),
            DispatchOutcome::Block,
        )
    }

    pub(super) fn established(&self) -> OwnerResponse<Body> {
        self.response(connect_established_response(), DispatchOutcome::Allow)
    }

    pub(super) fn too_many(
        &self,
        retry_after: Option<std::time::Duration>,
        connection_limit_reached: bool,
        request_limits: &mut AppliedRateLimits,
        original_incremental: bool,
    ) -> OwnerResponse<Body> {
        let mut response = self.response(
            too_many_requests(retry_after),
            DispatchOutcome::ConcurrencyLimited,
        );
        request_limits.apply_rate_limit_fields(response.headers_mut(), retry_after);
        append_connection_limit_reached(
            response.headers_mut(),
            self.proxy_name,
            original_incremental && connection_limit_reached,
        );
        response
    }

    pub(super) fn proxy_error(&self, state: &RuntimeState) -> OwnerResponse<Body> {
        let mut response = OwnerResponse::new(Body::from(state.messages.proxy_error.clone()));
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        self.response(response, DispatchOutcome::Error)
    }
}
