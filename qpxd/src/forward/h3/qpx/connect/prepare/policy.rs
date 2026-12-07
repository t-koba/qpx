use super::{
    ConnectPolicyContext, EvaluatedConnectPolicy, PrepareQpxConnectInput, PreparedQpxConnect,
};
use crate::forward::connect::apply_connect_decision_service;
#[cfg(feature = "auth-basic")]
use crate::forward::h3::connect::finalize_h3_connect_auth_response;
use crate::forward::h3::connect::{H3ConnectRuleContextInput, build_h3_connect_rule_context};
use crate::forward::policy::{ForwardPolicyDecision, evaluate_forward_policy};
#[cfg(feature = "auth-basic")]
use crate::forward::request::{http_auth_required, proxy_auth_required};
use crate::http::local_response::finalized_local_response;
use crate::http::protocol::common::blocked_response as blocked;
#[cfg(feature = "auth-basic")]
use crate::http::protocol::common::forbidden_response as forbidden;
use crate::http::protocol::l7::finalize_response_with_headers_in_place;
use crate::policy_context::{DecisionServiceInput, DecisionServiceMode, enforce_decision_service};
use anyhow::{Result, anyhow};
use hyper::StatusCode;
use qpx_core::config::ActionKind;
use std::sync::Arc;
use tracing::warn;

use super::super::super::response::{
    H3ConnectAuditContext, send_qpx_policy_response, send_qpx_static_response,
};

#[cfg(feature = "auth-basic")]
fn connect_tcp_auth_headers(
    request_headers: &qpx_core::http_message::Headers,
) -> Result<qpx_core::http_message::Headers> {
    use qpx_core::http_message::OrdinaryHeaderName;

    let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION)
        .map_err(|_| anyhow!("CONNECT-TCP Authorization header name is not ordinary"))?;
    let proxy_authorization = OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION)
        .map_err(|_| anyhow!("CONNECT-TCP Proxy-Authorization header name is not ordinary"))?;
    let mut auth_headers = request_headers.clone();
    auth_headers.remove(&proxy_authorization);
    if request_headers.get_all(&authorization).count() == 1
        && let Some(value) = request_headers.get(&authorization)
    {
        auth_headers.insert(proxy_authorization, value.clone());
    }
    Ok(auth_headers)
}

pub(super) async fn evaluate_connect_policy(
    input: &mut PrepareQpxConnectInput<'_>,
    mut context: ConnectPolicyContext,
) -> Result<Option<EvaluatedConnectPolicy>> {
    let req_stream = &mut *input.req_stream;
    let handler = input.handler;
    let conn = input.conn;
    let state = handler.runtime.state();
    #[cfg(feature = "auth-basic")]
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let ctx = build_h3_connect_rule_context(H3ConnectRuleContextInput {
        remote_ip: conn.remote_addr.ip(),
        port: context.port,
        host: context.host.as_str(),
        path: context.audit_path.as_deref(),
        authority: context.req_authority.as_str(),
        destination: &context.destination,
        headers: &context.sanitized_headers,
        identity: &context.identity,
    });
    #[cfg(feature = "auth-basic")]
    let mapped_connect_tcp_auth_headers = if context.is_connect_tcp {
        Some(connect_tcp_auth_headers(&context.sanitized_headers)?)
    } else {
        None
    };
    #[cfg(feature = "auth-basic")]
    let auth_headers = mapped_connect_tcp_auth_headers
        .as_ref()
        .unwrap_or(&context.sanitized_headers);
    #[cfg(not(feature = "auth-basic"))]
    let auth_headers = &context.sanitized_headers;
    let (action, matched_rule) = match evaluate_forward_policy(
        &handler.runtime,
        handler.listener_name.as_ref(),
        ctx,
        auth_headers,
        "CONNECT",
        context.auth_uri.as_str(),
    )
    .await
    {
        Ok(ForwardPolicyDecision::Allow(allowed)) => {
            context
                .identity
                .supplement_builtin_auth(allowed.authenticated_user.as_ref());
            (
                allowed.action,
                allowed.matched_rule.map(|rule| rule.to_string()),
            )
        }
        #[cfg(feature = "auth-basic")]
        Ok(ForwardPolicyDecision::Challenge(challenge)) => {
            let log_context = context.identity.to_log_context(None, None, None);
            let response = finalize_h3_connect_auth_response(
                proxy_name,
                if context.is_connect_tcp {
                    http_auth_required(challenge, state.messages.proxy_auth_required.as_str())
                } else {
                    proxy_auth_required(challenge, state.messages.proxy_auth_required.as_str())
                },
            );
            send_qpx_policy_response(
                req_stream,
                response,
                H3ConnectAuditContext {
                    state: &state,
                    listener_name: handler.listener_name.as_ref(),
                    remote_ip: conn.remote_addr.ip(),
                    host: context.host.as_str(),
                    path: context.audit_path.as_deref(),
                    outcome: crate::http::dispatch::DispatchOutcome::Challenge,
                    matched_rule: None,
                    decision_service_policy_id: None,
                    log_context: &log_context,
                },
            )
            .await?;
            return Ok(None);
        }
        #[cfg(feature = "auth-basic")]
        Ok(ForwardPolicyDecision::Forbidden) => {
            let log_context = context.identity.to_log_context(None, None, None);
            let response = finalize_h3_connect_auth_response(
                proxy_name,
                forbidden(state.messages.forbidden.as_str()),
            );
            send_qpx_policy_response(
                req_stream,
                response,
                H3ConnectAuditContext {
                    state: &state,
                    listener_name: handler.listener_name.as_ref(),
                    remote_ip: conn.remote_addr.ip(),
                    host: context.host.as_str(),
                    path: context.audit_path.as_deref(),
                    outcome: crate::http::dispatch::DispatchOutcome::Forbidden,
                    matched_rule: None,
                    decision_service_policy_id: None,
                    log_context: &log_context,
                },
            )
            .await?;
            return Ok(None);
        }
        Err(err) => {
            warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT policy evaluation failed");
            send_qpx_static_response(
                req_stream,
                StatusCode::BAD_GATEWAY,
                state.messages.proxy_error.as_bytes(),
                &http::Method::CONNECT,
                state.plan.identity.proxy_name.as_ref(),
                crate::forward::h3::h3_response_send_timeout(
                    state.plan.limits.timeouts.h3_read_timeout_ms,
                    None,
                ),
            )
            .await?;
            return Ok(None);
        }
    };
    Ok(Some(EvaluatedConnectPolicy {
        context,
        action,
        matched_rule,
    }))
}

pub(super) async fn apply_connect_rate_limits(
    input: &mut PrepareQpxConnectInput<'_>,
    evaluated: EvaluatedConnectPolicy,
    original_incremental: bool,
) -> Result<Option<PreparedQpxConnect>> {
    let req_stream = &mut *input.req_stream;
    let handler = input.handler;
    let conn = input.conn;
    let state = handler.runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let EvaluatedConnectPolicy {
        context,
        mut action,
        matched_rule,
    } = evaluated;
    let ConnectPolicyContext {
        host,
        port,
        auth_uri,
        sanitized_headers,
        identity,
        effective_policy,
        audit_path,
        ..
    } = context;
    let selected_plan = state
        .plan
        .ingress_edge_execution_plan(handler.listener_name.as_ref(), matched_rule.as_deref())
        .ok_or_else(|| anyhow!("compiled qpx-h3 CONNECT listener execution plan not found"))?;
    let matched_rule_name = matched_rule.as_deref();
    macro_rules! send_policy_response {
        ($response:expr, $outcome:expr, $decision_service_policy_id:expr, $log_context:expr) => {
            send_qpx_policy_response(
                req_stream,
                $response,
                H3ConnectAuditContext {
                    state: &state,
                    listener_name: handler.listener_name.as_ref(),
                    remote_ip: conn.remote_addr.ip(),
                    host: host.as_str(),
                    path: audit_path.as_deref(),
                    outcome: $outcome,
                    matched_rule: matched_rule_name,
                    decision_service_policy_id: $decision_service_policy_id,
                    log_context: $log_context,
                },
            )
            .await?
        };
    }

    let (request_limit_ctx, mut request_limits, retry_after) =
        crate::forward::connect::acquire_initial_connect_rate_limit(
            &state.policy.rate_limiters,
            &selected_plan.rate_limits,
            conn.remote_addr.ip(),
            &identity,
            matched_rule_name,
        )?;
    if let Some(retry_after) = retry_after {
        let log_context = identity.to_log_context(matched_rule_name, None, None);
        let response = crate::forward::h3::connect::h3_connect_rate_limited_response(
            proxy_name,
            None,
            &request_limits,
            Some(retry_after),
        );
        send_policy_response!(
            response,
            crate::http::dispatch::DispatchOutcome::RateLimited,
            None,
            &log_context
        );
        return Ok(None);
    }

    let decision_service = enforce_decision_service(
        &state,
        &effective_policy,
        DecisionServiceInput {
            mode: DecisionServiceMode::ForwardConnect,
            proxy_kind: crate::http::dispatch::ProxyKind::Forward,
            proxy_name,
            scope_name: handler.listener_name.as_ref(),
            remote_ip: conn.remote_addr.ip(),
            dst_port: Some(port),
            host: Some(host.as_str()),
            sni: Some(host.as_str()),
            method: Some("CONNECT"),
            path: audit_path.as_deref(),
            uri: Some(auth_uri.as_str()),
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
                send_policy_response!(
                    response,
                    outcome,
                    decision_service_policy_id.as_deref(),
                    &log_context
                );
                return Ok(None);
            }
        };

    if send_connect_local_action(SendConnectLocalActionInput {
        req_stream,
        state: &state,
        handler,
        conn,
        proxy_name,
        host: host.as_str(),
        audit_path: audit_path.as_deref(),
        matched_rule: matched_rule_name,
        decision_service_policy_id: decision_service_policy_id.as_deref(),
        log_context: &log_context,
        response_headers: response_headers.as_deref(),
        action: &action,
    })
    .await?
    {
        return Ok(None);
    }

    Ok(Some(PreparedQpxConnect {
        host,
        port,
        action,
        response_headers,
        log_context,
        matched_rule,
        decision_service_policy_id,
        audit_path,
        timeout_override,
        rate_limit_profile,
        rate_limit_context: request_limit_ctx,
        original_incremental,
        sanitized_headers,
    }))
}

struct SendConnectLocalActionInput<'a> {
    req_stream: &'a mut qpx_h3::RequestStream,
    state: &'a Arc<crate::runtime::RuntimeState>,
    handler: &'a super::super::super::ForwardQpxHandler,
    conn: &'a qpx_h3::ConnectionInfo,
    proxy_name: &'a str,
    host: &'a str,
    audit_path: Option<&'a str>,
    matched_rule: Option<&'a str>,
    decision_service_policy_id: Option<&'a str>,
    log_context: &'a qpx_observability::access_log::RequestLogContext,
    response_headers: Option<&'a qpx_core::rules::CompiledHeaderControl>,
    action: &'a qpx_core::config::ActionConfig,
}

async fn send_connect_local_action(input: SendConnectLocalActionInput<'_>) -> Result<bool> {
    let SendConnectLocalActionInput {
        req_stream,
        state,
        handler,
        conn,
        proxy_name,
        host,
        audit_path,
        matched_rule,
        decision_service_policy_id,
        log_context,
        response_headers,
        action,
    } = input;
    let (response, outcome) = match action.kind {
        ActionKind::Block => {
            let mut response = blocked(state.messages.blocked.as_str());
            finalize_response_with_headers_in_place(
                &http::Method::CONNECT,
                http::Version::HTTP_3,
                proxy_name,
                &mut response,
                response_headers,
                false,
            );
            (response, crate::http::dispatch::DispatchOutcome::Block)
        }
        ActionKind::Respond => {
            let local = action
                .local_response
                .as_ref()
                .ok_or_else(|| anyhow!("respond action requires local_response"))?;
            (
                finalized_local_response(
                    &http::Method::CONNECT,
                    http::Version::HTTP_3,
                    proxy_name,
                    local,
                    response_headers,
                )?,
                crate::http::dispatch::DispatchOutcome::Respond,
            )
        }
        _ => return Ok(false),
    };
    send_qpx_policy_response(
        req_stream,
        response,
        H3ConnectAuditContext {
            state,
            listener_name: handler.listener_name.as_ref(),
            remote_ip: conn.remote_addr.ip(),
            host,
            path: audit_path,
            outcome,
            matched_rule,
            decision_service_policy_id,
            log_context,
        },
    )
    .await?;
    Ok(true)
}

#[cfg(all(test, feature = "auth-basic"))]
mod tests {
    use super::connect_tcp_auth_headers;
    use http::HeaderValue;
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    #[test]
    fn connect_tcp_uses_authorization_and_ignores_proxy_authorization() {
        let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION).unwrap();
        let proxy_authorization =
            OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).unwrap();
        let mut headers = Headers::new();
        headers.insert(
            authorization.clone(),
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        headers.insert(
            proxy_authorization.clone(),
            HeaderValue::from_static("Basic ignored"),
        );

        let mapped = connect_tcp_auth_headers(&headers).unwrap();
        assert_eq!(
            mapped.get(&proxy_authorization),
            Some(&HeaderValue::from_static("Basic dXNlcjpwYXNz"))
        );
        assert_eq!(
            headers.get(&authorization),
            Some(&HeaderValue::from_static("Basic dXNlcjpwYXNz"))
        );
    }

    #[test]
    fn connect_tcp_does_not_select_ambiguous_authorization_fields() {
        let authorization = OrdinaryHeaderName::try_from(http::header::AUTHORIZATION).unwrap();
        let proxy_authorization =
            OrdinaryHeaderName::try_from(http::header::PROXY_AUTHORIZATION).unwrap();
        let mut headers = Headers::new();
        headers.append(authorization.clone(), HeaderValue::from_static("Basic one"));
        headers.append(authorization, HeaderValue::from_static("Basic two"));
        headers.insert(
            proxy_authorization.clone(),
            HeaderValue::from_static("Basic ignored"),
        );

        let mapped = connect_tcp_auth_headers(&headers).unwrap();
        assert!(mapped.get(&proxy_authorization).is_none());
    }
}
