use super::{ConnectPolicyContext, PrepareQpxConnectInput, PreparedQpxConnect};
use crate::forward::connect::ConnectChallengeTarget;
use crate::forward::h3::connect::admission::{
    H3ConnectAdmission, H3ConnectAdmissionInput, H3ConnectResponse, admit_h3_connect,
};
use anyhow::Result;
use hyper::StatusCode;
use tracing::warn;

use super::super::super::response::{
    H3ConnectAuditContext, send_qpx_policy_response, send_qpx_static_response,
};

#[cfg(feature = "auth-basic")]
fn connect_tcp_auth_headers(
    request_headers: &qpx_core::http_message::Headers,
) -> Result<qpx_core::http_message::Headers> {
    crate::forward::connect::tcp::connect_tcp_auth_headers(request_headers)
}

pub(super) async fn admit_qpx_connect(
    input: &mut PrepareQpxConnectInput<'_>,
    context: ConnectPolicyContext,
    original_incremental: bool,
) -> Result<Option<PreparedQpxConnect>> {
    let req_stream = &mut *input.req_stream;
    let handler = input.handler;
    let conn = input.conn;
    let state = handler.runtime.state();
    let proxy_name = state.plan.identity.proxy_name.as_ref();
    let ConnectPolicyContext {
        req_authority,
        host,
        port,
        auth_uri,
        sanitized_headers,
        mut identity,
        effective_policy,
        destination,
        audit_path,
        #[cfg(feature = "auth-basic")]
        is_connect_tcp,
    } = context;

    #[cfg(feature = "auth-basic")]
    let mapped_connect_tcp_auth_headers = if is_connect_tcp {
        Some(connect_tcp_auth_headers(&sanitized_headers)?)
    } else {
        None
    };
    #[cfg(feature = "auth-basic")]
    let policy_headers = mapped_connect_tcp_auth_headers
        .as_ref()
        .unwrap_or(&sanitized_headers);
    #[cfg(not(feature = "auth-basic"))]
    let policy_headers = &sanitized_headers;

    #[cfg(feature = "auth-basic")]
    let challenge = if is_connect_tcp {
        ConnectChallengeTarget::OriginAuth
    } else {
        ConnectChallengeTarget::ProxyAuth
    };
    #[cfg(not(feature = "auth-basic"))]
    let challenge = ConnectChallengeTarget::ProxyAuth;

    let admission = admit_h3_connect(
        H3ConnectAdmissionInput {
            state: &state,
            runtime: &handler.runtime,
            listener_name: handler.listener_name.as_ref(),
            remote_addr: conn.remote_addr,
            proxy_name,
            effective_policy: &effective_policy,
            policy_headers,
            sanitized_headers: &sanitized_headers,
            req_authority: &req_authority,
            destination: &destination,
            host: &host,
            port,
            path: audit_path.as_deref(),
            uri: &auth_uri,
            challenge,
        },
        &mut identity,
    )
    .await?;

    match admission {
        H3ConnectAdmission::Allow(allow) => {
            let allow = *allow;
            Ok(Some(PreparedQpxConnect {
                host,
                port,
                action: allow.action,
                response_headers: allow.response_headers,
                log_context: allow.log_context,
                matched_rule: allow.matched_rule,
                decision_service_policy_id: allow.decision_service_policy_id,
                audit_path,
                timeout_override: allow.timeout_override,
                rate_limit_profile: allow.rate_limit_profile,
                rate_limit_context: allow.rate_limit_context,
                original_incremental,
                sanitized_headers,
            }))
        }
        H3ConnectAdmission::Respond(respond) => {
            let H3ConnectResponse {
                response,
                outcome,
                matched_rule,
                decision_service_policy_id,
                log_context,
            } = *respond;
            send_qpx_policy_response(
                req_stream,
                response,
                H3ConnectAuditContext {
                    state: &state,
                    listener_name: handler.listener_name.as_ref(),
                    remote_ip: conn.remote_addr.ip(),
                    host: host.as_str(),
                    path: audit_path.as_deref(),
                    outcome,
                    matched_rule: matched_rule.as_deref(),
                    decision_service_policy_id: decision_service_policy_id.as_deref(),
                    log_context: &log_context,
                },
            )
            .await?;
            Ok(None)
        }
        H3ConnectAdmission::PolicyError(err) => {
            warn!(error = ?err, "forward HTTP/3 qpx-h3 CONNECT policy evaluation failed");
            send_qpx_static_response(
                req_stream,
                StatusCode::BAD_GATEWAY,
                state.messages.proxy_error.as_bytes(),
                &http::Method::CONNECT,
                proxy_name,
                crate::forward::h3::h3_response_send_timeout(
                    state.plan.limits.timeouts.h3_read_timeout_ms,
                    None,
                ),
            )
            .await?;
            Ok(None)
        }
    }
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
