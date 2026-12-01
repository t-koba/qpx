use super::audit::ConnectAuditContext;
use super::decision_service::apply_connect_decision_service;
use super::extended::{
    H2ExtendedConnectUpstream, default_port_for_scheme, open_upstream_h2_extended_connect_stream,
    spawn_h2_extended_connect_relay,
};
use crate::destination::DestinationInputs;
use crate::forward::policy::{ForwardPolicyDecision, evaluate_forward_policy};
#[cfg(feature = "auth-basic")]
use crate::forward::request::proxy_auth_required;
use crate::forward::request::resolve_upstream_url;
#[cfg(test)]
use crate::http::codec::h2::h1_headers_to_http;
use crate::http::codec::h2::{h2_response_to_owner, own_h2_response};
use crate::http::dispatch::limit_response::append_connection_limit_reached;
use crate::http::dispatch::{DispatchOutcome, ProxyKind};
use crate::http::local_response::finalized_local_response;
#[cfg(feature = "auth-basic")]
use crate::http::protocol::common::forbidden_response as forbidden;
use crate::http::protocol::common::{
    blocked_response as blocked, http_version_label,
    too_many_requests_response as too_many_requests,
};
use crate::http::protocol::incremental::incremental_enabled;
use crate::http::protocol::l7::{
    finalize_extended_connect_response_with_headers, finalize_response_for_request,
    finalize_response_with_headers_in_place,
};
use crate::policy_context::{
    DecisionServiceInput, DecisionServiceMode, IdentityRequestContext,
    authentication_response_for_error, enforce_decision_service, resolve_identity_for_request,
    sanitize_headers_for_policy,
};
use crate::rate_limit::RateLimitContext;
use crate::runtime::Runtime;
use ::http::{Method, StatusCode};
use anyhow::{Result, anyhow};
use h2::ext::Protocol as H2Protocol;
use qpx_core::config::ActionKind;
use qpx_core::http_message::{Request, Response as OwnerResponse};
use qpx_core::rules::RuleMatchContext;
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
        scheme.as_str(),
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
    let mut ctx = RuleMatchContext {
        src_ip: Some(remote_addr.ip()),
        dst_port: Some(port),
        host: Some(host.as_str()),
        sni: Some(host.as_str()),
        method: Some("CONNECT"),
        path: Some(path.as_str()),
        query: request_query_owned.as_deref(),
        authority: Some(authority.as_str()),
        scheme: Some(scheme.as_str()),
        http_version: Some(http_version_label(req_version)),
        alpn: Some("h2"),
        owned_headers: Some(sanitized_headers.request_policy_view(req_version)),
        ..Default::default()
    };
    crate::http::policy::rule_context::apply_identity(&mut ctx, &identity);
    destination.apply_to_rule_context(&mut ctx);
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
                path: Some(path.as_str()),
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
        request_uri.as_str(),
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
        .ok_or_else(|| anyhow!("compiled HTTP/2 CONNECT listener execution plan not found"))?;
    let matched_rule_name = matched_rule.as_deref();
    let (request_limit_ctx, mut request_limits, retry_after) =
        super::acquire_initial_connect_rate_limit(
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
            proxy_kind: ProxyKind::Forward,
            proxy_name,
            scope_name: listener_name,
            remote_ip: remote_addr.ip(),
            dst_port: Some(port),
            host: Some(host.as_str()),
            sni: Some(host.as_str()),
            method: Some("CONNECT"),
            path: Some(path.as_str()),
            uri: Some(request_uri.as_str()),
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
        audit_host: host.as_str(),
        path: Some(path.as_str()),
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

    match action.kind {
        ActionKind::Block | ActionKind::Inspect => {
            return Ok(connect_response!(
                blocked(state.messages.blocked.as_str()),
                DispatchOutcome::Block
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
            return Ok(too_many_connect_response!(concurrency));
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
            return Ok(proxy_error_connect_response!());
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
        let mut response = h2_response_to_owner(response)?;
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

// Import the successful H2 library response before in-domain relay/finalization.
fn own_h2_extended_connect_response<B>(response: http::Response<B>) -> Result<OwnerResponse<B>> {
    let mut response = own_h2_response(response, "HTTP/2 CONNECT response")?;
    response.extensions_mut().clear();
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{CONTENT_LENGTH, COOKIE, SET_COOKIE};
    use http::{HeaderValue, Response, Version};

    #[test]
    fn websocket_response_validation_does_not_need_cookie_normalization() {
        let offered = ["chat".to_owned()];
        for cookies in [["a=1", "b=2"], ["", "a=1"]] {
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header("sec-websocket-protocol", "chat")
                .body(())
                .unwrap();
            for cookie in cookies {
                response
                    .headers_mut()
                    .append(COOKIE, HeaderValue::from_static(cookie));
            }

            let direct =
                crate::http::protocol::websocket::validate_extended_connect_websocket_response(
                    response.status(),
                    response.headers(),
                    &offered,
                );
            let normalized = h1_headers_to_http(response.headers()).unwrap();
            let prior =
                crate::http::protocol::websocket::validate_extended_connect_websocket_response(
                    response.status(),
                    &normalized,
                    &offered,
                );
            assert!(direct.is_ok());
            assert_eq!(direct.is_ok(), prior.is_ok());
            assert_eq!(
                response.headers().get_all(COOKIE).iter().count(),
                cookies.len()
            );
        }
    }

    #[test]
    fn h2_extended_connect_owner_cookie_parity() {
        type CookieCase<'a> = (&'a [&'a [u8]], Option<&'a [u8]>);
        let cases: &[CookieCase<'_>] = &[
            (&[], None),
            (&[b""], Some(b"")),
            (&[b"a=1"], Some(b"a=1")),
            (&[b"", b""], None),
            (&[b"", b"a=1"], Some(b"a=1")),
            (&[b"a=1", b""], Some(b"a=1; ")),
            (&[b"a=1", b"", b"b=2"], Some(b"a=1; ; b=2")),
            (&[b"", b"a=1", b"b=2", b""], Some(b"a=1; b=2; ")),
            (&[b"a=1", b"\xff"], Some(b"a=1; \xff")),
        ];
        for (cookies, expected_cookie) in cases {
            // Exercise sensitivity on every occurrence, including empty values.
            for sensitive_index in 0..=cookies.len() {
                let mut upstream = Response::builder()
                    .status(StatusCode::CREATED)
                    .version(Version::HTTP_11)
                    .header(SET_COOKIE, "first=1")
                    .header(SET_COOKIE, "second=2")
                    .body(vec![1, 2, 3])
                    .unwrap();
                upstream.extensions_mut().insert(42u32);
                for (index, bytes) in cookies.iter().enumerate() {
                    let mut value = HeaderValue::from_bytes(bytes).unwrap();
                    value.set_sensitive(index == sensitive_index);
                    upstream.headers_mut().append(COOKIE, value);
                }
                let mut opaque = HeaderValue::from_bytes(b"\xff").unwrap();
                opaque.set_sensitive(true);
                upstream.headers_mut().append("x-opaque", opaque);
                upstream
                    .headers_mut()
                    .append("x-opaque", HeaderValue::from_static("second"));
                let expected = h1_headers_to_http(upstream.headers()).unwrap();
                let owner = own_h2_extended_connect_response(upstream)
                    .unwrap()
                    .map_body(|body| body.len());
                assert_eq!(owner.status(), StatusCode::CREATED);
                assert_eq!(owner.version(), Version::HTTP_2);
                assert!(owner.extensions().is_empty());
                assert_eq!(*owner.body(), 3);
                let exported = owner.into_http_for_codec().unwrap();
                assert_eq!(exported.headers(), &expected);
                assert_eq!(
                    exported.headers().get(COOKIE).map(|value| value.as_bytes()),
                    *expected_cookie,
                    "Cookie bytes for {cookies:?}"
                );
                let expected_sensitive = expected_cookie.is_some()
                    && (0..cookies.len()).any(|index| index == sensitive_index);
                assert_eq!(
                    exported
                        .headers()
                        .get(COOKIE)
                        .map(|value| value.is_sensitive())
                        .unwrap_or(false),
                    expected_sensitive,
                    "Cookie sensitivity for {cookies:?}"
                );
                for name in expected.keys() {
                    assert_eq!(
                        exported
                            .headers()
                            .get_all(name)
                            .iter()
                            .map(|v| v.is_sensitive())
                            .collect::<Vec<_>>(),
                        expected
                            .get_all(name)
                            .iter()
                            .map(|v| v.is_sensitive())
                            .collect::<Vec<_>>()
                    );
                }
            }
        }
    }

    #[test]
    fn h2_extended_connect_owner_preserves_content_length_distinctions() {
        let cases: &[&[&str]] = &[
            &[],
            &["0"],
            &["007"],
            &["7", "7"],
            &["7, 7"],
            &[""],
            &["invalid"],
            &["7", "8"],
            &["7, 8"],
        ];
        for lengths in cases {
            let mut upstream = Response::new(());
            for length in *lengths {
                upstream
                    .headers_mut()
                    .append(CONTENT_LENGTH, length.parse().unwrap());
            }
            upstream
                .headers_mut()
                .append(COOKIE, HeaderValue::from_static("a=1"));
            upstream
                .headers_mut()
                .append(COOKIE, HeaderValue::from_static("b=2"));
            let expected = OwnerResponse::from_http({
                let mut response = Response::new(());
                *response.headers_mut() = h1_headers_to_http(upstream.headers()).unwrap();
                response
            });
            let owner = own_h2_extended_connect_response(upstream).unwrap();
            assert_eq!(
                owner.headers().declared_content_length(),
                expected.headers().declared_content_length(),
                "{lengths:?}"
            );
            assert_eq!(
                owner.headers().contains_content_length(),
                !lengths.is_empty()
            );
            assert_eq!(
                owner
                    .headers()
                    .selected_fields_for_serialization(&[CONTENT_LENGTH]),
                expected
                    .headers()
                    .selected_fields_for_serialization(&[CONTENT_LENGTH])
            );
        }
    }
}
