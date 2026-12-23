use super::*;

#[tokio::test]
async fn shared_connect_decision_service_preserves_allow_and_deny_behavior() {
    let runtime = connect_runtime();
    let identity = crate::policy_context::ResolvedIdentity::default();
    let state = runtime.state();
    let remote_ip = SocketAddr::from(([127, 0, 0, 1], 12345)).ip();
    let request_limit_ctx = RateLimitContext::from_identity(remote_ip, &identity, None, None);
    let mut request_limits = crate::rate_limit::AppliedRateLimits::default();
    let mut action = ActionConfig {
        kind: ActionKind::Tunnel,
        upstream: None,
        local_response: None,
    };

    let allow = apply_connect_decision_service(
        crate::policy_context::DecisionServiceEnforcement::Continue(
            crate::policy_context::DecisionServiceAllow {
                force_inspect: true,
                ..Default::default()
            },
        ),
        http::Version::HTTP_11,
        "qpx",
        state.messages.forbidden.as_str(),
        &state.policy.rate_limiters,
        &mut request_limits,
        &request_limit_ctx,
        &mut action,
    )
    .expect("allow result");
    assert!(matches!(
        allow,
        std::ops::ControlFlow::Continue(allow)
            if allow.headers.is_none() && allow.timeout_override.is_none()
    ));
    assert!(matches!(action.kind, ActionKind::Inspect));

    let deny = apply_connect_decision_service(
        crate::policy_context::DecisionServiceEnforcement::Deny(
            crate::policy_context::DecisionServiceDeny::default(),
        ),
        http::Version::HTTP_11,
        "qpx",
        state.messages.forbidden.as_str(),
        &state.policy.rate_limiters,
        &mut request_limits,
        &request_limit_ctx,
        &mut action,
    )
    .expect("deny result");
    match deny {
        std::ops::ControlFlow::Break((response, outcome)) => {
            assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
            assert!(matches!(
                outcome,
                crate::http::dispatch::DispatchOutcome::DecisionServiceDeny
            ));
        }
        std::ops::ControlFlow::Continue(_) => {
            panic!("deny enforcement must return a response")
        }
    }

    let deny_local = apply_connect_decision_service(
        crate::policy_context::DecisionServiceEnforcement::Deny(
            crate::policy_context::DecisionServiceDeny {
                local_response: Some(qpx_core::config::LocalResponseConfig {
                    status: 418,
                    body: "denied".to_string(),
                    content_type: None,
                    headers: std::collections::HashMap::new(),
                    rpc: None,
                }),
                headers: Some(std::sync::Arc::new(
                    qpx_core::rules::CompiledHeaderControl::compile(
                        &serde_yaml::from_str(
                            "response_set: { x-policy: denied, connection: x-hop, x-hop: removed }",
                        )
                        .unwrap(),
                    )
                    .unwrap(),
                )),
                ..Default::default()
            },
        ),
        http::Version::HTTP_11,
        "qpx",
        state.messages.forbidden.as_str(),
        &state.policy.rate_limiters,
        &mut request_limits,
        &request_limit_ctx,
        &mut action,
    )
    .expect("deny local result");
    match deny_local {
        std::ops::ControlFlow::Break((response, outcome)) => {
            let response: OwnerResponse<Body> = response;
            assert_eq!(response.status().as_u16(), 418);
            assert_eq!(
                response
                    .headers()
                    .get(&qpx_core::http_message::OrdinaryHeaderName::try_from("x-policy").unwrap())
                    .unwrap(),
                "denied"
            );
            assert!(!response.headers().contains_key(
                &qpx_core::http_message::OrdinaryHeaderName::try_from("x-hop").unwrap()
            ));
            assert_eq!(
                qpx_http::body::to_bytes(response.into_head_and_body().1)
                    .await
                    .unwrap(),
                "denied"
            );
            assert!(matches!(
                outcome,
                crate::http::dispatch::DispatchOutcome::DecisionServiceLocalResponse
            ));
        }
        std::ops::ControlFlow::Continue(_) => {
            panic!("deny with local response must return a response")
        }
    }
}
