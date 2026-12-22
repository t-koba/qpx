#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
pub(super) mod admission;
pub(super) mod parse;
#[cfg(feature = "http3-backend-qpx")]
pub(crate) mod tcp;
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
pub(super) mod udp_direct;

use crate::http::dispatch::{DispatchConnectRuleContextInput, build_dispatch_connect_rule_context};
use qpx_core::rules::RuleMatchContext;

/// The parts of an HTTP/3 CONNECT request that its rule context carries.
pub(super) struct H3ConnectRuleContextInput<'a> {
    pub(super) remote_ip: std::net::IpAddr,
    pub(super) port: u16,
    pub(super) host: &'a str,
    pub(super) path: Option<&'a str>,
    pub(super) authority: &'a str,
    pub(super) destination: &'a crate::destination::DestinationMetadata,
    pub(super) headers: &'a qpx_core::http_message::Headers,
}

/// The rule context for an HTTP/3 CONNECT request.
///
/// Both HTTP/3 backends judge a CONNECT request against the same context:
/// the same method, the same HTTP/3 version label and the same "h3" ALPN.
/// The parts that differ - where the request came from and what it carries -
/// are the caller's to pass in.
pub(super) fn build_h3_connect_rule_context<'a>(
    input: H3ConnectRuleContextInput<'a>,
) -> RuleMatchContext<'a> {
    let H3ConnectRuleContextInput {
        remote_ip,
        port,
        host,
        path,
        authority,
        destination,
        headers,
    } = input;
    build_dispatch_connect_rule_context(DispatchConnectRuleContextInput {
        remote_ip,
        port,
        host,
        path,
        authority,
        query: None,
        scheme: None,
        http_version: http::Version::HTTP_3,
        alpn: Some("h3"),
        destination,
        headers,
    })
}

/// Standard-response behavior oracle retained for parity tests.
#[cfg(test)]
pub(super) fn finalize_h3_connect_response(
    proxy_name: &str,
    response: http::Response<qpx_http::body::Body>,
    header_control: Option<&qpx_core::rules::CompiledHeaderControl>,
) -> http::Response<qpx_http::body::Body> {
    crate::http::protocol::l7::finalize_response_with_headers(
        &http::Method::CONNECT,
        http::Version::HTTP_3,
        proxy_name,
        response,
        header_control,
        false,
    )
}

/// Builds a successful HTTP/3 CONNECT response head for either backend.
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
pub(super) fn build_h3_connect_success_head(
    proxy_name: &str,
    request_method: &http::Method,
    capsule_protocol: bool,
    header_control: Option<&qpx_core::rules::CompiledHeaderControl>,
    status_context: &str,
) -> anyhow::Result<http::Response<()>> {
    use qpx_http::protocol::semantics::validate_http_status_class;

    let mut response = crate::http::protocol::common::connect_established_response();
    if capsule_protocol {
        response.headers_mut().insert(
            qpx_core::http_message::OrdinaryHeaderName::try_from("capsule-protocol")?,
            http::HeaderValue::from_static("?1"),
        );
    }
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        request_method,
        http::Version::HTTP_3,
        proxy_name,
        &mut response,
        header_control,
        false,
    );
    let status = validate_http_status_class(response.status(), status_context)?;
    let response = response.into_http_for_codec()?;
    let mut out = http::Response::builder().status(status).body(())?;
    *out.headers_mut() = crate::http3::codec::http_headers_to_h1(response.headers())?;
    Ok(out)
}

/// Finalizes an owner-backed local response without exporting its head.
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
pub(super) fn finalize_h3_connect_owner_response(
    proxy_name: &str,
    mut response: qpx_core::http_message::Response<qpx_http::body::Body>,
    header_control: Option<&qpx_core::rules::CompiledHeaderControl>,
) -> qpx_core::http_message::Response<qpx_http::body::Body> {
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        &http::Method::CONNECT,
        http::Version::HTTP_3,
        proxy_name,
        &mut response,
        header_control,
        false,
    );
    response
}

/// Normalizes an upstream extended-CONNECT response head for downstream HTTP/3.
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
pub(super) fn finalize_h3_connect_head_response(
    response: http::Response<()>,
    proxy_name: &str,
    header_control: Option<&qpx_core::rules::CompiledHeaderControl>,
    status_context: &str,
) -> anyhow::Result<http::Response<()>> {
    use qpx_http::{body::Body, protocol::semantics::validate_http_status_class};

    let (parts, _) = response.into_parts();
    let status = validate_http_status_class(parts.status, status_context)?;
    let headers = crate::http3::codec::h1_headers_to_http(&parts.headers)?;
    let mut raw_downstream = http::Response::new(Body::empty());
    *raw_downstream.status_mut() = status;
    *raw_downstream.headers_mut() = headers;
    let mut downstream = qpx_core::http_message::Response::from_http(raw_downstream);
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        &http::Method::CONNECT,
        http::Version::HTTP_3,
        proxy_name,
        &mut downstream,
        header_control,
        false,
    );
    let status = validate_http_status_class(downstream.status(), status_context)?;
    let downstream = downstream.map_body(|_| ()).into_http_for_library();
    let mut out = http::Response::builder().status(status).body(())?;
    *out.headers_mut() = crate::http3::codec::http_headers_to_h1(downstream.headers())?;
    Ok(out)
}

/// Finalizes a local auth-policy response without applying response-header controls.
#[cfg(all(
    feature = "auth-basic",
    any(feature = "http3-backend-h3", feature = "http3-backend-qpx")
))]
pub(super) fn finalize_h3_connect_auth_response(
    proxy_name: &str,
    response: qpx_core::http_message::Response<qpx_http::body::Body>,
) -> qpx_core::http_message::Response<qpx_http::body::Body> {
    crate::http::protocol::l7::finalize_response_for_request(
        &http::Method::CONNECT,
        http::Version::HTTP_3,
        proxy_name,
        response,
        false,
    )
}

/// Backend-neutral metadata shared by the HTTP/3 CONNECT policy-response senders.
pub(super) struct H3ConnectAuditContext<'a> {
    pub(super) state: &'a crate::runtime::RuntimeState,
    pub(super) listener_name: &'a str,
    pub(super) remote_ip: std::net::IpAddr,
    pub(super) host: &'a str,
    pub(super) path: Option<&'a str>,
    pub(super) outcome: crate::http::dispatch::DispatchOutcome,
    pub(super) matched_rule: Option<&'a str>,
    pub(super) decision_service_policy_id: Option<&'a str>,
    pub(super) log_context: &'a qpx_observability::access_log::RequestLogContext,
}

pub(super) fn emit_h3_connect_audit(ctx: &H3ConnectAuditContext<'_>, status: u16) {
    crate::policy_context::emit_audit_log(
        ctx.state,
        crate::policy_context::AuditRecord {
            kind: crate::http::dispatch::ProxyKind::Forward,
            name: ctx.listener_name,
            remote_ip: ctx.remote_ip,
            host: Some(ctx.host),
            sni: Some(ctx.host),
            method: Some("CONNECT"),
            path: ctx.path,
            outcome: ctx.outcome,
            status: Some(status),
            matched_rule: ctx.matched_rule,
            matched_route: None,
            decision_service_policy_id: ctx.decision_service_policy_id,
        },
        ctx.log_context,
    );
}

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
mod standard;

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(in crate::forward::h3) use standard::{handle_h3_connect, handle_h3_extended_connect};

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(in crate::forward::h3) mod udp {
    pub(in crate::forward::h3) use super::standard::udp::handle_h3_connect_udp;
}

/// Forwards valid UDP datagrams carried in complete CONNECT-UDP capsules.
#[cfg(feature = "http3")]
pub(super) async fn forward_udp_capsules(
    capsule_buf: &mut crate::http3::capsule::CapsuleBuffer,
    udp: &tokio::net::UdpSocket,
    rate_limit_ctx: &crate::rate_limit::RateLimitContext,
    request_limits: &crate::rate_limit::AppliedRateLimits,
) -> anyhow::Result<()> {
    while let Some((capsule_type, payload)) = capsule_buf.take_next()? {
        if capsule_type != 0 {
            continue;
        }
        let Some(datagram_payload) =
            crate::http3::capsule::decode_connect_udp_payload(payload.as_ref())
        else {
            continue;
        };
        apply_connect_udp_bandwidth_controls(
            rate_limit_ctx,
            request_limits,
            datagram_payload.len(),
        )
        .await?;
        udp.send(datagram_payload).await?;
    }
    Ok(())
}

#[cfg(feature = "http3")]
pub(super) async fn apply_connect_udp_bandwidth_controls(
    ctx: &crate::rate_limit::RateLimitContext,
    limits: &crate::rate_limit::AppliedRateLimits,
    bytes: usize,
) -> anyhow::Result<()> {
    let delay = limits
        .reserve_bytes(ctx, bytes as u64)
        .map_err(|_| anyhow::anyhow!("CONNECT-UDP bandwidth quota exceeded"))?;
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    Ok(())
}

#[cfg(feature = "http3")]
pub(super) fn h3_connect_rate_limited_response(
    proxy_name: &str,
    response_headers: Option<&qpx_core::rules::CompiledHeaderControl>,
    request_limits: &crate::rate_limit::AppliedRateLimits,
    retry_after: Option<std::time::Duration>,
) -> qpx_core::http_message::Response<qpx_http::body::Body> {
    let mut response = crate::http::protocol::common::too_many_requests_response(retry_after);
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        &http::Method::CONNECT,
        http::Version::HTTP_3,
        proxy_name,
        &mut response,
        response_headers,
        false,
    );
    request_limits.apply_rate_limit_fields(response.headers_mut(), retry_after);
    response
}

#[cfg(feature = "http3")]
pub(super) fn h3_connect_concurrency_limited_response(
    proxy_name: &str,
    response_headers: Option<&qpx_core::rules::CompiledHeaderControl>,
    request_limits: &crate::rate_limit::AppliedRateLimits,
    concurrency: &crate::rate_limit::ConcurrencyAcquire,
    original_incremental: bool,
) -> qpx_core::http_message::Response<qpx_http::body::Body> {
    let mut response = h3_connect_rate_limited_response(
        proxy_name,
        response_headers,
        request_limits,
        concurrency.retry_after,
    );
    crate::http::dispatch::limit_response::append_connection_limit_reached(
        response.headers_mut(),
        proxy_name,
        original_incremental && concurrency.connection_limit_reached,
    );
    response
}

#[cfg(all(test, feature = "http3"))]
mod h3_connect_rate_limited_response_tests {
    #[test]
    fn h3_connect_concurrency_signals_incremental_but_not_session_quota() {
        use crate::rate_limit::{
            CompiledRateLimitPlan, RateLimitContext, RateLimitSet, TransportScope,
        };

        let control = qpx_core::rules::CompiledHeaderControl::compile(
            &serde_yaml::from_str("response_set: { proxy-status: previous }").unwrap(),
        )
        .unwrap();
        for (session_limits, retry_expected, proxy_status) in [
            (
                "max_concurrency: 1",
                false,
                "previous, test-proxy;error=connection_limit_reached",
            ),
            (
                "quota_sessions: { interval_secs: 60, amount: 1 }",
                true,
                "previous, test-proxy",
            ),
        ] {
            let config = serde_yaml::from_str(&format!(
                "enabled: true\napply_to: [connect]\nkey: global\nsessions: {{ {session_limits} }}"
            ))
            .unwrap();
            let plan = CompiledRateLimitPlan::from_sets(
                RateLimitSet::from_config(Some(&config), None),
                RateLimitSet::default(),
            );
            let mut limits = plan.collect(TransportScope::Connect);
            let context = RateLimitContext::default();
            let _held = limits
                .acquire_concurrency_with_retry(&context)
                .permits
                .unwrap();
            let rejection = limits.acquire_concurrency_with_retry(&context);
            assert!(rejection.permits.is_none());
            let response = super::h3_connect_concurrency_limited_response(
                "test-proxy",
                Some(&control),
                &limits,
                &rejection,
                true,
            )
            .into_http_for_codec()
            .unwrap();
            assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()["proxy-status"], proxy_status);
            assert_eq!(
                response.headers().contains_key(http::header::RETRY_AFTER),
                retry_expected,
            );
        }
    }

    #[tokio::test]
    async fn rate_limited_response_keeps_body_retry_and_fields_after_header_control() {
        use crate::rate_limit::{
            CompiledRateLimitPlan, RateLimitContext, RateLimitSet, TransportScope,
        };

        let config = serde_yaml::from_str(
            "enabled: true
experimental_rate_limit_fields: true
apply_to: [request]
key: global
requests: { quota: { interval_secs: 60, amount: 1 } }",
        )
        .unwrap();
        let plan = CompiledRateLimitPlan::from_sets(
            RateLimitSet::from_config(Some(&config), None),
            RateLimitSet::default(),
        );
        let mut limits = plan.collect(TransportScope::Request);
        let context = RateLimitContext::default();
        assert!(limits.try_acquire_request(&context, 1).is_none());
        assert!(limits.try_acquire_request(&context, 1).is_some());
        let control = qpx_core::rules::CompiledHeaderControl::compile(
            &serde_yaml::from_str(
                "response_set: { connection: x-hop, x-hop: removed, rate-limit-policy: stale, ratelimit: stale }",
            )
            .unwrap(),
        )
        .unwrap();
        for retry in [None, Some(0), Some(3)] {
            let response = super::h3_connect_rate_limited_response(
                "test-proxy",
                Some(&control),
                &limits,
                retry.map(std::time::Duration::from_secs),
            )
            .into_http_for_codec()
            .unwrap();
            assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(
                response.headers()[http::header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            assert_eq!(
                response
                    .headers()
                    .get(http::header::RETRY_AFTER)
                    .map(|v| v.to_str().unwrap()),
                retry.map(|secs| secs.max(1).to_string()).as_deref(),
            );
            assert_eq!(response.headers()["via"], "3 test-proxy");
            assert!(!response.headers().contains_key("x-hop"));
            assert_eq!(
                response.headers()["rate-limit-policy"],
                "\"requests\";q=1;w=60;qu=\"requests\""
            );
            assert_eq!(
                response.headers()["ratelimit"],
                retry.map_or_else(
                    || "\"requests\";a=0".to_owned(),
                    |secs| format!("\"requests\";a=0;w={}", secs.max(1))
                ),
            );
            assert_eq!(
                qpx_http::body::to_bytes(response.into_body())
                    .await
                    .unwrap(),
                "too many requests",
            );
        }
    }
}

#[cfg(all(test, any(feature = "http3-backend-h3", feature = "http3-backend-qpx")))]
mod head_response_tests {
    use super::{finalize_h3_connect_head_response, finalize_h3_connect_response};
    use crate::http3::codec::{h1_headers_to_http, http_headers_to_h1};
    use http::{HeaderValue, Response, StatusCode, header::CONTENT_LENGTH};
    use qpx_core::{config::HeaderControl, rules::CompiledHeaderControl};
    use qpx_http::body::Body;

    #[test]
    fn upstream_extended_connect_head_matches_standard_for_content_length_states() {
        let control = CompiledHeaderControl::compile(&HeaderControl {
            response_set: [("x-finalized".into(), "configured".into())].into(),
            ..Default::default()
        })
        .expect("header control");
        let cases: [Vec<&[u8]>; 5] = [
            vec![],
            vec![b"0"],
            vec![b"17"],
            vec![b"invalid"],
            vec![b"4", b"5"],
        ];

        for content_lengths in cases {
            let mut upstream = Response::builder()
                .status(StatusCode::OK)
                .body(())
                .expect("upstream CONNECT response");
            upstream
                .headers_mut()
                .append("x-repeat", HeaderValue::from_static("first"));
            upstream
                .headers_mut()
                .append("x-repeat", HeaderValue::from_static("second"));
            upstream
                .headers_mut()
                .append("cookie", HeaderValue::from_static("a=1"));
            let mut cookie = HeaderValue::from_static("b=2");
            cookie.set_sensitive(true);
            upstream.headers_mut().append("cookie", cookie);
            upstream
                .headers_mut()
                .append("set-cookie", HeaderValue::from_static("first=1"));
            upstream
                .headers_mut()
                .append("set-cookie", HeaderValue::from_static("second=2"));
            upstream
                .headers_mut()
                .append("trailer", HeaderValue::from_static("x-end"));
            upstream
                .headers_mut()
                .append("x-upstream", HeaderValue::from_static("preserved"));
            upstream.headers_mut().append(
                "x-opaque",
                HeaderValue::from_bytes(&[0x80, b'x']).expect("opaque header bytes"),
            );
            for value in &content_lengths {
                upstream.headers_mut().append(
                    CONTENT_LENGTH,
                    HeaderValue::from_bytes(value).expect("header value"),
                );
            }

            let mut standard = Response::builder()
                .status(StatusCode::OK)
                .body(Body::empty())
                .expect("standard response");
            *standard.headers_mut() =
                h1_headers_to_http(upstream.headers()).expect("convert upstream H3 headers");
            let expected = finalize_h3_connect_response("qpx-test", standard, Some(&control));
            let expected_status = expected.status();
            let expected_headers =
                http_headers_to_h1(expected.headers()).expect("convert finalized headers for H3");

            let actual = finalize_h3_connect_head_response(
                upstream,
                "qpx-test",
                Some(&control),
                "HTTP/3 extended CONNECT response",
            )
            .expect("normalize successful CONNECT head");

            assert_eq!(actual.status(), expected_status);
            assert_eq!(actual.headers(), &expected_headers);
            assert_eq!(actual.headers().get("x-finalized").unwrap(), "configured");
            assert_eq!(actual.headers().get("x-upstream").unwrap(), "preserved");
            assert!(!actual.headers().contains_key(CONTENT_LENGTH));
            assert!(!actual.headers().contains_key("transfer-encoding"));
            assert!(!actual.headers().contains_key("trailer"));
            let repeated: Vec<_> = actual.headers().get_all("x-repeat").iter().collect();
            assert_eq!(repeated.len(), 2);
            assert_eq!(repeated[0].as_bytes(), b"first");
            assert_eq!(repeated[1].as_bytes(), b"second");
            let cookie = actual.headers().get("cookie").unwrap();
            assert_eq!(cookie.as_bytes(), b"a=1; b=2");
            assert!(cookie.is_sensitive());
            let set_cookie: Vec<_> = actual.headers().get_all("set-cookie").iter().collect();
            assert_eq!(set_cookie.len(), 2);
            assert_eq!(set_cookie[0].as_bytes(), b"first=1");
            assert_eq!(set_cookie[1].as_bytes(), b"second=2");
            assert_eq!(
                actual.headers().get("x-opaque").unwrap().as_bytes(),
                &[0x80, b'x']
            );
        }
    }
}

#[cfg(all(
    test,
    feature = "auth-basic",
    any(feature = "http3-backend-h3", feature = "http3-backend-qpx")
))]
mod auth_response_tests {
    use super::finalize_h3_connect_auth_response;
    use crate::http::protocol::l7::finalize_response_with_headers;
    use http::header::{CONTENT_LENGTH, PROXY_AUTHENTICATE};
    use http::{HeaderValue, Response, StatusCode};
    use qpx_core::http_message::Response as OwnerResponse;
    use qpx_http::body::{Body, to_bytes};

    fn authentication_response() -> Response<Body> {
        let mut response = Response::builder()
            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .version(http::Version::HTTP_3)
            .body(Body::from("denied"))
            .expect("authentication response");
        response.headers_mut().append(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=first"),
        );
        response.headers_mut().append(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=second"),
        );
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from_static("6"));
        response
    }

    #[tokio::test]
    async fn owner_finalized_auth_response_matches_standard_output() {
        let actual = finalize_h3_connect_auth_response(
            "qpx-test",
            OwnerResponse::from_http(authentication_response()),
        )
        .into_http_for_library();
        let expected = finalize_response_with_headers(
            &http::Method::CONNECT,
            http::Version::HTTP_3,
            "qpx-test",
            authentication_response(),
            None,
            false,
        );

        assert_eq!(actual.status(), expected.status());
        assert_eq!(actual.version(), expected.version());
        assert_eq!(actual.headers(), expected.headers());
        let actual_challenges: Vec<_> = actual
            .headers()
            .get_all(PROXY_AUTHENTICATE)
            .iter()
            .collect();
        let expected_challenges: Vec<_> = expected
            .headers()
            .get_all(PROXY_AUTHENTICATE)
            .iter()
            .collect();
        assert_eq!(actual_challenges, expected_challenges);
        assert_eq!(
            to_bytes(actual.into_body()).await.expect("actual body"),
            to_bytes(expected.into_body()).await.expect("expected body"),
        );
    }
}
