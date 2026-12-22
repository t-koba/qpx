use super::*;
use crate::http::dispatch::{DispatchError, ProxyKind, request_body_too_large_response};
use crate::http::pipeline::PrepareOutcome;
use crate::http::protocol::incremental::incremental_enabled;

#[test]
fn incremental_concurrency_rejection_signals_connection_limit() {
    let audit = DispatchAuditContext::new(
        None,
        ProxyKind::Forward,
        None,
        "127.0.0.1:1234".parse().unwrap(),
        Method::GET,
        None,
        Default::default(),
    );
    let proxy_status = "proxy-status".try_into().unwrap();
    let retry_after_name = "retry-after".try_into().unwrap();
    for (values, connection_limit_reached, retry_after, expected, expected_retry_after) in [
        (
            &["?1"][..],
            true,
            None,
            "qpx-test;error=connection_limit_reached",
            None,
        ),
        (&[][..], true, None, "qpx-test", None),
        (&["?0"][..], true, None, "qpx-test", None),
        (&["1"][..], true, None, "qpx-test", None),
        (&["?2"][..], true, None, "qpx-test", None),
        (&["?1, ?1"][..], true, None, "qpx-test", None),
        (&["?1", "?1"][..], true, None, "qpx-test", None),
        (
            &["?1"][..],
            false,
            Some(Duration::from_secs(3)),
            "qpx-test",
            Some("3"),
        ),
    ] {
        let mut headers = Headers::new();
        for value in values {
            headers.append("incremental".try_into().unwrap(), value.parse().unwrap());
        }
        let incremental_connection_limit_rejected =
            connection_limit_reached && incremental_enabled(&headers);
        let response = concurrency_limited_response_for_parts_with_limits(
            &Method::GET,
            http::Version::HTTP_11,
            incremental_connection_limit_rejected,
            "qpx-test",
            &AppliedRateLimits::default(),
            retry_after,
            audit.clone(),
        );
        assert_eq!(response.status(), http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get(&retry_after_name)
                .map(|value| value.to_str().unwrap()),
            expected_retry_after
        );
        assert_eq!(
            response.headers().get(&proxy_status).unwrap(),
            expected,
            "Incremental fields: {values:?}"
        );
    }
}

#[tokio::test]
async fn prepared_errors_and_rate_limits_keep_status_retry_and_head_semantics() {
    for method in [Method::GET, Method::HEAD] {
        let audit = DispatchAuditContext::new(
            None,
            ProxyKind::Forward,
            None,
            "127.0.0.1:1234".parse().unwrap(),
            method.clone(),
            None,
            Default::default(),
        );
        let limits = AppliedRateLimits::default();
        for (response, status, body) in [
            (
                request_body_too_large_response(
                    &method,
                    http::Version::HTTP_2,
                    "qpx-test",
                    Some(&audit),
                )
                .unwrap(),
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ),
            (
                rate_limit_response_for_parts_with_limits(
                    &method,
                    http::Version::HTTP_2,
                    "qpx-test",
                    Some(Duration::ZERO),
                    &limits,
                    audit.clone(),
                ),
                http::StatusCode::TOO_MANY_REQUESTS,
                "too many requests",
            ),
            (
                concurrency_limited_response_for_parts_with_limits(
                    &method,
                    http::Version::HTTP_2,
                    false,
                    "qpx-test",
                    &limits,
                    Some(Duration::from_secs(3)),
                    audit.clone(),
                ),
                http::StatusCode::TOO_MANY_REQUESTS,
                "too many requests",
            ),
        ] {
            let outcome: PrepareOutcome<()> = PrepareOutcome::Response(Box::new(response));
            let PrepareOutcome::Response(response) = outcome else {
                panic!("lost rejection")
            };
            let mut response = if status == http::StatusCode::TOO_MANY_REQUESTS {
                DispatchError::RateLimited { response }
                    .into_response_result()
                    .unwrap()
            } else {
                *response
            };
            assert_eq!(response.status(), status);
            assert_eq!(response.version(), http::Version::HTTP_11);
            assert_eq!(
                response.headers().get(&"via".try_into().unwrap()).unwrap(),
                "2 qpx-test"
            );
            assert_eq!(
                response
                    .headers()
                    .get(&"proxy-status".try_into().unwrap())
                    .unwrap(),
                "qpx-test"
            );
            let retry = response.headers().get(&"retry-after".try_into().unwrap());
            assert_eq!(
                retry.is_some(),
                status == http::StatusCode::TOO_MANY_REQUESTS
            );
            if let Some(retry) = retry {
                assert!(matches!(retry.to_str().unwrap(), "1" | "3"));
            }
            let body_bytes = qpx_http::body::to_bytes(std::mem::take(response.body_mut()))
                .await
                .unwrap();
            assert_eq!(body_bytes, if method == Method::HEAD { "" } else { body });
        }
    }
}
