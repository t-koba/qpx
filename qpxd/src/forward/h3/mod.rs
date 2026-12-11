#[cfg(feature = "http3-backend-qpx")]
use qpx_core::config::ConnectTcpConfig;
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
use qpx_core::config::ConnectUdpConfig;

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
mod backend_h3;
mod connect;
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
mod connect_response_body;
#[cfg(all(
    feature = "http3",
    not(any(
        all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")),
        feature = "http3-backend-qpx"
    ))
))]
mod invalid;
#[cfg(all(feature = "http3", feature = "http3-backend-qpx"))]
mod qpx;
#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
mod server_tls;
mod streaming;

/// Select the send deadline for a locally generated HTTP/3 response. Use the
/// resolved request body-send budget when one exists; otherwise reuse the
/// configured H3 read timeout, with a nonzero floor for the send timer.
#[cfg(feature = "http3")]
pub(crate) fn h3_response_send_timeout(
    h3_read_timeout_ms: u64,
    body_send_timeout_ms: Option<u64>,
) -> std::time::Duration {
    match body_send_timeout_ms {
        Some(timeout_ms) => std::time::Duration::from_millis(timeout_ms),
        None => std::time::Duration::from_millis(h3_read_timeout_ms.max(1)),
    }
}

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub(crate) use backend_h3::*;
#[cfg(all(
    feature = "http3",
    not(any(
        all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")),
        feature = "http3-backend-qpx"
    ))
))]
pub(crate) use invalid::*;
#[cfg(all(feature = "http3", feature = "http3-backend-qpx"))]
pub(crate) use qpx::*;

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
pub(super) fn resolve_connect_udp(config: Option<ConnectUdpConfig>) -> ConnectUdpConfig {
    config.unwrap_or(ConnectUdpConfig {
        enabled: false,
        idle_timeout_secs: 30,
        max_capsule_buffer_bytes: 256 * 1024,
        uri_template: None,
        allowed_destination_cidrs: Vec::new(),
    })
}

/// Effective H3 CONNECT-TCP policy for the qpx backend. Shared policy lives
/// solely in root `connect_tcp`; `h3_flag` (`http3.connect_tcp_enabled`)
/// only selects the H3 transport: `None` is automatic (follow root),
/// `Some(false)` disables only H3 CONNECT-TCP while root still serves H2,
/// and `Some(true)` explicitly requests H3 CONNECT-TCP (prerequisites are
/// enforced by capability validation; the resolver still fails closed when
/// the root policy is missing or disabled).
#[cfg(feature = "http3-backend-qpx")]
pub(super) fn resolve_h3_connect_tcp(
    config: Option<ConnectTcpConfig>,
    h3_flag: Option<bool>,
) -> ConnectTcpConfig {
    if h3_flag == Some(false) {
        let mut resolved = config.unwrap_or(ConnectTcpConfig {
            enabled: false,
            idle_timeout_secs: 120,
            uri_template: None,
            allowed_destination_cidrs: Vec::new(),
        });
        resolved.enabled = false;
        return resolved;
    }
    config.unwrap_or(ConnectTcpConfig {
        enabled: false,
        idle_timeout_secs: 120,
        uri_template: None,
        allowed_destination_cidrs: Vec::new(),
    })
}

#[cfg(feature = "http3")]
pub(crate) fn prepare_http3_listener_socket(
    listener_name: &str,
    udp_socket: std::net::UdpSocket,
    inherited_broker: Option<crate::http3::quinn_socket::QuinnBrokerStream>,
) -> anyhow::Result<crate::http3::quinn_socket::PreparedServerEndpointSocket> {
    crate::http3::quinn_socket::prepare_server_endpoint_socket(
        listener_name,
        crate::http3::quinn_socket::QuinnBrokerKind::Forward,
        udp_socket,
        inherited_broker,
        std::sync::Arc::new(crate::http3::quinn_socket::NoopQuinnUdpIngressFilter),
    )
}

#[cfg(all(test, feature = "http3-backend-qpx"))]
mod resolve_h3_connect_tcp_tests {
    use super::*;

    fn enabled_root() -> Option<ConnectTcpConfig> {
        Some(ConnectTcpConfig {
            enabled: true,
            idle_timeout_secs: 120,
            uri_template: None,
            allowed_destination_cidrs: vec!["127.0.0.1/32".to_owned()],
        })
    }

    #[test]
    fn absent_flag_follows_root_policy() {
        let resolved = resolve_h3_connect_tcp(enabled_root(), None);
        assert!(resolved.enabled);
        assert_eq!(resolved.allowed_destination_cidrs, vec!["127.0.0.1/32"]);
        let disabled = resolve_h3_connect_tcp(None, None);
        assert!(!disabled.enabled);
    }

    #[test]
    fn false_disables_only_h3_while_preserving_root_policy() {
        let resolved = resolve_h3_connect_tcp(enabled_root(), Some(false));
        assert!(!resolved.enabled);
        assert_eq!(resolved.allowed_destination_cidrs, vec!["127.0.0.1/32"]);
        assert!(!resolve_h3_connect_tcp(None, Some(false)).enabled);
    }

    #[test]
    fn explicit_true_keeps_root_but_fails_closed_without_it() {
        assert!(resolve_h3_connect_tcp(enabled_root(), Some(true)).enabled);
        assert!(!resolve_h3_connect_tcp(None, Some(true)).enabled);
        assert!(
            !resolve_h3_connect_tcp(
                Some(ConnectTcpConfig {
                    enabled: false,
                    idle_timeout_secs: 120,
                    uri_template: None,
                    allowed_destination_cidrs: Vec::new(),
                }),
                Some(true)
            )
            .enabled
        );
    }
}

#[cfg(all(test, feature = "http3"))]
mod h3_response_send_timeout_tests {
    use std::time::Duration;

    #[test]
    fn uses_resolved_body_timeout_or_configured_h3_timeout() {
        assert_eq!(
            super::h3_response_send_timeout(4_321, Some(7_654)),
            Duration::from_millis(7_654)
        );
        assert_eq!(
            super::h3_response_send_timeout(4_321, None),
            Duration::from_millis(4_321)
        );
        assert_eq!(
            super::h3_response_send_timeout(0, None),
            Duration::from_millis(1)
        );
    }
}

/// Builds an owner-backed HTTP/3 502 status/body; callers retain finalization.
/// The fixed valid status and opaque body made the former HTTP builder infallible.
#[cfg(feature = "http3")]
pub(in crate::forward::h3) fn h3_bad_gateway_base_response(
    proxy_error: String,
) -> qpx_core::http_message::Response<qpx_http::body::Body> {
    let mut response =
        qpx_core::http_message::Response::new(qpx_http::body::Body::from(proxy_error));
    *response.status_mut() = http::StatusCode::BAD_GATEWAY;
    response
}

#[cfg(all(test, feature = "http3"))]
mod h3_bad_gateway_base_response_tests {
    use http::{Method, StatusCode, Version, header::CONTENT_LENGTH};
    use qpx_http::body::to_bytes;

    #[tokio::test]
    async fn ordinary_bad_gateway_preserves_status_body_and_absent_length() {
        for body in ["proxy error", ""] {
            for method in [Method::GET, Method::HEAD] {
                let response = super::h3_bad_gateway_base_response(body.to_owned());
                assert!(!response.headers().contains_content_length());
                let response = crate::http::protocol::l7::finalize_response_for_request(
                    &method,
                    Version::HTTP_3,
                    "qpx-test",
                    response,
                    false,
                )
                .into_http_for_codec()
                .expect("valid framing");
                assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
                assert!(!response.headers().contains_key(CONTENT_LENGTH));
                let bytes = to_bytes(response.into_body()).await.expect("body bytes");
                assert_eq!(
                    bytes.as_ref(),
                    if method == Method::HEAD {
                        b""
                    } else {
                        body.as_bytes()
                    }
                );
            }
        }
    }

    #[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
    #[tokio::test]
    async fn connect_bad_gateway_matches_previous_finalized_output() {
        use super::connect::{finalize_h3_connect_owner_response, finalize_h3_connect_response};
        use qpx_core::{config::HeaderControl, rules::CompiledHeaderControl};
        let control = CompiledHeaderControl::compile(&HeaderControl {
            response_set: [("x-error".into(), "configured".into())].into(),
            ..Default::default()
        })
        .expect("header control");
        for body in ["proxy error", "upstream CONNECT-UDP failed", ""] {
            let response = finalize_h3_connect_owner_response(
                "qpx-test",
                super::h3_bad_gateway_base_response(body.to_owned()),
                Some(&control),
            )
            .into_http_for_codec()
            .expect("valid framing");
            let previous = finalize_h3_connect_response(
                "qpx-test",
                http::Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(qpx_http::body::Body::from(body.to_owned()))
                    .expect("fixed valid status"),
                Some(&control),
            );
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(response.headers(), previous.headers());
            assert!(!response.headers().contains_key(CONTENT_LENGTH));
            let bytes = to_bytes(response.into_body()).await.expect("body bytes");
            assert_eq!(bytes.as_ref(), body.as_bytes());
            assert_eq!(
                bytes,
                to_bytes(previous.into_body()).await.expect("previous body")
            );
        }
    }
}
