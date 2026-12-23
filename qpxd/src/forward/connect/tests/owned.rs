use super::*;

fn direct_connect_runtime() -> Runtime {
    let mut config = connect_config();
    let qpx_core::config::EdgeConfig::Forward(edge) = &mut config.edges[0] else {
        unreachable!()
    };
    edge.rules.clear();
    edge.default_action.kind = ActionKind::Direct;
    Runtime::new(config).unwrap()
}

#[tokio::test]
async fn connect_owned_finalization_preserves_control_order_headers_and_bodies() {
    use crate::http::protocol::l7::finalize_response_with_headers;
    use qpx_core::rules::CompiledHeaderControl;

    let control = CompiledHeaderControl::compile(
        &serde_yaml::from_str(
            "response_set: { connection: x-hop, x-hop: removed, content-length: '3' }
\
             response_add: { x-duplicate: third }
\
             response_remove: [x-remove]",
        )
        .unwrap(),
    )
    .unwrap();
    for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
        for status in [
            StatusCode::OK,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            let base = || {
                let mut response = Response::builder()
                    .status(status)
                    .header("date", "Thu, 01 Jan 1970 00:00:00 GMT")
                    .header("x-duplicate", "first")
                    .header("x-duplicate", "second")
                    .header("x-remove", "gone")
                    .header("retry-after", "7")
                    .body(Body::from("err"))
                    .unwrap();
                response.headers_mut().insert(
                    "x-opaque",
                    http::HeaderValue::from_bytes(b"\x80\xff").unwrap(),
                );
                response.extensions_mut().insert(42u32);
                response
            };
            let expected = finalize_response_with_headers(
                &Method::CONNECT,
                version,
                "qpx",
                base(),
                Some(&control),
                false,
            );
            let mut owned = OwnerResponse::from_http(base());
            finalize_response_with_headers_in_place(
                &Method::CONNECT,
                version,
                "qpx",
                &mut owned,
                Some(&control),
                false,
            );
            // Inspect the exact serialized head at codec egress, not an internal
            // map projection. CONNECT success loses framing and its local body;
            // errors retain both. Ordinary duplicate/opaque bytes stay intact.
            let actual = owned.into_http_for_codec().unwrap();
            assert_eq!(actual.status(), expected.status());
            assert_eq!(actual.version(), expected.version());
            assert_eq!(actual.headers(), expected.headers());
            assert_eq!(actual.extensions().get::<u32>(), Some(&42));
            assert!(!actual.headers().contains_key("x-hop"));
            assert!(!actual.headers().contains_key("x-remove"));
            assert_eq!(
                actual
                    .headers()
                    .get_all("x-duplicate")
                    .iter()
                    .collect::<Vec<_>>(),
                ["first", "second", "third"]
            );
            let expected_body = if status.is_success() { "" } else { "err" };
            assert_eq!(
                qpx_http::body::to_bytes(actual.into_body()).await.unwrap(),
                expected_body
            );
            assert_eq!(
                qpx_http::body::to_bytes(expected.into_body())
                    .await
                    .unwrap(),
                expected_body
            );
        }
    }
}

#[tokio::test]
async fn connect_owned_generated_responses_keep_status_and_tunnel_semantics() {
    for (kind, status) in [
        (ActionKind::Block, StatusCode::FORBIDDEN),
        (ActionKind::Direct, StatusCode::BAD_GATEWAY),
    ] {
        for (version, extended) in [
            (http::Version::HTTP_11, false),
            (http::Version::HTTP_2, false),
            (http::Version::HTTP_2, true),
        ] {
            let mut config = connect_config();
            config.messages.proxy_error = "configured CONNECT failure".to_string();
            let expected_body = if status == StatusCode::BAD_GATEWAY {
                config.messages.proxy_error.clone()
            } else {
                config.messages.blocked.clone()
            };
            let qpx_core::config::EdgeConfig::Forward(edge) = &mut config.edges[0] else {
                unreachable!()
            };
            edge.rules.clear();
            edge.default_action.kind = kind.clone();
            let runtime = Runtime::new(config).unwrap();
            // Port zero cannot be an upstream listener; failure is deterministic.
            let mut request = http::Request::builder()
                .method(Method::CONNECT)
                .version(version)
                .uri(if extended {
                    "http://127.0.0.1:0/"
                } else {
                    "127.0.0.1:0"
                })
                .body(Body::empty())
                .unwrap();
            if extended {
                request
                    .extensions_mut()
                    .insert(H2Protocol::from_static("test"));
            }
            let response: OwnerResponse<Body> = handle_connect(
                OwnerRequest::from_http(request),
                runtime,
                "forward",
                SocketAddr::from(([127, 0, 0, 1], 12345)),
                SocketAddr::from(([127, 0, 0, 1], 12345)),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), status);
            assert!(
                response
                    .extensions()
                    .get::<crate::http::codec::h2::ClassicConnectTunnel>()
                    .is_none()
            );
            let response = response.into_http_for_codec().unwrap();
            assert!(response.headers().contains_key("via"));
            // Local builders retain their default head version; the request
            // version selects finalization policy and the Via protocol label.
            assert_eq!(response.version(), http::Version::HTTP_11);
            assert_eq!(
                response.headers()["via"],
                if version == http::Version::HTTP_2 {
                    "2 qpx"
                } else {
                    "1.1 qpx"
                }
            );
            assert_eq!(
                qpx_http::body::to_bytes(response.into_body())
                    .await
                    .unwrap(),
                expected_body
            );
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri(listener.local_addr().unwrap().to_string())
        .body(Body::empty())
        .unwrap();
    let response: OwnerResponse<Body> = handle_connect(
        OwnerRequest::from_http(request),
        direct_connect_runtime(),
        "forward",
        SocketAddr::from(([127, 0, 0, 1], 12345)),
        SocketAddr::from(([127, 0, 0, 1], 12345)),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = response.into_http_for_codec().unwrap();
    assert!(!response.headers().contains_key("content-length"));
    assert!(
        qpx_http::body::to_bytes(response.into_body())
            .await
            .unwrap()
            .is_empty()
    );
    // The upstream socket was established before returning the owned response.
    tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn h2_extended_connect_owned_finalization_keeps_stream_body_and_header_controls() {
    use crate::http::protocol::l7::finalize_extended_connect_response_with_headers;
    use qpx_core::rules::CompiledHeaderControl;

    let control = CompiledHeaderControl::compile(
        &serde_yaml::from_str(
            "response_set: { connection: x-hop, x-hop: removed, content-length: '5' }\n\
             response_add: { x-duplicate: third }",
        )
        .unwrap(),
    )
    .unwrap();
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .version(http::Version::HTTP_2)
        .header("date", "Thu, 01 Jan 1970 00:00:00 GMT")
        .header("x-duplicate", "first")
        .header("x-duplicate", "second")
        .header("upgrade", "websocket")
        .body(Body::from("reply"))
        .unwrap();
    response.extensions_mut().insert(42u32);
    let response: OwnerResponse<Body> = finalize_extended_connect_response_with_headers(
        http::Version::HTTP_2,
        "qpx",
        OwnerResponse::from_http(response),
        Some(&control),
        false,
    );
    let response = response.into_http_for_codec().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.extensions().get::<u32>(), Some(&42));
    assert_eq!(response.headers()["content-length"], "5");
    assert_eq!(response.headers()["via"], "2 qpx");
    assert_eq!(response.headers()["proxy-status"], "qpx");
    assert!(!response.headers().contains_key("x-hop"));
    assert!(!response.headers().contains_key("connection"));
    assert!(!response.headers().contains_key("upgrade"));
    assert_eq!(
        response
            .headers()
            .get_all("x-duplicate")
            .iter()
            .collect::<Vec<_>>(),
        ["first", "second", "third"]
    );
    // Unlike an ordinary successful CONNECT response, extended CONNECT must
    // retain the tunnel stream and must not run bodyless normalization.
    assert_eq!(
        qpx_http::body::to_bytes(response.into_body())
            .await
            .unwrap(),
        "reply"
    );
}

// Exercise the real custom H2 codec and CONNECT handler, not Hyper's upgrade API.
