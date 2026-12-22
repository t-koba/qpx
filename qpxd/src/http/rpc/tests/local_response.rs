use super::*;

#[tokio::test]
async fn grpc_local_response_emits_trailers() {
    let response = build_rpc_local_response(
        &RpcLocalResponseConfig {
            protocol: "grpc".to_string(),
            status: Some("14".to_string()),
            message: Some("unavailable".to_string()),
            http_status: Some(200),
            headers: HashMap::new(),
            trailers: HashMap::new(),
        },
        b"",
    )
    .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_head_and_body().1;
    assert!(body.data().await.is_none());
    let trailers = body.trailers().await.expect("trailers").expect("present");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("14")
    );
}

#[tokio::test]
async fn grpc_web_local_response_lowercases_custom_trailer_names() {
    let response = build_rpc_local_response(
        &RpcLocalResponseConfig {
            protocol: "grpc_web".to_string(),
            status: Some("7".to_string()),
            message: None,
            http_status: Some(200),
            headers: HashMap::new(),
            trailers: HashMap::from([("X-Edge-Result".to_string(), "denied".to_string())]),
        },
        b"",
    )
    .expect("response");
    let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("x-edge-result: denied\r\n"),
        "gRPC-Web trailers must use lowercase names: {text:?}"
    );
    assert!(!text.contains("X-Edge-Result"), "{text:?}");
}

#[tokio::test]
async fn grpc_web_local_response_emits_trailer_frame() {
    let response = build_rpc_local_response(
        &RpcLocalResponseConfig {
            protocol: "grpc_web".to_string(),
            status: Some("7".to_string()),
            message: Some("denied".to_string()),
            http_status: Some(200),
            headers: HashMap::new(),
            trailers: HashMap::new(),
        },
        b"",
    )
    .expect("response");
    let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    let mut observer = GrpcFrameObserver::grpc_web(false, None, None);
    observer.feed(&bytes).expect("feed");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 0);
    let trailers = summary.trailers.expect("trailers");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("7")
    );
}

#[tokio::test]
async fn grpc_local_response_canonicalizes_numeric_status() {
    let response = build_rpc_local_response(
        &RpcLocalResponseConfig {
            protocol: "grpc".to_string(),
            status: Some("+7".to_string()),
            message: None,
            http_status: Some(200),
            headers: HashMap::new(),
            trailers: HashMap::new(),
        },
        b"",
    )
    .expect("response");
    let mut body = response.into_head_and_body().1;
    assert!(body.data().await.is_none());
    let trailers = body.trailers().await.expect("trailers").expect("present");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("7")
    );
}

#[tokio::test]
async fn grpc_web_local_response_canonicalizes_numeric_status() {
    let response = build_rpc_local_response(
        &RpcLocalResponseConfig {
            protocol: "grpc_web".to_string(),
            status: Some("+7".to_string()),
            message: None,
            http_status: Some(200),
            headers: HashMap::new(),
            trailers: HashMap::new(),
        },
        b"",
    )
    .expect("response");
    let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    let mut observer = GrpcFrameObserver::grpc_web(false, None, None);
    observer.feed(&bytes).expect("feed");
    let summary = observer.finish().expect("summary");
    let trailers = summary.trailers.expect("trailers");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("7")
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[tokio::test]
async fn grpc_web_deadline_response_uses_body_trailer_frame() {
    let response =
        build_grpc_deadline_exceeded_response("grpc_web", None).expect("deadline response");
    assert_eq!(
        response
            .headers()
            .get(&qpx_core::http_message::OrdinaryHeaderName::try_from("content-type").unwrap())
            .and_then(|value| value.to_str().ok()),
        Some("application/grpc-web+proto")
    );
    let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    let mut observer = GrpcFrameObserver::grpc_web(false, None, None);
    observer.feed(&bytes).expect("feed");
    let summary = observer.finish().expect("summary");
    assert_eq!(
        summary
            .trailers
            .as_ref()
            .and_then(|trailers| trailers.get("grpc-status"))
            .and_then(|value| value.to_str().ok()),
        Some("4")
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[tokio::test]
async fn connect_deadline_response_uses_json_error_body() {
    let response =
        build_grpc_deadline_exceeded_response("connect", None).expect("deadline response");
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        response
            .headers()
            .get(&qpx_core::http_message::OrdinaryHeaderName::try_from("content-type").unwrap())
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    let text = std::str::from_utf8(&bytes).expect("utf8");
    assert!(text.contains("\"code\":\"deadline_exceeded\""));
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[tokio::test]
async fn connect_streaming_deadline_response_uses_end_stream_envelope() {
    for codec in ["application/connect+proto", "application/connect+json"] {
        let response = build_grpc_deadline_exceeded_response("connect", Some(codec))
            .expect("deadline response");
        #[cfg(feature = "http3-backend-qpx")]
        assert!(response.extensions().get::<RpcDeadlineReply>().is_some());
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(&qpx_core::http_message::OrdinaryHeaderName::try_from("content-type").unwrap())
                .and_then(|value| value.to_str().ok()),
            Some(codec)
        );
        let bytes = qpx_http::body::to_bytes(response.into_head_and_body().1)
            .await
            .expect("body");
        assert!(
            bytes.len() > 5,
            "framed Connect deadline body must hold one envelope for {codec}"
        );
        assert_eq!(
            bytes[0], 0x02,
            "deadline envelope must be terminal for {codec}"
        );
        let envelope_len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        assert_eq!(
            bytes.len(),
            5 + envelope_len,
            "deadline reply must carry exactly one envelope and no data messages for {codec}"
        );
        let text = std::str::from_utf8(&bytes[5..]).expect("utf8");
        assert!(text.contains("\"error\":{"));
        assert!(text.contains("\"code\":\"deadline_exceeded\""));
        assert!(text.contains("deadline exceeded at proxy"));
        let trailers = parse_connect_end_stream_metadata(&bytes[5..]).expect("end stream");
        assert_eq!(
            trailers.get("connect-code").and_then(|v| v.to_str().ok()),
            Some("deadline_exceeded")
        );
    }
}
