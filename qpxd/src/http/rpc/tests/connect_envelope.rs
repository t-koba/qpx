use super::*;

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_parses_envelopes() {
    let mut body = Vec::new();
    body.extend_from_slice(&frame_grpc_message(Bytes::from_static(b"hello")));
    body.push(0x02);
    body.extend_from_slice(&(r#"{"metadata":{}}"#.len() as u32).to_be_bytes());
    body.extend_from_slice(br#"{"metadata":{}}"#);

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/connect+json"),
    );
    let mut observer =
        streaming_rpc_observer(&headers, None, Some(1024), Some(1024)).expect("observer");
    for chunk in body.chunks(3) {
        observer.feed(chunk).expect("feed");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 5);
    assert_eq!(
        summary
            .trailers
            .as_ref()
            .and_then(|trailers| trailers.get("connect-code"))
            .and_then(|value| value.to_str().ok()),
        Some("ok")
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_accepts_compressed_message_envelopes() {
    let mut body = Vec::new();
    body.push(0x01);
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hello");

    let mut observer = ConnectFrameObserver::new(Some(8), Some(8));
    observer.feed(body.as_slice()).expect("compressed messages");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 5);
    assert!(summary.trailers.is_none());
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_treats_compressed_end_stream_as_metadata() {
    let mut body = Vec::new();
    let envelope = r#"{"error":{"code":"unavailable","message":"busy"},"metadata":{"example-trailer":["a","b"]}}"#;
    body.push(0x03);
    body.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
    body.extend_from_slice(envelope.as_bytes());

    let mut observer = ConnectFrameObserver::new(Some(8), Some(256));
    observer.feed(body.as_slice()).expect("compressed metadata");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 0);
    let trailers = summary.trailers.as_ref().expect("trailers");
    assert_eq!(
        trailers
            .get("connect-code")
            .and_then(|value| value.to_str().ok()),
        Some("unavailable")
    );
    assert_eq!(
        trailers
            .get("connect-message")
            .and_then(|value| value.to_str().ok()),
        Some("busy")
    );
    let values: Vec<_> = trailers
        .get_all("example-trailer")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(values, vec!["a", "b"]);
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_reassembles_eos_metadata_split_one_byte_at_a_time() {
    let mut body = Vec::new();
    body.push(0x02);
    body.extend_from_slice(&(r#"{}"#.len() as u32).to_be_bytes());
    body.extend_from_slice(br#"{}"#);

    let mut observer = ConnectFrameObserver::new(Some(8), Some(64));
    for byte in body {
        observer.feed(&[byte]).expect("feed byte");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 0);
    assert_eq!(
        summary
            .trailers
            .as_ref()
            .and_then(|trailers| trailers.get("connect-code"))
            .and_then(|value| value.to_str().ok()),
        Some("ok")
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_rejects_unknown_envelope_bits() {
    let mut observer = ConnectFrameObserver::new(None, None);
    let err = observer
        .feed(&[0x04, 0, 0, 0, 0])
        .expect_err("unknown flag bit must fail");
    assert!(format!("{err}").contains("unsupported Connect envelope flags"));
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_rejects_envelopes_after_end_stream() {
    fn end_stream(code: &str) -> Vec<u8> {
        let envelope = format!(r#"{{"error":{{"code":"{code}","message":"busy"}}}}"#);
        let mut out = Vec::with_capacity(5 + envelope.len());
        out.push(0x02);
        out.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
        out.extend_from_slice(envelope.as_bytes());
        out
    }

    let first = end_stream("unavailable");
    let second = end_stream("internal");

    let mut observer = ConnectFrameObserver::new(None, None);
    observer.feed(&first).expect("first end stream");
    observer.feed(&[]).expect("empty feed");
    let rejected = observer.feed(&second);
    assert!(rejected.is_err(), "expect Err but got Ok");
    let summary = observer.finish().expect("summary");
    assert_eq!(
        summary
            .trailers
            .as_ref()
            .and_then(|trailers| trailers.get("connect-code"))
            .and_then(|value| value.to_str().ok()),
        Some("unavailable")
    );

    let mut concatenated = first;
    concatenated.extend_from_slice(&second);
    let mut observer = ConnectFrameObserver::new(None, None);
    let rejected = observer.feed(&concatenated);
    assert!(rejected.is_err(), "expect Err but got Ok");
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_accepts_empty_final_message() {
    let mut observer = ConnectFrameObserver::new(None, None);
    observer.feed(&[0, 0, 0, 0, 0]).expect("empty message");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 0);
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_streaming_observer_rejects_empty_end_envelope() {
    // A zero-length end envelope carries no EndStreamResponse JSON; it must
    // fail at feed time rather than stick the machine mid-frame.
    let mut observer = ConnectFrameObserver::new(None, None);
    observer
        .feed(&[0x02, 0, 0, 0, 0])
        .expect_err("empty end envelope must fail");
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn streaming_observer_uses_response_fallback_protocol() {
    let headers = HeaderMap::new();
    let observer = streaming_rpc_observer(&headers, Some("grpc"), Some(1024), None)
        .expect("fallback observer");
    assert_eq!(observer.protocol(), "grpc");
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_deadline_uses_connect_timeout_ms_header() {
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};
    let started = Instant::now();
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("connect-timeout-ms").expect("ordinary"),
        http::HeaderValue::from_static("250"),
    );
    headers.insert(
        OrdinaryHeaderName::try_from("grpc-timeout").expect("ordinary"),
        http::HeaderValue::from_static("1n"),
    );
    let deadline = resolve_rpc_deadline(&headers, "connect", Duration::from_secs(1), started);
    assert_eq!(deadline.instant(), started + Duration::from_millis(250));
    assert_eq!(deadline.protocol(), RpcDeadlineProtocol::Connect);

    let mut forwarded = Headers::new();
    forwarded.insert(
        OrdinaryHeaderName::try_from("grpc-timeout").expect("ordinary"),
        http::HeaderValue::from_static("1n"),
    );
    apply_grpc_deadline_header(&mut forwarded, deadline);
    assert!(
        !forwarded.contains_key(&OrdinaryHeaderName::try_from("grpc-timeout").expect("ordinary"))
    );
    assert!(
        forwarded
            .contains_key(&OrdinaryHeaderName::try_from("connect-timeout-ms").expect("ordinary"))
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_fallback_does_not_treat_json_error_as_streaming_envelope() {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    assert!(streaming_rpc_observer(&headers, Some("connect"), Some(1024), Some(1024)).is_none());

    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/connect+json"),
    );
    assert!(streaming_rpc_observer(&headers, Some("connect"), Some(1024), Some(1024)).is_some());
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[tokio::test]
async fn connect_unary_codecs_keep_json_deadline_body() {
    for content_type in [
        None,
        Some("application/json"),
        Some("application/proto"),
        Some("application/connect+unknown"),
    ] {
        let response = build_grpc_deadline_exceeded_response("connect", content_type)
            .expect("deadline response");
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            response
                .headers()
                .get(&qpx_core::http_message::OrdinaryHeaderName::try_from("content-type").unwrap())
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
    }
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_end_stream_reports_omitted_error_as_ok() {
    let trailers = parse_connect_end_stream_metadata(br#"{"metadata":{}}"#).expect("envelope");
    assert_eq!(
        trailers.get("connect-code").and_then(|v| v.to_str().ok()),
        Some("ok")
    );
    assert!(trailers.get("connect-message").is_none());
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_end_stream_metadata_never_overrides_protocol_status() {
    let raw = br#"{"error":{"code":"unavailable","message":"busy"},"metadata":{"connect-code":["ok"],"connect-message":["fake"]}}"#;
    let trailers = parse_connect_end_stream_metadata(raw).expect("envelope");
    assert_eq!(
        trailers.get("connect-code").and_then(|v| v.to_str().ok()),
        Some("unavailable")
    );
    assert_eq!(
        trailers
            .get("connect-message")
            .and_then(|v| v.to_str().ok()),
        Some("busy")
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_end_stream_status_feeds_stream_metric_extraction() {
    let raw = br#"{"error":{"code":"unavailable","message":"busy"},"metadata":{"example-trailer":["a"]}}"#;
    let trailers = parse_connect_end_stream_metadata(raw).expect("envelope");
    assert_eq!(
        extract_connect_stream_status_and_message(Some(&trailers)),
        (Some("unavailable".to_string()), Some("busy".to_string()))
    );
    let ok = parse_connect_end_stream_metadata(br#"{}"#).expect("empty envelope");
    assert_eq!(
        extract_connect_stream_status_and_message(Some(&ok)),
        (Some("ok".to_string()), None)
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_end_stream_multiline_message_observes_status() {
    let envelope =
        r#"{"error":{"code":"unavailable","message":"busy\nretry\tlater ✓"},"metadata":{}}"#;
    let mut body = Vec::new();
    body.push(0x02);
    body.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
    body.extend_from_slice(envelope.as_bytes());

    let mut observer = ConnectFrameObserver::new(Some(8), Some(256));
    observer
        .feed(body.as_slice())
        .expect("multiline message observes");
    let summary = observer.finish().expect("summary");
    let trailers = summary.trailers.as_ref().expect("trailers");
    assert_eq!(
        extract_connect_stream_status_and_message(Some(trailers)),
        (
            Some("unavailable".to_string()),
            Some("busy\nretry\tlater ✓".to_string())
        )
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn connect_end_stream_skips_unrepresentable_metadata() {
    let envelope = r#"{"error":{"code":"unavailable","message":"busy"},"metadata":{"bad-trailer":"a\nb","good-trailer":"x"}}"#;
    let trailers = parse_connect_end_stream_metadata(envelope.as_bytes()).expect("envelope");
    assert_eq!(
        extract_connect_stream_status_and_message(Some(&trailers)).0,
        Some("unavailable".to_string())
    );
    assert!(trailers.get("bad-trailer").is_none());
    assert_eq!(
        trailers.get("good-trailer").and_then(|v| v.to_str().ok()),
        Some("x")
    );
}

#[cfg(not(any(feature = "http3-backend-h3", feature = "http3-backend-qpx")))]
#[tokio::test]
async fn connect_enveloped_request_keeps_whole_body_without_backend_features() {
    // Without the Connect backend features the observed-body fallback stays
    // generic whole-body for both precompute-eligible and guard reasons.
    let mut body = Vec::new();
    for payload in [b"a".as_slice(), b"b".as_slice()] {
        body.push(0x00);
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
    }
    let expected = body.len() as u64;
    assert_eq!(expected, 12);
    for reason in ["rpc.body", "http_guard.body"] {
        let req = qpx_core::http_message::Request::from_http(
            Request::builder()
                .method("POST")
                .uri("/demo.Echo/Say")
                .header(http::header::CONTENT_TYPE, "application/connect+proto")
                .body(Body::from(body.clone()))
                .expect("request"),
        );
        let req = crate::http::body::size::buffer_request_body_with_reason(
            req,
            1024,
            Duration::from_secs(1),
            reason,
        )
        .await
        .expect("buffered");
        let inspected = inspect_request(&req).await;
        assert_eq!(inspected.protocol.as_deref(), Some("connect"));
        assert_eq!(inspected.request_message_count, Some(1));
        assert_eq!(inspected.request_message_bytes, Some(expected));
        assert_eq!(inspected.message_size, Some(expected));
        assert_eq!(inspected.streaming, None);
    }
}

#[test]
fn connect_get_is_labeled_unary() {
    assert_eq!(
        infer_request_streaming(Some("connect"), "GET", None),
        Some("unary")
    );
    assert_eq!(infer_request_streaming(Some("connect"), "POST", None), None);
    assert_eq!(
        infer_request_streaming(Some("connect"), "get", Some(3)),
        Some("unary")
    );
}

#[tokio::test]
async fn recognized_connect_get_keeps_unary_label_on_response() {
    let req = qpx_core::http_message::Request::from_http(
        Request::builder()
            .method("GET")
            .uri("/demo.Echo/Say?connect=v1&message=%7B%7D")
            .header(http::header::CONTENT_TYPE, "application/connect+json")
            .body(Body::empty())
            .expect("request"),
    );
    let ctx = inspect_request(&req).await;
    assert_eq!(ctx.protocol.as_deref(), Some("connect"));
    assert_eq!(ctx.streaming.as_deref(), Some("unary"));

    let response = http::Response::builder()
        .body(Body::empty())
        .expect("response");
    let inspected =
        inspect_response(&ctx, &qpx_core::http_message::Response::from_http(response)).await;
    assert_eq!(inspected.streaming.as_deref(), Some("unary"));
}
