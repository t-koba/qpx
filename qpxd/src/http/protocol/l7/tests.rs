use super::*;
use bytes::Bytes;

#[tokio::test(start_paused = true)]
async fn trailer_wrappers_use_runtime_idle_timeout_after_dispatch() {
    for (yaml, expected) in [
        ("edges: []", Duration::from_secs(30)),
        (
            "edges: []\nruntime: {idle_timeout_ms: 125}",
            Duration::from_millis(125),
        ),
    ] {
        let plan = crate::runtime::RuntimeState::compile_plan(serde_yaml::from_str(yaml).unwrap())
            .unwrap();
        let (_request_sender, request_body) = Body::channel_with_capacity(1);
        let (_response_sender, response_body) = Body::channel_with_capacity(1);
        let mut request = Request::from_http(
            http::Request::builder()
                .version(http::Version::HTTP_2)
                .body(request_body)
                .unwrap(),
        );
        let mut response = Response::new(response_body);
        with_trailer_idle_timeout(plan.limits.timeouts.idle_timeout(), async {
            prepare_request_with_headers_in_place(&mut request, "qpx", None, false);
            finalize_response_in_place(
                &Method::GET,
                http::Version::HTTP_11,
                "qpx",
                &mut response,
                false,
            );
        })
        .await;
        for body in [request.body_mut(), response.body_mut()] {
            let start = tokio::time::Instant::now();
            body.trailers().await.expect_err("idle trailers must abort");
            assert_eq!(start.elapsed(), expected);
        }
    }
}

#[test]
fn finalize_response_preserves_pre_sanitized_body() {
    let mut response = Response::new(Body::from("ok").mark_trailers_sanitized());

    finalize_response_in_place(
        &Method::GET,
        http::Version::HTTP_11,
        "qpx",
        &mut response,
        false,
    );

    assert!(response.body().trailers_are_sanitized());
}

#[test]
fn finalizer_restores_receipt_date_after_connection_nominates_date() {
    let receipt_date = http::HeaderValue::from_static("Tue, 14 Nov 2023 22:13:20 GMT");
    let mut response = OwnerResponse::from_http(
        Response::builder()
            .header(http::header::DATE, "Sun, 06 Nov 1994 08:49:37 GMT")
            .header(http::header::CONNECTION, "Date")
            .body(Body::empty())
            .expect("response"),
    );
    response
        .extensions_mut()
        .insert(qpx_http::protocol::semantics::ReceiptDateHeader(
            receipt_date.clone(),
        ));

    finalize_response_in_place(
        &Method::GET,
        http::Version::HTTP_11,
        "qpx",
        &mut response,
        false,
    );

    let date = OrdinaryHeaderName::try_from(http::header::DATE).expect("Date field");
    let connection =
        OrdinaryHeaderName::try_from(http::header::CONNECTION).expect("Connection field");
    assert_eq!(response.headers().get(&date), Some(&receipt_date));
    assert!(response.headers().get(&connection).is_none());
    assert!(
        response
            .extensions()
            .get::<qpx_http::protocol::semantics::ReceiptDateHeader>()
            .is_none()
    );
}

#[test]
fn prepare_request_synchronizes_host_only_for_absolute_targets() {
    let mut absolute = Request::from_http(
        http::Request::builder()
            .uri("https://example.com/resource")
            .header(http::header::HOST, "stale.example")
            .body(Body::empty())
            .expect("absolute request"),
    );
    prepare_request_with_headers_in_place(&mut absolute, "qpx", None, false);
    assert_eq!(
        absolute
            .headers()
            .get(&OrdinaryHeaderName::try_from(http::header::HOST.clone()).expect("ordinary field"))
            .unwrap(),
        "example.com"
    );

    let mut origin = Request::from_http(
        http::Request::builder()
            .uri("/resource")
            .header(http::header::HOST, "origin.example")
            .body(Body::empty())
            .expect("origin-form request"),
    );
    prepare_request_with_headers_in_place(&mut origin, "qpx", None, false);
    assert_eq!(
        origin
            .headers()
            .get(&OrdinaryHeaderName::try_from(http::header::HOST.clone()).expect("ordinary field"))
            .unwrap(),
        "origin.example"
    );
}

#[tokio::test]
async fn finalize_response_sanitizes_h2_trailers_for_h1_downstream() {
    let (mut sender, body) = Body::channel_with_capacity(16);
    tokio::spawn(async move {
        let _ = sender.send_data(Bytes::from_static(b"ok")).await;
        let mut trailers = http::HeaderMap::new();
        trailers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("99"),
        );
        trailers.insert("x-allowed", http::HeaderValue::from_static("kept"));
        let _ = sender.send_trailers(trailers).await;
    });

    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(body)
        .unwrap();
    finalize_response_in_place(
        &Method::GET,
        http::Version::HTTP_11,
        "qpx",
        &mut response,
        false,
    );

    let body = response.body_mut();
    let chunk = body.data().await.unwrap().unwrap();
    assert_eq!(chunk, Bytes::from_static(b"ok"));

    let trailers = body.trailers().await.unwrap().expect("trailers");
    assert!(!trailers.contains_key(http::header::CONTENT_LENGTH));
    assert_eq!(
        trailers
            .get("x-allowed")
            .and_then(|value| value.to_str().ok()),
        Some("kept")
    );
}

#[test]
fn prepare_request_strips_connection_nominated_fields_on_h2_and_h3() {
    for version in [http::Version::HTTP_2, http::Version::HTTP_3] {
        let mut request = Request::from_http(
            http::Request::builder()
                .method(Method::GET)
                .uri("https://example.com/resource")
                .version(version)
                .header("connection", "x-private")
                .header("x-private", "secret")
                .body(Body::empty())
                .expect("request"),
        );

        prepare_request_with_headers_in_place(&mut request, "qpx", None, false);

        assert!(
            !request
                .headers()
                .contains_key(&OrdinaryHeaderName::try_from("connection").unwrap()),
            "connection must be stripped for {version:?}"
        );
        assert!(
            !request
                .headers()
                .contains_key(&OrdinaryHeaderName::try_from("x-private").unwrap()),
            "nominated extension field must be stripped for {version:?}"
        );
    }
}

#[tokio::test]
async fn prepare_request_rejects_forbidden_declared_h1_trailers() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("2"),
    );
    let mut request = Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(http::Version::HTTP_11)
            .header(http::header::TRAILER, "content-length")
            .body(Body::replay(Bytes::from_static(b"ok"), Some(trailers)))
            .expect("request"),
    );

    prepare_request_with_headers_in_place(&mut request, "qpx", None, false);

    assert_eq!(
        request
            .body_mut()
            .data()
            .await
            .expect("body frame")
            .expect("body chunk"),
        Bytes::from_static(b"ok")
    );
    let err = request
        .body_mut()
        .trailers()
        .await
        .expect_err("forbidden HTTP/1 request trailers must fail");
    assert_eq!(err.to_string(), "body aborted");
}

#[tokio::test]
async fn prepare_request_rejects_forbidden_h2_trailers() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("2"),
    );
    let mut request = Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(http::Version::HTTP_2)
            .body(Body::replay(Bytes::from_static(b"ok"), Some(trailers)))
            .expect("request"),
    );

    prepare_request_with_headers_in_place(&mut request, "qpx", None, false);

    assert_eq!(
        request
            .body_mut()
            .data()
            .await
            .expect("body frame")
            .expect("body chunk"),
        Bytes::from_static(b"ok")
    );
    let err = request
        .body_mut()
        .trailers()
        .await
        .expect_err("forbidden request trailers must fail");
    assert_eq!(err.to_string(), "body aborted");
}

#[tokio::test]
async fn finalize_response_preserves_body_stream_errors() {
    let (mut sender, body) = Body::channel();
    sender.abort();
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(body)
        .expect("response");

    finalize_response_in_place(
        &Method::GET,
        http::Version::HTTP_11,
        "qpx",
        &mut response,
        false,
    );

    let err = response
        .body_mut()
        .data()
        .await
        .expect("body error frame")
        .expect_err("upstream body error must be preserved");
    assert_eq!(err.to_string(), "body aborted");
}

#[tokio::test]
async fn trace_loopback_filters_sensitive_headers_by_default() {
    let mut request = Request::from_http(
        http::Request::builder()
            .method(Method::TRACE)
            .uri("http://example.com/trace")
            .header(http::header::HOST, "example.com")
            .header(http::header::AUTHORIZATION, "Bearer secret")
            .header(http::header::COOKIE, "sid=abc")
            .header(http::header::CONNECTION, "keep-alive")
            .header("x-forwarded-for", "203.0.113.9")
            .header("traceparent", "00-abc-123-01")
            .header("x-visible", "kept")
            .body(Body::from("body"))
            .expect("request"),
    );

    let body = serialize_trace_loopback_message(&mut request, false, 1024, Duration::from_secs(1))
        .await
        .expect("trace body");
    let body = String::from_utf8(body).expect("utf8");

    assert!(body.contains("TRACE http://example.com/trace HTTP/1.1\r\n"));
    assert!(body.contains("host: example.com\r\n"));
    assert!(body.contains("x-visible: kept\r\n"));
    assert!(!body.contains("authorization:"));
    assert!(!body.contains("cookie:"));
    assert!(!body.contains("connection:"));
    assert!(!body.contains("x-forwarded-for:"));
    assert!(!body.contains("traceparent:"));
    assert!(body.ends_with("\r\n\r\nbody"));
}

#[tokio::test]
async fn trace_loopback_can_reflect_all_headers_when_enabled() {
    let mut request = Request::from_http(
        http::Request::builder()
            .method(Method::TRACE)
            .uri("http://example.com/trace")
            .header(http::header::HOST, "example.com")
            .header(http::header::AUTHORIZATION, "Bearer secret")
            .header("x-forwarded-for", "203.0.113.9")
            .body(Body::empty())
            .expect("request"),
    );

    let body = serialize_trace_loopback_message(&mut request, true, 1024, Duration::from_secs(1))
        .await
        .expect("trace body");
    let body = String::from_utf8(body).expect("utf8");

    assert!(body.contains("authorization: Bearer secret\r\n"));
    assert!(body.contains("x-forwarded-for: 203.0.113.9\r\n"));
}

#[tokio::test]
async fn trace_loopback_rejects_body_above_hard_cap() {
    let mut request = Request::from_http(
        http::Request::builder()
            .method(Method::TRACE)
            .uri("http://example.com/trace")
            .body(Body::from("body"))
            .expect("request"),
    );

    let err = serialize_trace_loopback_message(&mut request, false, 3, Duration::from_secs(1))
        .await
        .expect_err("trace body above cap");
    assert!(err.to_string().contains("TRACE request body exceeds"));
}

async fn run_max_forwards(
    method: Method,
    values: &[&str],
) -> (Option<OwnerResponse<Body>>, Request<Body>) {
    let mut request = Request::from_http(
        http::Request::builder()
            .method(method)
            .uri("/")
            .body(Body::empty())
            .expect("request"),
    );
    for value in values {
        request.headers_mut().append(
            OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                .expect("ordinary field"),
            http::HeaderValue::from_str(value).expect("header value"),
        );
    }

    let response =
        handle_max_forwards_in_place(&mut request, "qpx", false, 1024, Duration::from_secs(1))
            .await;
    (response, request)
}

// Compare the owner at codec egress with the former standard-response path.
async fn assert_max_forwards_reply(
    response: OwnerResponse<Body>,
    method: &Method,
    status: StatusCode,
    body: &str,
    content_type: Option<&str>,
) {
    assert_eq!(response.status(), status);
    let response = response
        .into_http_for_codec()
        .expect("valid response framing");
    let mut expected = Response::new(Body::from(body.to_owned()));
    *expected.status_mut() = status;
    if let Some(content_type) = content_type {
        expected.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_str(content_type).unwrap(),
        );
    }
    let mut expected =
        finalize_response_for_request(method, http::Version::HTTP_11, "qpx", expected, false);
    let date = response.headers()[http::header::DATE].clone();
    httpdate::parse_http_date(date.to_str().unwrap()).expect("valid Date");
    expected.headers_mut().insert(http::header::DATE, date);
    assert_eq!(response.version(), expected.version());
    assert_eq!(response.headers(), expected.headers());
    // These builders have no declared length, including the empty 204 reply.
    assert!(
        !response
            .headers()
            .contains_key(http::header::CONTENT_LENGTH)
    );
    assert!(
        !response
            .headers()
            .contains_key(http::header::TRANSFER_ENCODING)
    );
    assert_eq!(response.headers()[http::header::VIA], "1.1 qpx");
    assert_eq!(response.headers()["proxy-status"], "qpx");
    assert_eq!(
        qpx_http::body::to_bytes(response.into_body())
            .await
            .unwrap(),
        body
    );
}

#[tokio::test]
async fn max_forwards_accepts_only_ows_wrapped_decimal_and_decrements() {
    for (value, expected) in [("1", "0"), ("001", "0"), (" \t2\t ", "1")] {
        let (response, request) = run_max_forwards(Method::OPTIONS, &[value]).await;
        assert!(response.is_none(), "{value:?} should be forwarded");
        assert_eq!(
            request
                .headers()
                .get(
                    &OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                        .expect("ordinary field")
                )
                .unwrap(),
            expected
        );
    }

    for (method, status, body, content_type) in [
        (Method::OPTIONS, StatusCode::NO_CONTENT, "", None),
        (
            Method::TRACE,
            StatusCode::OK,
            "TRACE / HTTP/1.1\r\nmax-forwards: 0\r\n\r\n",
            Some("message/http; charset=utf-8"),
        ),
    ] {
        let (response, _) = run_max_forwards(method.clone(), &["0"]).await;
        assert_max_forwards_reply(
            response.expect("zero Max-Forwards is handled locally"),
            &method,
            status,
            body,
            content_type,
        )
        .await;
    }
}

#[tokio::test]
async fn max_forwards_rejects_signed_and_non_decimal_values() {
    for values in [&["+0"][..], &["+1"], &["-1"], &[""], &["1, 2"], &["1", "2"]] {
        let (response, _) = run_max_forwards(Method::OPTIONS, values).await;
        assert_max_forwards_reply(
            response.expect("invalid Max-Forwards is rejected"),
            &Method::OPTIONS,
            StatusCode::BAD_REQUEST,
            "invalid Max-Forwards",
            None,
        )
        .await;
    }

    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::TRACE;
    request.headers_mut().insert(
        OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS).unwrap(),
        http::HeaderValue::from_bytes(b"\xff").unwrap(),
    );
    let response =
        handle_max_forwards_in_place(&mut request, "qpx", false, 1024, Duration::from_secs(1))
            .await
            .expect("non-text Max-Forwards is rejected");
    assert_max_forwards_reply(
        response,
        &Method::TRACE,
        StatusCode::BAD_REQUEST,
        "invalid Max-Forwards",
        None,
    )
    .await;
}

#[tokio::test]
async fn max_forwards_trace_body_failure_reply_preserves_output() {
    let mut request = Request::new(Body::from("body"));
    *request.method_mut() = Method::TRACE;
    request.headers_mut().insert(
        OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS).unwrap(),
        http::HeaderValue::from_static("0"),
    );
    let response =
        handle_max_forwards_in_place(&mut request, "qpx", false, 3, Duration::from_secs(1))
            .await
            .expect("TRACE over the body cap is rejected locally");
    assert_max_forwards_reply(
        response,
        &Method::TRACE,
        StatusCode::BAD_REQUEST,
        "trace failed",
        None,
    )
    .await;
}

#[tokio::test]
async fn max_forwards_caps_large_decimal_values_before_forwarding() {
    let (response, request) = run_max_forwards(Method::OPTIONS, &["4294967295"]).await;
    assert!(response.is_none());
    assert_eq!(
        request
            .headers()
            .get(
                &OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                    .expect("ordinary field")
            )
            .unwrap(),
        "4294967294"
    );

    let (response, request) = run_max_forwards(Method::OPTIONS, &["4294967296"]).await;
    assert!(response.is_none());
    assert_eq!(
        request
            .headers()
            .get(
                &OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                    .expect("ordinary field")
            )
            .unwrap(),
        "4294967295"
    );

    // The RFC permits the recipient to cap at its maximum supported value.
    let (response, request) = run_max_forwards(Method::OPTIONS, &["4294967297"]).await;
    assert!(response.is_none());
    assert_eq!(
        request
            .headers()
            .get(
                &OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                    .expect("ordinary field")
            )
            .unwrap(),
        "4294967295"
    );

    let very_large = "9".repeat(40);
    let (response, request) = run_max_forwards(Method::OPTIONS, &[very_large.as_str()]).await;
    assert!(response.is_none());
    assert_eq!(
        request
            .headers()
            .get(
                &OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                    .expect("ordinary field")
            )
            .unwrap(),
        "4294967295"
    );
}

#[tokio::test]
async fn max_forwards_is_ignored_for_other_methods() {
    let (response, request) = run_max_forwards(Method::POST, &["+1"]).await;
    assert!(response.is_none());
    assert_eq!(
        request
            .headers()
            .get(
                &OrdinaryHeaderName::try_from(http::header::MAX_FORWARDS.clone())
                    .expect("ordinary field")
            )
            .unwrap(),
        "+1"
    );
}

fn request_set_headers(yaml: &str) -> CompiledHeaderControl {
    CompiledHeaderControl::compile(&serde_yaml::from_str(yaml).expect("header config"))
        .expect("compiled headers")
}

#[test]
fn prepare_request_consumes_nominations_before_request_set() {
    let control = request_set_headers(
        r#"
request_set:
  x-qpx-trusted: proxy-value
  connection: X-Configured-Hop
  x-configured-hop: must-not-leak
  keep-alive: timeout=5
"#,
    );
    let mut request = Request::from_http(
        http::Request::builder()
            .uri("https://example.com/")
            .header("connection", "X-QpX-TrUsTeD, x-ClIeNt-OnLy")
            .header("connection", "Keep-Alive")
            .header("x-qpx-trusted", "client-value")
            .header("x-client-only", "must-not-leak")
            .body(Body::empty())
            .expect("request"),
    );
    prepare_request_with_headers_in_place(&mut request, "qpx", Some(&control), false);
    assert_eq!(
        request
            .headers()
            .get(&OrdinaryHeaderName::try_from("x-qpx-trusted").expect("ordinary field"))
            .unwrap(),
        "proxy-value"
    );
    for name in [
        "x-client-only",
        "connection",
        "x-configured-hop",
        "keep-alive",
    ] {
        assert!(
            !request
                .headers()
                .contains_key(&OrdinaryHeaderName::try_from(name).expect("ordinary field")),
            "{name}"
        );
    }
}

#[test]
fn consume_hop_headers_preserves_websocket_detection_and_strips_nominations() {
    use crate::http::protocol::websocket::is_websocket_upgrade;
    let control = request_set_headers("request_set: { x-qpx-trusted: proxy-value }");
    let mut request = Request::from_http(
        http::Request::builder()
            .uri("http://example.com/socket")
            .header("connection", "UpGrAdE, X-QpX-TrUsTeD")
            .header("connection", "x-ClIeNt-OnLy, Keep-Alive")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("x-qpx-trusted", "client-value")
            .header("x-client-only", "must-not-leak")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(is_websocket_upgrade(request.method(), request.headers()).expect("original upgrade"));
    consume_request_hop_headers(&mut request);
    // Reverse applies route controls before it detects upgrades.
    apply_request_header_control_in_place(&mut request, Some(&control));
    let websocket = is_websocket_upgrade(request.method(), request.headers()).expect("upgrade");
    assert!(websocket);
    prepare_request_with_headers_in_place(&mut request, "qpx", None, websocket);
    assert_eq!(
        request
            .headers()
            .get(&OrdinaryHeaderName::try_from("connection").expect("ordinary field"))
            .unwrap(),
        "upgrade"
    );
    assert_eq!(
        request
            .headers()
            .get(&OrdinaryHeaderName::try_from("upgrade").expect("ordinary field"))
            .unwrap(),
        "websocket"
    );
    assert_eq!(
        request
            .headers()
            .get(&OrdinaryHeaderName::try_from("x-qpx-trusted").expect("ordinary field"))
            .unwrap(),
        "proxy-value"
    );
    assert!(
        !request
            .headers()
            .contains_key(&OrdinaryHeaderName::try_from("x-client-only").expect("ordinary field"))
    );
}

#[test]
fn consume_hop_headers_defers_incomplete_upgrade_to_existing_route_controls() {
    use crate::http::protocol::websocket::is_websocket_upgrade;
    let mut request = Request::from_http(
        http::Request::builder()
            .header("connection", "X-Client-Only")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("x-client-only", "must-not-leak")
            .body(Body::empty())
            .expect("request"),
    );
    consume_request_hop_headers(&mut request);
    assert!(is_websocket_upgrade(request.method(), request.headers()).is_err());
    // Existing route-driven completion of an upgrade is not moved before controls.
    let control = request_set_headers("request_set: { connection: upgrade }");
    apply_request_header_control_in_place(&mut request, Some(&control));
    assert!(is_websocket_upgrade(request.method(), request.headers()).expect("route upgrade"));
    assert!(
        !request
            .headers()
            .contains_key(&OrdinaryHeaderName::try_from("x-client-only").expect("ordinary field"))
    );
}

#[tokio::test]
async fn consume_hop_headers_keeps_h1_trailer_validation() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("2"),
    );
    let mut request = Request::from_http(
        http::Request::builder()
            .version(http::Version::HTTP_11)
            .header("trailer", "content-length")
            .header("connection", "X-Client-Only")
            .body(Body::replay(Bytes::from_static(b"ok"), Some(trailers)))
            .expect("request"),
    );
    consume_request_hop_headers(&mut request);
    prepare_request_with_headers_in_place(&mut request, "qpx", None, false);
    assert!(
        !request
            .headers()
            .contains_key(&OrdinaryHeaderName::try_from("trailer").expect("ordinary field"))
    );
    assert_eq!(request.body_mut().data().await.unwrap().unwrap(), "ok");
    assert!(request.body_mut().trailers().await.is_err());
}

mod response_finalization;
