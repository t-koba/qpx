use super::*;
use std::sync::Mutex;
use std::task::Context;
use tracing_subscriber::util::SubscriberInitExt;

#[test]
fn combined_template_escapes_query_free_uri_delimiters() {
    // Query-free origin form must escape delimiters exactly like the query
    // branch, preserving combined-field boundaries.
    let request = Request::builder()
        .method("GET")
        .uri("/a\"b\\c")
        .body(())
        .expect("request");
    assert!(request.uri().query().is_none());
    let template = CombinedRequestTemplate::build(
        &request,
        None,
        None,
        Arc::from(&b"127.0.0.1:8080 - - ["[..]),
        &[],
    );
    assert_eq!(
        String::from_utf8(template.request_suffix.to_vec()).expect("ASCII request suffix"),
        "] \"GET /a\\\"b\\\\c HTTP/1.1\" "
    );

    // Query-free absolute form carries the same escaping contract.
    let absolute = Request::builder()
        .method("GET")
        .uri("http://example.test/a\"b\\c")
        .body(())
        .expect("request");
    assert!(absolute.uri().query().is_none());
    let absolute_template = CombinedRequestTemplate::build(
        &absolute,
        None,
        None,
        Arc::from(&b"127.0.0.1:8080 - - ["[..]),
        &[],
    );
    assert_eq!(
        String::from_utf8(absolute_template.request_suffix.to_vec()).expect("ASCII request suffix"),
        "] \"GET http://example.test/a\\\"b\\\\c HTTP/1.1\" "
    );
}

#[tokio::test(flavor = "current_thread")]
async fn service_observes_only_completion_and_preserves_opaque_response() {
    let _guard = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(Level::TRACE)
        .set_default();
    // A body with no HTTP body implementation proves observation needs neither
    // polling nor size hints. Keep its identity through every service mode.
    for enabled in [false, true] {
        for format in ["combined", "json"] {
            for trace in [false, true] {
                for fail in [false, true] {
                    let body = Arc::new(());
                    let expected_body = body.clone();
                    let inner = crate::handler_fn(move |_: Request<()>| {
                        let body = body.clone();
                        async move {
                            tokio::task::yield_now().await;
                            if fail {
                                return Err("handler failure");
                            }
                            let mut response = http::Response::builder()
                                .status(StatusCode::TOO_MANY_REQUESTS)
                                .version(http::Version::HTTP_2)
                                .header("content-length", " 16, 16\t")
                                .header("set-cookie", "a=1")
                                .header("set-cookie", "b=2")
                                .body(body)
                                .unwrap();
                            response.extensions_mut().insert(RequestLogContext {
                                matched_rule: Some("rate-limit".into()),
                                ..Default::default()
                            });
                            Ok(Response::from_http(response))
                        }
                    });
                    let mut config = AccessLogConfig::default();
                    config.output.enabled = enabled;
                    config.output.format = format.into();
                    let service = AccessLogService::new(
                        inner,
                        "127.0.0.1:12345".parse().unwrap(),
                        AccessLogContext {
                            kind: "forward",
                            name: Arc::from("test"),
                        },
                        &config,
                    );
                    let future = service.call_with_otel_enabled(Request::new(()), trace);
                    let mut future = std::pin::pin!(future);
                    let waker = std::task::Waker::noop();
                    assert!(
                        future
                            .as_mut()
                            .poll(&mut Context::from_waker(waker))
                            .is_pending()
                    );
                    let result = future.await;
                    if fail {
                        assert_eq!(result.unwrap_err(), "handler failure");
                    } else {
                        let response = result.unwrap();
                        assert!(Arc::ptr_eq(response.body(), &expected_body));
                        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
                        assert_eq!(response.version(), http::Version::HTTP_2);
                        assert_eq!(declared_response_bytes(response.headers()), 16);
                        let cookies: Vec<_> = response
                            .headers()
                            .get_all(
                                &qpx_core::http_message::OrdinaryHeaderName::try_from(
                                    http::header::SET_COOKIE,
                                )
                                .unwrap(),
                            )
                            .collect();
                        assert_eq!(cookies, ["a=1", "b=2"]);
                        assert_eq!(
                            response
                                .extensions()
                                .get::<RequestLogContext>()
                                .unwrap()
                                .matched_rule
                                .as_deref(),
                            Some("rate-limit")
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn access_log_future_polls_inner_inside_request_span() {
    let _guard = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(Level::INFO)
        .set_default();
    // The direct-combined fast path must preserve the HTTP server span
    // across async handler polls, exactly like the common path.
    for direct_combined in [false, true] {
        let probe = tracing::info_span!("http_probe");
        let expected = probe.clone();
        let seen: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
        let seen_inner = seen.clone();
        let inner = async move {
            // Force a second poll so both polls must run under the span.
            tokio::task::yield_now().await;
            let under_span =
                tracing::Span::current().id() == expected.id() && expected.id().is_some();
            *seen_inner.lock().expect("lock") = Some(under_span);
            let mut response = http::Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(())
                .map(Response::from_http)
                .expect("response");
            response.extensions_mut().insert(RequestLogContext {
                subject: Some("user-1".to_string()),
                ..RequestLogContext::default()
            });
            Ok::<_, ()>(response)
        };
        let future = AccessLogFuture {
            inner,
            active: true,
            start: Some(Instant::now()),
            snapshot: None,
            direct_snapshot: None,
            span: Some(probe),
            combined: true,
            direct_combined,
        };
        let response = future.await.expect("response");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            seen.lock().expect("lock").take(),
            Some(true),
            "handler poll ran outside the request span (direct_combined={direct_combined})"
        );
    }
}
