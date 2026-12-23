use super::*;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_http::body::Body;
use tokio::time::Duration;

#[tokio::test(start_paused = true)]
async fn h3_dial_phases_share_one_absolute_deadline() {
    let started = Instant::now();
    let deadline = started + Duration::from_millis(100);
    // The DNS phase consumes 70ms of the shared deadline through the
    // same helper the real dial uses.
    h3_dial_phase(deadline, "dns timed out", async {
        tokio::time::sleep(Duration::from_millis(70)).await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect("dns phase within deadline");
    assert_eq!(started.elapsed(), Duration::from_millis(70));
    // The handshake phase needs 50ms but only the remaining 30ms is
    // available: it must time out at the shared deadline, not run to
    // 120ms on a fresh budget.
    let err = h3_dial_phase(deadline, "connect timed out", async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect_err("handshake phase must share the remaining budget");
    assert_eq!(err.to_string(), "connect timed out");
    assert_eq!(started.elapsed(), Duration::from_millis(100));
    // With the deadline spent, the setup phase fails immediately
    // without running its future.
    let err = h3_dial_phase(deadline, "setup timed out", async {
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect_err("setup phase must not start past the shared deadline");
    assert_eq!(err.to_string(), "setup timed out");
}

#[test]
fn h3_origin_request_export_preserves_cookie_occurrences_and_sensitivity() {
    let mut request = ::http::Request::builder()
        .method("GET")
        .uri("https://origin.example.test/resource")
        .body(Body::empty())
        .expect("request");
    *request.version_mut() = http::Version::HTTP_3;
    request
        .headers_mut()
        .append("cookie", ::http::HeaderValue::from_static("a=1"));
    let mut second = ::http::HeaderValue::from_static("b=2");
    second.set_sensitive(true);
    request.headers_mut().append("cookie", second);
    let request = OwnerRequest::from_http(request);

    let (prepared, _body, _declared_length) =
        prepare_h3_origin_request(request, "origin.example.test:443", "qpx")
            .expect("prepare H3 origin request");
    let cookies: Vec<_> = prepared.headers().get_all("cookie").iter().collect();
    assert_eq!(cookies.len(), 2);
    assert_eq!(cookies[0].as_bytes(), b"a=1");
    assert!(!cookies[0].is_sensitive());
    assert_eq!(cookies[1].as_bytes(), b"b=2");
    assert!(cookies[1].is_sensitive());
}
