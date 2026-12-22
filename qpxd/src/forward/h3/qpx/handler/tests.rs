use super::*;
use qpx_core::config::Config;

fn handler() -> ForwardQpxHandler {
    let config: Config = serde_yaml::from_str(
        r#"edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  default_action: {type: direct}
  streaming: {max_request_body_bytes: 17}
"#,
    )
    .expect("config");
    ForwardQpxHandler {
        runtime: Runtime::new(config).expect("runtime"),
        listener_name: Arc::from("forward"),
        connect_udp: serde_yaml::from_str("{}").expect("CONNECT-UDP config"),
        connect_tcp: serde_yaml::from_str("{}").expect("CONNECT-TCP config"),
        connect_ip: serde_yaml::from_str(
            "uri_template: 'https://proxy.test/ip/{target}/{ipproto}/'",
        )
        .expect("CONNECT-IP config"),
    }
}

#[tokio::test]
async fn finalized_qpx_static_response_preserves_absent_length_and_body() {
    for body in ["local refusal", ""] {
        let response = finalized_qpx_static_response(
            &http::Method::CONNECT,
            StatusCode::NOT_IMPLEMENTED,
            body.to_owned(),
            "qpx-test",
        );
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(response.headers().declared_content_length(), Ok(None));

        let response = response
            .into_http_for_codec()
            .expect("valid static response framing");
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(response.headers().get(http::header::CONTENT_LENGTH), None);
        let bytes = qpx_http::body::to_bytes(response.into_body())
            .await
            .expect("body bytes");
        assert_eq!(bytes.as_ref(), body.as_bytes());
    }
}

#[test]
fn qpx_server_settings_keep_uni_and_bidi_limits_distinct() {
    let config: Config = serde_yaml::from_str(
        r#"runtime:
  h3_max_uni_streams: 789
  max_h3_streams_per_connection: 123
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  default_action: {type: direct}
"#,
    )
    .expect("config");
    let handler = ForwardQpxHandler {
        runtime: Runtime::new(config).expect("runtime"),
        listener_name: Arc::from("forward"),
        connect_udp: serde_yaml::from_str("{}").expect("CONNECT-UDP config"),
        connect_tcp: serde_yaml::from_str("{}").expect("CONNECT-TCP config"),
        connect_ip: serde_yaml::from_str(
            "uri_template: 'https://proxy.test/ip/{target}/{ipproto}/'",
        )
        .expect("CONNECT-IP config"),
    };
    let settings = <ForwardQpxHandler as qpx_h3::RequestHandler>::settings(&handler);
    assert_eq!(settings.max_concurrent_uni_streams, 789);
    assert_eq!(settings.max_concurrent_streams_per_connection, 123);
}

#[test]
fn conflicting_h3_host_is_rejected_at_streaming_policy_boundary() {
    let handler = handler();
    let remote = "127.0.0.1:12345".parse().expect("remote");
    let head = Request::from_http(
        http::Request::builder()
            .version(http::Version::HTTP_3)
            .uri("https://authority.test/upload")
            .header("host", "different.test")
            .body(())
            .expect("decoded head"),
    );
    // Call the actual production boundary, not just the semantic validator.
    // Before the guard, this selected the listener's streaming policy using
    // the unvalidated Host/URI pair and returned Ok(limits).
    let error = handler
        .request_streaming_limits(&head, remote)
        .expect_err("conflicting authority must not select limits");
    assert_eq!(
        error,
        qpx_http::protocol::semantics::RequestValidationError::HostAuthorityMismatch
    );
    assert_eq!(error.http_status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        error.to_string(),
        "Host header does not match request authority"
    );

    let mut valid = head;
    valid.headers_mut().insert(
        OrdinaryHeaderName::try_from("host").expect("ordinary"),
        http::HeaderValue::from_static("authority.test"),
    );
    assert_eq!(
        handler
            .request_streaming_limits(&valid, remote)
            .expect("valid head")
            .max_request_body_bytes,
        17
    );
}

#[test]
fn owned_h3_head_preserves_duplicate_cookies_during_policy_selection() {
    let mut head = Request::from_http(
        http::Request::builder()
            .version(http::Version::HTTP_3)
            .uri("https://authority.test/")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .header("x-repeat", " first ")
            .header("x-repeat", "second")
            .header("content-length", "000")
            .header("content-length", "0")
            .body(())
            .expect("head"),
    );
    let cookie = OrdinaryHeaderName::try_from("cookie").expect("ordinary");
    let repeat = OrdinaryHeaderName::try_from("x-repeat").expect("ordinary");
    assert_eq!(head.headers().get_all(&cookie).count(), 2);
    assert_eq!(head.headers().field_count(), 6);
    let mut cookies: Vec<_> = head.headers().get_all(&cookie).cloned().collect();
    cookies[1].set_sensitive(true);
    head.headers_mut().remove(&cookie);
    for value in cookies {
        head.headers_mut().append(cookie.clone(), value);
    }
    assert_eq!(head.version(), http::Version::HTTP_3);
    let original = head.headers().clone();
    let handler = handler();
    handler
        .request_streaming_limits(&head, "127.0.0.1:12345".parse().expect("remote"))
        .expect("policy");
    assert_eq!(head.headers(), &original);
    let attached = head.map_body(|()| Body::empty());
    assert_eq!(attached.headers().get_all(&cookie).count(), 2);
    assert_eq!(attached.headers().field_count(), 6);
    assert_eq!(attached.version(), http::Version::HTTP_3);
    assert_eq!(
        attached
            .headers()
            .get_all(&repeat)
            .map(|v| v.as_bytes())
            .collect::<Vec<_>>(),
        [b" first ".as_slice(), b"second".as_slice()]
    );
    assert_eq!(
        attached
            .headers()
            .declared_content_length()
            .expect("length"),
        Some(0)
    );
}

#[tokio::test]
async fn qpx_http_request_with_many_tiny_fields_is_refused_at_count_ceiling() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        // A real qpx-h3 request stream is used so this drives the production
        // handler boundary, not just the shared count constant.
        let mut tasks = tokio::task::JoinSet::new();
        let (_client, conn, mut rx) =
            crate::http3::qpx_stream::test_support::qpx_loopback(&mut tasks, None).await?;
        let (mut h3_conn, mut sender) = ::h3::client::builder()
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await?;
        tasks.spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_conn.poll_close(cx)).await;
        });
        let mut remote = sender
            .send_request(
                http::Request::get("https://localhost/many-tiny")
                    .body(())
                    .expect("request"),
            )
            .await?;
        remote.finish().await?;
        let stream = rx.recv().await.expect("captured qpx request stream");

        let mut builder = http::Request::builder()
            .version(http::Version::HTTP_3)
            .method(http::Method::GET)
            .uri("https://authority.test/many-tiny")
            .header("host", "authority.test");
        for i in 0..200 {
            builder = builder.header(format!("x-tiny-{i:04}"), "b");
        }
        let head = Request::from_http(builder.body(()).expect("head"));
        assert!(
            head.headers().field_count() > crate::http3::codec::H3_MAX_HEADER_COUNT,
            "test head must exceed the field-count ceiling"
        );
        let err = handler()
            .handle_http_request(head, "127.0.0.1:12345".parse().expect("remote"), stream)
            .await
            .expect_err("many-tiny-field request must be refused");
        assert!(
            err.to_string()
                .contains("HTTP/3 request header fields exceeded configured limits"),
            "unexpected error: {err}"
        );
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}
