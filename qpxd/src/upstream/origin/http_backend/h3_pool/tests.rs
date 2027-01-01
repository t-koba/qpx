use crate::upstream::origin::OriginEndpoint;
use crate::upstream::origin::http_backend::h3_pool::alt_svc::{
    MAX_H3_ALT_SVC_MAX_AGE, alt_svc_effective_remaining, alt_svc_response_age,
    cached_alt_svc_h3_endpoint, forget_alt_svc_h3_endpoint,
    record_h3_alt_svc as record_h3_alt_svc_with_response_delay,
};
use crate::upstream::origin::http_backend::h3_pool::*;
use std::sync::atomic::{AtomicUsize, Ordering};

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

#[test]
fn h3_upstream_origin_key_keeps_authority_and_tls_name_distinct() {
    let a = OriginKey {
        connect_authority: "127.0.0.1:443".to_string(),
        connect_addrs: None,
        server_name: "a.example".to_string(),
        trust_key: None,
        verify_upstream_cert: true,
    };
    let b = OriginKey {
        connect_authority: "127.0.0.1:443".to_string(),
        connect_addrs: None,
        server_name: "b.example".to_string(),
        trust_key: None,
        verify_upstream_cert: true,
    };
    assert_ne!(a, b);
}

#[test]
fn h3_upstream_origin_key_keeps_trust_policy_distinct() {
    let origin = OriginEndpoint::direct("https://a.example:443");
    let key = |name: &str| {
        let trust = CompiledUpstreamTlsTrust::from_config(Some(
            &qpx_core::config::UpstreamTlsTrustConfig {
                san_dns: vec![name.to_owned()],
                ..Default::default()
            },
        ))
        .unwrap();
        origin_key(&origin, trust.as_deref(), true).unwrap()
    };
    assert_ne!(key("a.example"), key("b.example"));
}

#[tokio::test(start_paused = true)]
async fn alt_svc_discovery_selects_only_supported_alpn_and_honors_clear() {
    let origin = alt_svc_test_origin("supported-alpn");
    let values = alt_svc_headers(&[
        r#"not-a-field, h3-29=":443", H3=":8443", h3="user@alt.example:443", h3=:443"#,
        r#"h3="[2001:db8::1]:9443"; ext="a\",b;ma=0"; ma=18446744073709551615"#,
    ]);
    record_h3_alt_svc(&origin, &values).await;
    let selected = cached_alt_svc_h3_endpoint(&origin).await.unwrap().unwrap();
    assert_eq!(
        selected.connect_authority(443).unwrap(),
        "[2001:db8::1]:9443"
    );
    // Alt-Svc may change the connection endpoint, not the origin identity
    // the server certificate must prove (RFC 7838 §2.1).
    assert_eq!(
        selected.tls_server_name().unwrap(),
        origin.tls_server_name().unwrap()
    );
    tokio::time::advance(MAX_H3_ALT_SVC_MAX_AGE).await;
    assert!(cached_alt_svc_h3_endpoint(&origin).await.unwrap().is_none());

    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":443""#, "clear"])).await;
    assert!(cached_alt_svc_h3_endpoint(&origin).await.unwrap().is_none());
}

#[test]
fn alt_svc_h3_auto_upgrade_only_uses_definitely_empty_safe_requests() {
    let get = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(request_can_use_alt_svc_h3(&get));

    let get_zero_cl = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/")
            .header(http::header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(request_can_use_alt_svc_h3(&get_zero_cl));

    let get_zero_cl_list = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/")
            .header(http::header::CONTENT_LENGTH, "0, 0")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(request_can_use_alt_svc_h3(&get_zero_cl_list));

    let get_nonzero_cl = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/")
            .header(http::header::CONTENT_LENGTH, "1")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(!request_can_use_alt_svc_h3(&get_nonzero_cl));

    let (_sender, streaming_body) = Body::channel();
    let get_unknown_stream = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("https://example.test/")
            .body(streaming_body)
            .expect("request"),
    );
    assert!(!request_can_use_alt_svc_h3(&get_unknown_stream));

    let post = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.test/")
            .header(http::header::CONTENT_LENGTH, "1")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(!request_can_use_alt_svc_h3(&post));
}

fn alt_svc_test_origin(suffix: &str) -> OriginEndpoint {
    OriginEndpoint::direct(format!("https://alt-svc-{suffix}.example:443"))
}

async fn record_h3_alt_svc(origin: &OriginEndpoint, headers: &http::HeaderMap) {
    record_h3_alt_svc_with_response_delay(origin, headers, std::time::Duration::ZERO).await;
}

fn alt_svc_headers(values: &[&str]) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    for value in values {
        headers.append(
            http::header::HeaderName::from_static("alt-svc"),
            value.parse().expect("alt-svc value"),
        );
    }
    headers
}

#[tokio::test]
async fn alt_svc_withdrawn_h3_replaces_seeded_route() {
    let origin = alt_svc_test_origin("withdrawn-replaces");

    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=600"#])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("seeded")
            .is_some()
    );

    // Absent header preserves the seeded route.
    record_h3_alt_svc(&origin, &http::HeaderMap::new()).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("absent keeps")
            .is_some()
    );

    // Expired ma=0 withdraws the route.
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=0"#])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("ma=0 clears")
            .is_none()
    );

    // h2-only advertisement withdraws the route.
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=600"#])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("reseed")
            .is_some()
    );
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h2=":443""#])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("h2-only clears")
            .is_none()
    );

    // Malformed field preserves the route.
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=600"#])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("reseed")
            .is_some()
    );
    record_h3_alt_svc(&origin, &alt_svc_headers(&["not-a-field"])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("malformed keeps")
            .is_some()
    );

    // Explicit clear removes the route.
    record_h3_alt_svc(&origin, &alt_svc_headers(&["clear"])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("clear clears")
            .is_none()
    );
}

#[tokio::test]
async fn pinned_origins_do_not_share_alt_svc_routes() {
    let origin = alt_svc_test_origin("pinned");
    let host = "alt-svc-pinned.example";
    let pinned = OriginEndpoint::discovered_pinned(
        &origin.upstream,
        &["192.0.2.1:443".parse().unwrap()],
        host.into(),
        443,
        host.into(),
    )
    .unwrap();
    for value in [r#"h3=":8443""#, r#"h3="other.example:443""#] {
        record_h3_alt_svc(&origin, &alt_svc_headers(&[value])).await;
        assert!(cached_alt_svc_h3_endpoint(&pinned).await.unwrap().is_none());
        record_h3_alt_svc(&pinned, &alt_svc_headers(&["clear"])).await;
        assert!(cached_alt_svc_h3_endpoint(&origin).await.unwrap().is_some());
    }
    record_h3_alt_svc(&origin, &alt_svc_headers(&["clear"])).await;

    // A guarded subrequest must not cache a private alternative for the
    // unpinned origin with the same authority.
    record_h3_alt_svc(&pinned, &alt_svc_headers(&[r#"h3="10.0.0.5:443"; ma=60"#])).await;
    assert!(cached_alt_svc_h3_endpoint(&pinned).await.unwrap().is_none());
    assert!(cached_alt_svc_h3_endpoint(&origin).await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn cross_host_alt_svc_keeps_the_origin_tls_identity() {
    let origin = alt_svc_test_origin("origin-tls-name");
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers(&[r#"h3="alt.example:8443"; ma=60"#]),
    )
    .await;

    let alternative = cached_alt_svc_h3_endpoint(&origin)
        .await
        .expect("cached Alt-Svc")
        .expect("cross-host alternative");
    let key = origin_key(&alternative, None, true).expect("alternative origin key");
    assert_eq!(key.connect_authority, "alt.example:8443");
    assert_eq!(
        key.server_name,
        origin.tls_server_name().expect("origin TLS name")
    );
    assert_eq!(
        alternative
            .host_header_authority(443)
            .expect("origin authority"),
        origin.host_header_authority(443).expect("origin authority")
    );

    record_h3_alt_svc(&origin, &alt_svc_headers(&["clear"])).await;
}

#[tokio::test]
async fn alt_svc_usable_h3_wins_within_mixed_field() {
    let origin = alt_svc_test_origin("mixed-field-wins");

    // The first usable cross-host alternative is retained.
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers(&[r#"h3="other.example:443"; ma=60, h3=":8443"; ma=60"#]),
    )
    .await;
    let cached = cached_alt_svc_h3_endpoint(&origin)
        .await
        .expect("mixed")
        .expect("kept");
    assert_eq!(
        cached.connect_authority(443).expect("authority"),
        "other.example:443"
    );

    // Leading expired entry must not hide a later usable entry.
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers(&[r#"h3=":443"; ma=0, h3=":8443"; ma=60"#]),
    )
    .await;
    // A late 421 for other.example must not evict the new hostless alternative.
    forget_alt_svc_h3_endpoint(&cached).await;
    let newer = cached_alt_svc_h3_endpoint(&origin).await.unwrap().unwrap();
    assert_eq!(newer.connect_parts(443).unwrap().1, 8443);
    forget_alt_svc_h3_endpoint(&newer).await;
    assert!(cached_alt_svc_h3_endpoint(&origin).await.unwrap().is_none());
}

#[test]
fn alt_svc_age_accounting_declines_expired_advertisements() {
    use std::time::Duration;
    // ma=60 Age=30 leaves at most 30 seconds.
    let remaining = alt_svc_effective_remaining(Duration::from_secs(60), Duration::from_secs(30))
        .expect("30s remain");
    assert!(remaining <= Duration::from_secs(30));
    assert!(!remaining.is_zero());
    // Age covering the whole lifetime declines the endpoint.
    assert!(
        alt_svc_effective_remaining(Duration::from_secs(60), Duration::from_secs(60)).is_none()
    );
    assert!(
        alt_svc_effective_remaining(Duration::from_secs(60), Duration::from_secs(120)).is_none()
    );
    // No age preserves the advertised lifetime.
    assert_eq!(
        alt_svc_effective_remaining(Duration::from_secs(60), Duration::ZERO),
        Some(Duration::from_secs(60))
    );
}

#[test]
fn alt_svc_response_age_prefers_age_header_then_date() {
    use std::time::{Duration, SystemTime};
    let mut headers = http::HeaderMap::new();
    assert_eq!(
        alt_svc_response_age(&headers, Duration::ZERO),
        Duration::ZERO
    );

    headers.insert(http::header::AGE, "30".parse().expect("age"));
    assert_eq!(
        alt_svc_response_age(&headers, Duration::ZERO),
        Duration::from_secs(30)
    );
    assert_eq!(
        alt_svc_response_age(&headers, Duration::from_secs(5)),
        Duration::from_secs(35),
    );

    // Malformed Age is ignored.
    let mut bad = http::HeaderMap::new();
    bad.insert(http::header::AGE, "not-a-number".parse().expect("bad age"));
    assert_eq!(alt_svc_response_age(&bad, Duration::ZERO), Duration::ZERO);

    // Fresh Date carries only resident-time noise.
    let mut fresh = http::HeaderMap::new();
    fresh.insert(
        http::header::DATE,
        httpdate::fmt_http_date(SystemTime::now())
            .parse()
            .expect("date"),
    );
    assert!(alt_svc_response_age(&fresh, Duration::ZERO) < Duration::from_secs(5));

    // Old Date without Age still ages the response.
    let mut old = http::HeaderMap::new();
    old.insert(
        http::header::DATE,
        httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(120))
            .parse()
            .expect("old date"),
    );
    let old_age = alt_svc_response_age(&old, Duration::ZERO);
    assert!(old_age >= Duration::from_secs(119));
    assert!(alt_svc_response_age(&old, Duration::from_secs(5)) < old_age + Duration::from_secs(5));

    // Age wins when both are present and larger.
    let mut both = http::HeaderMap::new();
    both.insert(http::header::AGE, "90".parse().expect("age"));
    both.insert(
        http::header::DATE,
        httpdate::fmt_http_date(SystemTime::now())
            .parse()
            .expect("date"),
    );
    assert_eq!(
        alt_svc_response_age(&both, Duration::ZERO),
        Duration::from_secs(90)
    );
    assert_eq!(
        alt_svc_response_age(&both, Duration::from_secs(5)),
        Duration::from_secs(95),
    );
}

fn alt_svc_headers_with_age(
    alt_svc: &str,
    age: Option<&str>,
    date: Option<String>,
) -> http::HeaderMap {
    let mut headers = alt_svc_headers(&[alt_svc]);
    if let Some(age) = age {
        headers.insert(http::header::AGE, age.parse().expect("age"));
    }
    if let Some(date) = date {
        headers.insert(http::header::DATE, date.parse().expect("date"));
    }
    headers
}

#[tokio::test(start_paused = true)]
async fn alt_svc_response_delay_reduces_advertised_freshness() {
    use std::time::Duration;
    let origin = alt_svc_test_origin("response-delay-expiry");
    let headers = alt_svc_headers_with_age(r#"h3=":8443"; ma=60"#, Some("30"), None);

    // RFC 9111 age accounting compares apparent age with Age plus response delay.
    record_h3_alt_svc_with_response_delay(&origin, &headers, Duration::from_secs(30)).await;
    assert!(cached_alt_svc_h3_endpoint(&origin).await.unwrap().is_none());
}

#[tokio::test]
async fn alt_svc_aged_response_declines_expired_h3() {
    use std::time::SystemTime;
    let origin = alt_svc_test_origin("aged-declines");

    // Seed a usable route first.
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=600"#])).await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("seeded")
            .is_some()
    );

    // Age covering ma declines and withdraws the seeded route.
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers_with_age(r#"h3=":8443"; ma=60"#, Some("120"), None),
    )
    .await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("aged-out clears")
            .is_none()
    );

    // An all-digit Age that exceeds u64 must saturate, not imply youth.
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=600"#])).await;
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers_with_age(r#"h3=":8443"; ma=60"#, Some("18446744073709551616"), None),
    )
    .await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("overflowing age clears")
            .is_none()
    );

    // Age within ma keeps a usable route.
    record_h3_alt_svc(&origin, &alt_svc_headers(&[r#"h3=":8443"; ma=600"#])).await;
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers_with_age(r#"h3=":8443"; ma=60"#, Some("30"), None),
    )
    .await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("within-age keeps")
            .is_some()
    );

    // Fresh Date without Age preserves the route.
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers_with_age(
            r#"h3=":8443"; ma=60"#,
            None,
            Some(httpdate::fmt_http_date(SystemTime::now())),
        ),
    )
    .await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("fresh-date keeps")
            .is_some()
    );

    // Old Date without Age declines like an aged response.
    record_h3_alt_svc(
        &origin,
        &alt_svc_headers_with_age(
            r#"h3=":8443"; ma=60"#,
            None,
            Some(httpdate::fmt_http_date(
                SystemTime::now() - std::time::Duration::from_secs(120),
            )),
        ),
    )
    .await;
    assert!(
        cached_alt_svc_h3_endpoint(&origin)
            .await
            .expect("old-date clears")
            .is_none()
    );

    record_h3_alt_svc(&origin, &alt_svc_headers(&["clear"])).await;
}

#[tokio::test]
async fn wait_until_notified_observes_release_before_wait_is_installed() {
    use futures_util::future::poll_fn;
    use std::task::Poll;
    use tokio::sync::Notify as TestNotify;

    let notify = TestNotify::new();
    let count = AtomicUsize::new(1);
    let mut first = true;
    let mut wait = Box::pin(wait_until_notified(&notify, || {
        let sampled = count.load(Ordering::Relaxed);
        if first {
            first = false;
            count.store(0, Ordering::Relaxed);
            notify.notify_waiters();
        }
        sampled == 0
    }));
    let completed = poll_fn(|cx| match wait.as_mut().poll(cx) {
        Poll::Ready(()) => Poll::Ready(true),
        Poll::Pending => Poll::Ready(false),
    })
    .await;
    assert!(
        completed,
        "capacity release before the wait must be observed"
    );
}

mod e2e {
    use super::super::*;
    use crate::upstream::origin::OriginEndpoint;
    use bytes::Bytes;
    use qpx_core::config::UpstreamTlsTrustConfig;
    use qpx_core::tls::{
        CompiledUpstreamTlsTrust, extract_upstream_certificate_info, init_rustls_crypto_provider,
    };
    use qpx_h3::{
        ConnectionInfo, H3Result, Request as H3Request, RequestHandler, RequestStream, Settings,
    };
    use qpx_http::body::to_bytes;
    use quinn::crypto::rustls::QuicServerConfig;
    use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rcgen::generate_simple_self_signed;
    use std::sync::Arc;
    use tokio::task::JoinHandle;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    fn options() -> HttpOriginOptions<'static> {
        HttpOriginOptions {
            timeout: TEST_TIMEOUT,
            ..Default::default()
        }
    }

    #[derive(Clone, Default)]
    struct EchoHandler {
        received: Arc<Notify>,
        reset: Arc<Notify>,
    }

    impl RequestHandler for EchoHandler {
        fn settings(&self) -> Settings {
            Settings {
                read_timeout: TEST_TIMEOUT,
                ..Default::default()
            }
        }

        async fn handle_request(
            &self,
            _request: H3Request,
            _conn: ConnectionInfo,
            mut stream: RequestStream,
        ) -> H3Result<()> {
            let mut received = 0usize;
            while let Some(chunk) = stream
                .recv_data()
                .await
                .inspect_err(|_| self.reset.notify_one())?
            {
                self.received.notify_one();
                received += chunk.len();
            }
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())?;
            stream.send_response_head(&response).await?;
            stream
                .send_data(Bytes::from(format!("received:{received}")))
                .await?;
            stream.finish().await
        }
    }

    #[derive(Clone)]
    struct SniHandler(tokio::sync::mpsc::UnboundedSender<Option<String>>);

    impl RequestHandler for SniHandler {
        fn settings(&self) -> Settings {
            Settings {
                read_timeout: TEST_TIMEOUT,
                ..Default::default()
            }
        }

        async fn handle_request(
            &self,
            request: H3Request,
            conn: ConnectionInfo,
            mut stream: RequestStream,
        ) -> H3Result<()> {
            let name = qpx_core::http_message::OrdinaryHeaderName::try_from("alt-used").unwrap();
            assert_eq!(
                request.head.headers().get(&name).unwrap().to_str().unwrap(),
                format!("127.0.0.1:{}", conn.dst_port)
            );
            let _ = self.0.send(conn.tls_sni.map(|name| name.to_string()));
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())?;
            stream.send_response_head(&response).await?;
            stream.finish().await
        }
    }

    #[derive(Clone)]
    struct EarlyResponseHandler {
        withhold_body: bool,
        wait_for_stop: Option<Arc<Notify>>,
    }

    impl RequestHandler for EarlyResponseHandler {
        fn settings(&self) -> Settings {
            Settings {
                read_timeout: TEST_TIMEOUT,
                ..Default::default()
            }
        }

        async fn handle_request(
            &self,
            _request: H3Request,
            _conn: ConnectionInfo,
            stream: RequestStream,
        ) -> H3Result<()> {
            let (mut stream, mut recv) = stream.split();
            if let Some(stopped) = &self.wait_for_stop {
                recv.stop_receiving_unneeded_request_body();
                stopped.notified().await;
            }
            let response = http::Response::builder()
                .status(http::StatusCode::PAYLOAD_TOO_LARGE)
                .body(())?;
            stream.send_response_head(&response).await?;
            if self.withhold_body {
                tokio::time::sleep(TEST_TIMEOUT).await;
            }
            stream.send_data(Bytes::from_static(b"too large")).await?;
            stream.finish().await
        }
    }

    #[derive(Clone)]
    struct InterimBudgetHandler;

    impl RequestHandler for InterimBudgetHandler {
        fn settings(&self) -> Settings {
            Settings {
                read_timeout: TEST_TIMEOUT,
                ..Default::default()
            }
        }

        async fn handle_request(
            &self,
            _request: H3Request,
            _conn: ConnectionInfo,
            mut stream: RequestStream,
        ) -> H3Result<()> {
            for _ in 0..2 {
                let mut response = http::Response::builder().status(103).body(())?;
                response.headers_mut().insert(
                    "x-padding",
                    http::HeaderValue::from_bytes(&[b'a'; 300]).expect("valid test header"),
                );
                stream.send_response_head(&response).await?;
            }
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())?;
            stream.send_response_head(&response).await?;
            stream.finish().await
        }
    }

    async fn start_h3_origin<H: RequestHandler>(
        handler: H,
    ) -> Result<(
        OriginEndpoint,
        Arc<CompiledUpstreamTlsTrust>,
        JoinHandle<H3Result<()>>,
    )> {
        init_rustls_crypto_provider()?;
        let certified = generate_simple_self_signed(vec!["localhost".to_string()])?;
        let cert_der = certified.cert.der().clone();
        let fingerprint = extract_upstream_certificate_info(Some(cert_der.as_ref()))
            .fingerprint_sha256
            .expect("fingerprint");
        let trust = CompiledUpstreamTlsTrust::from_config(Some(&UpstreamTlsTrustConfig {
            pin_sha256: vec![fingerprint],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))?
        .expect("trust");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut tls = qpx_core::tls::server_config_builder()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)?;
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.max_early_data_size = 0;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls).map_err(|_| anyhow!("test QUIC server config"))?,
        ));
        let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;
        let addr = endpoint.local_addr()?;
        let task = tokio::spawn(async move {
            let connecting = endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow!("test endpoint closed before accept"))?;
            qpx_h3::serve_connection(connecting, addr.port(), Arc::from("test-origin"), handler)
                .await
        });
        Ok((
            OriginEndpoint::direct(format!("h3://127.0.0.1:{}", addr.port())),
            trust,
            task,
        ))
    }

    #[tokio::test]
    async fn h3_origin_pool_applies_runtime_cap_to_buffered_interim_responses() -> Result<()> {
        let (origin, trust, server) = start_h3_origin(InterimBudgetHandler).await?;
        let pool = H3OriginPool::new(Arc::default());
        pool.set_limits(4, 128, 512);
        let mut request = OwnerRequest::new(Body::empty());
        *request.method_mut() = hyper::Method::GET;
        *request.uri_mut() = "/interim".parse()?;
        let result = timeout(
            TEST_TIMEOUT,
            proxy_h3_origin(
                &pool,
                request,
                &origin,
                "qpx",
                Some(&trust),
                false,
                options(),
            ),
        )
        .await?;
        server.abort();
        assert!(
            result.is_err(),
            "two individually bounded 1xx heads must exceed the configured combined budget"
        );
        Ok(())
    }

    #[tokio::test]
    async fn h3_cross_host_alt_svc_uses_origin_sni_not_dial_target() -> Result<()> {
        let (sni_sender, mut sni_receiver) = tokio::sync::mpsc::unbounded_channel();
        let (direct, trust, server) = start_h3_origin(SniHandler(sni_sender)).await?;
        let origin = super::alt_svc_test_origin("cross-host-sni");
        let origin_name = origin.tls_server_name()?;
        let (connect_host, connect_port) = direct.connect_parts(443)?;
        let advertisement = format!(r#"h3="{connect_host}:{connect_port}"; ma=60"#);
        super::record_h3_alt_svc(&origin, &super::alt_svc_headers(&[advertisement.as_str()])).await;
        let discovered = cached_alt_svc_h3_endpoint(&origin)
            .await?
            .expect("cross-host alternative is cached");
        assert_eq!(
            discovered.connect_authority(443)?,
            format!("{connect_host}:{connect_port}")
        );
        assert_eq!(discovered.tls_server_name()?, origin_name);

        let pool = H3OriginPool::new(Arc::default());
        let mut request = OwnerRequest::new(Body::from(Bytes::new()));
        *request.method_mut() = hyper::Method::GET;
        *request.uri_mut() = "/sni".parse()?;
        let request = alt_svc_request(&request, &discovered)?;
        let proxied = timeout(
            TEST_TIMEOUT,
            proxy_h3_origin(
                &pool,
                request,
                &discovered,
                "qpx",
                Some(&trust),
                false,
                options(),
            ),
        )
        .await??;
        assert_eq!(proxied.response.status(), http::StatusCode::OK);
        let (_head, body) = proxied.response.into_head_and_body();
        let _ = to_bytes(body).await?;

        let observed_sni = timeout(TEST_TIMEOUT, sni_receiver.recv())
            .await?
            .ok_or_else(|| anyhow!("test H3 server closed before observing SNI"))?;
        assert_eq!(observed_sni.as_deref(), Some(origin_name.as_str()));

        forget_alt_svc_h3_endpoint(&discovered).await;
        assert!(cached_alt_svc_h3_endpoint(&origin).await?.is_none());
        drop(pool);
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn h3_health_probe_returns_origin_status() -> Result<()> {
        let (origin, trust, server) = start_h3_origin(EarlyResponseHandler {
            withhold_body: false,
            wait_for_stop: None,
        })
        .await?;
        let key = origin_key(&origin, Some(&trust), false)?;
        let conn = connect_h3_origin(
            &key,
            Some(&trust),
            qpx_h3::Settings::default().max_field_section_size,
            Instant::now() + TEST_TIMEOUT,
        )
        .await?;
        let status = timeout(
            TEST_TIMEOUT,
            probe_status(
                &conn.session,
                &origin,
                http::Method::GET,
                "/ready",
                TEST_TIMEOUT,
            ),
        )
        .await??;
        assert_eq!(status, http::StatusCode::PAYLOAD_TOO_LARGE);
        drop(conn);
        timeout(TEST_TIMEOUT, server).await???;
        Ok(())
    }

    #[tokio::test]
    async fn h3_origin_early_final_response_is_not_delayed_by_open_upload() -> Result<()> {
        for stop in [false, true] {
            let stopped = Arc::new(Notify::new());
            let (origin, trust, server) = start_h3_origin(EarlyResponseHandler {
                withhold_body: false,
                wait_for_stop: stop.then(|| stopped.clone()),
            })
            .await?;
            let pool = H3OriginPool::new(Arc::default());
            let (mut body_sender, body) = Body::channel_with_capacity(1);
            body_sender
                .send_data(Bytes::from_static(b"partial"))
                .await?;
            let mut request = OwnerRequest::new(body);
            *request.method_mut() = hyper::Method::POST;
            *request.uri_mut() = "/early".parse()?;
            if !stop {
                request.headers_mut().set_content_length(65_536);
            }
            let upload = async {
                if stop {
                    // Keep writing until STOP_SENDING reaches the client, then
                    // allow the origin to send the final head.
                    let chunk = Bytes::from_static(&[0; 16384]);
                    while body_sender.send_data(chunk.clone()).await.is_ok() {}
                    stopped.notify_one();
                }
            };

            let proxy = proxy_h3_origin(
                &pool,
                request,
                &origin,
                "qpx",
                Some(&trust),
                false,
                options(),
            );
            let (proxied, ()) =
                timeout(TEST_TIMEOUT, async { tokio::join!(proxy, upload) }).await?;
            let proxied = proxied?;
            assert_eq!(
                proxied.response.status(),
                http::StatusCode::PAYLOAD_TOO_LARGE
            );
            let (_head, body) = proxied.response.into_head_and_body();
            let body = timeout(TEST_TIMEOUT, to_bytes(body)).await??;
            assert_eq!(body.as_ref(), b"too large");

            drop(body_sender);
            drop(pool);
            timeout(TEST_TIMEOUT, server).await???;
        }
        Ok(())
    }

    #[tokio::test]
    async fn quiet_h3_response_observes_body_timeout_and_cancellation() -> Result<()> {
        let (origin, trust, server) = start_h3_origin(EarlyResponseHandler {
            withhold_body: true,
            wait_for_stop: None,
        })
        .await?;
        let pool = H3OriginPool::new(Arc::default());
        for cancel in [false, true] {
            let (sender, body) = Body::channel();
            let mut request = OwnerRequest::new(body);
            *request.method_mut() = hyper::Method::POST;
            *request.uri_mut() = "/quiet".parse()?;
            let mut opts = options();
            if !cancel {
                opts.response_body_read_timeout = Duration::from_millis(50);
            }
            let proxied =
                proxy_h3_origin(&pool, request, &origin, "qpx", Some(&trust), false, opts).await?;
            let (_, body) = proxied.response.into_head_and_body();
            if cancel {
                tokio::task::yield_now().await;
                drop(body);
            } else {
                let err = timeout(Duration::from_secs(2), to_bytes(body))
                    .await?
                    .unwrap_err();
                assert!(err.to_string().contains("timed out"), "{err}");
            }
            timeout(Duration::from_secs(2), sender.closed()).await?;
        }
        drop(pool);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn cancelling_h3_attempt_stops_upload_before_response_head() -> Result<()> {
        let handler = EchoHandler::default();
        let (origin, trust, server) = start_h3_origin(handler.clone()).await?;
        let pool = H3OriginPool::new(Arc::default());
        let (mut sender, body) = Body::channel();
        sender.send_data(Bytes::from_static(b"partial")).await?;
        let mut request = OwnerRequest::new(body);
        *request.method_mut() = hyper::Method::POST;
        *request.uri_mut() = "/cancel".parse()?;
        tokio::select! {
            _ = proxy_h3_origin(&pool, request, &origin, "qpx", Some(&trust), false, options()) => panic!("origin waits for EOF"),
            ready = timeout(TEST_TIMEOUT, handler.received.notified()) => ready?,
        }
        timeout(Duration::from_secs(2), sender.closed()).await?;
        timeout(Duration::from_secs(2), handler.reset.notified()).await?;
        drop(pool);
        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn h3_origin_relays_request_and_response_bodies() -> Result<()> {
        let (origin, trust, server) = start_h3_origin(EchoHandler::default()).await?;
        let pool = H3OriginPool::new(Arc::default());
        let mut request = OwnerRequest::new(Body::from(Bytes::from_static(b"hello")));
        *request.method_mut() = hyper::Method::POST;
        *request.uri_mut() = "/echo?x=1".parse()?;
        let proxied = proxy_h3_origin(
            &pool,
            request,
            &origin,
            "qpx",
            Some(&trust),
            false,
            options(),
        )
        .await?;
        assert_eq!(proxied.response.status(), hyper::StatusCode::OK);
        let (_head, body) = proxied.response.into_head_and_body();
        let body = to_bytes(body).await?;
        assert_eq!(body.as_ref(), b"received:5");
        drop(pool);
        server.await??;
        Ok(())
    }
}
