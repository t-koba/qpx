use crate::upstream::http1::*;
use qpx_http::body::to_bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn proxy_basic_uses_decoded_userinfo_octets_once() {
    let endpoint = parse_upstream_proxy_endpoint("https://a%40b:%25%32%30+%3A@proxy.test").unwrap();
    let header = endpoint.proxy_authorization.unwrap();
    assert!(header.is_sensitive());
    let encoded = header.to_str().unwrap().strip_prefix("Basic ").unwrap();
    assert_eq!(BASE64.decode(encoded).unwrap(), b"a@b:%20+:");
}

#[tokio::test]
async fn h3_cookies_join_only_at_http1_upstream_boundary() {
    use tokio::io::AsyncWriteExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        loop {
            let mut buf = [0; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            data.extend_from_slice(&buf[..n]);
            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            assert!(data.len() < 8192);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        data
    });
    let mut second = HeaderValue::from_bytes(b"b=\x80").unwrap();
    second.set_sensitive(true);
    let mut raw = http::Request::builder()
        .version(http::Version::HTTP_3)
        .uri(format!("http://{addr}/"))
        .header("cookie", "a=1")
        .body(Body::empty())
        .unwrap();
    raw.headers_mut().append(http::header::COOKIE, second);
    let req = OwnerRequest::from_http(raw);
    let cookie = OrdinaryHeaderName::try_from(http::header::COOKIE).unwrap();
    assert_eq!(req.headers().get_all(&cookie).count(), 2);
    let cloned = req.headers().clone();
    let check = OwnerRequest::from_http(http::Request::builder().body(()).unwrap());
    let mut check = check;
    *check.headers_mut() = cloned;
    let exported = into_http1_for_codec(check).unwrap();
    let value = exported.headers().get(http::header::COOKIE).unwrap();
    assert_eq!(value.as_bytes(), b"a=1; b=\x80");
    assert!(value.is_sensitive());
    assert_eq!(
        exported
            .headers()
            .get_all(http::header::COOKIE)
            .iter()
            .count(),
        1
    );
    let pool = crate::upstream::pool::UpstreamProxyPool::default();
    let response = proxy_http1_request(
        req,
        None,
        &addr.to_string(),
        Duration::from_secs(3),
        &pool,
        qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
    )
    .await
    .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers().declared_content_length().unwrap(),
        Some(0)
    );
    let wire = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    assert!(
        wire.windows(b"cookie: a=1; b=\x80\r\n".len())
            .any(|w| w == b"cookie: a=1; b=\x80\r\n")
    );
    assert_eq!(
        wire.windows(b"cookie:".len())
            .filter(|w| *w == b"cookie:")
            .count(),
        1
    );
}

#[tokio::test]
async fn configured_http1_header_limit_bounds_upstream_response_head() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = Vec::new();
        let mut buf = [0; 1024];
        while !data.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            data.extend_from_slice(&buf[..n]);
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nx-filler: ").await;
        let _ = stream.write_all(&vec![b'a'; 16 * 1024]).await;
        let _ = stream.write_all(b"\r\ncontent-length: 0\r\n\r\n").await;
    });
    let limit = 1024;
    let mut sender = open_http1_sender(&addr.to_string(), "test", limit)
        .await
        .unwrap();
    let req = http::Request::builder()
        .uri("/")
        .body(Body::empty())
        .unwrap();
    let err = sender.send_request(req).await.unwrap_err();
    assert!(err.is_parse_too_large(), "{err}");
    server.abort();
}

#[test]
fn ensure_absolute_uri_reconstructs_server_wide_options_target() {
    let hyper_req = http::Request::builder()
        .method(http::Method::OPTIONS)
        .uri("*")
        .body(Body::empty())
        .expect("request");
    let mut req = OwnerRequest::from_http(hyper_req);
    ensure_absolute_uri(&mut req, "http", "example.test").expect("absolute URI");
    assert_eq!(req.uri().scheme_str(), Some("http"));
    assert_eq!(
        req.uri().authority().map(|value| value.as_str()),
        Some("example.test")
    );
    assert_eq!(
        req.uri().path_and_query().map(|value| value.as_str()),
        Some("/")
    );
    assert!(
        req.extensions()
            .get::<crate::http::protocol::EmptyPathAbsoluteOptions>()
            .is_some()
    );

    let absolute_asterisk = Uri::builder()
        .scheme("http")
        .authority("example.test")
        .path_and_query("*")
        .build()
        .expect("absolute asterisk target");
    let hyper_req = http::Request::builder()
        .method(http::Method::OPTIONS)
        .uri(absolute_asterisk)
        .body(Body::empty())
        .expect("request");
    let mut req = OwnerRequest::from_http(hyper_req);
    ensure_absolute_uri(&mut req, "https", "ignored.example").expect("normalize absolute URI");
    assert_eq!(req.uri().scheme_str(), Some("http"));
    assert_eq!(
        req.uri().authority().map(|value| value.as_str()),
        Some("example.test")
    );
    assert_eq!(
        req.uri().path_and_query().map(|value| value.as_str()),
        Some("/")
    );
    assert!(
        req.extensions()
            .get::<crate::http::protocol::EmptyPathAbsoluteOptions>()
            .is_some()
    );
}

#[test]
fn ensure_origin_form_uri_normalizes_empty_absolute_path() {
    for (method, uri, expected, raw_empty_path_options_target) in [
        ("GET", "http://example.test", "/", false),
        ("GET", "http://example.test?view=all", "/?view=all", false),
        ("OPTIONS", "http://example.test", "*", true),
        (
            "OPTIONS",
            "http://example.test?view=all",
            "/?view=all",
            false,
        ),
        ("OPTIONS", "http://example.test/", "/", false),
        ("OPTIONS", "*", "*", false),
    ] {
        let hyper_req = http::Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("request");
        let mut req = OwnerRequest::from_http(hyper_req);
        if raw_empty_path_options_target {
            req.extensions_mut()
                .insert(crate::http::protocol::EmptyPathAbsoluteOptions);
        }
        ensure_origin_form_uri(&mut req).expect("valid origin-form target");
        assert_eq!(
            req.uri().path_and_query().map(|value| value.as_str()),
            Some(expected),
            "method={method} uri={uri}"
        );
    }
}

#[tokio::test]
async fn direct_interim_exchange_times_out_after_connect() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(err) => panic!("bind: {err}"),
    };
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0_u8; 256];
        let _ = stream.read(&mut buf).await;
        std::future::pending::<()>().await;
    });

    let hyper_req = http::Request::builder()
        .method(http::Method::GET)
        .uri("/")
        .body(Body::empty())
        .expect("request");
    let req = OwnerRequest::from_http(hyper_req);
    let authority = addr.to_string();
    let result = proxy_http1_request_with_interim(
        req,
        None,
        authority.as_str(),
        Duration::from_millis(20),
        Duration::from_secs(30),
        Duration::from_secs(30),
        &crate::pool::PoolRegistry::new(),
    )
    .await;
    let Err(err) = result else {
        panic!("stalled upstream response head must time out");
    };
    assert!(err.to_string().contains("deadline has elapsed"), "{err}");
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn forward_interim_exchange_uses_configured_response_body_timeout() {
    for via_proxy in [false, true] {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind: {err}"),
        };
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 256];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                .await
                .expect("write response head");
            std::future::pending::<()>().await;
        });
        let proxy = via_proxy.then(|| {
            crate::upstream::pool::ResolvedUpstreamProxy::direct(&format!("http://{addr}"))
                .expect("upstream proxy")
        });
        let direct_authority = if via_proxy {
            "origin.example.test".to_owned()
        } else {
            addr.to_string()
        };

        let hyper_req = http::Request::builder()
            .method(http::Method::GET)
            .uri("/")
            .body(Body::empty())
            .expect("request");
        let req = OwnerRequest::from_http(hyper_req);
        let response = proxy_http1_request_with_interim(
            req,
            proxy.as_ref(),
            direct_authority.as_str(),
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(50),
            &crate::pool::PoolRegistry::new(),
        )
        .await
        .expect("response head");
        let body = response.response.into_head_and_body().1;
        let err = tokio::time::timeout(Duration::from_secs(2), to_bytes(body))
            .await
            .expect("body read must finish")
            .expect_err("idle response body must time out");
        assert!(
            err.to_string().contains("timed out"),
            "via_proxy={via_proxy}: unexpected body error: {err}"
        );
        server.abort();
        let _ = server.await;
    }
}
