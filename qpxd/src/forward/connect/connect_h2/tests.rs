use super::*;
use http::header::{CONTENT_LENGTH, COOKIE, SET_COOKIE};
use http::{HeaderValue, Response, Version};

#[test]
fn connect_tcp_rate_limit_key_uses_the_target_without_an_upstream() {
    assert_eq!(
        connect_tcp_rate_limit_upstream_key(None, "192.0.2.10", 8443),
        "192.0.2.10:8443"
    );
    assert_eq!(
        connect_tcp_rate_limit_upstream_key(None, "2001:db8::1", 8443),
        "[2001:db8::1]:8443"
    );
    assert_eq!(
        connect_tcp_rate_limit_upstream_key(Some("https://upstream.example"), "ignored", 1),
        "https://upstream.example"
    );
}

#[test]
fn connect_tcp_proxy_authority_validates_optional_host() {
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};

    let host = OrdinaryHeaderName::try_from(http::header::HOST).unwrap();
    let headers_of = |values: &[&str]| {
        let mut headers = Headers::new();
        for value in values {
            headers.append(host.clone(), http::HeaderValue::from_str(value).unwrap());
        }
        headers
    };
    // Absent Host is valid; the proxy authority stands alone.
    assert!(
        validate_h2_connect_tcp_proxy_authority(&headers_of(&[]), "proxy.example:443", 443).is_ok()
    );
    // Exact and case-insensitive matches pass, including default-port equivalence.
    assert!(
        validate_h2_connect_tcp_proxy_authority(
            &headers_of(&["proxy.example:443"]),
            "proxy.example:443",
            443
        )
        .is_ok()
    );
    assert!(
        validate_h2_connect_tcp_proxy_authority(
            &headers_of(&["PROXY.EXAMPLE:443"]),
            "proxy.example:443",
            443
        )
        .is_ok()
    );
    // A mismatched proxy identity, a second Host field, and an empty Host fail.
    assert!(
        validate_h2_connect_tcp_proxy_authority(
            &headers_of(&["other.example:443"]),
            "proxy.example:443",
            443
        )
        .is_err()
    );
    assert!(
        validate_h2_connect_tcp_proxy_authority(
            &headers_of(&["proxy.example:443", "proxy.example:443"]),
            "proxy.example:443",
            443
        )
        .is_err()
    );
    assert!(
        validate_h2_connect_tcp_proxy_authority(&headers_of(&[""]), "proxy.example:443", 443)
            .is_err()
    );
}

#[test]
fn websocket_response_validation_does_not_need_cookie_normalization() {
    let offered = ["chat".to_owned()];
    for cookies in [["a=1", "b=2"], ["", "a=1"]] {
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header("sec-websocket-protocol", "chat")
            .body(())
            .unwrap();
        for cookie in cookies {
            response
                .headers_mut()
                .append(COOKIE, HeaderValue::from_static(cookie));
        }

        let direct = crate::http::protocol::websocket::validate_extended_connect_websocket_response(
            response.status(),
            response.headers(),
            &offered,
        );
        let normalized = h1_headers_to_http(response.headers()).unwrap();
        let prior = crate::http::protocol::websocket::validate_extended_connect_websocket_response(
            response.status(),
            &normalized,
            &offered,
        );
        assert!(direct.is_ok());
        assert_eq!(direct.is_ok(), prior.is_ok());
        assert_eq!(
            response.headers().get_all(COOKIE).iter().count(),
            cookies.len()
        );
    }
}

#[test]
fn h2_extended_connect_owner_cookie_parity() {
    type CookieCase<'a> = (&'a [&'a [u8]], Option<&'a [u8]>);
    let cases: &[CookieCase<'_>] = &[
        (&[], None),
        (&[b""], Some(b"")),
        (&[b"a=1"], Some(b"a=1")),
        (&[b"", b""], None),
        (&[b"", b"a=1"], Some(b"a=1")),
        (&[b"a=1", b""], Some(b"a=1; ")),
        (&[b"a=1", b"", b"b=2"], Some(b"a=1; ; b=2")),
        (&[b"", b"a=1", b"b=2", b""], Some(b"a=1; b=2; ")),
        (&[b"a=1", b"\xff"], Some(b"a=1; \xff")),
    ];
    for (cookies, expected_cookie) in cases {
        // Exercise sensitivity on every occurrence, including empty values.
        for sensitive_index in 0..=cookies.len() {
            let mut upstream = Response::builder()
                .status(StatusCode::CREATED)
                .version(Version::HTTP_11)
                .header(SET_COOKIE, "first=1")
                .header(SET_COOKIE, "second=2")
                .body(vec![1, 2, 3])
                .unwrap();
            upstream.extensions_mut().insert(42u32);
            for (index, bytes) in cookies.iter().enumerate() {
                let mut value = HeaderValue::from_bytes(bytes).unwrap();
                value.set_sensitive(index == sensitive_index);
                upstream.headers_mut().append(COOKIE, value);
            }
            let mut opaque = HeaderValue::from_bytes(b"\xff").unwrap();
            opaque.set_sensitive(true);
            upstream.headers_mut().append("x-opaque", opaque);
            upstream
                .headers_mut()
                .append("x-opaque", HeaderValue::from_static("second"));
            let expected = h1_headers_to_http(upstream.headers()).unwrap();
            let owner = own_h2_extended_connect_response(upstream)
                .unwrap()
                .map_body(|body| body.len());
            assert_eq!(owner.status(), StatusCode::CREATED);
            assert_eq!(owner.version(), Version::HTTP_2);
            assert!(owner.extensions().is_empty());
            assert_eq!(*owner.body(), 3);
            let exported = owner.into_http_for_codec().unwrap();
            assert_eq!(exported.headers(), &expected);
            assert_eq!(
                exported.headers().get(COOKIE).map(|value| value.as_bytes()),
                *expected_cookie,
                "Cookie bytes for {cookies:?}"
            );
            let expected_sensitive = expected_cookie.is_some()
                && (0..cookies.len()).any(|index| index == sensitive_index);
            assert_eq!(
                exported
                    .headers()
                    .get(COOKIE)
                    .map(|value| value.is_sensitive())
                    .unwrap_or(false),
                expected_sensitive,
                "Cookie sensitivity for {cookies:?}"
            );
            for name in expected.keys() {
                assert_eq!(
                    exported
                        .headers()
                        .get_all(name)
                        .iter()
                        .map(|v| v.is_sensitive())
                        .collect::<Vec<_>>(),
                    expected
                        .get_all(name)
                        .iter()
                        .map(|v| v.is_sensitive())
                        .collect::<Vec<_>>()
                );
            }
        }
    }
}

#[test]
fn h2_extended_connect_owner_preserves_content_length_distinctions() {
    let cases: &[&[&str]] = &[
        &[],
        &["0"],
        &["007"],
        &["7", "7"],
        &["7, 7"],
        &[""],
        &["invalid"],
        &["7", "8"],
        &["7, 8"],
    ];
    for lengths in cases {
        let mut upstream = Response::new(());
        for length in *lengths {
            upstream
                .headers_mut()
                .append(CONTENT_LENGTH, length.parse().unwrap());
        }
        upstream
            .headers_mut()
            .append(COOKIE, HeaderValue::from_static("a=1"));
        upstream
            .headers_mut()
            .append(COOKIE, HeaderValue::from_static("b=2"));
        let expected = OwnerResponse::from_http({
            let mut response = Response::new(());
            *response.headers_mut() = h1_headers_to_http(upstream.headers()).unwrap();
            response
        });
        let owner = own_h2_extended_connect_response(upstream).unwrap();
        assert_eq!(
            owner.headers().declared_content_length(),
            expected.headers().declared_content_length(),
            "{lengths:?}"
        );
        assert_eq!(
            owner.headers().contains_content_length(),
            !lengths.is_empty()
        );
        assert_eq!(
            owner
                .headers()
                .selected_fields_for_serialization(&[CONTENT_LENGTH]),
            expected
                .headers()
                .selected_fields_for_serialization(&[CONTENT_LENGTH])
        );
    }
}
