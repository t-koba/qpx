#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
use super::h3_request_to_owned;
use super::sanitize_interim_response_for_h3;
use super::{H3_MAX_HEADER_COUNT, prepare_h3_response_head};

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[test]
fn h3_options_asterisk_uri_preserves_scheme_and_authority() {
    let uri = ::http::Uri::builder()
        .scheme("https")
        .authority("origin.example.test:443")
        .path_and_query("*")
        .build()
        .expect("asterisk URI");
    let request = ::http::Request::builder()
        .method(::http::Method::OPTIONS)
        .uri(uri)
        .body(())
        .expect("request");

    let converted = h3_request_to_owned(request).expect("convert H3 request");
    assert_eq!(converted.method(), ::http::Method::OPTIONS);
    assert_eq!(converted.uri().scheme_str(), Some("https"));
    assert_eq!(
        converted
            .uri()
            .authority()
            .map(|authority| authority.as_str()),
        Some("origin.example.test:443")
    );
    assert_eq!(converted.uri().path_and_query().unwrap().as_str(), "*");
}

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[test]
fn h3_cookie_fields_remain_separate_for_policy() {
    use qpx_core::http_message::OrdinaryHeaderName;
    let mut request = ::http::Request::builder()
        .uri("https://example.test/")
        .body(())
        .unwrap();
    request
        .headers_mut()
        .append("cookie", ::http::HeaderValue::from_static("a=1"));
    let mut second = ::http::HeaderValue::from_static("b=2");
    second.set_sensitive(true);
    request.headers_mut().append("cookie", second);
    request.extensions_mut().insert(42_u32);
    let converted = h3_request_to_owned(request).expect("decoded request");
    let cookie = OrdinaryHeaderName::try_from("cookie").unwrap();
    let values: Vec<_> = converted.headers().get_all(&cookie).collect();
    assert_eq!(
        values.iter().map(|v| v.as_bytes()).collect::<Vec<_>>(),
        vec![b"a=1".as_slice(), b"b=2".as_slice()]
    );
    assert!(values[1].is_sensitive());
    assert_eq!(converted.extensions().get::<u32>(), Some(&42));
}

#[test]
fn h3_header_export_preserves_duplicate_bytes_and_sensitivity() {
    let mut source = http::HeaderMap::new();
    let mut first = http::HeaderValue::from_bytes(b"opaque-\xff").unwrap();
    first.set_sensitive(true);
    source.append("set-cookie", first);
    source.append("set-cookie", http::HeaderValue::from_static("second=value"));

    let converted = super::http_headers_to_h1(&source).expect("convert H3 headers");
    let values: Vec<_> = converted.get_all("set-cookie").iter().collect();
    assert_eq!(values.len(), 2);
    assert_eq!(values[0].as_bytes(), b"opaque-\xff");
    assert!(values[0].is_sensitive());
    assert_eq!(values[1].as_bytes(), b"second=value");
    assert!(!values[1].is_sensitive());
}

#[test]
fn h3_header_import_preserves_sensitivity_when_joining_cookie_fields() {
    let mut source = ::http::HeaderMap::new();
    source.append("cookie", ::http::HeaderValue::from_static("a=1"));
    let mut second = ::http::HeaderValue::from_static("b=2");
    second.set_sensitive(true);
    source.append("cookie", second);

    let converted = super::h1_headers_to_http(&source).expect("convert decoded headers");
    let cookie = converted.get("cookie").expect("joined cookie");
    assert_eq!(cookie.as_bytes(), b"a=1; b=2");
    assert!(cookie.is_sensitive());
}

#[test]
fn h3_header_import_joins_empty_cookie_fields_like_h2() {
    for values in [vec![""], vec!["", ""], vec!["", "a=1"], vec!["a=1"]] {
        let mut source = ::http::HeaderMap::new();
        for value in values {
            source.append("cookie", ::http::HeaderValue::from_static(value));
        }
        let h2 = crate::http::codec::h2::h1_headers_to_http(&source).expect("H2 conversion");
        let h3 = super::h1_headers_to_http(&source).expect("H3 conversion");
        assert_eq!(
            h2.get_all("cookie")
                .iter()
                .map(|value| value.as_bytes())
                .collect::<Vec<_>>(),
            h3.get_all("cookie")
                .iter()
                .map(|value| value.as_bytes())
                .collect::<Vec<_>>(),
        );
    }
}

#[test]
fn h3_response_head_preparation_removes_conflicting_content_length_fields() {
    let mut response = ::http::Response::builder()
        .status(200)
        .body(())
        .expect("response");
    response
        .headers_mut()
        .append(::http::header::CONTENT_LENGTH, "3".parse().unwrap());
    response
        .headers_mut()
        .append(::http::header::CONTENT_LENGTH, "4".parse().unwrap());

    let (parts, _) = response.into_parts();
    let prepared = prepare_h3_response_head(&parts, &::http::Method::GET).expect("prepare head");
    assert!(prepared.body_allowed);
    assert_eq!(prepared.content_length, None);
    assert!(
        !prepared
            .head
            .headers()
            .contains_key(::http::header::CONTENT_LENGTH)
    );
}

/// The content-length fields of a prepared head.
///
/// The HTTP/3 writer sends a header list rather than field lines, so
/// the fixture reads the fields of the head the writer prepares.
fn content_length_fields(head: &::http::HeaderMap) -> Vec<String> {
    head.get_all(::http::header::CONTENT_LENGTH)
        .iter()
        .map(|value| value.to_str().expect("text value").to_string())
        .collect()
}

#[test]
fn h3_response_head_preparation_writes_one_canonical_content_length_field() {
    // RFC 9110 section 8.6: a sender writes one decimal value, so a comma
    // list or a repeated field leaves as one field with the resolved
    // decimal, an already-canonical value passes through, and a response
    // that carried no field carries none on the wire.
    for (case, values, expected_length, expected_fields) in [
        ("comma list", &["42, 42"][..], Some(42), &["42"][..]),
        ("two values", &["42", "42"][..], Some(42), &["42"][..]),
        ("single canonical", &["42"][..], Some(42), &["42"][..]),
        ("absent", &[][..], None, &[][..]),
    ] {
        let mut response = ::http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        for value in values {
            response.headers_mut().append(
                ::http::header::CONTENT_LENGTH,
                ::http::HeaderValue::from_static(value),
            );
        }

        let (parts, _) = response.into_parts();
        let prepared =
            prepare_h3_response_head(&parts, &::http::Method::GET).expect("prepare head");

        assert_eq!(prepared.content_length, expected_length, "{case}");
        assert_eq!(
            content_length_fields(prepared.head.headers()),
            expected_fields,
            "{case}"
        );
    }
}

#[test]
fn h3_response_head_preparation_suppresses_no_body_status() {
    let response = ::http::Response::builder()
        .status(::http::StatusCode::RESET_CONTENT)
        .header(::http::header::CONTENT_LENGTH, "7")
        .body(())
        .expect("response");

    let (parts, _) = response.into_parts();
    let prepared = prepare_h3_response_head(&parts, &::http::Method::GET).expect("prepare head");
    assert!(!prepared.body_allowed);
    assert_eq!(prepared.content_length, None);
    assert!(
        !prepared
            .head
            .headers()
            .contains_key(::http::header::CONTENT_LENGTH)
    );
}

#[test]
fn h3_response_head_preparation_preserves_valid_head_content_length() {
    let response = ::http::Response::builder()
        .status(::http::StatusCode::OK)
        .header(::http::header::CONTENT_LENGTH, "42")
        .body(())
        .expect("response");

    let (parts, _) = response.into_parts();
    let prepared = prepare_h3_response_head(&parts, &::http::Method::HEAD).expect("prepare head");
    assert!(!prepared.body_allowed);
    assert_eq!(prepared.content_length, Some(42));
    assert_eq!(
        prepared
            .head
            .headers()
            .get(::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("42")
    );
}

#[test]
fn h3_no_body_content_length_matches_http1_rules() {
    for (method, status, value, expected) in [
        (
            ::http::Method::GET,
            ::http::StatusCode::NOT_MODIFIED,
            "007",
            Some("7"),
        ),
        (
            ::http::Method::HEAD,
            ::http::StatusCode::NO_CONTENT,
            "7",
            None,
        ),
        (
            ::http::Method::GET,
            ::http::StatusCode::NO_CONTENT,
            "7",
            None,
        ),
        (
            ::http::Method::HEAD,
            ::http::StatusCode::OK,
            "invalid",
            None,
        ),
        (
            ::http::Method::HEAD,
            ::http::StatusCode::NOT_MODIFIED,
            "42",
            Some("42"),
        ),
    ] {
        let response = ::http::Response::builder()
            .status(status)
            .header(::http::header::CONTENT_LENGTH, value)
            .body(())
            .expect("response");
        let (parts, _) = response.into_parts();
        let prepared = prepare_h3_response_head(&parts, &method).expect("prepare head");

        assert!(!prepared.body_allowed);
        assert_eq!(
            prepared.content_length,
            expected.map(|value| value.parse().unwrap())
        );
        assert_eq!(
            content_length_fields(prepared.head.headers()),
            expected.into_iter().map(str::to_owned).collect::<Vec<_>>()
        );
    }
}

#[test]
fn h3_successful_connect_response_drops_content_length_and_allows_tunnel_data() {
    // RFC 9110 section 9.3.6: a 2xx CONNECT response has no HTTP content and
    // its Content-Length must be ignored; the stream carries tunnel data, so
    // the body stays allowed but is never bounded by a declared length.
    for status in [::http::StatusCode::OK, ::http::StatusCode::RESET_CONTENT] {
        let response = ::http::Response::builder()
            .status(status)
            .header(::http::header::CONTENT_LENGTH, "7")
            .header(::http::header::TRAILER, "x-end")
            .body(())
            .expect("response");
        let (parts, _) = response.into_parts();
        let prepared =
            prepare_h3_response_head(&parts, &::http::Method::CONNECT).expect("prepare head");

        assert_eq!(prepared.body_allowed, status == ::http::StatusCode::OK);
        assert_eq!(prepared.content_length, None);
        assert!(content_length_fields(prepared.head.headers()).is_empty());
        assert!(
            !prepared
                .head
                .headers()
                .contains_key(::http::header::TRAILER)
        );
    }
}

#[test]
fn h3_rejected_connect_response_keeps_content_length() {
    let response = ::http::Response::builder()
        .status(::http::StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(::http::header::CONTENT_LENGTH, "7")
        .body(())
        .expect("response");
    let (parts, _) = response.into_parts();
    let prepared =
        prepare_h3_response_head(&parts, &::http::Method::CONNECT).expect("prepare head");

    assert!(prepared.body_allowed);
    assert_eq!(prepared.content_length, Some(7));
    assert_eq!(content_length_fields(prepared.head.headers()), ["7"]);
}

#[test]
fn h3_interim_response_sanitizer_strips_body_framing_headers() {
    let interim = ::http::Response::builder()
        .status(::http::StatusCode::EARLY_HINTS)
        .header(::http::header::LINK, "</app.css>; rel=preload")
        .header(::http::header::CONTENT_LENGTH, "99")
        .header(::http::header::TRANSFER_ENCODING, "chunked")
        .header(::http::header::TRAILER, "x-trailer")
        .body(())
        .expect("interim");

    let (parts, ()) = interim.into_parts();
    let interim = crate::upstream::raw_http1::InterimResponseHead::new(parts.status, parts.headers);
    let interim = sanitize_interim_response_for_h3(interim).expect("sanitize");
    assert_eq!(interim.status(), ::http::StatusCode::EARLY_HINTS);
    assert!(interim.headers().contains_key(::http::header::LINK));
    assert!(
        !interim
            .headers()
            .contains_key(::http::header::CONTENT_LENGTH)
    );
    assert!(
        !interim
            .headers()
            .contains_key(::http::header::TRANSFER_ENCODING)
    );
    assert!(!interim.headers().contains_key(::http::header::TRAILER));
}

#[test]
fn h3_header_count_cap_matches_edge_caps() {
    assert_eq!(
        H3_MAX_HEADER_COUNT, 128,
        "H3 decoded-field cap must stay aligned with the H1 edge cap",
    );
    assert_eq!(
        H3_MAX_HEADER_COUNT,
        crate::http::codec::h2::H2_MAX_HEADER_COUNT,
        "H3 decoded-field cap must stay aligned with the H2 transport cap",
    );
}

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[test]
fn h3_request_with_many_tiny_headers_is_refused_at_count_ceiling() {
    // 200 distinct tiny headers total ~2 KiB: far under the 128 KiB byte
    // cap, over the 128-field edge cap, so acceptance would prove the
    // count gap is open.
    let mut builder = ::http::Request::builder()
        .method("GET")
        .uri("https://reverse_edges.test/many-tiny");
    for i in 0..200 {
        builder = builder.header(format!("x-tiny-{i:04}"), "b");
    }
    let request = builder.body(()).expect("request");
    let result = h3_request_to_owned(request);
    assert!(
        result.is_err(),
        "many-tiny-header H3 request must be refused at the count ceiling",
    );
}

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[test]
fn h3_connect_with_many_tiny_headers_is_refused_at_count_ceiling() {
    let mut builder = ::http::Request::builder()
        .method(::http::Method::CONNECT)
        .uri("proxy.example:443");
    for i in 0..200 {
        builder = builder.header(format!("x-tiny-{i:04}"), "b");
    }
    let request = builder.body(()).expect("request");
    assert!(
        h3_request_to_owned(request).is_err(),
        "many-tiny-header H3 CONNECT must be refused at the count ceiling",
    );
}

#[test]
fn h3_interim_response_keeps_order_duplicates_and_sensitive_bytes() {
    use crate::upstream::raw_http1::InterimResponseHead;
    let mut headers = http::HeaderMap::new();
    for value in ["</one>", "</two>"] {
        headers.append("link", http::HeaderValue::from_static(value));
    }
    for value in ["a=1", "b=2"] {
        let mut value = http::HeaderValue::from_static(value);
        value.set_sensitive(true);
        headers.append("set-cookie", value);
    }
    let mut value = http::HeaderValue::from_bytes(b"opaque-\xff").unwrap();
    value.set_sensitive(true);
    headers.insert("x-opaque", value);
    headers.insert("connection", "x-private".parse().unwrap());
    headers.insert("x-private", "remove-me".parse().unwrap());
    headers.insert("content-length", "invalid".parse().unwrap());
    headers.insert("transfer-encoding", "chunked".parse().unwrap());
    headers.insert("trailer", "x-trailer".parse().unwrap());
    let heads = [
        InterimResponseHead::new(http::StatusCode::CONTINUE, http::HeaderMap::new()),
        InterimResponseHead::new(http::StatusCode::EARLY_HINTS, headers.clone()),
        InterimResponseHead::new(http::StatusCode::EARLY_HINTS, headers.clone()),
    ];
    let sent: Vec<_> = heads
        .into_iter()
        .map(|head| sanitize_interim_response_for_h3(head).unwrap())
        .collect();
    assert_eq!(
        sent.iter()
            .map(|head| head.status().as_u16())
            .collect::<Vec<_>>(),
        [100, 103, 103]
    );
    for head in &sent[1..] {
        assert_eq!(head.headers().get_all("link"), headers.get_all("link"));
        assert_eq!(
            head.headers().get_all("set-cookie"),
            headers.get_all("set-cookie")
        );
        assert!(
            head.headers()
                .get_all("set-cookie")
                .iter()
                .all(http::HeaderValue::is_sensitive)
        );
        assert_eq!(head.headers()["x-opaque"].as_bytes(), b"opaque-\xff");
        assert!(head.headers()["x-opaque"].is_sensitive());
        for removed in [
            "connection",
            "x-private",
            "content-length",
            "transfer-encoding",
            "trailer",
        ] {
            assert!(!head.headers().contains_key(removed));
        }
    }
    let switching = InterimResponseHead::new(
        http::StatusCode::SWITCHING_PROTOCOLS,
        http::HeaderMap::new(),
    );
    assert!(sanitize_interim_response_for_h3(switching).is_err());
}

#[test]
fn h3_interim_response_sanitizer_rejects_final_status() {
    let interim = ::http::Response::builder()
        .status(::http::StatusCode::OK)
        .body(())
        .expect("interim");
    let (parts, ()) = interim.into_parts();
    let interim = crate::upstream::raw_http1::InterimResponseHead::new(parts.status, parts.headers);
    assert!(sanitize_interim_response_for_h3(interim).is_err());
}
