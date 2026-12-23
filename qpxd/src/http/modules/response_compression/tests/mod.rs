use super::*;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use hyper::Response as HttpResponse;

#[test]
fn accept_encoding_parses_shared_members_across_repeated_fields() {
    let mut headers = HeaderMap::new();
    headers.append(
        ACCEPT_ENCODING,
        HeaderValue::from_static(" GZip ;q=0.5, br "),
    );
    headers.append(
        ACCEPT_ENCODING,
        HeaderValue::from_static(", identity;q=1, "),
    );
    headers.append(
        ACCEPT_ENCODING,
        HeaderValue::from_bytes(b"\xff").expect("opaque encoding value"),
    );

    assert_eq!(
        parse_accept_encoding(&headers),
        vec![
            ("gzip".to_string(), 500),
            ("br".to_string(), 1000),
            ("identity".to_string(), 1000),
        ]
    );
}

#[test]
fn accept_encoding_quality_preserves_thousandths() {
    let mut headers = HeaderMap::new();
    headers.append(
        ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=0.251, br;q=0.250, zstd;q=0.29"),
    );

    assert_eq!(
        parse_accept_encoding(&headers),
        vec![
            ("gzip".to_string(), 251),
            ("br".to_string(), 250),
            ("zstd".to_string(), 290),
        ]
    );
}

#[test]
fn accept_encoding_rejects_malformed_quality_values() {
    let mut headers = HeaderMap::new();
    headers.append(
        ACCEPT_ENCODING,
        HeaderValue::from_static(
            "a;q=+1, b;q=01, c;q=2, d;q=1.001, e;q=0.1234, f;q=0.25x, g;q=1., h;q=0.",
        ),
    );

    assert_eq!(
        parse_accept_encoding(&headers),
        vec![
            ("a".to_string(), 0),
            ("b".to_string(), 0),
            ("c".to_string(), 0),
            ("d".to_string(), 0),
            ("e".to_string(), 0),
            ("f".to_string(), 0),
            ("g".to_string(), 1000),
            ("h".to_string(), 0),
        ]
    );
}

#[test]
fn append_vary_accept_encoding_preserves_repeated_mixed_case_fields() {
    let mut headers = HeaderMap::new();
    headers.append(VARY, HeaderValue::from_static("Origin"));
    headers.append(VARY, HeaderValue::from_static("aCcEpT-EnCoDiNg"));

    append_vary_accept_encoding(&mut headers);

    let values: Vec<_> = headers
        .get_all(VARY)
        .iter()
        .map(|value| value.to_str().expect("text Vary value"))
        .collect();
    assert_eq!(values, ["Origin", "aCcEpT-EnCoDiNg"]);
}

#[test]
fn append_vary_accept_encoding_appends_when_no_readable_member_matches() {
    let mut headers = HeaderMap::new();
    headers.append(
        VARY,
        HeaderValue::from_bytes(b"\xff").expect("opaque Vary value"),
    );
    headers.append(VARY, HeaderValue::from_static("Origin"));

    append_vary_accept_encoding(&mut headers);

    let values: Vec<_> = headers.get_all(VARY).iter().collect();
    assert_eq!(values.len(), 3);
    assert_eq!(values[0].as_bytes(), b"\xff");
    assert_eq!(values[1].to_str().expect("text Vary value"), "Origin");
    assert_eq!(
        values[2].to_str().expect("text Vary value"),
        "Accept-Encoding"
    );
}

#[test]
fn request_snapshot_is_absent_without_accept_encoding() {
    let request = hyper::Request::builder()
        .method(Method::GET)
        .header(
            "available-dictionary",
            ":AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
        )
        .body(Body::empty())
        .expect("request");
    assert!(
        CompressionRequest::from_request(&qpx_core::http_message::Request::from_http(request))
            .is_none()
    );
}

#[test]
fn request_snapshot_only_copies_compression_negotiation_fields() {
    let request = hyper::Request::builder()
        .method(Method::POST)
        .header(ACCEPT_ENCODING, "gzip")
        .header("dictionary-id", "example")
        .header("x-unrelated", "must-not-be-copied")
        .body(Body::empty())
        .expect("request");
    let snapshot =
        CompressionRequest::from_request(&qpx_core::http_message::Request::from_http(request))
            .expect("snapshot");
    assert_eq!(snapshot.method, Method::POST);
    assert_eq!(
        snapshot.headers.get(&ord(ACCEPT_ENCODING)),
        Some(&HeaderValue::from_static("gzip"))
    );
    assert_eq!(
        snapshot
            .headers
            .get(&ord(http::HeaderName::from_static("dictionary-id"))),
        Some(&HeaderValue::from_static("example"))
    );
    assert!(
        !snapshot
            .headers
            .contains_key(&ord(http::HeaderName::from_static("x-unrelated")))
    );
}

#[test]
fn detects_event_stream_content_type_with_parameters() {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    assert!(is_event_stream_headers(&headers));
}

#[test]
fn event_stream_is_not_a_regular_compressible_text_type() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    assert!(content_type_allowed(&headers, &[]));
    assert!(is_event_stream_headers(&headers));
}

#[test]
fn missing_or_unreadable_content_type_is_neither_event_stream_nor_allowed() {
    let headers = HeaderMap::new();
    assert!(!is_event_stream_headers(&headers));
    assert!(!content_type_allowed(&headers, &[]));
    assert!(!content_type_allowed(&headers, &["text/plain".to_string()]));

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_bytes(b"\xff").expect("opaque content-type value"),
    );
    assert!(!is_event_stream_headers(&headers));
    assert!(!content_type_allowed(&headers, &[]));
}

#[test]
fn repeated_content_type_fields_keep_first_value() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    headers.append(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    assert!(is_event_stream_headers(&headers));
    assert!(!content_type_allowed(&headers, &["text/plain".to_string()]));
}

#[test]
fn event_stream_compression_requires_explicit_force() {
    let request = hyper::Request::builder()
        .method(Method::GET)
        .header(http::header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .expect("request");
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    let mut config = ResponseCompressionModuleConfig {
        min_body_bytes: 1,
        max_body_bytes: 1024,
        content_types: Vec::new(),
        force_compress_event_stream: false,
        gzip: true,
        brotli: false,
        zstd: false,
        gzip_level: 1,
        brotli_level: 1,
        zstd_level: 1,
        worker_count: 1,
        low_latency_flush: false,
        dictionary: None,
    };

    let selected =
        select_response_encoding(request.method(), request.headers(), &config, &response)
            .expect("select encoding");
    assert_eq!(selected, None);

    config.force_compress_event_stream = true;
    let selected =
        select_response_encoding(request.method(), request.headers(), &config, &response)
            .expect("select encoding");
    assert_eq!(selected, Some(ContentEncoding::Gzip));
}

#[test]
fn no_body_success_responses_are_not_compressed() {
    let config = ResponseCompressionModuleConfig {
        min_body_bytes: 1,
        max_body_bytes: 1024,
        content_types: Vec::new(),
        force_compress_event_stream: false,
        gzip: true,
        brotli: false,
        zstd: false,
        gzip_level: 1,
        brotli_level: 1,
        zstd_level: 1,
        worker_count: 1,
        low_latency_flush: false,
        dictionary: None,
    };

    let connect_request = hyper::Request::builder()
        .method(Method::CONNECT)
        .header(http::header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .expect("request");
    let connect_response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    assert_eq!(
        select_response_encoding(
            connect_request.method(),
            connect_request.headers(),
            &config,
            &connect_response
        )
        .expect("select encoding"),
        None
    );

    let get_request = hyper::Request::builder()
        .method(Method::GET)
        .header(http::header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .expect("request");
    let reset_content_response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::RESET_CONTENT)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    assert_eq!(
        select_response_encoding(
            get_request.method(),
            get_request.headers(),
            &config,
            &reset_content_response
        )
        .expect("select encoding"),
        None
    );
}

#[test]
fn response_no_transform_disables_compression() {
    let config = ResponseCompressionModuleConfig {
        min_body_bytes: 1,
        max_body_bytes: 1024,
        content_types: Vec::new(),
        force_compress_event_stream: false,
        gzip: true,
        brotli: false,
        zstd: false,
        gzip_level: 1,
        brotli_level: 1,
        zstd_level: 1,
        worker_count: 1,
        low_latency_flush: false,
        dictionary: None,
    };
    let get_request = hyper::Request::builder()
        .method(Method::GET)
        .header(http::header::ACCEPT_ENCODING, "gzip")
        .body(Body::empty())
        .expect("request");
    let compressible = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .header(http::header::CACHE_CONTROL, "public, max-age=60")
            .body(Body::empty())
            .expect("response"),
    );
    assert_eq!(
        select_response_encoding(
            get_request.method(),
            get_request.headers(),
            &config,
            &compressible
        )
        .expect("select encoding"),
        Some(ContentEncoding::Gzip)
    );
    let frozen = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .header(
                http::header::CACHE_CONTROL,
                "public, no-transform, max-age=60",
            )
            .body(Body::empty())
            .expect("response"),
    );
    assert_eq!(
        select_response_encoding(
            get_request.method(),
            get_request.headers(),
            &config,
            &frozen
        )
        .expect("select encoding"),
        None
    );
    // The dictionary path gates on the same shared predicate.
    assert!(!response_is_compressible(&Method::GET, &config, &frozen).expect("predicate runs"));
}

#[test]
fn the_compressible_window_reads_the_declared_length_through_the_owner() {
    let config = identity_test_config();

    // A comma list of equal members is one length, so the response declares
    // a size inside the window and is compressible.
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12, 12")
            .body(Body::empty())
            .expect("response"),
    );
    assert!(
        response_body_is_compressible(&config, &response).expect("predicate runs"),
        "a comma list of equal members is one length"
    );

    // A declaration the owner refuses names no length, so the response
    // declares no size and is not compressed.
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "+12")
            .body(Body::empty())
            .expect("response"),
    );
    assert!(!response_body_is_compressible(&config, &response).expect("predicate runs"));

    // Two members that disagree declare no length either.
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12, 13")
            .body(Body::empty())
            .expect("response"),
    );
    assert!(!response_body_is_compressible(&config, &response).expect("predicate runs"));
}

fn identity_test_config() -> ResponseCompressionModuleConfig {
    ResponseCompressionModuleConfig {
        min_body_bytes: 1,
        max_body_bytes: 1024,
        content_types: Vec::new(),
        force_compress_event_stream: false,
        gzip: true,
        brotli: false,
        zstd: false,
        gzip_level: 1,
        brotli_level: 1,
        zstd_level: 1,
        worker_count: 1,
        low_latency_flush: false,
        dictionary: None,
    }
}

fn vary_values(response: &Response<Body>) -> String {
    response
        .headers()
        .get_all(&ord(VARY))
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ")
        .to_ascii_lowercase()
}
#[test]
fn compression_wildcard_matches_media_type_case_insensitively() {
    for (value, expected) in [
        ("text/plain; charset=utf-8", true),
        ("Text/Plain; charset=utf-8", true),
        ("textual/plain", false),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(value));
        assert_eq!(content_type_allowed(&headers, &[]), expected, "{value}");
    }
}

mod digests;
mod negotiation;
