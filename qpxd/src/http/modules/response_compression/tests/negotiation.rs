use super::*;

#[test]
fn identity_response_carries_vary_when_compression_negotiable() {
    // Explicit identity rejection: this client gets identity, but a later
    // gzip client must not be served it from a downstream cache.
    let config = identity_test_config();
    let request = hyper::Request::builder()
        .method(Method::GET)
        .header(http::header::ACCEPT_ENCODING, "gzip;q=0")
        .body(Body::empty())
        .expect("request");
    let mut response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .header(http::header::CACHE_CONTROL, "public, max-age=60")
            .body(Body::empty())
            .expect("response"),
    );
    assert_eq!(
        select_response_encoding(request.method(), request.headers(), &config, &response)
            .expect("select encoding"),
        None
    );
    // Selection alone leaves identity unmarked: the old observable gap.
    assert!(!response.headers().contains_key(&ord(VARY)));
    mark_identity_variant(&config, &mut response).expect("mark identity");
    assert!(
        vary_values(&response).contains("accept-encoding"),
        "identity needs Vary, got {:?}",
        response.headers().get_all(&ord(VARY)).collect::<Vec<_>>()
    );
}

#[test]
fn uppercase_accept_encoding_weight_rejects_gzip() {
    // ABNF literals such as "q=" are case-insensitive; gzip;Q=0 must not be
    // treated as gzip at full quality.
    let config = identity_test_config();
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    let select = |accept: &str| {
        let request = hyper::Request::builder()
            .method(Method::GET)
            .header(http::header::ACCEPT_ENCODING, accept)
            .body(Body::empty())
            .expect("request");
        select_response_encoding(request.method(), request.headers(), &config, &response)
            .expect("select encoding")
    };
    assert_eq!(select("gzip"), Some(ContentEncoding::Gzip));
    assert_eq!(select("gzip;q=0"), None);
    assert_eq!(select("gzip;Q=0"), None, "uppercase Q must reject gzip");
}

#[test]
fn accept_encoding_accepts_qvalue_without_fractional_digits() {
    let mut headers = HeaderMap::new();
    headers.append(
        ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=1., br;q=0., zstd;q=0.5"),
    );

    assert_eq!(
        parse_accept_encoding(&headers),
        vec![
            ("gzip".to_string(), 1000),
            ("br".to_string(), 0),
            ("zstd".to_string(), 500),
        ]
    );
}

#[test]
fn prefers_the_coding_with_one_thousandth_more_quality() {
    let config = ResponseCompressionModuleConfig {
        brotli: true,
        ..identity_test_config()
    };
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    let request = hyper::Request::builder()
        .method(Method::GET)
        .header(ACCEPT_ENCODING, "gzip;q=0.251, br;q=0.250")
        .body(Body::empty())
        .expect("request");

    assert_eq!(
        select_response_encoding(request.method(), request.headers(), &config, &response)
            .expect("select encoding"),
        Some(ContentEncoding::Gzip)
    );
}

#[tokio::test]
async fn absent_accept_encoding_identity_response_marks_downstream_cache_variant() {
    let module = ResponseCompressionModule::new(identity_test_config()).expect("module");
    let ctx = crate::http::modules::tests::module_test_context();
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .header(http::header::CACHE_CONTROL, "public, max-age=60")
            .body(Body::from("hello world!"))
            .expect("response"),
    );

    let identity = module
        .compress(&ctx, response)
        .await
        .expect("identity response");
    assert!(!identity.headers().contains_key(&ord(CONTENT_ENCODING)));
    assert!(
        vary_values(&identity).contains("accept-encoding"),
        "identity response must prevent a downstream cache from masking a later compressed variant"
    );
    assert_eq!(
        to_bytes(identity.into_head_and_body().1)
            .await
            .expect("identity body"),
        "hello world!"
    );
}

#[tokio::test]
async fn absent_accept_encoding_does_not_mark_ineligible_or_no_transform_identity() {
    let module = ResponseCompressionModule::new(identity_test_config()).expect("module");
    let ctx = crate::http::modules::tests::module_test_context();
    let controls = [
        Response::from_http(
            HttpResponse::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "image/png")
                .header(CONTENT_LENGTH, "12")
                .body(Body::from("hello world!"))
                .expect("ineligible response"),
        ),
        Response::from_http(
            HttpResponse::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .header(CONTENT_LENGTH, "12")
                .header(
                    http::header::CACHE_CONTROL,
                    "public, no-transform, max-age=60",
                )
                .body(Body::from("hello world!"))
                .expect("no-transform response"),
        ),
    ];

    for response in controls {
        let identity = module
            .compress(&ctx, response)
            .await
            .expect("identity response");
        assert!(
            !identity.headers().contains_key(&ord(VARY)),
            "ineligible identity response should preserve its original Vary behavior"
        );
    }
}

#[test]
fn identity_response_keeps_fast_path_when_nothing_negotiable() {
    let config = identity_test_config();
    // Non-compressible body: negotiation cannot change the output.
    let mut image = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "image/png")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    mark_identity_variant(&config, &mut image).expect("mark identity");
    assert!(!image.headers().contains_key(&ord(VARY)));
    // Nothing enabled: even a compressible body stays untouched.
    let disabled = ResponseCompressionModuleConfig {
        gzip: false,
        ..identity_test_config()
    };
    let mut text = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    mark_identity_variant(&disabled, &mut text).expect("mark identity");
    assert!(!text.headers().contains_key(&ord(VARY)));
}

#[test]
fn identity_response_carries_dictionary_vary_when_dictionary_configured() {
    let config = ResponseCompressionModuleConfig {
        gzip: false,
        brotli: false,
        zstd: false,
        dictionary: Some(qpx_core::config::ResponseCompressionDictionaryConfig {
            path: "/nonexistent".to_string(),
            id: Some("example".to_string()),
            encoding: "dcz".to_string(),
        }),
        ..identity_test_config()
    };
    let mut response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    mark_identity_variant(&config, &mut response).expect("mark identity");
    let vary = vary_values(&response);
    for token in ["accept-encoding", "available-dictionary", "dictionary-id"] {
        assert!(vary.contains(token), "missing {token}, got {vary:?}");
    }
}

#[test]
fn identity_preferred_ranks_explicit_quality_only() {
    // Absent identity keeps encoding selection; ties do too.
    assert!(!identity_preferred(1000, 0));
    assert!(!identity_preferred(1000, 1000));
    assert!(!identity_preferred(0, 0));
    // Explicit identity above the encoding wins; below loses.
    assert!(identity_preferred(100, 1000));
    assert!(!identity_preferred(1000, 500));
}

#[test]
fn explicit_identity_quality_beats_lower_encoding() {
    let config = identity_test_config();
    let request = hyper::Request::builder()
        .method(Method::GET)
        .header(http::header::ACCEPT_ENCODING, "gzip;q=0.1, identity;q=1")
        .body(Body::empty())
        .expect("request");
    let response = Response::from_http(
        HttpResponse::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, "12")
            .body(Body::empty())
            .expect("response"),
    );
    assert_eq!(
        select_response_encoding(request.method(), request.headers(), &config, &response)
            .expect("select encoding"),
        None
    );
}

#[test]
fn higher_encoding_quality_beats_identity() {
    let config = identity_test_config();
    for accept in ["gzip, identity;q=0.5", "gzip;q=1, identity;q=1"] {
        let request = hyper::Request::builder()
            .method(Method::GET)
            .header(http::header::ACCEPT_ENCODING, accept)
            .body(Body::empty())
            .expect("request");
        let response = Response::from_http(
            HttpResponse::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .header(CONTENT_LENGTH, "12")
                .body(Body::empty())
                .expect("response"),
        );
        assert_eq!(
            select_response_encoding(request.method(), request.headers(), &config, &response)
                .expect("select encoding"),
            Some(ContentEncoding::Gzip),
            "encoding keeps ties and higher quality for {accept:?}"
        );
    }
}
