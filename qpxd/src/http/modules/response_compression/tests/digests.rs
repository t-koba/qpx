use super::*;

fn response_with_digests(
    body: &'static str,
    cache_control: Option<&'static str>,
) -> Response<Body> {
    let mut builder = HttpResponse::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain")
        .header(CONTENT_LENGTH, body.len().to_string())
        .header(
            CONTENT_DIGEST.clone(),
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
        )
        .header(
            REPR_DIGEST.clone(),
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
        );
    if let Some(cache_control) = cache_control {
        builder = builder.header(http::header::CACHE_CONTROL, cache_control);
    }
    Response::from_http(builder.body(Body::from(body)).expect("response"))
}

fn assert_digest_fields_present(headers: &Headers) {
    assert!(headers.contains_key(&ord(CONTENT_DIGEST.clone())));
    assert!(headers.contains_key(&ord(REPR_DIGEST.clone())));
}

fn assert_digest_fields_absent(headers: &Headers) {
    assert!(!headers.contains_key(&ord(CONTENT_DIGEST.clone())));
    assert!(!headers.contains_key(&ord(REPR_DIGEST.clone())));
}

fn compression_context(accept_encoding: &str) -> HttpModuleContext {
    let mut ctx = crate::http::modules::tests::module_test_context();
    let mut headers = Headers::new();
    headers.insert(
        ord(ACCEPT_ENCODING),
        HeaderValue::from_str(accept_encoding).expect("encoding"),
    );
    ctx.extensions_mut().insert(CompressionRequest {
        method: Method::GET,
        headers,
    });
    ctx
}

#[tokio::test]
async fn ordinary_compression_drops_both_digest_fields_from_transformed_headers() {
    let module = ResponseCompressionModule::new(identity_test_config()).expect("module");
    let ctx = compression_context("gzip");
    let response = response_with_digests("hello world!", None);

    let compressed = module.compress(&ctx, response).await.expect("compression");
    assert_eq!(
        compressed.headers().get(&ord(CONTENT_ENCODING)),
        Some(&HeaderValue::from_static("gzip"))
    );
    assert_digest_fields_absent(compressed.headers());
    let compressed_body = to_bytes(compressed.into_head_and_body().1)
        .await
        .expect("compressed body");
    assert!(!compressed_body.is_empty());
}

#[tokio::test]
async fn dictionary_compression_drops_both_digest_fields_and_no_transform_preserves_them() {
    use base64::Engine as _;

    let dictionary = b"frequent words from an example response";
    let temp_dir = tempfile::tempdir().expect("temporary directory");
    let dictionary_path = temp_dir.path().join("dictionary");
    std::fs::write(&dictionary_path, dictionary).expect("write dictionary");
    let config = ResponseCompressionModuleConfig {
        dictionary: Some(qpx_core::config::ResponseCompressionDictionaryConfig {
            path: dictionary_path.to_string_lossy().into_owned(),
            id: Some("example".to_string()),
            encoding: "dcb".to_string(),
        }),
        ..identity_test_config()
    };
    let module = ResponseCompressionModule::new(config).expect("module");
    let ctx = crate::http::modules::tests::module_test_context();
    let dictionary_hash: [u8; 32] = Sha256::digest(dictionary).into();
    let mut request_headers = HeaderMap::new();
    request_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("dcb"));
    request_headers.insert(
        "available-dictionary",
        HeaderValue::from_str(&format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(dictionary_hash)
        ))
        .expect("available dictionary"),
    );
    request_headers.insert("dictionary-id", HeaderValue::from_static("\"example\""));

    let marker = Arc::new(23_usize);
    let mut response = response_with_digests("frequent words from a response", None);
    *response.version_mut() = http::Version::HTTP_2;
    *response.status_mut() = StatusCode::ACCEPTED;
    response.extensions_mut().insert(marker.clone());
    let compressed = module
        .compress_with_dictionary(&ctx, &Method::GET, &request_headers, response)
        .await
        .expect("dictionary compression");
    let DictionaryCompressionOutcome::Compressed(compressed) = compressed else {
        panic!("dictionary should be selected");
    };
    assert_eq!(
        compressed.headers().get(&ord(CONTENT_ENCODING)),
        Some(&HeaderValue::from_static("dcb"))
    );
    assert_eq!(compressed.status(), StatusCode::ACCEPTED);
    assert_eq!(compressed.version(), http::Version::HTTP_2);
    assert!(Arc::ptr_eq(
        compressed.extensions().get::<Arc<usize>>().unwrap(),
        &marker
    ));
    assert_digest_fields_absent(compressed.headers());
    let compressed_length = compressed
        .headers()
        .declared_content_length()
        .expect("dictionary compression sets a readable length")
        .expect("dictionary compression declares a length");
    let compressed_body = to_bytes(compressed.into_head_and_body().1)
        .await
        .expect("dictionary body");
    assert_eq!(
        u64::try_from(compressed_body.len()).expect("body length"),
        compressed_length,
        "dictionary length must match encoded body"
    );
    assert_ne!(
        compressed_body.as_ref(),
        b"frequent words from a response",
        "dictionary path must transform the body when eligible"
    );

    let unchanged = module
        .compress_with_dictionary(
            &ctx,
            &Method::GET,
            &request_headers,
            response_with_digests(
                "frequent words from a response",
                Some("public, no-transform"),
            ),
        )
        .await
        .expect("no-transform response");
    let DictionaryCompressionOutcome::Unchanged(unchanged) = unchanged else {
        panic!("no-transform response must not be compressed");
    };
    assert_digest_fields_present(unchanged.headers());
    assert!(
        !unchanged.headers().contains_key(&ord(CONTENT_ENCODING)),
        "no-transform dictionary response must stay identity"
    );
    assert_eq!(
        unchanged
            .headers()
            .declared_content_length()
            .expect("no-transform preserves a readable length")
            .expect("no-transform preserves a length"),
        u64::try_from("frequent words from a response".len()).expect("origin length"),
        "no-transform must preserve the origin length"
    );
    let unchanged_body = to_bytes(unchanged.into_head_and_body().1)
        .await
        .expect("no-transform body");
    assert_eq!(
        unchanged_body.as_ref(),
        b"frequent words from a response",
        "no-transform must preserve the origin body"
    );
}

#[tokio::test]
async fn identity_and_no_transform_responses_preserve_both_digest_fields() {
    let module = ResponseCompressionModule::new(identity_test_config()).expect("module");
    for (accept_encoding, cache_control) in
        [("gzip", Some("public, no-transform")), ("gzip;q=0", None)]
    {
        let ctx = compression_context(accept_encoding);
        let response = response_with_digests("hello world!", cache_control);
        let unchanged = module
            .compress(&ctx, response)
            .await
            .expect("unchanged response");
        assert!(!unchanged.headers().contains_key(&ord(CONTENT_ENCODING)));
        assert_digest_fields_present(unchanged.headers());
        let body = to_bytes(unchanged.into_head_and_body().1)
            .await
            .expect("identity body");
        assert_eq!(body, "hello world!");
    }
}

#[tokio::test]
async fn ordinary_compression_strips_length_and_etag_unless_no_transform() {
    use std::io::Read as _;

    // Synthetic origin representation shared by both cases. The compressible
    // variant proves the eligible path strips Length/ETag and transforms the
    // body (the post-cache-writeback downstream transform); the no-transform
    // variant proves the shared predicate refuses that transform.
    const BODY: &str = "hello world! hello world! hello world! hello world! ";
    const ETAG_VALUE: &str = "\"synthetic-etag\"";
    fn origin_response(cache_control: &'static str) -> Response<Body> {
        Response::from_http(
            HttpResponse::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .header(CONTENT_LENGTH, BODY.len().to_string())
                .header(ETAG, ETAG_VALUE)
                .header(http::header::CACHE_CONTROL, cache_control)
                .body(Body::from(BODY))
                .expect("response"),
        )
    }

    let module = ResponseCompressionModule::new(identity_test_config()).expect("module");

    // Without no-transform: eligible, so full compression applies.
    let ctx = compression_context("gzip");
    let compressed = module
        .compress(&ctx, origin_response("public, max-age=60"))
        .await
        .expect("compression");
    assert_eq!(
        compressed.headers().get(&ord(CONTENT_ENCODING)),
        Some(&HeaderValue::from_static("gzip")),
        "eligible response must gain content encoding"
    );
    assert!(
        !compressed.headers().contains_content_length(),
        "ordinary compression must strip content length"
    );
    assert!(
        !compressed.headers().contains_key(&ord(ETAG)),
        "ordinary compression must strip etag"
    );
    assert!(
        vary_values(&compressed).contains("accept-encoding"),
        "compressed variant must carry Vary"
    );
    let compressed_body = to_bytes(compressed.into_head_and_body().1)
        .await
        .expect("compressed body");
    assert!(
        !compressed_body.is_empty(),
        "compressed body must not be empty"
    );
    assert_ne!(
        compressed_body.as_ref(),
        BODY.as_bytes(),
        "eligible body must be transformed"
    );
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(compressed_body.as_ref())
        .read_to_end(&mut decoded)
        .expect("gzip decodes");
    assert_eq!(
        decoded.as_slice(),
        BODY.as_bytes(),
        "gzip transform must round-trip the origin body"
    );

    // With no-transform: the shared predicate refuses, so identity is preserved.
    let ctx = compression_context("gzip");
    let unchanged = module
        .compress(&ctx, origin_response("public, no-transform, max-age=60"))
        .await
        .expect("unchanged response");
    assert!(
        !unchanged.headers().contains_key(&ord(CONTENT_ENCODING)),
        "no-transform response must not gain content encoding"
    );
    assert_eq!(
        unchanged
            .headers()
            .declared_content_length()
            .expect("no-transform preserves a readable length")
            .expect("no-transform preserves a length"),
        u64::try_from(BODY.len()).expect("origin length"),
        "no-transform must preserve the origin length"
    );
    assert_eq!(
        unchanged.headers().get(&ord(ETAG)),
        Some(&HeaderValue::from_static(ETAG_VALUE)),
        "no-transform must preserve the origin etag"
    );
    assert!(
        !unchanged.headers().contains_key(&ord(VARY)),
        "no-transform identity must not gain Vary"
    );
    let unchanged_body = to_bytes(unchanged.into_head_and_body().1)
        .await
        .expect("identity body");
    assert_eq!(
        unchanged_body.as_ref(),
        BODY.as_bytes(),
        "no-transform must preserve the origin body"
    );
}

#[tokio::test]
async fn owned_compression_preserves_metadata_trailers_and_body_errors() {
    use bytes::Bytes;
    use http_body_util::BodyExt as _;
    use std::io::Read as _;

    let module = ResponseCompressionModule::new(identity_test_config()).unwrap();
    for abort in [false, true] {
        let body = if abort {
            let (mut sender, body) = Body::channel();
            sender.abort();
            body
        } else {
            let mut trailers = HeaderMap::new();
            trailers.append("x-trailer", HeaderValue::from_static("first"));
            trailers.append("x-trailer", HeaderValue::from_static("second"));
            trailers.insert(CONTENT_DIGEST.clone(), HeaderValue::from_static("stale"));
            trailers.insert(REPR_DIGEST.clone(), HeaderValue::from_static("stale"));
            Body::replay_chunks(
                vec![Bytes::from_static(b"hello "), Bytes::from_static(b"world!")],
                Some(trailers),
            )
        };
        let marker = Arc::new(42_usize);
        let mut response = response_with_digests("hello world!", None).map_body(|_| body);
        *response.status_mut() = StatusCode::ACCEPTED;
        *response.version_mut() = http::Version::HTTP_2;
        response.extensions_mut().insert(marker.clone());
        let name = ord(http::HeaderName::from_static("x-opaque"));
        let mut opaque = HeaderValue::from_bytes(b"\x80opaque").unwrap();
        opaque.set_sensitive(true);
        response.headers_mut().append(name.clone(), opaque);
        response
            .headers_mut()
            .append(name.clone(), HeaderValue::from_static("second"));
        let compressed = module
            .compress(&compression_context("gzip"), response)
            .await
            .unwrap();
        assert_eq!(compressed.status(), StatusCode::ACCEPTED);
        assert_eq!(compressed.version(), http::Version::HTTP_2);
        assert!(Arc::ptr_eq(
            compressed.extensions().get::<Arc<usize>>().unwrap(),
            &marker
        ));
        let values = compressed.headers().get_all(&name).collect::<Vec<_>>();
        assert_eq!(values[0].as_bytes(), b"\x80opaque");
        assert!(values[0].is_sensitive());
        assert_eq!(values[1], "second");
        assert!(!compressed.headers().contains_content_length());
        let collected = compressed.into_head_and_body().1.collect().await;
        if abort {
            assert!(
                collected.is_err(),
                "an aborted origin must not become successful compressed EOF"
            );
        } else {
            let collected = collected.unwrap();
            let trailers = collected.trailers().unwrap();
            assert_eq!(
                trailers.get_all("x-trailer").iter().collect::<Vec<_>>(),
                ["first", "second"]
            );
            assert!(!trailers.contains_key(CONTENT_DIGEST.clone()));
            assert!(!trailers.contains_key(REPR_DIGEST.clone()));
            let bytes = collected.to_bytes();
            let mut decoded = String::new();
            flate2::read::GzDecoder::new(bytes.as_ref())
                .read_to_string(&mut decoded)
                .unwrap();
            assert_eq!(decoded, "hello world!");
        }
    }
}
