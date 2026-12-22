use super::*;

#[tokio::test]
async fn lookup_only_if_cached_miss() {
    let mut req = make_get_request("/a");
    req.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let out = lookup(&req, &key, &policy(), &backends, &test_revalidations())
        .await
        .expect("lookup");
    assert!(matches!(out, LookupOutcome::OnlyIfCachedMiss));
}

#[tokio::test]
async fn lookup_fetches_body_only_for_matching_vary_variant() {
    let mut req = make_get_request("/vary-body-fetch");
    req.headers_mut()
        .insert(ord("accept-language"), http::HeaderValue::from_static("ja"));
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let policy = policy();
    let namespace = super::util::cache_namespace(&policy, "default");
    let namespace = namespace.as_str();
    let primary = key.primary_hash();
    // Vary selector values use the byte-faithful encoding from the vary module
    // (absence `\x00` vs present `\x01` + joined values).
    let en_variant = crate::vary::representation_storage_key(&variant_storage_key(
        primary.as_str(),
        &[("accept-language".to_string(), "\u{1}en".to_string().into())],
    ));
    let ja_variant = crate::vary::representation_storage_key(&variant_storage_key(
        primary.as_str(),
        &[("accept-language".to_string(), "\u{1}ja".to_string().into())],
    ));
    let backend = Arc::new(MockBackend::new());
    let index = VariantIndex {
        search_path: None,
        variants: vec![en_variant.clone(), ja_variant.clone()],
    };
    backend
        .put(
            namespace,
            index_storage_key(primary.as_str()).as_str(),
            serde_json::to_vec(&index).expect("index").as_slice(),
            60,
        )
        .await
        .expect("put index");
    for (variant, lang, body) in [
        (en_variant.as_str(), "en", b"english".as_slice()),
        (ja_variant.as_str(), "ja", b"japanese".as_slice()),
    ] {
        let envelope = CachedResponseEnvelope {
            status: 200,
            headers: crate::types::CachedHeaders::from_pairs(vec![
                (
                    "cache-control".to_string(),
                    "public, max-age=60".to_string(),
                ),
                ("content-length".to_string(), body.len().to_string()),
            ]),
            body: CachedBody::from_bytes(bytes::Bytes::from(body.to_vec())),
            body_len: body.len() as u64,
            stored_at_ms: super::util::now_millis(),
            initial_age_secs: 0,
            response_delay_secs: 0,
            freshness_lifetime_secs: 60,
            vary_headers: vec!["accept-language".to_string()],
            vary_values: vec![("accept-language".to_string(), format!("\u{1}{lang}").into())],
            response_directives: Default::default(),
            date_is_origin: false,
            response_header_values: Default::default(),
        };
        backend
            .put(
                namespace,
                variant,
                encode_cached_response_metadata(&envelope)
                    .expect("metadata")
                    .as_slice(),
                60,
            )
            .await
            .expect("put metadata");
        backend
            .put(
                namespace,
                cache_body_storage_key(variant).as_str(),
                body,
                60,
            )
            .await
            .expect("put body");
    }

    let mut backends = HashMap::new();
    backends.insert("b".to_string(), backend.clone() as Arc<dyn CacheBackend>);
    let out = lookup(&req, &key, &policy, &backends, &test_revalidations())
        .await
        .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"japanese");

    let gets = backend.get_log();
    assert!(gets.contains(&MockBackend::key(namespace, en_variant.as_str())));
    assert!(gets.contains(&MockBackend::key(namespace, ja_variant.as_str())));
    assert!(
        !gets.contains(&MockBackend::key(
            namespace,
            cache_body_storage_key(en_variant.as_str()).as_str(),
        )),
        "non-matching variant body must not be fetched: {gets:?}"
    );
    assert!(gets.contains(&MockBackend::key(
        namespace,
        cache_body_storage_key(ja_variant.as_str()).as_str(),
    )));
}

#[tokio::test]
async fn head_lookup_reuses_get_cache_entry_without_body() {
    let req = make_get_request("/head-shared");
    let key = CacheRequestKey::for_lookup(&req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let _ = store_and_drain(
        &req,
        &key,
        &policy(),
        make_response(StatusCode::OK, "public, max-age=60", "hello"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    let mut head_req = make_head_request("/head-shared");
    head_req.headers_mut().insert(
        ord("cache-control"),
        http::HeaderValue::from_static("only-if-cached"),
    );
    let head_key = CacheRequestKey::for_lookup(&head_req, "http")
        .unwrap()
        .unwrap();

    // A pre-upgrade HEAD index must not hide the fresh GET representation.
    let backend = &backends["b"];
    let namespace = &super::util::cache_namespace(&policy(), "default");
    let get_index = backend
        .get_decoded_variant_index(namespace, &key.primary_index_storage_key_arc())
        .await
        .unwrap()
        .unwrap();
    let mut legacy = backend
        .get(namespace, &get_index.variants[0])
        .await
        .unwrap()
        .unwrap()
        .to_vec();
    legacy[crate::types::CACHE_METADATA_MAGIC.len() - 1] = 1;
    let variant = variant_storage_key(&head_key.primary_hash(), &[]);
    backend.put(namespace, &variant, &legacy, 60).await.unwrap();
    let index = VariantIndex {
        variants: vec![variant],
        search_path: None,
    };
    backend
        .put(
            namespace,
            &head_key.primary_index_storage_key_arc(),
            &serde_json::to_vec(&index).unwrap(),
            60,
        )
        .await
        .unwrap();

    let out = lookup(
        &head_req,
        &head_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("5")
    );
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert!(body.is_empty());
}

#[tokio::test]
async fn cached_head_hit_preserves_stored_representation_length() {
    let head_req = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::HEAD)
            .uri("http://example.com/head-length")
            .header(HOST, "example.com")
            .body(())
            .expect("head request"),
    );
    let head_key = CacheRequestKey::for_lookup(&head_req, "http")
        .expect("key")
        .expect("some key");
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "public, max-age=60")
        .header(CONTENT_LENGTH, "123")
        .header(ETAG, "\"v1\"")
        .body(Body::empty())
        .expect("response");
    let backends = backend_map();
    let _ = store_and_drain(
        &head_req,
        &head_key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    let out = lookup(
        &head_req,
        &head_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    assert_eq!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("123")
    );
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert!(body.is_empty());

    let conditional_req = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::HEAD)
            .uri("http://example.com/head-length")
            .header(HOST, "example.com")
            .header("if-none-match", "\"v1\"")
            .body(())
            .expect("conditional head request"),
    );
    let out = lookup(
        &conditional_req,
        &head_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("conditional lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit for conditional HEAD"),
    };
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        crate::tests::wire_headers(response.headers())
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("123")
    );
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert!(body.is_empty());
}

#[tokio::test]
async fn head_response_does_not_poison_get_cache_entry() {
    let head_req = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::HEAD)
            .uri("http://example.com/head-only")
            .header(HOST, "example.com")
            .body(())
            .expect("head request"),
    );
    let head_key = CacheRequestKey::for_lookup(&head_req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let _ = store_and_drain(
        &head_req,
        &head_key,
        &policy(),
        make_response(StatusCode::OK, "public, max-age=60", ""),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    let head_out = lookup(
        &head_req,
        &head_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("head lookup");
    assert!(matches!(head_out, LookupOutcome::Hit(_)));

    let get_req = make_get_request("/head-only");
    let get_key = CacheRequestKey::for_lookup(&get_req, "http")
        .expect("key")
        .expect("some key");
    let get_out = lookup(
        &get_req,
        &get_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("get lookup");
    assert!(matches!(get_out, LookupOutcome::Miss));
}

#[tokio::test]
async fn post_response_is_write_through_but_can_seed_get_when_content_location_matches() {
    let post_req = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("http://example.com/post-cache")
            .header(HOST, "example.com")
            .body(())
            .expect("request"),
    );
    let post_key = CacheRequestKey::for_lookup(&post_req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let mut response = make_response(StatusCode::OK, "public, max-age=60", "posted");
    response.headers_mut().insert(
        CONTENT_LOCATION,
        http::HeaderValue::from_static("/post-cache"),
    );
    let _ = store_and_drain(
        &post_req,
        &post_key,
        &policy(),
        response,
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    let post_out = lookup(
        &post_req,
        &post_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("post lookup");
    assert!(matches!(post_out, LookupOutcome::Miss));

    let get_req = make_get_request("/post-cache");
    let get_key = CacheRequestKey::for_lookup(&get_req, "http")
        .expect("key")
        .expect("some key");
    let out = lookup(
        &get_req,
        &get_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    let response = match out {
        LookupOutcome::Hit(response) => response,
        _ => panic!("expected cache hit"),
    };
    let body = qpx_http::body::to_bytes(response.into_head_and_body().1)
        .await
        .expect("body");
    assert_eq!(body.as_ref(), b"posted");
}

#[tokio::test]
async fn post_response_without_matching_content_location_is_not_stored() {
    let post_req = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(Method::POST)
            .uri("http://example.com/post-no-location")
            .header(HOST, "example.com")
            .body(())
            .expect("request"),
    );
    let post_key = CacheRequestKey::for_lookup(&post_req, "http")
        .expect("key")
        .expect("some key");
    let backends = backend_map();
    let _ = store_and_drain(
        &post_req,
        &post_key,
        &policy(),
        make_response(StatusCode::OK, "public, max-age=60", "posted"),
        CacheStoreTiming {
            response_delay_secs: 0,
            body_read_timeout: Duration::from_secs(1),
            request_collapse_guard: None,
        },
        &backends,
    )
    .await
    .expect("store");

    let get_req = make_get_request("/post-no-location");
    let get_key = CacheRequestKey::for_lookup(&get_req, "http")
        .expect("key")
        .expect("some key");
    let out = lookup(
        &get_req,
        &get_key,
        &policy(),
        &backends,
        &test_revalidations(),
    )
    .await
    .expect("lookup");
    assert!(matches!(out, LookupOutcome::Miss));
}
