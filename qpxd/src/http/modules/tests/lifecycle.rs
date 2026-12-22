use super::*;

#[tokio::test]
async fn module_chain_allocates_context_only_for_applicable_requests_and_empty_is_identity() {
    let runtime = module_test_runtime();
    let state = runtime.state();
    let chain = Arc::new(CompiledHttpModuleChain::default());
    let mut execution = chain.start(
        &state,
        test_session_init(crate::http::dispatch::ProxyKind::Reverse),
    );
    let mut request = OwnerRequest::from_http(
        Request::builder()
            .uri("https://example.com/resource")
            .body(Body::empty())
            .expect("request"),
    );
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::from("body"))
        .expect("response");

    assert!(!execution.has_context());
    assert!(matches!(
        execution
            .on_request_headers(&mut request)
            .await
            .expect("request headers"),
        RequestHeadersOutcome::Continue
    ));
    let response = execution
        .on_upstream_response(response)
        .await
        .expect("upstream response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_bytes(response.into_body()).await, "body");

    let configs: Vec<HttpModuleConfig> = serde_yaml::from_str(
        r#"
- type: cache_purge
  settings:
    methods: [PURGE]
    require_identity: false
- type: response_compression
  settings:
    content_types: [application/octet-stream]
    gzip: false
    brotli: false
    zstd: false
"#,
    )
    .expect("module configs");
    let chain = compile_http_modules(&configs, &default_http_module_registry()).expect("chain");
    let init = || test_session_init(crate::http::dispatch::ProxyKind::Reverse);
    for (name, request, applies) in [
        (
            "ordinary request",
            Request::builder()
                .method(Method::GET)
                .uri("http://example.com/resource")
                .body(Body::empty())
                .expect("ordinary request"),
            false,
        ),
        (
            "compression disabled",
            Request::builder()
                .method(Method::GET)
                .uri("http://example.com/resource")
                .header(http::header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .expect("compression request"),
            false,
        ),
        (
            "purge applies",
            Request::builder()
                .method("PURGE")
                .uri("http://example.com/resource")
                .body(Body::empty())
                .expect("purge request"),
            true,
        ),
    ] {
        let request = OwnerRequest::from_http(request);
        assert_eq!(
            chain
                .start_for_request(&state, &request, init)
                .has_context(),
            applies,
            "{name}"
        );
    }
}

#[test]
fn cache_request_key_adapts_live_and_frozen_requests() {
    fn build_request(method: &str, uri: &str, host: Option<&str>) -> OwnerRequest<Body> {
        let mut builder = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).expect("method"))
            .uri(uri);
        if let Some(host) = host {
            builder = builder.header(HOST, host);
        }
        OwnerRequest::from_http(builder.body(Body::empty()).expect("request"))
    }
    fn want(
        method: &str,
        scheme: &str,
        authority: &str,
        path: &str,
    ) -> (String, String, String, String) {
        (
            method.to_string(),
            scheme.to_string(),
            authority.to_string(),
            path.to_string(),
        )
    }
    fn check(
        request: &OwnerRequest<Body>,
        scheme: Option<&str>,
        policy: Option<qpx_core::config::CachePolicyConfig>,
        expected: Option<(String, String, String, String)>,
    ) {
        let live_ctx = cache_test_context(policy.clone(), scheme);
        let live = HttpModuleRequestView::from_request(request);
        assert_eq!(
            live_ctx
                .cache_request_key(&live)
                .expect("live key")
                .map(|key| cache_key_parts(&key)),
            expected
        );
        let mut frozen_ctx = cache_test_context(policy, scheme);
        assert!(frozen_ctx.sync_frozen_request(request));
        let frozen = frozen_ctx.frozen_request().expect("frozen");
        assert_eq!(
            frozen_ctx
                .cache_request_key(&frozen)
                .expect("frozen key")
                .map(|key| cache_key_parts(&key)),
            expected
        );
    }
    let policy = crate::test_util::cache_test_policy();

    // The adapter forwards the method, target and first Host value to qpxd-cache,
    // whose own tests own authority normalization.
    check(
        &build_request(
            "GET",
            "http://example.com/resource?x=1",
            Some("conflicting.example"),
        ),
        Some("http"),
        Some(policy.clone()),
        Some(want("GET", "http", "example.com", "/resource?x=1")),
    );
    check(
        &build_request("HEAD", "/resource", Some("Example.COM:80")),
        Some("http"),
        Some(policy.clone()),
        Some(want("HEAD", "http", "example.com", "/resource")),
    );
    for host in [None, Some("")] {
        check(
            &build_request("GET", "/resource", host),
            Some("http"),
            Some(policy.clone()),
            None,
        );
    }
    let mut unreadable_host = build_request("GET", "/resource", None);
    unreadable_host.headers_mut().insert(
        OrdinaryHeaderName::try_from(HOST).unwrap(),
        HeaderValue::from_bytes(b"\x80").expect("obs-text host"),
    );
    check(&unreadable_host, Some("http"), Some(policy.clone()), None);
    check(
        &build_request("GET", "http://example.com/resource", None),
        Some("http"),
        None,
        None,
    );
    let err = cache_test_context(Some(policy.clone()), None)
        .cache_request_key(&HttpModuleRequestView::from_request(&build_request(
            "GET",
            "http://example.com/resource",
            None,
        )))
        .expect_err("missing scheme");
    assert!(err.to_string().contains("missing default scheme"));

    // A frozen snapshot keeps the key it was built from after the owner changes.
    let mut ctx = cache_test_context(Some(policy), Some("https"));
    let mut request = build_request("GET", "/before?q=1", Some("before.example:443"));
    assert!(ctx.sync_frozen_request(&request));
    let before = {
        let frozen = ctx.frozen_request().expect("frozen");
        ctx.cache_request_key(&frozen)
            .expect("frozen key")
            .expect("some key")
    };
    *request.method_mut() = Method::HEAD;
    *request.uri_mut() = "/after?x=2".parse().expect("updated URI");
    request.headers_mut().insert(
        OrdinaryHeaderName::try_from(HOST).unwrap(),
        HeaderValue::from_static("after.example:8443"),
    );
    let after = ctx
        .cache_request_key(&HttpModuleRequestView::from_request(&request))
        .expect("live key")
        .expect("some key");
    assert_eq!(
        cache_key_parts(&before),
        want("GET", "https", "before.example", "/before?q=1")
    );
    assert_eq!(
        cache_key_parts(&after),
        want("HEAD", "https", "after.example:8443", "/after?x=2")
    );
    let frozen_after = {
        let frozen = ctx.frozen_request().expect("frozen");
        ctx.cache_request_key(&frozen)
            .expect("frozen key after mutation")
            .expect("some frozen key")
    };
    assert_eq!(cache_key_parts(&before), cache_key_parts(&frozen_after));
}
