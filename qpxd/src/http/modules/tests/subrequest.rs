use super::*;

#[test]
fn subrequest_template_render_applies_modifiers() {
    let ctx = module_test_context();
    let cases = [
        (
            "urlquery",
            "https://example.com/a/b?x=1&y=two",
            None,
            "http://127.0.0.1/check?path={request.path:urlquery}&q={request.query:urlquery}",
            "http://127.0.0.1/check?path=%2Fa%2Fb&q=x%3D1%26y%3Dtwo",
        ),
        (
            "pathsegment, header, host and identity",
            "https://example.com/a/b?token=a%2Fb",
            Some(("x-request-id", "req-1")),
            "http://{request.host:host}/u/{identity.user:pathsegment}/{request.path:pathsegment}?token={request.query.token:urlquery}&rid={request.header.X-Request-Id:header}&sni={request.sni:host}",
            "http://example.com/u/alice/%2Fa%2Fb?token=a%2Fb&rid=req-1&sni=example.com",
        ),
    ];
    for (name, uri, header, template, expected) in cases {
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        if let Some((header, value)) = header {
            builder = builder.header(header, value);
        }
        let req = OwnerRequest::from_http(builder.body(Body::empty()).expect("request"));
        let request = HttpModuleRequestView::from_request(&req);
        let template = compile_template(template).expect("template");
        assert_eq!(
            render_template(&template, &request, &ctx).expect("rendered"),
            expected,
            "{name}"
        );
    }
}

#[test]
fn subrequest_template_rejects_invalid_placeholders_and_values() {
    for (template, expected) in [
        (
            "http://127.0.0.1/check?path={request.path}",
            "must include an explicit modifier",
        ),
        (
            "http://example.com/{request.path:raw}",
            "raw template expansion",
        ),
        (
            "http://example.com/{request.path:html}",
            "unknown template placeholder modifier",
        ),
    ] {
        let err = compile_template(template).expect_err("template should be rejected");
        assert!(err.to_string().contains(expected), "{template}: {err}");
    }

    let ctx = module_test_context();
    for (template, host, tab_header, expected) in [
        (
            "http://{request.host:host}/check",
            Some("bad/host"),
            false,
            "template host value",
        ),
        (
            "{request.header.x-request-id:header}",
            None,
            true,
            "control character",
        ),
    ] {
        let mut builder = Request::builder().uri(if host.is_some() {
            "/"
        } else {
            "https://example.com/"
        });
        if let Some(host) = host {
            builder = builder.header(HOST, host);
        }
        let mut req = OwnerRequest::from_http(builder.body(Body::empty()).expect("request"));
        if tab_header {
            req.headers_mut().insert(
                OrdinaryHeaderName::try_from(HeaderName::from_static("x-request-id")).unwrap(),
                HeaderValue::from_bytes(b"ok\tbad").expect("header"),
            );
        }
        let request = HttpModuleRequestView::from_request(&req);
        let compiled = compile_template(template).expect("template");
        let err = render_template(&compiled, &request, &ctx).expect_err("render should fail");
        assert!(err.to_string().contains(expected), "{template}: {err}");
    }
}

#[tokio::test]
async fn subrequest_rejects_unsafe_configuration_target_and_redirect() {
    let mut cfg = subrequest_config("http://auth.example.com/check");
    cfg.allowed_hosts.clear();
    let err = match SubrequestModule::new(cfg) {
        Ok(_) => panic!("allowlist should be required"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("allowed_hosts must not be empty"));

    let module =
        SubrequestModule::new(subrequest_config("http://evil.example.com/check")).expect("module");
    let err = match module.validate_url("http://evil.example.com/check") {
        Ok(_) => panic!("host should be rejected"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("URL host is not allowed"));

    let module =
        SubrequestModule::new(subrequest_config("http://auth.example.com/check")).expect("module");
    let response = Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, "http://127.0.0.1/admin")
        .body(Body::empty())
        .expect("response");
    let err = match module
        .validate_redirect_location(response.headers().get(LOCATION), Duration::from_secs(1))
        .await
    {
        Ok(_) => panic!("private redirect should be rejected"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("private IP"));
}

#[test]
fn owned_subrequest_passes_only_first_occurrence_then_applies_configured_replacements() {
    use http::header::CONTENT_LENGTH;

    let ctx = module_test_context();
    let mut req = OwnerRequest::new(Body::empty());
    let octets = HeaderName::from_static("x-octets");
    {
        let mut module = HttpModuleRequest::new(&mut req);
        module.set_header(
            octets.clone(),
            HeaderValue::from_bytes(b"first-\x80").unwrap(),
        );
        module.append_header(octets.clone(), HeaderValue::from_static("second"));
        module.set_header(CONTENT_LENGTH, HeaderValue::from_static(" 007 "));
        module.append_header(CONTENT_LENGTH, HeaderValue::from_static("9"));
    }
    let mut config = subrequest_config("https://auth.example.com/check");
    config.pass_headers = vec![
        "x-octets".into(),
        "content-length".into(),
        "x-absent".into(),
    ];
    let module = SubrequestModule::new(config.clone()).unwrap();
    let subrequest = module
        .build_subrequest(&ctx, &HttpModuleRequestView::from_request(&req))
        .unwrap();
    assert_eq!(
        subrequest.headers().declared_content_length().unwrap(),
        Some(7)
    );
    let values: Vec<_> = subrequest
        .headers()
        .get_all(&OrdinaryHeaderName::try_from(octets.clone()).unwrap())
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(values, [b"first-\x80".as_slice()]);
    let template = compile_template("{request.header.content-length:urlquery}").unwrap();
    assert_eq!(
        render_template(
            &template,
            &HttpModuleRequestView::from_request(&subrequest),
            &ctx
        )
        .unwrap(),
        "%20007%20"
    );
    assert!(
        !HttpModuleRequestView::from_request(&subrequest)
            .has_header(&HeaderName::from_static("x-absent"))
    );

    config
        .request_headers
        .insert("x-octets".into(), "replaced".into());
    config
        .request_headers
        .insert("content-length".into(), "0".into());
    let module = SubrequestModule::new(config).unwrap();
    let subrequest = module
        .build_subrequest(&ctx, &HttpModuleRequestView::from_request(&req))
        .unwrap();
    assert_eq!(
        subrequest.headers().declared_content_length().unwrap(),
        Some(0)
    );
    assert_eq!(
        subrequest
            .headers()
            .get(&OrdinaryHeaderName::try_from(octets).unwrap())
            .unwrap(),
        "replaced"
    );
    // Construction does not mutate or resolve the source's conflicting declaration.
    assert!(req.headers().declared_content_length().is_err());
}
