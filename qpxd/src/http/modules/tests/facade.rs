use super::*;

#[test]
fn frozen_request_snapshot_tracks_owner_and_facade_mutations() {
    let mut ctx = module_test_context();
    let mut req = OwnerRequest::from_http(
        Request::builder()
            .uri("https://example.com/resource?x=1")
            .header(HOST, "example.com")
            .body(Body::empty())
            .expect("request"),
    );

    assert!(ctx.sync_frozen_request(&req));
    assert!(!ctx.sync_frozen_request(&req));

    req.headers_mut().insert(
        OrdinaryHeaderName::try_from(HeaderName::from_static("x-module")).unwrap(),
        HeaderValue::from_static("changed"),
    );
    assert!(ctx.sync_frozen_request(&req));
    let frozen = ctx.frozen_request().expect("frozen request");
    let template = compile_template("{request.header.X-Module:header}").expect("template");
    assert_eq!(
        render_template(&template, &frozen, &ctx).expect("rendered"),
        "changed"
    );

    {
        let mut facade = HttpModuleRequest::new(&mut req);
        facade.set_method(Method::POST);
        facade.set_header(
            HeaderName::from_static("x-event"),
            HeaderValue::from_static("1"),
        );
    }
    assert!(ctx.sync_frozen_request(&req));
    let frozen = ctx.frozen_request().expect("frozen");
    assert_eq!(frozen.method(), Method::POST);
    assert!(frozen.has_header(&HeaderName::from_static("x-event")));
}

#[test]
fn predicate_probe_module_uses_semantic_views() {
    use super::super::HttpModuleResponseView;
    let module = PredicateProbeModule;
    let req = predicate_request(true);
    let view = HttpModuleRequestView::from_request(&req);
    assert!(module.applies_to_request_headers(&view));
    assert!(!module.is_inactive_for_request(&view));

    let plain = predicate_request(false);
    let plain_view = HttpModuleRequestView::from_request(&plain);
    assert!(!module.applies_to_request_headers(&plain_view));
    assert!(module.is_inactive_for_request(&plain_view));

    let mut ctx = module_test_context();
    assert!(ctx.sync_frozen_request(&req));
    let frozen = ctx.frozen_request().expect("frozen request");
    assert!(module.applies_to_request_headers(&frozen));
    assert!(!module.is_inactive_for_request(&frozen));

    let response = predicate_response(true);
    let response_view = HttpModuleResponseView::from_response(&response);
    assert!(module.applies_to_downstream_response(&ctx, &response_view));

    let missing = predicate_response(false);
    let missing_view = HttpModuleResponseView::from_response(&missing);
    assert!(!module.applies_to_downstream_response(&ctx, &missing_view));
}

#[test]
fn event_facade_header_mutations_preserve_order_and_obs_text_bytes() {
    use super::super::{HttpModuleRequest, HttpModuleResponse, RequestHeadersOutcome};
    use http::HeaderName;

    fn string_values(headers: &qpx_core::http_message::Headers, name: &HeaderName) -> Vec<String> {
        headers
            .get_all(&OrdinaryHeaderName::try_from(name.clone()).unwrap())
            .map(|value| value.to_str().expect("value").to_owned())
            .collect()
    }

    let raw = Response::builder()
        .status(StatusCode::OK)
        .header("x-first", "1")
        .header("x-second", "2")
        .body(Body::empty())
        .expect("response");
    let mut response = HttpModuleResponse::from_inner(raw);

    response.set_header(
        HeaderName::from_static("x-event"),
        HeaderValue::from_static("one"),
    );
    response.append_header(
        HeaderName::from_static("x-event"),
        HeaderValue::from_static("two"),
    );
    assert_eq!(
        string_values(
            response.as_owner_mut().headers(),
            &HeaderName::from_static("x-event")
        ),
        ["one", "two"]
    );

    // Replacing collapses duplicates while preserving other headers.
    response.set_header(
        HeaderName::from_static("x-event"),
        HeaderValue::from_static("three"),
    );
    assert_eq!(
        string_values(
            response.as_owner_mut().headers(),
            &HeaderName::from_static("x-event")
        ),
        ["three"]
    );
    assert!(response.has_header(&HeaderName::from_static("x-first")));
    assert!(response.has_header(&HeaderName::from_static("x-second")));

    assert!(response.remove_header(&HeaderName::from_static("x-event")));
    assert!(!response.has_header(&HeaderName::from_static("x-event")));

    // Short-circuit keeps the Box shape and the mutated headers.
    response.set_header(
        HeaderName::from_static("x-short"),
        HeaderValue::from_static("1"),
    );
    response.set_status(StatusCode::FORBIDDEN);
    let outcome = RequestHeadersOutcome::Respond(Box::new(response));
    let RequestHeadersOutcome::Respond(boxed) = outcome else {
        panic!("expected respond");
    };
    assert_eq!(boxed.status(), StatusCode::FORBIDDEN);
    assert!(boxed.has_header(&HeaderName::from_static("x-short")));

    let name = HeaderName::from_static("x-octets");
    let first = b"first-\x80\xff";
    let second = b"second-\xfe\x81";
    let mut request = OwnerRequest::new(Body::empty());
    {
        let mut facade = HttpModuleRequest::new(&mut request);
        facade.set_header(
            name.clone(),
            HeaderValue::from_bytes(first).expect("valid obs-text"),
        );
        facade.append_header(
            name.clone(),
            HeaderValue::from_bytes(second).expect("valid obs-text"),
        );
    }
    let values: Vec<_> = request
        .headers()
        .get_all(&OrdinaryHeaderName::try_from(name.clone()).unwrap())
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(values, vec![first.as_slice(), second.as_slice()]);

    let mut response = HttpModuleResponse::new(StatusCode::OK, super::super::Body::empty());
    response.set_header(
        name.clone(),
        HeaderValue::from_bytes(first).expect("valid obs-text"),
    );
    response.append_header(
        name.clone(),
        HeaderValue::from_bytes(second).expect("valid obs-text"),
    );
    let raw = response.into_owner().into_http_for_library();
    let values: Vec<_> = raw
        .headers()
        .get_all(&name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(values, vec![first.as_slice(), second.as_slice()]);
}

#[tokio::test]
async fn event_facade_body_moves_round_trip() {
    use super::super::{HttpModuleRequest, HttpModuleResponse};

    let mut response =
        HttpModuleResponse::new(StatusCode::OK, super::super::Body::from("downstream"));
    let body = response.take_body();
    assert_eq!(
        body.to_bytes().await.expect("bytes").as_ref(),
        b"downstream"
    );
    // take_body leaves an empty body behind.
    assert_eq!(
        response
            .take_body()
            .to_bytes()
            .await
            .expect("bytes")
            .as_ref(),
        b""
    );
    response.set_body(super::super::Body::from("again"));
    assert_eq!(
        response
            .take_body()
            .to_bytes()
            .await
            .expect("bytes")
            .as_ref(),
        b"again"
    );

    let mut req = OwnerRequest::from_http(
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/resource")
            .body(Body::from("upstream"))
            .expect("request"),
    );
    let mut facade = HttpModuleRequest::new(&mut req);
    assert_eq!(facade.method(), Method::GET);
    facade.set_method(Method::POST);
    assert_eq!(facade.method(), Method::POST);
    facade.set_header(
        HeaderName::from_static("x-event"),
        HeaderValue::from_static("1"),
    );
    assert!(facade.has_header(&HeaderName::from_static("x-event")));
    let body = facade.take_body();
    assert_eq!(body.to_bytes().await.expect("bytes").as_ref(), b"upstream");
    facade.set_body(super::super::Body::from("replaced"));
    assert_eq!(
        facade.take_body().to_bytes().await.expect("bytes").as_ref(),
        b"replaced"
    );

    let (mut sender, body) = super::super::Body::channel_with_capacity(1);
    let mut response = HttpModuleResponse::new(StatusCode::OK, super::super::Body::empty());
    response.set_body(body);
    let body = response.take_body();

    let producer = tokio::spawn(async move {
        sender.send_data(Bytes::from_static(b"first")).await?;
        sender.send_data(Bytes::from_static(b"second")).await?;
        Ok::<(), super::super::BodyError>(())
    });
    let bytes = body.to_bytes().await.expect("stream bytes");
    producer.await.expect("producer task").expect("send chunks");
    assert_eq!(bytes.as_ref(), b"firstsecond");
}
