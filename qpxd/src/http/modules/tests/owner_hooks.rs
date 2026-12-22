use super::*;

#[tokio::test]
async fn module_library_boundary_preserves_and_mutates_both_carriers() {
    use qpx_core::http_message::Response as OwnerResponse;
    for stage in [
        HttpModuleStage::DownstreamResponse,
        HttpModuleStage::UpstreamResponse,
    ] {
        for framing in framing_cases() {
            for abort_body in [false, true] {
                check_response_library_boundary::<Response<Body>>(
                    stage,
                    framing.clone(),
                    abort_body,
                )
                .await;
                check_response_library_boundary::<OwnerResponse<Body>>(
                    stage,
                    framing.clone(),
                    abort_body,
                )
                .await;
            }
        }
    }
}

#[tokio::test]
async fn owner_hooks_without_module_calls_preserve_metadata_and_apply_pending_headers() {
    use qpx_core::http_message::Response as OwnerResponse;

    for active in [false, true] {
        let mut execution = if active {
            HttpModuleExecution::new(
                Arc::new(CompiledHttpModuleChain::default()),
                module_test_context(),
            )
        } else {
            HttpModuleExecution::empty()
        };
        let mut response = Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .version(http::Version::HTTP_2)
            .header("x-duplicate", "first")
            .header("x-duplicate", "second")
            .header(http::header::CONTENT_LENGTH, "invalid")
            .header(http::header::CONTENT_LENGTH, "7")
            .body(Body::from("untouched"))
            .unwrap();
        response.extensions_mut().insert(42_usize);
        let response = OwnerResponse::from_http(response);
        let headers = response.headers().clone();
        // The explicit type proves that the hook returns the caller's carrier.
        let response: OwnerResponse<Body> = execution.on_upstream_response(response).await.unwrap();
        assert_eq!(response.headers(), &headers);
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.version(), http::Version::HTTP_2);
        assert_eq!(response.extensions().get::<usize>(), Some(&42));
        assert_eq!(
            body_bytes(response.into_head_and_body().1).await,
            "untouched"
        );
    }

    for active in [false, true] {
        let mut context = module_test_context();
        let mut value = HeaderValue::from_static("pending-invalid");
        value.set_sensitive(true);
        context.queue_response_header(http::header::CONTENT_LENGTH, value);
        let mut execution = if active {
            HttpModuleExecution::new(Arc::new(CompiledHttpModuleChain::default()), context)
        } else {
            HttpModuleExecution::empty()
        };
        let mut response = Response::new(Body::from("untouched"));
        for value in ["invalid", "7"] {
            response.headers_mut().append(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_static(value),
            );
        }
        let response = execution
            .prepare_downstream_response(OwnerResponse::from_http(response))
            .await
            .unwrap()
            .into_http_for_library();
        let values = response
            .headers()
            .get_all(http::header::CONTENT_LENGTH)
            .iter()
            .collect::<Vec<_>>();
        if active {
            assert_eq!(values.len(), 1);
            assert_eq!(values[0], "pending-invalid");
            assert!(values[0].is_sensitive());
        } else {
            assert_eq!(
                values,
                [
                    HeaderValue::from_static("invalid"),
                    HeaderValue::from_static("7")
                ]
                .iter()
                .collect::<Vec<_>>()
            );
        }
        assert_eq!(body_bytes(response.into_body()).await, "untouched");
    }
}

#[tokio::test]
async fn module_local_response_stays_owned_through_hooks_finalization_and_prepared_outcome() {
    use crate::http::dispatch::{
        DispatchAuditContext, ProxyKind, prepare_http_module_local_response,
    };
    use crate::http::pipeline::PrepareOutcome;
    use qpx_core::config::HeaderControl;
    use qpx_core::http_message::Response as OwnerResponse;
    use qpx_core::rules::CompiledHeaderControl;

    let control = CompiledHeaderControl::compile(
        &serde_yaml::from_str::<HeaderControl>(
            "response_set:\n  date: Thu, 01 Jan 1970 00:00:00 GMT\nresponse_regex_replace:\n- { header: x-pending, pattern: between, replace: route }",
        ).unwrap(),
    ).unwrap();
    for framing in framing_cases() {
        for method in [Method::GET, Method::HEAD] {
            let chain = boundary_chain(HttpModuleStage::DownstreamResponse, framing.clone());
            let mut context = module_test_context();
            context.queue_response_header(
                HeaderName::from_static("x-pending"),
                HeaderValue::from_static("initial-last"),
            );
            let mut execution = HttpModuleExecution::new(chain, context);
            let mut trailers = http::HeaderMap::new();
            trailers.append("x-trailer", HeaderValue::from_static("one"));
            trailers.append("x-trailer", HeaderValue::from_static("two"));
            let mut response = framing_response(
                &framing,
                Body::replay_chunks(vec![Bytes::from_static(b"payload")], Some(trailers)),
            );
            response
                .headers_mut()
                .insert("connection", HeaderValue::from_static("x-hop"));
            response
                .headers_mut()
                .insert("x-hop", HeaderValue::from_static("drop"));
            let audit = DispatchAuditContext::new(
                None,
                ProxyKind::Forward,
                None,
                "127.0.0.1:1234".parse().unwrap(),
                method.clone(),
                None,
                Default::default(),
            );
            let response: OwnerResponse<Body> = prepare_http_module_local_response(
                &mut execution,
                HttpModuleResponse::from_inner(response),
                &method,
                "qpx-test",
                Some(&control),
                &audit,
            )
            .await
            .unwrap();
            let outcome: PrepareOutcome<()> = PrepareOutcome::Response(Box::new(response));
            let PrepareOutcome::Response(mut response) = outcome else {
                panic!("lost local response")
            };
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            assert_eq!(response.version(), http::Version::HTTP_2);
            assert_eq!(response.extensions().get::<usize>(), Some(&1));
            assert_eq!(
                response
                    .headers()
                    .get(&"x-pending".try_into().unwrap())
                    .unwrap(),
                "route"
            );
            assert!(
                !response
                    .headers()
                    .contains_key(&"x-hop".try_into().unwrap())
            );
            assert_eq!(
                response.headers().get(&"via".try_into().unwrap()).unwrap(),
                "2 qpx-test"
            );
            // The final hook's invalid/sensitive framing is not silently parsed or canonicalized.
            assert!(response.headers().declared_content_length().is_err());
            let duplicate = response
                .headers()
                .get_all(&"x-duplicate".try_into().unwrap())
                .map(|value| (value.as_bytes(), value.is_sensitive()))
                .collect::<Vec<_>>();
            assert_eq!(
                duplicate,
                vec![(b"first".as_slice(), false), (b"\x80last".as_slice(), true)]
            );
            if method == Method::HEAD {
                assert!(response.body_mut().data().await.is_none());
                assert!(response.body_mut().trailers().await.unwrap().is_none());
            } else {
                assert_eq!(
                    response.body_mut().data().await.unwrap().unwrap(),
                    "payload"
                );
                assert!(response.body_mut().data().await.is_none());
                let trailers = response.body_mut().trailers().await.unwrap().unwrap();
                assert_eq!(
                    trailers.get_all("x-trailer").iter().collect::<Vec<_>>(),
                    vec!["one", "two"]
                );
            }
            // A test-only library egress observes the exact stored framing, after the owned stages.
            let raw = (*response).into_http_for_library();
            let fields = raw
                .headers()
                .get_all(http::header::CONTENT_LENGTH)
                .iter()
                .map(|value| (value.as_bytes(), value.is_sensitive()))
                .collect::<Vec<_>>();
            assert_eq!(fields, vec![(b"final-invalid".as_slice(), true)]);
        }
    }
}

#[tokio::test]
async fn websocket_owner_preserves_extensions_and_headers_through_both_module_hooks() {
    use crate::http::protocol::l7::finalize_response_with_headers_in_place;
    use qpx_core::http_message::Response as OwnerResponse;

    let mut context = module_test_context();
    context.queue_response_header(
        HeaderName::from_static("x-pending"),
        HeaderValue::from_static("module"),
    );
    let mut execution =
        HttpModuleExecution::new(Arc::new(CompiledHttpModuleChain::default()), context);
    let mut raw = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        .header("x-duplicate", "first")
        .header("x-duplicate", "second")
        .body(Body::empty())
        .unwrap();
    raw.extensions_mut().insert(42_usize);
    let response = OwnerResponse::from_http(raw);
    let response: OwnerResponse<Body> = execution.on_upstream_response(response).await.unwrap();
    let mut response: OwnerResponse<Body> = execution
        .prepare_downstream_response(response)
        .await
        .unwrap();
    let control = qpx_core::rules::CompiledHeaderControl::compile(
        &serde_yaml::from_str(
            "response_regex_replace:\n- { header: x-pending, pattern: module, replace: route }",
        )
        .unwrap(),
    )
    .unwrap();
    let version = response.version();
    finalize_response_with_headers_in_place(
        &Method::GET,
        version,
        "qpx-test",
        &mut response,
        Some(&control),
        true,
    );
    execution.on_logging(Some(response.status()), None).await;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(response.version(), http::Version::HTTP_11);
    assert_eq!(response.extensions().get::<usize>(), Some(&42));
    for (name, value) in [
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ("x-pending", "route"),
    ] {
        assert_eq!(
            response.headers().get(&name.try_into().unwrap()).unwrap(),
            value
        );
    }
    assert_eq!(
        response
            .headers()
            .get_all(&"x-duplicate".try_into().unwrap())
            .map(|v| v.as_bytes())
            .collect::<Vec<_>>(),
        [b"first".as_slice(), b"second".as_slice()]
    );
    assert!(body_bytes(response.into_head_and_body().1).await.is_empty());
}

#[tokio::test]
async fn owner_response_envelope_and_carrier_preserve_metadata_and_body_trust() {
    use super::super::execution::ModuleResponseCarrier;
    use qpx_core::http_message::Response as OwnerResponse;
    for framing in framing_cases() {
        let marker = Arc::new(17_usize);
        let mut raw = Response::new(
            Body::from("payload")
                .mark_trailers_sanitized()
                .mark_read_timeout_enforced(),
        );
        *raw.status_mut() = StatusCode::PARTIAL_CONTENT;
        *raw.version_mut() = http::Version::HTTP_2;
        raw.extensions_mut().insert(marker.clone());
        for value in framing {
            let mut value = HeaderValue::from_static(value);
            value.set_sensitive(true);
            raw.headers_mut()
                .append(http::header::CONTENT_LENGTH, value);
        }
        let mut opaque = HeaderValue::from_bytes(b"\x80opaque").unwrap();
        opaque.set_sensitive(true);
        raw.headers_mut().append("x-opaque", opaque);
        raw.headers_mut()
            .append("x-opaque", HeaderValue::from_static("second"));
        let owner = OwnerResponse::from_http(raw);
        let expected = owner.headers().clone();
        let wrapped = HttpModuleResponse::from_owner(owner.into_module_response());
        assert_eq!(wrapped.as_view().status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(wrapped.as_view().version(), http::Version::HTTP_2);
        let owner = OwnerResponse::from_module_response(wrapped.into_owner());
        assert_eq!(owner.headers(), &expected);
        assert!(Arc::ptr_eq(
            owner.extensions().get::<Arc<usize>>().unwrap(),
            &marker
        ));
        assert!(owner.body().trailers_are_sanitized());
        assert!(owner.body().read_timeout_is_enforced());
        assert_eq!(body_bytes(owner.into_head_and_body().1).await, "payload");
    }
}
