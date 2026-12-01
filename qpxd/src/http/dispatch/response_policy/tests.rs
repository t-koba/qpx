use super::*;
use crate::http::dispatch::{DispatchOutcome, ProxyKind};
use crate::http::local_response::build_local_response;
use crate::http::modules::HttpModuleExecution;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt as _, StreamBody};
use qpx_core::config::{
    HeaderControl, HttpResponseEffectsConfig, HttpResponseRuleConfig, LocalResponseConfig,
    MatchConfig, RpcMatchConfig,
};
use qpx_core::http_message::OrdinaryHeaderName;
use qpx_core::prefilter::MatchPrefilterContext;
use qpx_http::body::BodyError;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[tokio::test]
async fn local_response_policy_output_is_owned_and_preserves_finalization_and_streams() {
    let headers = Arc::new(
        CompiledHeaderControl::compile(&HeaderControl {
            response_set: [("x-policy".into(), "applied".into())].into(),
            ..Default::default()
        })
        .unwrap(),
    );
    for (method, status, abort) in [
        (Method::GET, 202, false),
        (Method::GET, 202, true),
        (Method::HEAD, 202, false),
        (Method::GET, 204, false),
    ] {
        let mut response = build_local_response(&LocalResponseConfig {
            status,
            body: "payload".into(),
            content_type: Some("text/plain".into()),
            headers: [("content-length".into(), "0007".into())].into(),
            rpc: None,
        })
        .unwrap();
        response.extensions_mut().insert(42_usize);
        response.headers_mut().append(
            OrdinaryHeaderName::try_from("x-duplicate").unwrap(),
            HeaderValue::from_static("first"),
        );
        let mut sensitive = HeaderValue::from_bytes(b"\x80last").unwrap();
        sensitive.set_sensitive(true);
        response.headers_mut().append(
            OrdinaryHeaderName::try_from("x-duplicate").unwrap(),
            sensitive,
        );
        // Finalization must still remove Connection-nominated fields.
        response.headers_mut().insert(
            OrdinaryHeaderName::try_from("connection").unwrap(),
            HeaderValue::from_static("x-hop"),
        );
        response.headers_mut().insert(
            OrdinaryHeaderName::try_from("x-hop").unwrap(),
            HeaderValue::from_static("remove"),
        );
        *response.body_mut() = if abort {
            let (mut sender, body) = Body::channel();
            sender.abort();
            body
        } else {
            let mut trailers = http::HeaderMap::new();
            trailers.append("x-trailer", HeaderValue::from_static("one"));
            trailers.append("x-trailer", HeaderValue::from_static("two"));
            trailers.insert("connection", HeaderValue::from_static("remove"));
            Body::replay_chunks(vec![Bytes::from_static(b"payload")], Some(trailers))
        };
        let audit = DispatchAuditContext::new(
            None,
            ProxyKind::Forward,
            None,
            "127.0.0.1:1234".parse().unwrap(),
            method.clone(),
            None,
            Default::default(),
        );
        let mut modules = HttpModuleExecution::Empty;
        let outcome = ListenerResponsePolicyDecision::LocalResponse {
            response,
            headers: Some(headers.clone()),
            policy_tags: vec!["local".into()],
        }
        .apply_dispatch_transform(DispatchResponseTransformContext {
            http_modules: &mut modules,
            audit: &audit,
            local_response_outcome: DispatchOutcome::ResponseLocalResponse,
            request_method: &method,
            request_version: Version::HTTP_11,
            proxy_name: "qpx-test",
        })
        .await
        .unwrap();
        let DispatchResponsePolicyOutcome::Response(mut response) = outcome else {
            panic!("expected owned local response");
        };
        // This type assertion also guards against moving the import back to callers.
        let _: &OwnerResponse<Body> = &response;
        assert_eq!(response.status(), StatusCode::from_u16(status).unwrap());
        assert_eq!(response.extensions().get::<usize>(), Some(&42));
        assert_eq!(
            response
                .headers()
                .get(&OrdinaryHeaderName::try_from("x-policy").unwrap())
                .unwrap(),
            "applied"
        );
        assert_eq!(
            response
                .headers()
                .get(&OrdinaryHeaderName::try_from("via").unwrap())
                .unwrap(),
            "1.1 qpx-test"
        );
        assert!(
            response
                .headers()
                .get(&OrdinaryHeaderName::try_from("date").unwrap())
                .is_some()
        );
        assert!(
            !response
                .headers()
                .contains_key(&OrdinaryHeaderName::try_from("x-hop").unwrap())
        );
        let duplicates = response
            .headers()
            .get_all(&OrdinaryHeaderName::try_from("x-duplicate").unwrap())
            .collect::<Vec<_>>();
        assert_eq!(duplicates.len(), 2);
        assert_eq!(duplicates[0], "first");
        assert_eq!(duplicates[1].as_bytes(), b"\x80last");
        assert!(duplicates[1].is_sensitive());
        if method == Method::HEAD || status == 204 {
            assert!(response.body_mut().frame().await.is_none());
            assert_eq!(
                response.headers().declared_content_length().unwrap(),
                if method == Method::HEAD {
                    Some(7)
                } else {
                    None
                }
            );
        } else if abort {
            assert_eq!(
                response
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap_err()
                    .to_string(),
                "body aborted"
            );
        } else {
            assert_eq!(
                response
                    .body_mut()
                    .frame()
                    .await
                    .unwrap()
                    .unwrap()
                    .into_data()
                    .unwrap(),
                "payload"
            );
            let trailers = response
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_trailers()
                .unwrap();
            assert_eq!(
                trailers
                    .get_all("x-trailer")
                    .iter()
                    .map(|v| v.as_bytes())
                    .collect::<Vec<_>>(),
                [b"one", b"two"]
            );
            assert!(!trailers.contains_key("connection"));
            assert!(response.body_mut().frame().await.is_none());
        }
    }
}

fn tracked_response(
    incremental: &[&str],
    length: Option<u64>,
) -> (OwnerResponse<Body>, Arc<AtomicBool>) {
    let polled = Arc::new(AtomicBool::new(false));
    let marker = polled.clone();
    let stream = futures_util::stream::once(async move {
        marker.store(true, Ordering::Relaxed);
        Ok::<_, BodyError>(Frame::data(Bytes::from_static(b"body")))
    });
    let mut response = OwnerResponse::new(Body::wrap(StreamBody::new(stream)));
    for value in incremental {
        response.headers_mut().append(
            OrdinaryHeaderName::try_from("incremental").unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    if let Some(length) = length {
        response
            .headers_mut()
            .set_content_length_value(HeaderValue::from(length));
    }
    (response, polled)
}

fn tagged_rule(tag: &str, matcher: MatchConfig) -> HttpResponseRuleConfig {
    HttpResponseRuleConfig {
        name: tag.into(),
        r#match: Some(matcher),
        effects: HttpResponseEffectsConfig {
            tags: vec![tag.into()],
            ..Default::default()
        },
    }
}

fn size_rule(size: &str) -> MatchConfig {
    MatchConfig {
        response_size: vec![size.into()],
        ..Default::default()
    }
}

fn body_rule() -> MatchConfig {
    MatchConfig {
        rpc: Some(RpcMatchConfig {
            status: vec!["14".into()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn dispatch_with_rules(
    response: OwnerResponse<Body>,
    rules: &[HttpResponseRuleConfig],
    method: &Method,
    force_body: bool,
) -> DispatchResponsePolicyOutcome {
    let engine = HttpResponseRuleEngine::new(rules).unwrap().unwrap();
    let audit = DispatchAuditContext::new(
        None,
        ProxyKind::Forward,
        None,
        "127.0.0.1:1234".parse().unwrap(),
        method.clone(),
        None,
        Default::default(),
    );
    apply_dispatch_response_policy(DispatchResponsePolicyInput {
        response,
        engine: Some(&engine),
        candidates: engine.candidate_profile(MatchPrefilterContext {
            method: Some(method.as_str()),
            dst_port: None,
            src_ip: None,
            host: None,
            sni: None,
            path: None,
        }),
        rule_context: RuleMatchContext {
            method: Some(method.as_str()),
            ..Default::default()
        },
        headers: None,
        request_rpc: None,
        body_observation: ResponseBodyObservationLimits {
            max_body_bytes: 16,
            read_timeout: Duration::from_secs(1),
            force_body,
        },
        http_modules: &mut HttpModuleExecution::Empty,
        audit: &audit,
        local_response_outcome: DispatchOutcome::ResponseLocalResponse,
        request_method: method,
        request_version: Version::HTTP_2,
        proxy_name: "edge.test",
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn incremental_response_policy_refuses_before_polling() {
    for (matcher, length, method, force_body) in [
        (size_rule(">=1"), None, Method::GET, false),
        (body_rule(), Some(4), Method::GET, false),
        (size_rule(">=1"), None, Method::HEAD, true),
    ] {
        let (response, polled) = tracked_response(&["?1"], length);
        let outcome = dispatch_with_rules(
            response,
            &[tagged_rule("observe", matcher)],
            &method,
            force_body,
        )
        .await;
        assert!(
            !polled.load(Ordering::Relaxed),
            "upstream body polled before refusal"
        );
        let DispatchResponsePolicyOutcome::Response(mut response) = outcome else {
            panic!("expected local refusal");
        };
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        for (name, expected) in [
            ("proxy-status", "edge.test;error=incremental_refused"),
            ("via", "2 edge.test"),
        ] {
            assert_eq!(
                response
                    .headers()
                    .get(&OrdinaryHeaderName::try_from(name).unwrap())
                    .unwrap(),
                expected
            );
        }
        if method == Method::HEAD {
            assert!(response.body_mut().frame().await.is_none());
        }
    }
}

#[tokio::test]
async fn incremental_response_with_header_only_policy_stays_streaming() {
    let rules = [tagged_rule(
        "status",
        MatchConfig {
            response_status: vec!["200".into()],
            ..Default::default()
        },
    )];
    let (response, polled) = tracked_response(&["?1"], None);
    let outcome = dispatch_with_rules(response, &rules, &Method::GET, false).await;
    assert!(!polled.load(Ordering::Relaxed));
    let DispatchResponsePolicyOutcome::Continue {
        mut response,
        policy_tags,
        ..
    } = outcome
    else {
        panic!("expected a streaming response");
    };
    assert_eq!(policy_tags, ["status"]);
    assert_eq!(
        response.body_mut().collect().await.unwrap().to_bytes(),
        "body"
    );
    assert!(polled.load(Ordering::Relaxed));
}

#[tokio::test]
async fn incremental_response_policy_streams_through_known_size_rule() {
    let mut excluded = body_rule();
    excluded.response_size = vec![">4".into()];
    let rules = [
        tagged_rule("excluded", excluded),
        tagged_rule("known-size", size_rule("4")),
        tagged_rule("later", body_rule()),
    ];
    let (response, polled) = tracked_response(&["?1"], Some(4));
    let outcome = dispatch_with_rules(response, &rules, &Method::GET, false).await;
    assert!(!polled.load(Ordering::Relaxed));
    let DispatchResponsePolicyOutcome::Continue {
        mut response,
        policy_tags,
        ..
    } = outcome
    else {
        panic!("expected streaming response");
    };
    assert_eq!(policy_tags, ["known-size"]);
    assert_eq!(
        response
            .headers()
            .get(&OrdinaryHeaderName::try_from("incremental").unwrap())
            .unwrap(),
        "?1"
    );
    assert_eq!(
        response.body_mut().collect().await.unwrap().to_bytes(),
        "body"
    );
    assert!(polled.load(Ordering::Relaxed));
}

#[tokio::test]
async fn incremental_response_policy_ignores_absent_false_invalid_and_repeated_fields() {
    let rules = [tagged_rule("measured", size_rule("4"))];
    for values in [&[][..], &["?0"], &["1"], &["?1,"], &["?1", "?1"]] {
        let (response, polled) = tracked_response(values, None);
        let outcome = dispatch_with_rules(response, &rules, &Method::GET, false).await;
        let DispatchResponsePolicyOutcome::Continue { policy_tags, .. } = outcome else {
            panic!("unexpected refusal for {values:?}");
        };
        assert!(polled.load(Ordering::Relaxed));
        assert_eq!(policy_tags, ["measured"]);
    }
}
