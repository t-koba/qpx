use crate::http::body::observation::*;
use http::HeaderValue;
use qpx_core::http_message::OrdinaryHeaderName;

#[test]
fn request_observation_refuses_incremental_only_when_buffering_is_needed() {
    let size_only = RequestObservationPlan {
        needs_size: true,
        ..RequestObservationPlan::default()
    };
    let body_inspection = RequestObservationPlan {
        needs_body: true,
        ..RequestObservationPlan::default()
    };
    let (_sender, body) = Body::channel();
    let mut request = Request::new(body);
    let incremental = OrdinaryHeaderName::try_from("incremental").unwrap();
    assert!(!size_only.refuses_incremental(&request));
    for value in ["?0", "?2"] {
        request
            .headers_mut()
            .insert(incremental.clone(), HeaderValue::from_static(value));
        assert!(
            !size_only.refuses_incremental(&request),
            "Incremental: {value}"
        );
    }
    let (_sender, body) = Body::channel();
    let mut repeated = Request::new(body);
    repeated
        .headers_mut()
        .append(incremental.clone(), HeaderValue::from_static("?1"));
    repeated
        .headers_mut()
        .append(incremental.clone(), HeaderValue::from_static("?0"));
    assert!(!size_only.refuses_incremental(&repeated));
    request
        .headers_mut()
        .insert(incremental.clone(), HeaderValue::from_static("?1"));
    assert!(size_only.refuses_incremental(&request));
    assert!(body_inspection.refuses_incremental(&request));
    request.headers_mut().set_content_length(4);
    assert!(!size_only.refuses_incremental(&request));
    assert!(body_inspection.refuses_incremental(&request));

    let mut empty_request = Request::new(Body::empty());
    empty_request
        .headers_mut()
        .insert(incremental, HeaderValue::from_static("?1"));
    assert!(!size_only.refuses_incremental(&empty_request));
    assert!(!body_inspection.refuses_incremental(&empty_request));
}

#[test]
fn late_request_observation_only_runs_when_context_is_missing() {
    let requirements = CandidateRequestObservationRequirements {
        needs_body: true,
        needs_rpc: true,
        ..CandidateRequestObservationRequirements::default()
    };
    let (_sender, body) = Body::channel();
    let request = Request::new(body);
    assert!(
        RequestObservationPlan::for_missing_requirements(requirements, false, false)
            .requires_buffering(&request)
    );
    assert!(
        !RequestObservationPlan::for_missing_requirements(requirements, true, true)
            .requires_buffering(&request)
    );
}

#[test]
fn request_body_reason_prefers_guard_when_rpc_only_matcher_is_present() {
    let mut plan =
        RequestObservationPlan::from_requirements(CandidateRequestObservationRequirements {
            needs_rpc: true,
            ..CandidateRequestObservationRequirements::default()
        });

    plan.include_body_with_reason(true, "http_guard.body");

    assert!(plan.needs_body);
    assert!(plan.needs_rpc);
    assert_eq!(plan.request_body_reason(), "http_guard.body");
}

#[test]
fn rpc_body_requirement_keeps_rpc_body_reason() {
    let plan = RequestObservationPlan::from_requirements(CandidateRequestObservationRequirements {
        needs_body: true,
        needs_rpc: true,
        ..CandidateRequestObservationRequirements::default()
    });

    assert_eq!(plan.request_body_reason(), "rpc.body");
}

#[test]
fn response_rpc_body_requirement_keeps_rpc_response_reason() {
    let mut plan = ResponseObservationPlan::default();
    plan.include_body_with_reason(true, "rpc.response_body");

    assert_eq!(plan.response_body_reason(), "rpc.response_body");
}
