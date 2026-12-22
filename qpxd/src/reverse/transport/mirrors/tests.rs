use super::*;
use http::header::CONTENT_LENGTH;

fn request_with_content_length(value: &str) -> OwnerRequest<Body> {
    OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/")
            .header(CONTENT_LENGTH, value)
            .body(Body::empty())
            .expect("request"),
    )
}

#[test]
fn templateable_request_reads_the_declared_length_through_the_owner() {
    // A comma list of equal members is one length, so such a request can
    // be mirrored.
    let listed = request_with_content_length("16, 16");
    assert!(request_is_templateable(&listed, 16));

    // A declared length within the threshold can be mirrored.
    let within = request_with_content_length("16");
    assert!(request_is_templateable(&within, 16));

    // A declared length beyond the threshold cannot.
    let beyond = request_with_content_length("17");
    assert!(!request_is_templateable(&beyond, 16));

    // A request without a declaration is one without a body on HTTP/1.1.
    let plain = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("http://example.test/")
            .body(Body::empty())
            .expect("request"),
    );
    assert!(request_is_templateable(&plain, 16));
}

#[test]
fn templateable_request_refuses_a_signed_content_length() {
    // The owner's grammar has no signed member, so the declaration names
    // no length and the request is not one that can be safely buffered.
    let signed = request_with_content_length("+16");
    assert!(!request_is_templateable(&signed, 16));
}

#[tokio::test]
async fn buffered_mirror_respects_target_body_cap() {
    use crate::reverse::router::SelectedMirrorTarget;
    use bytes::Bytes;
    use std::sync::atomic::Ordering;

    let request = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, "4")
            .body(Body::replay(Bytes::from_static(b"body"), None))
            .expect("request"),
    );
    let template = super::super::request_template::ReverseRequestTemplate::from_request(
        request,
        16,
        Duration::from_secs(1),
    )
    .await
    .expect("template");
    let endpoint = Arc::new(UpstreamEndpoint::new("http://mirror-over-cap.test".into()));
    let mirrors = vec![SelectedMirrorTarget {
        upstream: endpoint.clone(),
        max_mirror_body_bytes: Some(3),
    }];

    dispatch_mirrors(
        Arc::new(crate::pool::PoolRegistry::new()),
        &template,
        mirrors,
        Duration::from_secs(1),
        HealthCheckRuntime::from_config(None),
        EndpointLifecycleRuntime::default(),
        None,
        "test",
    );
    assert_eq!(
        endpoint.inflight.load(Ordering::Relaxed),
        0,
        "over-cap mirror must not be scheduled"
    );
}

#[tokio::test]
async fn saturated_mirror_is_not_scheduled() {
    use crate::reverse::router::SelectedMirrorTarget;
    use bytes::Bytes;
    use std::sync::atomic::Ordering;

    let request = OwnerRequest::from_http(
        http::Request::builder()
            .method(http::Method::PUT)
            .uri("http://example.test/upload")
            .header(CONTENT_LENGTH, "4")
            .body(Body::replay(Bytes::from_static(b"body"), None))
            .expect("request"),
    );
    let template = super::super::request_template::ReverseRequestTemplate::from_request(
        request,
        16,
        Duration::from_secs(1),
    )
    .await
    .expect("template");
    // Unique target: the permit map is process-global, so this entry
    // must not collide with other tests.
    let endpoint = Arc::new(UpstreamEndpoint::new("http://saturated-mirror.test".into()));
    let pools = Arc::new(crate::pool::PoolRegistry::new());

    let mut held = Vec::with_capacity(MIRROR_MAX_INFLIGHT_PER_ENDPOINT);
    for _ in 0..MIRROR_MAX_INFLIGHT_PER_ENDPOINT {
        held.push(try_acquire_mirror_permit(&endpoint).expect("permit below saturation"));
    }

    dispatch_mirrors(
        pools.clone(),
        &template,
        vec![SelectedMirrorTarget {
            upstream: endpoint.clone(),
            max_mirror_body_bytes: None,
        }],
        Duration::from_secs(1),
        HealthCheckRuntime::from_config(None),
        EndpointLifecycleRuntime::default(),
        None,
        "test",
    );
    assert_eq!(
        endpoint.inflight.load(Ordering::Relaxed),
        0,
        "saturated buffered mirror must not be scheduled"
    );
}

#[test]
fn templateable_request_refuses_conflicting_content_lengths() {
    let conflicting = request_with_content_length("16, 17");
    assert!(!request_is_templateable(&conflicting, 16));
}
