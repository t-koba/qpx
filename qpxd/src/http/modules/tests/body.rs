use super::*;

#[tokio::test]
async fn module_body_reentry_preserves_an_observed_stream_error() {
    use super::super::HttpModuleResponse;

    let (mut sender, body) = super::super::Body::channel_with_capacity(2);
    sender
        .send_data(Bytes::from_static(b"partial"))
        .await
        .expect("queue partial data");
    sender.abort();

    let mut response = HttpModuleResponse::new(StatusCode::OK, body);
    let mut body = response.take_body();
    assert!(matches!(
        body.next_frame().await,
        Some(Ok(super::super::BodyFrame::Data(data))) if data.as_ref() == b"partial"
    ));
    let observed = body
        .next_frame()
        .await
        .expect("stream error")
        .expect_err("aborted stream");
    assert_eq!(observed.to_string(), "body aborted");

    response.set_body(body);
    let mut response = response.into_owner().into_http_for_library();
    finalize_get(&mut response);
    let preserved = response
        .body_mut()
        .data()
        .await
        .expect("finalized stream error")
        .expect_err("error must not become successful EOF");
    assert_eq!(preserved.to_string(), observed.to_string());
    assert!(response.body_mut().data().await.is_none());
}

#[tokio::test]
async fn module_body_paths_are_sanitized_by_finalization() {
    use super::super::{Body as ModuleBody, HttpModuleRequest, HttpModuleResponse};

    let replay = || ModuleBody::replay_chunks(module_test_chunks(), Some(module_test_trailers()));
    let replay_map = || Body::replay_chunks(module_test_chunks(), Some(module_test_trailer_map()));
    // Explicit and forwarded trailers are sanitized at finalization; asserted
    // transport trust is not laundered by module body moves or wrapping.
    for body in [
        replay(),
        {
            let mut input = replay();
            let (mut sender, out) = ModuleBody::channel_with_capacity(3);
            while let Some(frame) = input.next_frame().await {
                sender.send_frame(frame.unwrap()).await.unwrap();
            }
            drop(sender);
            out
        },
        {
            let mut request = OwnerRequest::new(replay_map().mark_trailers_sanitized());
            let mut request = HttpModuleRequest::new(&mut request);
            let body = request.take_body();
            request.set_body(body);
            assert!(!request.as_owner().body().trailers_are_sanitized());
            request.take_body()
        },
        {
            let raw = replay_map().mark_trailers_sanitized();
            let mut response = HttpModuleResponse::from_inner(hyper::Response::new(raw));
            let body = response.take_body();
            response.set_body(body);
            assert!(!response.as_owner_mut().body().trailers_are_sanitized());
            response.take_body()
        },
        ModuleBody::wrap(replay_map().mark_trailers_sanitized()),
    ] {
        assert_module_finalized_trailers(HttpModuleResponse::new(StatusCode::OK, body)).await;
    }
}

#[test]
fn module_body_bridge_preserves_transport_markers_and_resources_until_drop() {
    let raw = Body::from("trusted")
        .mark_trailers_sanitized()
        .mark_read_timeout_enforced();
    let mut response = super::super::HttpModuleResponse::from_inner(hyper::Response::new(raw));
    response.set_status(StatusCode::CREATED);
    let response = response.into_owner().into_http_for_library();
    assert!(response.body().trailers_are_sanitized());
    assert!(response.body().read_timeout_is_enforced());

    let mut response = super::super::HttpModuleResponse::from_inner(response);
    let body = response.take_body();
    response.set_body(body);
    let response = response.into_owner().into_http_for_library();
    assert!(!response.body().trailers_are_sanitized());
    assert!(response.body().read_timeout_is_enforced());

    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Resource(Arc<AtomicUsize>);
    impl Drop for Resource {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let drops = Arc::new(AtomicUsize::new(0));
    let mut body = Body::from("resource");
    body.retain_resource(Resource(drops.clone()));
    let mut response = super::super::HttpModuleResponse::from_inner(hyper::Response::new(body));
    let body = response.take_body();
    response.set_body(body);
    let response = response.into_owner().into_http_for_library();
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    drop(response);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn module_body_finalization_preserves_idle_timeout_and_abort() {
    use super::super::{Body as ModuleBody, HttpModuleResponse};
    use std::future::Future as _;
    use std::task::{Context, Poll, Waker};

    let (mut sender, body) = ModuleBody::channel_with_capacity(1);
    let mut response = HttpModuleResponse::new(StatusCode::OK, body)
        .into_owner()
        .into_http_for_library();
    finalize_get(&mut response);
    let mut read = Box::pin(response.body_mut().data());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(read.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(std::time::Duration::from_secs(31)).await;
    assert!(matches!(
        read.as_mut().poll(&mut cx),
        Poll::Ready(Some(Err(_)))
    ));
    drop(read);
    drop(response);
    assert!(sender.is_closed());
    assert!(sender.send_data(Bytes::new()).await.is_err());

    let (mut sender, body) = ModuleBody::channel();
    sender.abort();
    let mut response = HttpModuleResponse::new(StatusCode::OK, body)
        .into_owner()
        .into_http_for_library();
    finalize_get(&mut response);
    assert_eq!(
        response
            .body_mut()
            .data()
            .await
            .unwrap()
            .unwrap_err()
            .to_string(),
        "body aborted"
    );
}
