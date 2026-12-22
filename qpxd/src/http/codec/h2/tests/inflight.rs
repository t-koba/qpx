use super::*;

#[test]
fn inflight_counter_guard_releases_on_drop_and_transfers_once() {
    let counter = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(counter.clone()));
    assert_eq!(counter.load(Ordering::Relaxed), 1);

    let transferred = reservation;
    assert_eq!(counter.load(Ordering::Relaxed), 1);
    drop(transferred);
    assert_eq!(counter.load(Ordering::Relaxed), 0);

    {
        let _reservation = InflightCounterGuard::reserve(Some(counter.clone()));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }
    assert_eq!(counter.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn invalid_h2_response_releases_inflight_on_conversion_error() {
    // h2 accepts this final status on the wire, but qpx rejects its status class.
    let response = receive_h2_test_response(600, Some(Bytes::from_static(b"body"))).await;
    assert_eq!(response.status().as_u16(), 600);
    let inflight = Arc::new(AtomicUsize::new(3));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));
    assert_eq!(inflight.load(Ordering::Relaxed), 4);

    let result =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT);

    assert!(result.is_err(), "invalid final status must be rejected");
    assert_eq!(inflight.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn empty_h2_response_releases_inflight_immediately() {
    let response = receive_h2_test_response(204, None).await;
    let inflight = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));

    let converted =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT)
            .expect("convert response");

    assert!(converted.body().is_end_stream());
    assert_eq!(inflight.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn nonempty_h2_response_retains_inflight_until_body_drop() {
    let response = receive_h2_test_response(200, Some(Bytes::from_static(b"body"))).await;
    let inflight = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));

    let converted =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT)
            .expect("convert response");

    assert!(!converted.body().is_end_stream());
    assert_eq!(inflight.load(Ordering::Relaxed), 1);
    drop(converted);
    assert_eq!(inflight.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn nonempty_h2_response_releases_inflight_after_body_consumption() {
    let response = receive_h2_test_response(200, Some(Bytes::from_static(b"body"))).await;
    let inflight = Arc::new(AtomicUsize::new(0));
    let reservation = InflightCounterGuard::reserve(Some(inflight.clone()));

    let converted =
        h2_response_to_owner_with_inflight_and_timeout(response, reservation, H2_BODY_IDLE_TIMEOUT)
            .expect("convert response");

    assert_eq!(inflight.load(Ordering::Relaxed), 1);
    let bytes = to_bytes(converted.into_head_and_body().1)
        .await
        .expect("read body");
    assert_eq!(bytes.as_ref(), b"body");
    assert_eq!(inflight.load(Ordering::Relaxed), 0);
}
