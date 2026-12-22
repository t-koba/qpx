use super::*;

#[test]
fn inflight_guard_releases_on_explicit_release() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
    let guard = endpoint.try_hold_inflight(Default::default()).unwrap();
    assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 1);
    guard.release();
    assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 0);
}

#[test]
fn inflight_guard_releases_on_drop() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
    {
        let _guard = endpoint.try_hold_inflight(Default::default()).unwrap();
        assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 1);
    }
    assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn inflight_guard_releases_on_task_abort() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
    let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn({
        let endpoint = endpoint.clone();
        async move {
            let _guard = endpoint.try_hold_inflight(Default::default()).unwrap();
            let _ = held_tx.send(());
            std::future::pending::<()>().await;
        }
    });
    held_rx.await.expect("guard held");
    assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 1);
    task.abort();
    let _ = task.await;
    assert_eq!(endpoint.inflight.load(Ordering::Relaxed), 0);
}
