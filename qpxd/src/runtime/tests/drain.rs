use super::*;
use std::time::Duration;

#[tokio::test]
async fn swap_tracks_every_connection_semaphore_generation() {
    let mut config = base_config();
    config.runtime.max_concurrent_connections = 2;
    let runtime = Runtime::new(config.clone()).expect("runtime");
    assert_eq!(runtime.connection_drain_snapshot().len(), 1);
    assert!(runtime.connection_drain_idle());

    // A pre-reload connection holds a permit from the initial generation.
    let held = runtime
        .state()
        .connection_semaphore
        .clone()
        .acquire_owned()
        .await
        .expect("hold old permit");
    assert!(!runtime.connection_drain_idle());

    // Simulate a live acceptor: the accept loops clone their generation's
    // semaphore once and retain it for their whole lifetime, so a connection
    // accepted after the reload still takes its permit from the old
    // semaphore even while that semaphore looks idle.
    let acceptor = runtime.state().connection_semaphore.clone();

    // Simulate an in-place reload with a changed connection limit.
    let mut reloaded = config.clone();
    reloaded.runtime.max_concurrent_connections = 3;
    let new_state = RuntimeState::build(reloaded).expect("reloaded state");
    runtime.swap(new_state);

    // Each generation keeps its own limit for its remaining holders. The
    // snapshot clones below are scoped so they are dropped before the next
    // swap: they would otherwise inflate the strong counts observed by the
    // swap-time prune predicate.
    {
        let snapshot = runtime.connection_drain_snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].max_permits, 2);
        assert_eq!(snapshot[1].max_permits, 3);
    }
    assert!(!runtime.connection_drain_idle());
    // The real drain surface times out while the old permit is held: before
    // the registry, the fresh full semaphore would have reported idle here.
    assert!(
        !crate::server::sets::wait_for_connection_drain(&runtime, Some(Duration::from_millis(200)))
            .await,
        "drain must wait for the pre-reload permit"
    );

    drop(held);
    assert!(runtime.connection_drain_idle());
    assert!(
        crate::server::sets::wait_for_connection_drain(&runtime, Some(Duration::from_secs(5)))
            .await,
        "drain completes once all generations are idle"
    );

    // A further swap must NOT prune the old generation while the acceptor
    // clone is still alive: it looks idle but can still admit new permits.
    // (The middle generation, which nothing but the registry ever referenced,
    // is pruned here as unreferenced.)
    let third = RuntimeState::build(config.clone()).expect("third state");
    runtime.swap(third);
    {
        let snapshot = runtime.connection_drain_snapshot();
        assert_eq!(snapshot.len(), 2);
        assert_eq!(snapshot[0].max_permits, 2);
        assert_eq!(snapshot[1].max_permits, 2);
    }

    // Once the acceptor clone is gone, the next swap prunes the old
    // generation, so the registry cannot grow without bound across reloads
    // with no held connections and no live holders of older generations.
    drop(acceptor);
    let fourth = RuntimeState::build(config.clone()).expect("fourth state");
    runtime.swap(fourth);
    {
        let snapshot = runtime.connection_drain_snapshot();
        assert_eq!(snapshot.len(), 1);
    }
}
