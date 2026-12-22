use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[tokio::test]
async fn only_one_leader_per_key_concurrently() {
    let flight = Arc::new(SingleFlight::<String>::new());
    let leaders = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let flight = Arc::clone(&flight);
        let leaders = Arc::clone(&leaders);
        handles.push(tokio::spawn(async move {
            match flight.join(&"k".to_string()).await {
                FlightRole::Leader(guard) => {
                    leaders.fetch_add(1, Ordering::SeqCst);
                    // Hold leadership briefly so the others observe a follower role.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    guard.finish().await;
                }
                FlightRole::Follower(notified) => {
                    let _ = tokio::time::timeout(Duration::from_secs(1), notified).await;
                }
            }
        }));
    }
    for h in handles {
        h.await.expect("task");
    }
    assert_eq!(leaders.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn leader_is_available_again_after_finish() {
    let flight = SingleFlight::<u32>::new();
    match flight.join(&1).await {
        FlightRole::Leader(guard) => guard.finish().await,
        FlightRole::Follower(_) => panic!("first caller must be leader"),
    }
    // After finish, the key is free, so the next caller is a leader again.
    assert!(matches!(flight.join(&1).await, FlightRole::Leader(_)));
}

#[tokio::test]
async fn dropping_guard_releases_the_key() {
    let flight = SingleFlight::<u32>::new();
    {
        let FlightRole::Leader(_guard) = flight.join(&7).await else {
            panic!("first caller must be leader");
        };
        // _guard dropped here without finish(); drop spawns async cleanup.
    }
    // Give the spawned cleanup task a chance to run.
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(matches!(flight.join(&7).await, FlightRole::Leader(_)));
}

/// A follower must observe the leader's completion even when the leader
/// finishes before the follower starts awaiting its wait — the race that
/// occurred when callers constructed `notified()` after `join` returned.
#[tokio::test]
async fn followers_woken_when_leader_finishes_before_they_wait() {
    let flight = SingleFlight::<u32>::new();
    let guard = match flight.join(&1).await {
        FlightRole::Leader(g) => g,
        FlightRole::Follower(_) => panic!("first caller must be leader"),
    };
    let f1 = match flight.join(&1).await {
        FlightRole::Follower(n) => n,
        FlightRole::Leader(_) => panic!("expected follower"),
    };
    let f2 = match flight.join(&1).await {
        FlightRole::Follower(n) => n,
        FlightRole::Leader(_) => panic!("expected follower"),
    };
    // Leader broadcasts after join returned the followers' wait futures.
    guard.finish().await;
    tokio::time::timeout(Duration::from_millis(100), f1)
        .await
        .expect("first follower missed the wakeup");
    tokio::time::timeout(Duration::from_millis(100), f2)
        .await
        .expect("second follower missed the wakeup");
}

#[tokio::test]
async fn distinct_keys_are_independent_leaders() {
    let flight = SingleFlight::<u32>::new();
    let a = flight.join(&1).await;
    let b = flight.join(&2).await;
    assert!(matches!(a, FlightRole::Leader(_)));
    assert!(matches!(b, FlightRole::Leader(_)));
}

#[tokio::test(start_paused = true)]
async fn canceling_pending_finish_releases_key_and_wakes_follower() {
    let flight = SingleFlight::<u32>::new();
    let FlightRole::Leader(leader) = flight.join(&1).await else {
        panic!("expected leader");
    };
    let FlightRole::Follower(follower) = flight.join(&1).await else {
        panic!("expected follower");
    };

    let held = flight.inflight.lock().await;
    let mut finish = Box::pin(leader.finish());
    assert!(futures_util::poll!(finish.as_mut()).is_pending());
    drop(finish);
    drop(held);

    tokio::time::timeout(Duration::from_secs(1), follower)
        .await
        .expect("canceled finish must wake its follower");
    let FlightRole::Leader(next) = flight.join(&1).await else {
        panic!("canceled finish must release its key");
    };
    next.finish().await;
}

#[tokio::test]
async fn followers_receive_finished_value_only_when_published() {
    let flight = SingleFlight::<u32, u32>::new();
    let leader = match flight.join(&1).await {
        FlightRole::Leader(guard) => guard,
        FlightRole::Follower(_) => panic!("expected leader"),
    };
    let follower = match flight.join(&1).await {
        FlightRole::Follower(future) => future,
        FlightRole::Leader(_) => panic!("expected follower"),
    };
    leader.finish_with(42).await;
    let value = tokio::time::timeout(Duration::from_millis(100), follower)
        .await
        .expect("follower must wake")
        .expect("leader must publish value");
    assert_eq!(*value, 42);

    let leader = match flight.join(&2).await {
        FlightRole::Leader(guard) => guard,
        FlightRole::Follower(_) => panic!("expected leader"),
    };
    let follower = match flight.join(&2).await {
        FlightRole::Follower(future) => future,
        FlightRole::Leader(_) => panic!("expected follower"),
    };
    leader.finish().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), follower)
            .await
            .expect("follower must wake")
            .is_none(),
        "plain finish must not publish a value"
    );
}
