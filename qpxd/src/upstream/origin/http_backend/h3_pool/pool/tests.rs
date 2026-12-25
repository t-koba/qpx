use super::super::{H3OriginPool, H3PooledConnection, OriginKey, h3_connection_expired};
use super::{H3OriginEntry, prune_expired_h3_connections};
use qpx_core::tls::UpstreamCertificateInfo;
use qpx_h3::{ClientSession, Settings};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Duration, Instant};

/// Builds a pooled connection on a real loopback HTTP/3 session so pool
/// checkout/prune logic runs against the production connection type. The
/// loopback server tasks live in `tasks` for the duration of the test.
/// `age` is applied at construction completion, so handshake latency
/// never eats into a "fresh" connection's age budget.
async fn dummy_h3_connection(tasks: &mut JoinSet<()>, age: Duration) -> Arc<H3PooledConnection> {
    let (endpoint, connection, _rx) =
        crate::http3::qpx_stream::test_support::qpx_loopback(tasks, None)
            .await
            .expect("loopback connection");
    let session = ClientSession::new(
        endpoint.clone(),
        connection,
        Settings::default(),
        Duration::from_secs(5),
    )
    .await
    .expect("client session");
    Arc::new(H3PooledConnection {
        session,
        inflight_streams: AtomicUsize::new(0),
        inflight_below_threshold: Notify::new(),
        created_at: Instant::now() - age,
        upstream_cert: UpstreamCertificateInfo::default(),
        _endpoint: endpoint,
    })
}

fn test_origin_key() -> OriginKey {
    OriginKey {
        connect_authority: String::from("127.0.0.1:443"),
        connect_addrs: None,
        server_name: String::from("example.test"),
        trust_key: None,
        verify_upstream_cert: true,
    }
}

#[test]
fn h3_connection_expiry_matches_configured_age_cap() {
    let fresh = Instant::now();
    let old = Instant::now() - Duration::from_secs(60);
    assert!(!h3_connection_expired(fresh, None));
    assert!(!h3_connection_expired(old, None));
    assert!(!h3_connection_expired(fresh, Some(Duration::from_secs(60))));
    assert!(h3_connection_expired(old, Some(Duration::from_millis(50))));
}

#[tokio::test]
async fn h3_prune_expired_connections_removes_aged_out_and_keeps_fresh() {
    let mut tasks = JoinSet::new();
    let key = test_origin_key();
    let expired = dummy_h3_connection(&mut tasks, Duration::from_secs(60)).await;
    let fresh = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    let mut connections: HashMap<OriginKey, H3OriginEntry> = HashMap::new();
    connections.insert(
        key.clone(),
        H3OriginEntry {
            connections: vec![expired, fresh.clone()],
            cursor: 0,
        },
    );

    assert_eq!(
        prune_expired_h3_connections(&mut connections, &key, Some(Duration::from_millis(50))),
        1
    );

    let entry = connections.get(&key).expect("fresh connection survives");
    assert_eq!(entry.connections.len(), 1);
    assert!(Arc::ptr_eq(&entry.connections[0], &fresh));

    // A generous cap keeps the fresh connection.
    assert_eq!(
        prune_expired_h3_connections(&mut connections, &key, Some(Duration::from_secs(60))),
        0
    );
    assert_eq!(
        connections
            .get(&key)
            .expect("entry survives")
            .connections
            .len(),
        1
    );
    tasks.abort_all();
}

// Needs a runtime: dummy connections are real loopback HTTP/3 sessions.
#[tokio::test]
async fn h3_saturated_wait_bound_is_min_of_checkout_and_age() {
    use super::super::h3_saturated_wait_duration;

    let mut tasks = JoinSet::new();
    let fresh = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    let expired = dummy_h3_connection(&mut tasks, Duration::from_secs(60)).await;
    // Created last so its age is measured against `now` below.
    let aging = dummy_h3_connection(&mut tasks, Duration::from_millis(900)).await;
    let now = Instant::now();

    // Unset max age reduces to the remaining checkout timeout.
    assert_eq!(
        h3_saturated_wait_duration(&fresh, None, now + Duration::from_secs(5), now),
        Duration::from_secs(5)
    );
    // A fresh connection with a generous cap waits out the checkout.
    assert_eq!(
        h3_saturated_wait_duration(
            &fresh,
            Some(Duration::from_secs(60)),
            now + Duration::from_millis(200),
            now,
        ),
        Duration::from_millis(200)
    );
    // A connection expiring ~100 ms from now wakes at its age boundary,
    // not at the 5 s checkout deadline.
    let age_remaining = (aging.created_at + Duration::from_secs(1)).saturating_duration_since(now);
    assert!(age_remaining < Duration::from_millis(200));
    assert_eq!(
        h3_saturated_wait_duration(
            &aging,
            Some(Duration::from_secs(1)),
            now + Duration::from_secs(5),
            now,
        ),
        age_remaining
    );
    // An already-expired connection (or a spent checkout) waits zero.
    assert!(
        h3_saturated_wait_duration(
            &expired,
            Some(Duration::from_millis(50)),
            now + Duration::from_secs(5),
            now,
        )
        .is_zero()
    );
    assert!(
        h3_saturated_wait_duration(
            &fresh,
            Some(Duration::from_secs(60)),
            now - Duration::from_secs(1),
            now,
        )
        .is_zero()
    );
    tasks.abort_all();
}

fn saturated_h3_connection(conn: &Arc<H3PooledConnection>) {
    conn.inflight_streams.store(1, Ordering::Relaxed);
}

async fn insert_h3_test_connection(
    pool: &H3OriginPool,
    key: &OriginKey,
    conn: Arc<H3PooledConnection>,
) {
    let shard = pool.shard_for(key);
    let mut connections = shard.connections.lock().await;
    connections
        .entry(key.clone())
        .or_default()
        .connections
        .push(conn);
}

// A waiter stuck on a saturated connection whose age expires mid-wait
// must wake at the age boundary, prune it, and use a replacement that
// appears meanwhile — well before the overall checkout timeout.
#[tokio::test]
async fn h3_origin_checkout_wakes_at_age_boundary_for_replacement() {
    let mut tasks = JoinSet::new();
    let pool = Arc::new(H3OriginPool::new());
    pool.set_limits(1, 1);
    pool.set_max_connection_age(Some(Duration::from_millis(1000)));
    let key = test_origin_key();
    // Both connections are built up front (a real loopback handshake
    // takes as long as it takes); the expiring one is built last so it
    // expires ~200 ms after the checkout starts.
    let replacement = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    saturated_h3_connection(&replacement);
    let expiring = dummy_h3_connection(&mut tasks, Duration::from_millis(800)).await;
    saturated_h3_connection(&expiring);
    insert_h3_test_connection(&pool, &key, expiring).await;

    let started = Instant::now();
    let checkout = tokio::spawn({
        let pool = pool.clone();
        let key = key.clone();
        async move { pool.acquire(key, None, Duration::from_secs(15)).await }
    });
    // Replacement arrives while the waiter sleeps on the expiring
    // connection. It is saturated on arrival; it frees capacity only
    // after the aged-out connection's boundary has passed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    insert_h3_test_connection(&pool, &key, replacement.clone()).await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    replacement.inflight_streams.store(0, Ordering::Relaxed);
    replacement.inflight_below_threshold.notify_waiters();

    let acquired = tokio::time::timeout(Duration::from_secs(10), checkout)
        .await
        .expect("checkout must finish before the overall timeout")
        .expect("checkout task must not panic")
        .expect("waiter must wake at the age boundary and use the replacement");
    assert!(
        Arc::ptr_eq(&acquired, &replacement),
        "expired connection must be pruned, replacement checked out"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "age-bounded wake must not span the checkout timeout"
    );
    tasks.abort_all();
}

// The age wake never extends the checkout: with no replacement the
// waiter still fails with saturation once the overall deadline passes.
#[tokio::test]
async fn h3_origin_checkout_honors_overall_timeout() {
    let mut tasks = JoinSet::new();
    let pool = H3OriginPool::new();
    pool.set_limits(1, 1);
    pool.set_max_connection_age(Some(Duration::from_secs(60)));
    let key = test_origin_key();
    let saturated = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    saturated_h3_connection(&saturated);
    insert_h3_test_connection(&pool, &key, saturated).await;

    let started = Instant::now();
    let err = match pool.acquire(key, None, Duration::from_millis(300)).await {
        Ok(_) => panic!("saturated pool with no replacement must fail"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("saturated"),
        "unexpected checkout error: {err:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200),
        "checkout must wait out its budget, not fail instantly: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "overall timeout must still be honored: {elapsed:?}"
    );
    tasks.abort_all();
}

// A checkout reserves an inflight slot immediately, so a connection at its
// stream bound is not handed out again; releasing the guard frees capacity and
// wakes the waiting checkout.
#[tokio::test]
async fn h3_origin_checkout_counts_inflight_streams_and_releases_capacity() {
    use super::super::response::InflightStreamGuard;

    let mut tasks = JoinSet::new();
    let pool = Arc::new(H3OriginPool::new());
    pool.set_limits(1, 1);
    let key = test_origin_key();
    let conn = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    insert_h3_test_connection(&pool, &key, conn.clone()).await;

    let first = pool
        .acquire(key.clone(), None, Duration::from_secs(1))
        .await
        .expect("first checkout");
    assert!(Arc::ptr_eq(&first, &conn));
    assert_eq!(
        first.inflight_streams.load(Ordering::Relaxed),
        1,
        "checkout must reserve an inflight slot"
    );
    let guard = InflightStreamGuard::new(first);

    let second = {
        let pool = pool.clone();
        let key = key.clone();
        tokio::spawn(async move { pool.acquire(key, None, Duration::from_secs(5)).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !second.is_finished(),
        "a connection at its stream bound must not hand out another slot"
    );
    drop(guard);
    let second = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .expect("releasing capacity must wake the waiting checkout")
        .expect("checkout task must not panic")
        .expect("waiting checkout must acquire after release");
    assert!(Arc::ptr_eq(&second, &conn));
    assert_eq!(second.inflight_streams.load(Ordering::Relaxed), 1);
    drop(InflightStreamGuard::new(second));
    assert_eq!(conn.inflight_streams.load(Ordering::Relaxed), 0);
    tasks.abort_all();
}
