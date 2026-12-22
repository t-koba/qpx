use super::{H3OriginEntry, H3PooledConnection, OriginKey};
use super::{h3_connection_expired, prune_expired_h3_connections};
use qpx_core::tls::UpstreamCertificateInfo;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Duration, Instant};

fn dummy_h3_connection(created_at: Instant) -> Arc<H3PooledConnection> {
    let (tx, _rx) = mpsc::channel(1);
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("loopback bind"))
        .expect("quinn client endpoint");
    Arc::new(H3PooledConnection {
        request_open_tx: tx,
        open_queue_depth: Arc::new(AtomicUsize::new(0)),
        open_queue_capacity: 128,
        inflight_streams: AtomicUsize::new(0),
        inflight_below_threshold: Notify::new(),
        origin_label: String::from("test"),
        created_at,
        upstream_cert: UpstreamCertificateInfo::default(),
        _endpoint: endpoint,
        driver: tokio::spawn(std::future::pending::<()>()),
        open_driver: tokio::spawn(std::future::pending::<()>()),
    })
}

fn test_origin_key() -> OriginKey {
    OriginKey {
        connect_authority: String::from("127.0.0.1:443"),
        server_name: String::from("example.test"),
        trust_key: None,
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
async fn h3_origin_checkout_prunes_age_expired_connection() {
    let key = test_origin_key();
    let mut connections: HashMap<OriginKey, H3OriginEntry> = HashMap::new();
    connections.insert(
        key.clone(),
        H3OriginEntry {
            connections: vec![
                dummy_h3_connection(Instant::now() - Duration::from_secs(60)),
                dummy_h3_connection(Instant::now()),
            ],
            cursor: 0,
        },
    );

    prune_expired_h3_connections(&mut connections, &key, Some(Duration::from_millis(50)));

    let entry = connections.get(&key).expect("fresh connection survives");
    assert_eq!(entry.connections.len(), 1);
    assert!(!h3_connection_expired(
        entry.connections[0].created_at,
        Some(Duration::from_millis(50))
    ));
}

#[tokio::test]
async fn h3_origin_checkout_keeps_fresh_connections_below_age_cap() {
    let key = test_origin_key();
    let mut connections: HashMap<OriginKey, H3OriginEntry> = HashMap::new();
    connections.insert(
        key.clone(),
        H3OriginEntry {
            connections: vec![dummy_h3_connection(Instant::now())],
            cursor: 0,
        },
    );

    prune_expired_h3_connections(&mut connections, &key, Some(Duration::from_secs(60)));

    assert_eq!(
        connections
            .get(&key)
            .expect("entry survives")
            .connections
            .len(),
        1
    );
}

#[tokio::test]
async fn h3_origin_checkout_uses_inflight_load_and_open_queue_capacity() {
    let conn = dummy_h3_connection(Instant::now());
    conn.open_queue_depth
        .store(127, std::sync::atomic::Ordering::Relaxed);
    conn.inflight_streams
        .store(63, std::sync::atomic::Ordering::Relaxed);
    let mut entry = H3OriginEntry {
        connections: vec![conn.clone()],
        cursor: 0,
    };

    assert!(Arc::ptr_eq(
        &entry
            .next_available(64)
            .expect("reserved-stream limit still has one slot"),
        &conn
    ));
    conn.inflight_streams
        .store(64, std::sync::atomic::Ordering::Relaxed);
    assert!(entry.next_available(64).is_none());

    conn.inflight_streams
        .store(127, std::sync::atomic::Ordering::Relaxed);
    assert!(Arc::ptr_eq(
        &entry
            .next_available(512)
            .expect("open-queue limit still has one slot"),
        &conn
    ));
    conn.inflight_streams
        .store(128, std::sync::atomic::Ordering::Relaxed);
    assert!(entry.next_available(512).is_none());
}

// Needs a runtime: dummy connections bind a real quinn UDP endpoint.
#[tokio::test]
async fn h3_saturated_wait_bound_is_min_of_checkout_and_age() {
    use super::super::h3_saturated_wait_duration;

    let now = Instant::now();
    let fresh = dummy_h3_connection(now);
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
    // A connection expiring before the checkout ends wakes at the age
    // boundary.
    let aging = dummy_h3_connection(now - Duration::from_millis(900));
    assert_eq!(
        h3_saturated_wait_duration(
            &aging,
            Some(Duration::from_secs(1)),
            now + Duration::from_secs(5),
            now,
        ),
        Duration::from_millis(100)
    );
    // An already-expired connection (or a spent checkout) waits zero.
    let expired = dummy_h3_connection(now - Duration::from_secs(60));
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
}

fn saturated_h3_connection(created_at: Instant) -> Arc<H3PooledConnection> {
    let conn = dummy_h3_connection(created_at);
    conn.inflight_streams
        .store(1, std::sync::atomic::Ordering::Relaxed);
    conn
}

async fn insert_h3_test_connection(
    pool: &super::super::H3OriginPool,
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
// Pre-fix the wait spans the whole checkout timeout and the checkout
// fails with saturation.
#[tokio::test]
async fn h3_origin_checkout_wakes_at_age_boundary_for_replacement() {
    use super::super::H3OriginPool;

    let pool = Arc::new(H3OriginPool::new());
    pool.set_limits(1, 1);
    pool.set_max_connection_age(Some(Duration::from_millis(1000)));
    let key = test_origin_key();
    // Expires ~200 ms after the test starts; stays saturated forever.
    let expiring = saturated_h3_connection(Instant::now() - Duration::from_millis(800));
    insert_h3_test_connection(&pool, &key, expiring).await;

    let started = Instant::now();
    let checkout = tokio::spawn({
        let pool = pool.clone();
        let key = key.clone();
        async move { pool.acquire(key, None, Duration::from_secs(15)).await }
    });
    // Replacement arrives while the waiter sleeps. It is saturated on
    // arrival so the first loop iteration still waits; it frees capacity
    // only after the aged-out connection's boundary has passed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let replacement = saturated_h3_connection(Instant::now());
    insert_h3_test_connection(&pool, &key, replacement.clone()).await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    replacement
        .inflight_streams
        .store(0, std::sync::atomic::Ordering::Relaxed);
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
}

// The age wake never extends the checkout: with no replacement the
// waiter still fails with saturation once the overall deadline passes.
#[tokio::test]
async fn h3_origin_checkout_honors_overall_timeout() {
    use super::super::H3OriginPool;

    let pool = H3OriginPool::new();
    pool.set_limits(1, 1);
    pool.set_max_connection_age(Some(Duration::from_secs(60)));
    let key = test_origin_key();
    insert_h3_test_connection(&pool, &key, saturated_h3_connection(Instant::now())).await;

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
}
