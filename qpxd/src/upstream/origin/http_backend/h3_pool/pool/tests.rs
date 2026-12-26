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
    pool.pooled_connection_count.fetch_add(1, Ordering::Relaxed);
    super::super::metrics::connection_opened();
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
    let pool = H3OriginPool::new();
    pool.set_limits(1, 1);
    pool.set_max_connection_age(Some(Duration::from_secs(2)));
    let key = test_origin_key();
    let mut replacement = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    let expiring = dummy_h3_connection(&mut tasks, Duration::from_secs(1)).await;
    tokio::time::pause();
    let expiry = expiring.created_at + Duration::from_secs(2);
    saturated_h3_connection(&expiring);
    insert_h3_test_connection(&pool, &key, expiring).await;
    let checkout = pool.acquire(key.clone(), None, Duration::from_secs(10));
    tokio::pin!(checkout);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut checkout)
            .await
            .is_err()
    );
    Arc::get_mut(&mut replacement).unwrap().created_at = Instant::now();
    insert_h3_test_connection(&pool, &key, replacement.clone()).await;
    let acquired = tokio::time::timeout(Duration::from_secs(1), checkout)
        .await
        .expect("wake on expiry")
        .expect("replacement");
    assert!(Instant::now() >= expiry);
    assert!(Arc::ptr_eq(&acquired.0, &replacement));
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

    tokio::time::pause();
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
    let mut tasks = JoinSet::new();
    let pool = H3OriginPool::new();
    pool.set_limits(2, 1);
    let key = test_origin_key();
    let busy = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    let sibling = dummy_h3_connection(&mut tasks, Duration::ZERO).await;
    insert_h3_test_connection(&pool, &key, busy.clone()).await;
    insert_h3_test_connection(&pool, &key, sibling.clone()).await;
    let timeout = Duration::from_secs(5);
    let first = pool.acquire(key.clone(), None, timeout).await.unwrap();
    assert!(Arc::ptr_eq(&first.0, &busy));

    let second = pool.acquire(key.clone(), None, timeout).await.unwrap();
    assert!(Arc::ptr_eq(&second.0, &sibling));

    tokio::time::pause();
    let checkout = pool.acquire(key, None, timeout);
    tokio::pin!(checkout);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut checkout)
            .await
            .is_err()
    );
    drop(second);
    let acquired = tokio::time::timeout(Duration::from_secs(1), checkout)
        .await
        .expect("a release on the younger connection must wake checkout")
        .unwrap();
    assert!(Arc::ptr_eq(&acquired.0, &sibling));
    assert_eq!(acquired.0.inflight_streams.load(Ordering::Relaxed), 1);
    drop(acquired);
    assert_eq!(sibling.inflight_streams.load(Ordering::Relaxed), 0);
}
