use super::*;
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::io::duplex;
use tokio::sync::Notify;

fn test_https_origin_slot() -> HttpsOriginSlot {
    HttpsOriginSlot {
        http1_idle: Http1IdleShards::new(),
        max_header_bytes: Arc::new(AtomicUsize::new(
            qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
        )),
        max_http1_idle: Arc::new(AtomicUsize::new(MAX_POOLED_HTTP1_CONNECTIONS_PER_ORIGIN)),
        max_connection_age: Arc::new(AtomicU64::new(MAX_CONNECTION_AGE_UNSET_MILLIS)),
        h2: Mutex::new(H2PoolState::default()),
        h2_ready: Arc::new(Notify::new()),
        h2_rr: AtomicUsize::new(0),
    }
}

fn test_h2_shared(sender: SharedOriginH2Sender) -> Arc<SharedTlsH2OriginConnection> {
    Arc::new(SharedTlsH2OriginConnection::new(
        sender,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(0)),
    ))
}

#[test]
fn plain_origin_borrowed_lookup_reuses_existing_slot() {
    let pools = DirectOriginPools::new();
    let first = pools.plain_slot_for("127.0.0.1:80", "example.test", None);
    let second = pools.plain_slot_for("127.0.0.1:80", "example.test", None);
    assert!(Arc::ptr_eq(&first, &second));
}

#[test]
fn pooled_connections_stay_within_the_validated_address_list() {
    let pools = DirectOriginPools::new();
    let addresses = [
        "192.0.2.1:443".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
    ];
    let connect = "192.0.2.1:443";
    let host = "example.test";
    let plain = |pins| pools.plain_slot_for(connect, host, pins);
    let tls = |pins| pools.https_slot(https_origin_pool_key(connect, host, pins, host, true, None));
    let both = Some(addresses.as_slice());
    for other in [Some(&addresses[..1]), None] {
        assert!(!Arc::ptr_eq(&plain(both), &plain(other)));
        assert!(!Arc::ptr_eq(&tls(both), &tls(other)));
    }
}

#[test]
fn clearing_plain_origin_pool_invalidates_thread_cache() {
    let pools = DirectOriginPools::new();
    let first = pools.plain_slot_for("127.0.0.1:80", "example.test", None);

    pools.clear();

    let second = pools.plain_slot_for("127.0.0.1:80", "example.test", None);
    assert!(!Arc::ptr_eq(&first, &second));
}

#[test]
fn recycled_http1_buffers_discard_oversized_allocations() {
    let mut read_buf = BytesMut::with_capacity(MAX_RETAINED_HTTP1_BUFFER_CAPACITY + 1);
    let mut write_buf = BytesMut::with_capacity(MAX_RETAINED_HTTP1_BUFFER_CAPACITY + 1);

    trim_recycled_http1_buffers(&mut read_buf, &mut write_buf);

    assert_eq!(read_buf.capacity(), INITIAL_HTTP1_BUFFER_CAPACITY);
    assert_eq!(write_buf.capacity(), INITIAL_HTTP1_BUFFER_CAPACITY);
}

#[test]
fn sharded_http1_idle_pool_enforces_aggregate_limit() {
    let pool = Arc::new(Http1IdleShards::new());
    let max = Arc::new(AtomicUsize::new(32));
    let mut workers = Vec::new();
    for worker in 0..HTTP1_IDLE_POOL_SHARDS {
        let pool = pool.clone();
        let max = max.clone();
        workers.push(std::thread::spawn(move || {
            for item in 0..16 {
                pool.push(worker * 16 + item, &max);
            }
        }));
    }
    for worker in workers {
        worker.join().expect("idle pool worker");
    }

    let mut entries = Vec::new();
    while let Some(entry) = pool.pop() {
        entries.push(entry);
    }
    entries.sort_unstable();
    entries.dedup();
    assert_eq!(entries.len(), 32);
    assert_eq!(pool.len.load(Ordering::Relaxed), 0);
}

#[test]
fn sharded_http1_idle_pool_trims_without_losing_count_consistency() {
    let pool = Http1IdleShards::new();
    let max = AtomicUsize::new(16);
    for item in 0..16 {
        pool.push(item, &max);
    }

    max.store(3, Ordering::Relaxed);
    pool.trim(3);

    assert_eq!(pool.len.load(Ordering::Relaxed), 3);
    assert_eq!(std::iter::from_fn(|| pool.pop()).count(), 3);
    assert_eq!(pool.len.load(Ordering::Relaxed), 0);
}

#[test]
fn preferred_http1_idle_shards_share_the_aggregate_limit() {
    let pool = Http1IdleShards::new();
    let max = AtomicUsize::new(3);
    for item in 0..HTTP1_IDLE_POOL_SHARDS * 2 {
        pool.push_preferred(item, &max, item);
    }

    assert_eq!(pool.len.load(Ordering::Relaxed), 3);
    assert_eq!(std::iter::from_fn(|| pool.pop()).count(), 3);
    assert_eq!(pool.len.load(Ordering::Relaxed), 0);
}

#[test]
fn preferred_http1_idle_pop_falls_back_to_other_shards() {
    let pool = Http1IdleShards::new();
    let max = AtomicUsize::new(2);
    pool.push_preferred(11, &max, 1);
    pool.push_preferred(22, &max, 2);

    assert_eq!(pool.pop_preferred_with_fallback(2), Some(22));
    assert_eq!(pool.pop_preferred_with_fallback(2), Some(11));
    assert_eq!(pool.len.load(Ordering::Relaxed), 0);
}

#[test]
fn matching_http1_idle_pop_and_remove_preserve_ownership() {
    let pool = Http1IdleShards::new();
    let max = AtomicUsize::new(3);
    pool.push_preferred((1_u64, 11), &max, 1);
    pool.push_preferred((9_u64, 99), &max, 9);
    pool.push_preferred((0_u64, 22), &max, 2);

    assert_eq!(
        pool.pop_matching(1, |(owner, _)| *owner == 1),
        Some((1, 11))
    );
    pool.remove_matching(|(owner, _)| *owner == 9);
    assert_eq!(pool.len.load(Ordering::Relaxed), 1);
    assert_eq!(pool.pop(), Some((0, 22)));
    assert_eq!(pool.len.load(Ordering::Relaxed), 0);
}

#[test]
fn https_origin_pool_key_uses_stable_trust_policy_key() {
    let trust_a =
        CompiledUpstreamTlsTrust::from_config(Some(&qpx_core::config::UpstreamTlsTrustConfig {
            pin_sha256: vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            ],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))
        .expect("compile trust a")
        .expect("trust a");
    let trust_b =
        CompiledUpstreamTlsTrust::from_config(Some(&qpx_core::config::UpstreamTlsTrustConfig {
            pin_sha256: vec![
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            ],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))
        .expect("compile trust b")
        .expect("trust b");
    assert_ne!(
        https_origin_pool_key(
            "127.0.0.1:443",
            "example.test",
            None,
            "example.test",
            true,
            Some(&trust_a)
        ),
        https_origin_pool_key(
            "127.0.0.1:443",
            "example.test",
            None,
            "example.test",
            true,
            Some(&trust_b)
        )
    );
    assert_eq!(
        https_origin_pool_key(
            "127.0.0.1:443",
            "example.test",
            None,
            "example.test",
            true,
            Some(&trust_a)
        ),
        https_origin_pool_key(
            "127.0.0.1:443",
            "example.test",
            None,
            "example.test",
            true,
            Some(&trust_a)
        )
    );
}

async fn spawn_test_h2_sender_with_limits(
    max_concurrent_streams: Option<u32>,
    initial_max_send_streams: Option<usize>,
) -> Result<SharedOriginH2Sender> {
    let (client_io, server_io) = duplex(16 * 1024);
    tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        if let Some(max_concurrent_streams) = max_concurrent_streams {
            builder.max_concurrent_streams(max_concurrent_streams);
        }
        let mut server = builder
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("server handshake");
        while let Some(result) = server.accept().await {
            let _ = result.expect("server accept");
        }
    });
    let mut builder = h2::client::Builder::new();
    if let Some(initial_max_send_streams) = initial_max_send_streams {
        builder.initial_max_send_streams(initial_max_send_streams);
    }
    let (sender, connection) = builder.handshake(client_io).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

async fn spawn_test_h2_sender() -> Result<SharedOriginH2Sender> {
    spawn_test_h2_sender_with_limits(None, None).await
}

#[test]
fn h2_connection_reservation_drop_releases_connecting_slot() {
    let slot = test_https_origin_slot();
    let reservation = slot
        .try_reserve_h2_connection()
        .expect("reservation should succeed");
    assert_eq!(slot.h2.lock().connecting, 1);
    drop(reservation);
    let guard = slot.h2.lock();
    assert_eq!(guard.connecting, 0);
    assert!(guard.connections.is_empty());
}

#[tokio::test]
async fn h2_connection_reservation_complete_moves_connection_into_pool() -> Result<()> {
    let slot = test_https_origin_slot();
    let reservation = slot
        .try_reserve_h2_connection()
        .expect("reservation should succeed");
    let shared = test_h2_shared(spawn_test_h2_sender().await?);
    reservation.complete(shared.clone());
    let guard = slot.h2.lock();
    assert_eq!(guard.connecting, 0);
    assert_eq!(guard.connections.len(), 1);
    assert!(Arc::ptr_eq(&guard.connections[0], &shared));
    Ok(())
}

#[tokio::test]
async fn try_take_ready_h2_sender_reuses_busy_connection_below_scale_out_threshold() -> Result<()> {
    let slot = test_https_origin_slot();
    let shared = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender_with_limits(Some(64), Some(64)).await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(63)),
        std::time::Instant::now(),
    ));
    slot.add_h2_connection(shared.clone());

    let selected = try_take_ready_h2_sender(&slot, "test-upstream")
        .await
        .expect("busy h2 connection should still be reused");
    assert!(Arc::ptr_eq(&selected.0, &shared));
    Ok(())
}

#[tokio::test]
async fn try_take_ready_h2_sender_uses_large_peer_budget_without_premature_scale_out() -> Result<()>
{
    let slot = test_https_origin_slot();
    let shared = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender_with_limits(Some(128), Some(128)).await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(96)),
        std::time::Instant::now(),
    ));
    slot.add_h2_connection(shared.clone());

    let selected = try_take_ready_h2_sender(&slot, "test-upstream")
        .await
        .expect("high-budget h2 connection should still be reused");
    assert!(Arc::ptr_eq(&selected.0, &shared));
    Ok(())
}

#[tokio::test]
async fn try_take_ready_h2_sender_prefers_scale_out_for_saturated_connection() -> Result<()> {
    let slot = test_https_origin_slot();
    let shared = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender_with_limits(Some(1), Some(1)).await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(1)),
        std::time::Instant::now(),
    ));
    slot.add_h2_connection(shared);

    assert!(slot.can_open_additional_h2_connection());
    assert!(
        try_take_ready_h2_sender(&slot, "test-upstream")
            .await
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn wait_for_h2_sender_prunes_expired_connection_at_age_boundary() -> Result<()> {
    // Regression (seq714): the waiter must prune connections that outlived
    // the upstream age cap and select a replacement (or none) instead of
    // assigning work to the expired connection. Note on mechanism: h2's
    // SendRequest::clone() drops the pending-stream marker, so
    // `ready().await` on the pooled clone resolves immediately rather than
    // pending until capacity — the age race in wait_for_h2_sender is
    // therefore defensive, and the prune/re-select loop exercised here is
    // the boundary behavior that can actually occur today.
    let slot = test_https_origin_slot();
    slot.max_connection_age
        .store(600, std::sync::atomic::Ordering::Relaxed);
    let expired = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender().await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(0)),
        std::time::Instant::now() - std::time::Duration::from_secs(10),
    ));
    slot.add_h2_connection(expired);

    let selected = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        wait_for_h2_sender(&slot, "test-upstream"),
    )
    .await
    .expect("wait must resolve promptly once the only connection is pruned");
    assert!(
        selected.is_none(),
        "expired connection must be pruned, leaving nothing to select"
    );
    assert!(
        slot.h2.lock().connections.is_empty(),
        "expired connection must be pruned from the slot"
    );

    // A connection still below the cap is selected normally on the same slot.
    let fresh = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender().await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(0)),
        std::time::Instant::now(),
    ));
    slot.add_h2_connection(fresh.clone());
    let selected = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        wait_for_h2_sender(&slot, "test-upstream"),
    )
    .await
    .expect("bounded wait")
    .expect("fresh connection must be selectable");
    assert!(Arc::ptr_eq(&selected.0, &fresh));
    Ok(())
}

#[tokio::test]
async fn try_take_ready_h2_sender_prefers_reusable_connection_over_saturated_one() -> Result<()> {
    let slot = test_https_origin_slot();
    let saturated = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender_with_limits(Some(1), Some(1)).await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(1)),
        std::time::Instant::now(),
    ));
    let reusable = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender().await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(2)),
        std::time::Instant::now(),
    ));
    slot.add_h2_connection(saturated);
    slot.add_h2_connection(reusable.clone());

    let selected = try_take_ready_h2_sender(&slot, "test-upstream")
        .await
        .expect("reusable h2 connection should be selected");
    assert!(Arc::ptr_eq(&selected.0, &reusable));
    Ok(())
}

#[tokio::test]
async fn try_take_ready_h2_sender_skips_age_expired_connection() -> Result<()> {
    let slot = test_https_origin_slot();
    slot.max_connection_age.store(50, Ordering::Relaxed);
    let expired = Arc::new(SharedTlsH2OriginConnection::with_created_at(
        spawn_test_h2_sender().await?,
        UpstreamCertificateInfo::default(),
        Arc::new(AtomicUsize::new(0)),
        std::time::Instant::now() - std::time::Duration::from_secs(60),
    ));
    slot.add_h2_connection(expired);

    assert!(
        try_take_ready_h2_sender(&slot, "test-upstream")
            .await
            .is_none()
    );
    assert!(slot.h2.lock().connections.is_empty());
    Ok(())
}

#[tokio::test]
async fn try_take_ready_h2_sender_reuses_fresh_connection_below_age_cap() -> Result<()> {
    let slot = test_https_origin_slot();
    slot.max_connection_age.store(50, Ordering::Relaxed);
    let fresh = test_h2_shared(spawn_test_h2_sender().await?);
    slot.add_h2_connection(fresh.clone());

    let selected = try_take_ready_h2_sender(&slot, "test-upstream")
        .await
        .expect("fresh h2 connection should be reused");
    assert!(Arc::ptr_eq(&selected.0, &fresh));
    Ok(())
}

#[tokio::test]
async fn reserve_h2_slot_after_wait_reuses_connections_from_missed_notification() -> Result<()> {
    let slot = test_https_origin_slot();
    for _ in 0..MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN {
        let shared = test_h2_shared(spawn_test_h2_sender().await?);
        slot.add_h2_connection(shared);
    }
    // A connection published before the waiter installs its notification must
    // still be reused instead of stranding the checkout.
    slot.h2_ready.notify_waiters();

    let outcome = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        reserve_h2_slot_after_wait(&slot, "test-upstream"),
    )
    .await
    .expect("pooled h2 connection should be reused without another notification");
    assert!(matches!(outcome, H2SlotWaitOutcome::ReuseH2(_, _)));
    Ok(())
}
