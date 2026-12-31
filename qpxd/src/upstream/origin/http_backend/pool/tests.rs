use super::*;
use crate::http::codec::h2::InflightCounterGuard;
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::duplex;
use tokio::sync::Notify;

fn test_https_origin_slot() -> HttpsOriginSlot {
    HttpsOriginSlot {
        http1_idle: Http1IdleShards::new(),
        max_header_bytes: Arc::new(AtomicUsize::new(
            qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
        )),
        max_http1_idle: Arc::new(AtomicUsize::new(MAX_POOLED_HTTP1_CONNECTIONS_PER_ORIGIN)),
        max_connection_age: Arc::default(),
        h2: Mutex::new(H2PoolState::default()),
        changed: Arc::new(Notify::new()),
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
    let first = plain(both);
    for other in [Some(&addresses[..1]), None] {
        assert!(!Arc::ptr_eq(&first, &plain(other)));
        assert!(Arc::ptr_eq(&first, &plain(both)));
        assert!(!Arc::ptr_eq(&tls(both), &tls(other)));
    }
}

#[test]
fn plain_origin_reuse_is_scoped_to_the_live_pool() {
    let pools = DirectOriginPools::new();
    let first = pools.plain_slot_for("127.0.0.1:80", "example.test", None);

    let lookup =
        |pool: &DirectOriginPools| pool.plain_slot_for("127.0.0.1:80", "example.test", None);
    assert!(Arc::ptr_eq(&first, &lookup(&pools)));
    assert!(!Arc::ptr_eq(&first, &lookup(&DirectOriginPools::new())));
    assert!(Arc::ptr_eq(&first, &lookup(&pools)));
    pools.clear();
    assert!(!Arc::ptr_eq(&first, &lookup(&pools)));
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

async fn test_connection(limit: u32) -> Result<Arc<SharedTlsH2OriginConnection>> {
    let (client_io, server_io) = duplex(16 * 1024);
    tokio::spawn(async move {
        let mut server = h2::server::Builder::new()
            .max_concurrent_streams(limit)
            .handshake::<_, Bytes>(server_io)
            .await
            .expect("server handshake");
        while let Some(result) = server.accept().await {
            let _ = result.expect("server accept");
        }
    });
    let (sender, connection) = h2::client::Builder::new()
        .initial_max_send_streams(limit as usize)
        .handshake(client_io)
        .await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(test_h2_shared(sender))
}

async fn dial(slot: &HttpsOriginSlot) -> H2ConnectionReservation<'_> {
    let HttpsCheckout::Dial(reservation) = checkout_https(slot, "test").await else {
        panic!("expected a new connection");
    };
    reservation
}

async fn reuse(slot: &HttpsOriginSlot) -> Arc<SharedTlsH2OriginConnection> {
    let HttpsCheckout::ReuseH2(candidate) = checkout_https(slot, "test").await else {
        panic!("expected a pooled sender");
    };
    candidate.shared
}

#[tokio::test]
async fn initial_checkout_waits_for_publication_or_cancellation() -> Result<()> {
    let slot = test_https_origin_slot();
    let leader = dial(&slot).await;
    let follower = dial(&slot);
    tokio::pin!(follower);
    assert!(
        futures_util::future::poll_immediate(&mut follower)
            .await
            .is_none()
    );
    drop(leader);
    let next = tokio::time::timeout(std::time::Duration::from_secs(1), follower).await?;
    let shared = test_connection(64).await?;
    let waiting = reuse(&slot);
    tokio::pin!(waiting);
    assert!(
        futures_util::future::poll_immediate(&mut waiting)
            .await
            .is_none()
    );
    next.complete(shared.clone());
    let selected = tokio::time::timeout(std::time::Duration::from_secs(1), waiting).await?;
    assert!(Arc::ptr_eq(&selected, &shared));
    // Already published: no further notification is needed.
    assert!(Arc::ptr_eq(&reuse(&slot).await, &shared));
    Ok(())
}

#[tokio::test]
async fn checkout_scales_out_at_peer_limit() -> Result<()> {
    let slot = test_https_origin_slot();
    let first = test_connection(128).await?;
    first.inflight_streams.store(96, Ordering::Relaxed);
    dial(&slot).await.complete(first.clone());
    assert!(Arc::ptr_eq(&reuse(&slot).await, &first));
    first.inflight_streams.store(128, Ordering::Relaxed);
    for _ in 1..MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN {
        let next = test_connection(64).await?;
        next.inflight_streams.store(63, Ordering::Relaxed);
        dial(&slot).await.complete(next.clone());
        assert!(Arc::ptr_eq(&reuse(&slot).await, &next));
        next.inflight_streams.store(64, Ordering::Relaxed);
    }
    assert_eq!(
        slot.h2_snapshot().len(),
        MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN
    );
    Ok(())
}

#[tokio::test]
async fn saturated_checkout_waits_for_and_reserves_freed_stream_capacity() -> Result<()> {
    let slot = test_https_origin_slot();
    let mut connections = Vec::new();
    let mut active_streams = Vec::new();
    for index in 0..MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN {
        let shared = test_connection(1).await?;
        slot.try_reserve_h2_connection(index != 0)
            .expect("pool has room for each test connection")
            .complete(shared.clone());
        active_streams.push(
            InflightCounterGuard::try_reserve(
                shared.inflight_streams.clone(),
                1,
                slot.changed.clone(),
            )
            .expect("stream slot starts available"),
        );
        connections.push(shared);
    }

    let waiting = checkout_https(&slot, "test");
    tokio::pin!(waiting);
    assert!(
        futures_util::future::poll_immediate(&mut waiting)
            .await
            .is_none()
    );

    let released_connection = connections.last().expect("connections exist").clone();
    drop(active_streams.pop().expect("stream reservation exists"));
    let HttpsCheckout::ReuseH2(candidate) =
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut waiting).await?
    else {
        panic!("available stream capacity should reuse the pooled connection");
    };
    assert!(Arc::ptr_eq(&candidate.shared, &released_connection));
    assert_eq!(
        released_connection.inflight_streams.load(Ordering::Relaxed),
        1,
        "checkout must reserve the freed slot before returning"
    );

    let second = checkout_https(&slot, "test");
    tokio::pin!(second);
    assert!(
        futures_util::future::poll_immediate(&mut second)
            .await
            .is_none(),
        "a second checkout must not overbook the reserved slot"
    );
    drop(candidate);
    let HttpsCheckout::ReuseH2(next) =
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut second).await?
    else {
        panic!("released checkout reservation should wake the waiter");
    };
    assert!(Arc::ptr_eq(&next.shared, &released_connection));
    drop(next);
    Ok(())
}

#[tokio::test]
async fn checkout_replaces_expired_h2_connection() -> Result<()> {
    let slot = test_https_origin_slot();
    slot.max_connection_age
        .store(Some(std::time::Duration::from_secs(1)));
    let mut expired = test_connection(64).await?;
    Arc::get_mut(&mut expired).unwrap().created_at -= std::time::Duration::from_secs(2);
    dial(&slot).await.complete(expired);
    let fresh = test_connection(64).await?;
    dial(&slot).await.complete(fresh.clone());
    assert!(Arc::ptr_eq(&reuse(&slot).await, &fresh));
    Ok(())
}
