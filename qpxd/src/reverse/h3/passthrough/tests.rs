use super::index::{SharedSessionIndex, should_queue_touch_at};
use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU64;

fn test_quic_long_header() -> Vec<u8> {
    vec![0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0]
}

#[tokio::test]
async fn cid_lookup_does_not_migrate_reverse_h3_session() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let original = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
    let session = Arc::new(PassthroughSession::new(socket, original, 0, 1200, 0));
    let index = SharedSessionIndex::new();
    index.insert_new(1, session);
    let packet = test_quic_long_header();
    index.observe_client_packet(1, &packet);

    let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40002);
    assert_eq!(
        index
            .find_session_for_client_packet(original, &packet)
            .map(|(id, _)| id),
        Some(1)
    );
    assert_eq!(
        index
            .find_session_for_client_packet(attacker, &packet)
            .map(|(id, _)| id),
        None
    );
}

#[tokio::test]
async fn passthrough_session_index_maintenance_paths() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40011);
    let session = Arc::new(PassthroughSession::new(socket, client, 10, 1200, 0));
    let index = SharedSessionIndex::new();
    index.insert_restored(9, session.clone(), Vec::new());
    assert!(index.session(9).is_some());
    let packet = test_quic_long_header();
    index.observe_client_packet(9, &packet);
    index.observe_upstream_packet(9, &packet);
    let _ = index.client_packet_needs_index_update(9, session.as_ref(), &packet);
    let _ = index.upstream_packet_needs_index_update(9, session.as_ref(), &packet);
    assert_eq!(
        index
            .find_session_for_client_packet(client, &packet)
            .map(|(id, _)| id),
        Some(9)
    );
    let (touch_tx, mut touch_rx) = mpsc::channel(4);
    touch_tx
        .try_send(SessionTouch {
            seen_ms: 10,
            session_id: 9,
        })
        .expect("touch");
    index.drain_session_touches(&mut touch_rx);
    assert!(index.evict_oldest().is_some());

    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let session = Arc::new(PassthroughSession::new(socket, client, 10, 1200, 0));
    index.insert_restored(10, session, Vec::new());
    assert_eq!(index.evict_expired(1_000, 1).len(), 1);
    assert!(index.drain_all().is_empty());
}

#[test]
fn session_touches_are_coalesced_per_session() {
    let queued = AtomicU64::new(0);

    assert!(should_queue_touch_at(&queued, 1_000));
    assert!(!should_queue_touch_at(&queued, 1_001));
    assert!(!should_queue_touch_at(&queued, 1_999));
    assert!(should_queue_touch_at(&queued, 2_000));
}

#[tokio::test(start_paused = true)]
async fn failed_datagram_allows_new_session_and_immediate_drain() {
    let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();
    let socket = Arc::downgrade(&listener);
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sessions = Arc::new(SharedSessionIndex::new());
    let run_started = Instant::now();
    let (touch_tx, touch_rx) = mpsc::channel(4);
    let mut ctx = PassthroughPacketContext {
        listener,
        sessions: sessions.clone(),
        touch_tx,
        touch_rx,
        upstream_addrs: vec![upstream.local_addr().unwrap()],
        rr_counter: 0,
        max_sessions: 1,
        idle_timeout: Duration::from_secs(30),
        max_new_per_sec: 2,
        min_client_bytes: 1200,
        max_amplification: 3,
        run_started,
        new_window_start: run_started,
        new_sessions_in_window: 0,
        next_session_id: 1,
    };
    // A datagram that fits IPv6 but not the IPv4 backend must not admit a
    // session or prevent a subsequent normal datagram from starting one.
    assert!(
        handle_client_packet(&mut ctx, addr, &vec![0; 65508])
            .await
            .is_err()
    );
    assert_eq!(sessions.session_count(), 0);
    handle_client_packet(&mut ctx, addr, &[0; 1200])
        .await
        .unwrap();
    assert_eq!(sessions.session_count(), 1);
    drop(ctx);
    tokio::time::timeout(
        Duration::from_secs(1),
        drain_passthrough_sessions(
            "edge",
            addr,
            sessions,
            run_started,
            false,
            &Mutex::default(),
        ),
    )
    .await
    .expect("drain must not wait for idle expiry")
    .unwrap();
    assert!(socket.upgrade().is_none(), "listener still held");
}
