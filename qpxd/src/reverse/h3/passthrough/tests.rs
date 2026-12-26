use super::*;

#[tokio::test]
async fn expiry_tracks_live_addresses_and_ignores_late_relay_exit() {
    let a = "127.0.0.1:40001".parse().unwrap();
    let b = "127.0.0.1:40002".parse().unwrap();
    let make = async |addr, seen| {
        Arc::new(PassthroughSession::new(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            addr,
            seen,
            1200,
            0,
        ))
    };
    let index = SharedSessionIndex::default();
    let old = make(a, 0).await;
    index.insert(old.clone());
    assert!(index.session(b).is_none());
    let current = make(a, 1).await;
    index.insert(current.clone());
    index.remove(&old);
    index.insert(make(b, 2).await);
    current.mark_client_seen(3, 100);
    index.evict(1, 0);
    assert!(index.session(b).is_none());
    index.evict(1, 3);
    assert!(Arc::ptr_eq(&current, &index.session(a).unwrap()));
    index.evict(1, 4);
    assert!(index.session(a).is_none());
}

#[tokio::test(start_paused = true)]
async fn failed_datagram_allows_new_session_and_immediate_drain() {
    let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();
    let socket = Arc::downgrade(&listener);
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sessions = Arc::new(SharedSessionIndex::default());
    let run_started = Instant::now();
    let mut ctx = PassthroughPacketContext {
        listener,
        sessions: sessions.clone(),
        upstream_addrs: vec![
            addr,
            upstream.local_addr().unwrap(),
            upstream.local_addr().unwrap(),
        ],
        rr_counter: 0,
        max_sessions: 1,
        max_new_per_sec: 3,
        min_client_bytes: 1200,
        max_amplification: 3,
        run_started,
        new_window_start: run_started,
        new_sessions_in_window: 0,
    };
    // A backend resolving to our listener must not start a relay.
    let err = handle_client_packet(&mut ctx, addr, &[0; 1200])
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(sessions.session(addr).is_none());
    // A datagram that fits IPv6 but not the IPv4 backend must not admit a
    // session or prevent a subsequent normal datagram from starting one.
    assert!(
        handle_client_packet(&mut ctx, addr, &vec![0; 65508])
            .await
            .is_err()
    );
    assert!(sessions.session(addr).is_none());
    handle_client_packet(&mut ctx, addr, &[0; 1200])
        .await
        .unwrap();
    assert!(sessions.session(addr).is_some());
    drop(ctx);
    let sink = Mutex::default();
    tokio::time::timeout(
        Duration::from_secs(1),
        drain_passthrough_sessions("edge", addr, sessions, run_started, true, &sink),
    )
    .await
    .expect("drain must not wait for idle expiry")
    .unwrap();
    assert!(socket.upgrade().is_none(), "listener still held");
    let exported = sink
        .into_inner()
        .unwrap()
        .take_reverse_passthrough("edge", &addr.to_string())
        .unwrap()
        .unwrap();
    let [entry] = exported.sessions.as_slice() else {
        panic!("expected one live session")
    };
    assert_eq!(entry.client_addr, addr);
    assert_eq!(
        entry.socket.peer_addr().unwrap(),
        upstream.local_addr().unwrap()
    );
    assert_eq!(entry.bytes_in, 1200);
}
