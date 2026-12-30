use super::*;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use crate::runtime::Runtime;
use crate::test_util::quic::client_initial;
use qpx_core::config::{
    ActionConfig, ActionKind, Config, Http3IngressEdgeConfig, IngressEdgeConfig, IngressEdgeMode,
    MatchConfig, RuleConfig, TlsFingerprintMatchConfig,
};
use tokio::time::Duration;

fn runtime_for_quic_block(ja4: &str) -> Runtime {
    Runtime::new(Config {
        security: qpx_core::config::SecurityConfig::default(),
        edges: vec![qpx_core::config::EdgeConfig::Forward(IngressEdgeConfig {
            name: "transparent".to_string(),
            mode: IngressEdgeMode::Transparent,
            listen: "127.0.0.1:0".to_string(),
            default_action: ActionConfig {
                kind: ActionKind::Tunnel,
                upstream: None,
                local_response: None,
            },
            original_dst: None,
            tls_inspection: None,
            rules: vec![RuleConfig {
                name: "block-quic-ja4".to_string(),
                r#match: Some(MatchConfig {
                    scheme: vec!["quic".to_string()],
                    sni: vec!["example.com".to_string()],
                    tls_fingerprint: Some(TlsFingerprintMatchConfig {
                        ja3: Vec::new(),
                        ja4: vec![ja4.to_string()],
                    }),
                    ..Default::default()
                }),
                auth: None,
                action: Some(ActionConfig {
                    kind: ActionKind::Block,
                    upstream: None,
                    local_response: None,
                }),
                headers: None,
                rate_limit: None,
            }],
            connection_filter: Vec::new(),
            streaming: None,
            grpc: None,
            sse: None,
            streaming_requirement: None,
            upstream_proxy: None,
            http3: Some(Http3IngressEdgeConfig {
                response_priority_enabled: false,
                enabled: true,
                listen: None,
                connect_udp: None,
                connect_ip: None,
                connect_tcp_enabled: None,
            }),
            connect_tcp: None,
            ftp: Default::default(),
            xdp: None,
            cache: None,
            capture: None,
            rate_limit: None,
            policy_context: None,
            http: None,
            http_guard_profile: None,
            destination_resolution: None,
            http_modules: Vec::new(),
        })],
        ..Config::default()
    })
    .expect("runtime")
}

#[tokio::test]
async fn transparent_udp_blocks_denied_fingerprint_and_self_forwarding_only() {
    let (packet, _) = client_initial("example.com", Some(b"h3"));
    let ja4 = extract_quic_client_hello_info(&packet)
        .and_then(|hello| hello.ja4)
        .expect("ja4");
    let runtime = runtime_for_quic_block(ja4.as_str());
    let listener = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let sessions = Arc::new(SharedSessionIndex::new());
    for (original_target, packet, expected) in [
        (None, packet.as_slice(), "blocked"),
        (Some(local), b"udp", "blocked"),
        (Some(backend.local_addr().unwrap()), b"udp", "tunneled"),
    ] {
        let result = handle_new_udp_session(NewUdpSessionContext {
            listener_socket: listener.clone(),
            sessions: sessions.clone(),
            session_id: 1,
            listener_name: "transparent",
            runtime: runtime.clone(),
            client_addr: SocketAddr::from(([127, 0, 0, 1], 44444)),
            original_target,
            packet,
            run_started: Instant::now(),
            idle_timeout: Duration::from_secs(30),
        })
        .await
        .unwrap();
        assert_eq!(result, expected);
    }
}

#[tokio::test]
async fn original_destination_and_cid_sessions_have_separate_owners() {
    let client = "127.0.0.1:41001".parse().unwrap();
    let other = "127.0.0.1:41002".parse().unwrap();
    let target = Some("198.51.100.7:443".parse().unwrap());
    let packet = [0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0];
    let index = SharedSessionIndex::new();
    let lookup = |addr, dst| {
        index
            .find_session_for_client_packet(addr, dst, &packet)
            .map(|(id, _)| id)
    };
    for (id, client_addr, original_target) in [
        (1, client, None),
        (2, client, target),
        (3, client, target),
        (4, other, None),
    ] {
        let limits = AppliedRateLimits::default();
        let rate_limit_ctx = RateLimitContext::default();
        let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            client_addr,
            original_target,
            matched_rule: None,
            rate_limit_profile: None,
            seen_ms: 10,
            concurrency_permits: limits.acquire_concurrency(&rate_limit_ctx).unwrap(),
            limits,
            rate_limit_ctx,
        }));
        index.insert(id, session);
        index.observe_client_packet(id, &packet);
        assert_eq!(lookup(client_addr, original_target), Some(id));
        if client_addr == client {
            assert_eq!(lookup(other, original_target), None);
        }
        index.observe_upstream_packet(id, &packet);
        assert_eq!(
            lookup(client, Some("198.51.100.8:443".parse().unwrap())),
            None
        );
    }
    let short = [0x40, 5, 6, 7, 8];
    for (addr, expected) in [(client, 1), (other, 4)] {
        assert_eq!(
            index
                .find_session_for_client_packet(addr, None, &short)
                .unwrap()
                .0,
            expected
        );
    }
    index.remove_session(4);
    assert_eq!(lookup(other, None), None);
    index.remove_session(2);
    assert_eq!(lookup(client, target), Some(3));
    assert_eq!(lookup(client, None), Some(1));
    index.remove_session(1);
    index.remove_session(3);
    assert_eq!(lookup(client, target), None);
    assert_eq!(lookup(client, None), None);
}

#[tokio::test(start_paused = true)]
async fn idle_relay_expires_while_active_client_survives_for_handoff() {
    let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let listen = listener.local_addr().unwrap();
    let sessions = Arc::new(SharedSessionIndex::new());
    let run_started = Instant::now();
    for id in [1, 2] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(listen).await.unwrap();
        let limits = AppliedRateLimits::default();
        let rate_limit_ctx = RateLimitContext::default();
        let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
            socket,
            client_addr: SocketAddr::from(([127, 0, 0, 1], 42000 + id as u16)),
            original_target: Some(listen),
            matched_rule: None,
            rate_limit_profile: None,
            seen_ms: 0,
            concurrency_permits: limits.acquire_concurrency(&rate_limit_ctx).unwrap(),
            limits,
            rate_limit_ctx,
        }));
        sessions.insert(id, session.clone());
        session.relay_task.attach(spawn_transparent_udp_relay(
            listener.clone(),
            &sessions,
            id,
            session.clone(),
            Duration::from_millis(500),
            run_started,
        ));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let session = sessions.session(2).unwrap();
    session.mark_seen(run_started.elapsed().as_millis() as u64);
    let client_addr = session.client_addr;
    let local = session.socket.local_addr().unwrap();
    let lane_session = session.clone();
    drop(session);

    // Model a lane paused in its pacing wait while upgrade cancels the packet
    // loop. The lane's session reference must be released before drain/export.
    let (tx, rx) = watch::channel(SidecarControl::Running);
    let signal = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        tx.send(SidecarControl::ExportForUpgrade).unwrap();
    });
    let stopped = SidecarControl::run_udp_until_stop(rx, async move {
        let mut in_flight = FuturesUnordered::new();
        in_flight.push(async move {
            let _session = lane_session;
            std::future::pending::<()>().await;
        });
        in_flight.next().await;
        panic!("upgrade waited for a paced UDP lane");
    })
    .await
    .unwrap();
    signal.await.unwrap();
    assert_eq!(stopped, SidecarControl::ExportForUpgrade);
    assert!(sessions.session(1).is_none());
    assert!(sessions.session(2).is_some());
    let sink = Mutex::default();
    drain_transparent_udp_sessions("edge", listen, sessions, run_started, true, &sink)
        .await
        .unwrap();
    let exported = sink
        .into_inner()
        .unwrap()
        .take_transparent("edge", &listen.to_string())
        .unwrap()
        .unwrap();
    let [entry] = exported.sessions.as_slice() else {
        panic!("expected a single session")
    };
    assert_eq!(entry.socket.local_addr().unwrap(), local);
    assert_eq!(entry.socket.peer_addr().unwrap(), listen);
    assert_eq!(entry.client_addr, client_addr);
    assert_eq!(entry.original_target, Some(listen));
}
