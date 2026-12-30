use super::*;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use crate::runtime::Runtime;
use crate::test_util::quic::client_initial;
use qpx_core::config::{
    ActionConfig, ActionKind, Config, EdgeConfig, Http3IngressEdgeConfig, IngressEdgeConfig,
    IngressEdgeMode, MatchConfig, RateLimitApplyTo, RateLimitConfig, RateLimitTrafficConfig,
    RuleConfig, TlsFingerprintMatchConfig,
};
use tokio::time::Duration;

fn transparent_ingress_edge(
    listen: String,
    rules: Vec<RuleConfig>,
    rate_limit: Option<RateLimitConfig>,
) -> IngressEdgeConfig {
    IngressEdgeConfig {
        name: "transparent".to_string(),
        mode: IngressEdgeMode::Transparent,
        listen,
        default_action: ActionConfig {
            kind: ActionKind::Tunnel,
            upstream: None,
            local_response: None,
        },
        original_dst: None,
        tls_inspection: None,
        rules,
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
        rate_limit,
        policy_context: None,
        http: None,
        http_guard_profile: None,
        destination_resolution: None,
        http_modules: Vec::new(),
    }
}

fn runtime_for_edge(listener: IngressEdgeConfig) -> Runtime {
    Runtime::new(Config {
        security: qpx_core::config::SecurityConfig::default(),
        edges: vec![EdgeConfig::Forward(listener)],
        ..Config::default()
    })
    .expect("runtime")
}

fn runtime_for_quic_block(ja4: &str) -> Runtime {
    runtime_for_edge(transparent_ingress_edge(
        "127.0.0.1:0".to_string(),
        vec![RuleConfig {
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
        None,
    ))
}

fn runtime_for_udp_pacing(listen: SocketAddr) -> (IngressEdgeConfig, Runtime) {
    let rate_limit = RateLimitConfig {
        enabled: true,
        experimental_rate_limit_fields: false,
        apply_to: vec![RateLimitApplyTo::Udp],
        key: "global".to_string(),
        requests: None,
        traffic: Some(RateLimitTrafficConfig {
            bytes_per_sec: Some(1),
            burst_bytes: Some(1),
            quota_bytes: None,
        }),
        sessions: None,
    };
    let listener = transparent_ingress_edge(listen.to_string(), Vec::new(), Some(rate_limit));
    let runtime = runtime_for_edge(listener.clone());
    (listener, runtime)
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

#[tokio::test]
async fn upgrade_cancels_production_paced_lane_before_session_export() {
    let listen_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    listen_socket.set_nonblocking(true).unwrap();
    let listen_addr = listen_socket.local_addr().unwrap();
    let (listener, runtime) = runtime_for_udp_pacing(listen_addr);

    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.connect(backend_addr).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let upstream_local_addr = upstream.local_addr().unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client.local_addr().unwrap();
    let mut dcid = [0; 20];
    dcid[..4].copy_from_slice(&[1, 2, 3, 4]);
    let mut scid = [0; 20];
    scid[..4].copy_from_slice(&[5, 6, 7, 8]);
    let restore = TransparentUdpListenerRestore {
        listen: listen_addr.to_string(),
        exported_elapsed_ms: 0,
        sessions: vec![TransparentUdpSessionRestore {
            session_id: 7,
            socket: upstream,
            upstream_local_addr,
            upstream_peer_addr: backend_addr,
            client_addr,
            original_target: None,
            last_seen_ms: 0,
            client_cid_len: Some(4),
            server_cid_len: Some(4),
            cids: vec![
                ExportedQuicConnectionId {
                    len: 4,
                    bytes: dcid,
                },
                ExportedQuicConnectionId {
                    len: 4,
                    bytes: scid,
                },
            ],
            matched_rule: None,
            rate_limit_profile: None,
            rate_limit_ctx: RateLimitContext::default(),
        }],
    };

    let export_sink = Arc::new(Mutex::new(UdpSessionRestoreState::default()));
    let (tx, rx) = watch::channel(SidecarControl::Running);
    let listener_task = tokio::spawn(run_transparent_udp_listener(
        listener,
        runtime,
        rx,
        Some(listen_socket),
        Some(restore),
        export_sink.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(10)).await;
    let packet = [0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0];
    client.send_to(&packet, listen_addr).await.unwrap();
    let mut received = [0; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(30), backend.recv_from(&mut received))
            .await
            .is_err(),
        "the paced datagram must remain pending at the upstream"
    );
    tx.send(SidecarControl::ExportForUpgrade).unwrap();
    tokio::time::timeout(Duration::from_secs(2), listener_task)
        .await
        .expect("transparent UDP upgrade should not wait for pacing")
        .unwrap()
        .expect("session export should succeed after lane cancellation");

    let exported = export_sink
        .lock()
        .unwrap()
        .take_transparent("transparent", &listen_addr.to_string())
        .unwrap()
        .unwrap();
    let [session] = exported.sessions.as_slice() else {
        panic!("expected the established session to be exported")
    };
    assert!(
        session.last_seen_ms > 0,
        "the production loop must process the packet"
    );
    assert_eq!(session.client_addr, client_addr);
    assert_eq!(session.original_target, None);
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
    drop(session);
    tokio::time::sleep(Duration::from_millis(400)).await;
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
