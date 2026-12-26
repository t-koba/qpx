use super::*;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use crate::runtime::Runtime;
use crate::test_util::quic::client_initial;
use qpx_core::config::{
    ActionConfig, ActionKind, Config, Http3IngressEdgeConfig, IngressEdgeConfig, IngressEdgeMode,
    MatchConfig, RuleConfig, TlsFingerprintMatchConfig,
};
use std::net::{IpAddr, Ipv4Addr};
use tokio::time::Duration;

#[test]
fn parse_quic_long_header_extracts_connection_ids() {
    let packet = [
        0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 4, 9, 10, 11, 12,
    ];
    let header = parse_quic_long_header(&packet).expect("long header");
    assert_eq!(header.dcid_len, 8);
    assert_eq!(header.scid_len, 4);
    assert_eq!(header.dcid.expect("dcid").len, 8);
    assert_eq!(header.scid.expect("scid").len, 4);
}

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
async fn handle_new_udp_session_blocks_quic_by_fingerprint_rule() {
    let listener_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind"));
    let sessions = Arc::new(SharedSessionIndex::new());
    let (packet, _) = client_initial("example.com", Some(b"h3"));
    let ja4 = extract_quic_client_hello_info(&packet)
        .and_then(|hello| hello.ja4)
        .expect("ja4");
    let runtime = runtime_for_quic_block(ja4.as_str());
    let result = handle_new_udp_session(NewUdpSessionContext {
        listener_socket,
        sessions,
        session_id: 1,
        listener_name: "transparent",
        runtime,
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444),
        original_target: None,
        packet: &packet,
        run_started: Instant::now(),
        idle_timeout: Duration::from_secs(30),
    })
    .await
    .expect("result");
    assert_eq!(result, "blocked");
}

fn test_quic_long_header() -> Vec<u8> {
    vec![0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0]
}

#[tokio::test]
async fn cid_lookup_does_not_migrate_transparent_quic_session() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let original = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
    let limits = AppliedRateLimits::default();
    let ctx = RateLimitContext::default();
    let permits = AppliedRateLimits::default()
        .acquire_concurrency(&RateLimitContext::default())
        .expect("permits");
    let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
        socket,
        client_addr: original,
        target_key: "198.51.100.7:443".to_string(),
        matched_rule: None,
        rate_limit_profile: None,
        seen_ms: 0,
        limits,
        rate_limit_ctx: ctx,
        concurrency_permits: permits,
    }));
    let mut index = SessionIndex::new();
    index
        .by_target
        .insert((original, "198.51.100.7:443".to_string()), 1);
    index.sessions.insert(1, session);
    let packet = test_quic_long_header();
    index.observe_client_packet(1, &packet);

    let attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
    assert_eq!(
        index.find_session_for_client_packet(original, Some("198.51.100.7:443"), &packet),
        Some(1)
    );
    assert_eq!(
        index.find_session_for_client_packet(attacker, Some("198.51.100.7:443"), &packet),
        None
    );
}

#[tokio::test]
async fn transparent_session_index_maintenance_paths() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42001);
    let updated = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42002);
    let permits = AppliedRateLimits::default()
        .acquire_concurrency(&RateLimitContext::default())
        .expect("permits");
    let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
        socket,
        client_addr: client,
        target_key: "198.51.100.8:443".to_string(),
        matched_rule: None,
        rate_limit_profile: None,
        seen_ms: 10,
        limits: AppliedRateLimits::default(),
        rate_limit_ctx: RateLimitContext::default(),
        concurrency_permits: permits,
    }));

    let mut index = SessionIndex::new();
    index.insert(7, session.clone());
    assert!(index.session(7).is_some());
    let packet = test_quic_long_header();
    index.observe_client_packet(7, &packet);
    index.observe_upstream_packet(7, &packet);
    index.update_client_address(7, updated);
    assert_eq!(
        index.find_session_for_client_packet(updated, Some("198.51.100.8:443"), &packet),
        Some(7)
    );
    assert_eq!(index.evict_expired(1_000, 1).len(), 1);

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let permits = AppliedRateLimits::default()
        .acquire_concurrency(&RateLimitContext::default())
        .expect("permits");
    let restored = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
        socket,
        client_addr: client,
        target_key: "198.51.100.9:443".to_string(),
        matched_rule: None,
        rate_limit_profile: None,
        seen_ms: 20,
        limits: AppliedRateLimits::default(),
        rate_limit_ctx: RateLimitContext::default(),
        concurrency_permits: permits,
    }));
    index.insert_restored(8, restored, Vec::new());
    assert!(index.remove_session(8).is_some());
    assert!(index.drain_all().is_empty());
}

#[tokio::test(start_paused = true)]
async fn upstream_receive_timeout_keeps_recently_active_client_session() {
    let listener_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("listener"));
    let listen = listener_socket.local_addr().unwrap();
    let upstream_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    upstream_socket.connect(listen).await.unwrap();
    let local = upstream_socket.local_addr().unwrap();
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42001);
    let permits = AppliedRateLimits::default()
        .acquire_concurrency(&RateLimitContext::default())
        .expect("permits");
    let run_started = Instant::now();
    let session = Arc::new(TransparentUdpSession::new(TransparentUdpSessionInit {
        socket: upstream_socket,
        client_addr,
        target_key: "198.51.100.7:443".to_string(),
        matched_rule: None,
        rate_limit_profile: None,
        seen_ms: 0,
        limits: AppliedRateLimits::default(),
        rate_limit_ctx: RateLimitContext::default(),
        concurrency_permits: permits,
    }));
    let sessions = Arc::new(SharedSessionIndex::new());
    sessions.insert(7, session.clone());

    let idle_timeout = Duration::from_millis(500);
    let (timeout_tx, timeout_rx) = tokio::sync::oneshot::channel();
    let relay = spawn_transparent_udp_relay(
        listener_socket,
        sessions.clone(),
        7,
        session.clone(),
        idle_timeout,
        run_started,
        Some(timeout_tx),
    );

    // Auto-advance moves the paused clock only while every task is parked, so
    // sleeping lets the spawned relay poll its receive and arm its first 500 ms
    // receive deadline at virtual time zero before the clock moves. A bare
    // yield_now() cannot guarantee the relay runs before the jump.
    tokio::time::sleep(Duration::from_millis(200)).await;
    session.mark_client_seen(run_started.elapsed().as_millis() as u64);
    // Waiting on the observer drives auto-advance to the relay's first 500 ms
    // timeout. Its value is the relay's decision and its delivery proves the
    // timeout branch ran before we inspect the index.
    let observed_decision = tokio::time::timeout(Duration::from_secs(5), timeout_rx)
        .await
        .expect("relay timeout observation")
        .expect("relay timeout observer");
    assert!(
        !observed_decision,
        "recent client activity must keep the session alive"
    );
    assert!(sessions.session(7).is_some());
    session.relay_task.attach(relay);
    drop(session);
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
}
