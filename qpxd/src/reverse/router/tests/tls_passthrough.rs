#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
use super::*;

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
#[tokio::test]
async fn tls_passthrough_dial_restores_normal_admission_before_relay() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let router = tls_passthrough_router(addr);
    let probe = tls_probe(&router);
    let stream = probe.connect(Duration::from_secs(2)).await.unwrap();
    assert_eq!(stream.peer_addr().unwrap(), addr);
    assert!(select_tls(&router).guard.is_none());
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
#[tokio::test]
async fn tls_passthrough_failed_dial_renews_ejection() {
    let origin = tokio::net::TcpSocket::new_v4().unwrap();
    origin.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let router = tls_passthrough_router(origin.local_addr().unwrap());
    let probe = tls_probe(&router);
    let endpoint = probe.endpoint.clone();
    assert!(probe.connect(Duration::from_secs(2)).await.is_err());
    assert!(!endpoint.is_healthy(now_millis()));
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
#[tokio::test]
async fn tls_passthrough_second_probe_admitted_while_first_tunnel_open() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    // Hold accepted origins open so both tunnels stay alive for the test.
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = origin.accept().await {
            held.push(stream);
        }
    });
    let router = tls_passthrough_router_with_half_open(addr, 1, 2);
    let initial = select_tls(&router);
    let endpoint = initial.endpoint.clone();
    initial.endpoint.mark_failure_at(&initial.policy.health, 1);
    // First recovery probe: dial succeeds (streak 1/2), tunnel stays open.
    let first = select_tls(&router);
    assert!(first.guard.as_ref().unwrap().probe.is_some());
    let first_stream = first.connect(Duration::from_secs(2)).await.unwrap();
    assert_eq!(first_stream.peer_addr().unwrap(), addr);
    // One success (streak 1/2): still recovering, normal admission not restored.
    assert!(select_tls(&router).guard.is_some());
    // Probe slot is released at the dial boundary, so the second success is
    // admitted while the first tunnel is still open.
    let second = router
        .select_tls_passthrough_upstream(
            "203.0.113.10".parse::<std::net::IpAddr>().unwrap(),
            443,
            Some("example.com"),
        )
        .expect("second probe admitted while first tunnel open");
    assert!(second.guard.as_ref().unwrap().probe.is_some());
    let second_stream = second.connect(Duration::from_secs(2)).await.unwrap();
    assert_eq!(second_stream.peer_addr().unwrap(), addr);
    assert!(endpoint.is_healthy(now_millis()));
    assert!(select_tls(&router).guard.is_none());
    drop(first_stream);
    drop(second_stream);
}
