use super::*;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;

#[tokio::test]
async fn dns_discovery_resolves_connect_authority_and_refresh_delay() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 12,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    let (nameserver, server) = spawn_fake_dns_server(answers).await?;

    let mut config = discovery_config(UpstreamDiscoveryKind::Dns);
    config.port = Some(8443);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    server.abort();
    let _ = server.await;

    let (endpoints, delay) = result?;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:8443");
    assert_eq!(
        endpoints[0].host_header_authority(443)?,
        "service.example:443"
    );
    assert_eq!(endpoints[0].tls_server_name()?, "service.example");
    assert_eq!(delay, Duration::from_secs(12));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_queries_ipv6_nameserver() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 11),
            ttl_secs: 12,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    let (nameserver, server) = match spawn_fake_dns_ipv6_server(answers).await {
        Ok(pair) => pair,
        Err(err) if err.root_cause().downcast_ref::<std::io::Error>().is_some() => {
            eprintln!("skipping IPv6 nameserver test: {err}");
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    server.abort();
    let _ = server.await;

    let (endpoints, delay) = result?;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.11:443");
    assert_eq!(delay, Duration::from_secs(12));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_retries_truncated_udp_response_over_tcp() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 12,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    let (nameserver, udp_server, tcp_server) =
        spawn_fake_dns_server_with_tcp_fallback(answers).await?;

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    udp_server.abort();
    tcp_server.abort();
    let _ = udp_server.await;
    let _ = tcp_server.await;

    let (endpoints, delay) = result?;
    assert_eq!(delay, Duration::from_secs(12));
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:443");
    Ok(())
}

#[tokio::test]
async fn dns_discovery_retries_truncated_ipv6_response_over_tcp() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 12),
            ttl_secs: 12,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    let (nameserver, udp_server, tcp_server) =
        match spawn_fake_dns_ipv6_server_with_tcp_fallback(answers).await {
            Ok(servers) => servers,
            Err(err) if err.root_cause().downcast_ref::<std::io::Error>().is_some() => {
                eprintln!("skipping IPv6 TCP fallback test: {err}");
                return Ok(());
            }
            Err(err) => return Err(err),
        };

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    udp_server.abort();
    tcp_server.abort();
    let _ = udp_server.await;
    let _ = tcp_server.await;

    let (endpoints, delay) = result?;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.12:443");
    assert_eq!(delay, Duration::from_secs(12));
    Ok(())
}

#[tokio::test]
async fn dns_query_accepts_another_resolver_after_servfail_and_stalled_tcp() -> Result<()> {
    let (udp, addr, tcp) = bind_fake_dns_udp_tcp_pair().await?;
    let failed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let good = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let peers = [failed.local_addr()?, addr, good.local_addr()?];
    let query = super::super::dns::query_raw_dns(
        "service.example",
        DNS_TYPE_A,
        &peers,
        test_dns_tuning().0,
    );
    tokio::pin!(query);
    let resolvers = async {
        let mut buf = [0; 512];
        let (len, peer) = failed.recv_from(&mut buf).await?;
        let mut response = build_test_dns_response(&buf[..len], &HashMap::new())?;
        response[3] |= 2;
        failed.send_to(&response, peer).await?;
        let (len, peer) = udp.recv_from(&mut buf).await?;
        let mut response = build_test_dns_response(&buf[..len], &HashMap::new())?;
        response[2] |= 0x02;
        udp.send_to(&response, peer).await?;
        // The healthy reply must arrive only after TCP fallback has started.
        let (stalled, _) = tcp.accept().await?;
        let (len, peer) = good.recv_from(&mut buf).await?;
        let expected = build_test_dns_response(&buf[..len], &service_a_answers())?;
        good.send_to(&expected, peer).await?;
        anyhow::Ok((stalled, expected))
    };
    let (_stalled, expected) = tokio::select! {
        result = resolvers => result?,
        early = &mut query => panic!("unexpected result before healthy answer: {early:?}"),
    };
    let answer = query.await?;
    assert_eq!(answer, expected);
    Ok(())
}

#[tokio::test]
async fn dns_discovery_retains_usable_a_when_aaaa_fails() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 12,
        }],
    );
    let (nameserver, server) =
        spawn_fake_dns_server_with_failing_qtypes(answers, vec![DNS_TYPE_AAAA], 2).await?;

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    server.abort();
    let _ = server.await;

    let (endpoints, delay) = result?;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:443");
    assert_eq!(delay, Duration::from_secs(12));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_retains_usable_aaaa_when_a_fails() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_AAAA),
        vec![TestDnsRecord::Aaaa {
            addr: Ipv6Addr::LOCALHOST,
            ttl_secs: 9,
        }],
    );
    let (nameserver, server) =
        spawn_fake_dns_server_with_failing_qtypes(answers, vec![DNS_TYPE_A], 2).await?;

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    server.abort();
    let _ = server.await;

    let (endpoints, delay) = result?;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(delay, Duration::from_secs(9));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_errors_when_both_families_fail() -> Result<()> {
    let (nameserver, server) = spawn_fake_dns_server_with_failing_qtypes(
        HashMap::new(),
        vec![DNS_TYPE_A, DNS_TYPE_AAAA],
        2,
    )
    .await?;

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await;

    server.abort();
    let _ = server.await;

    assert!(result.is_err());
    Ok(())
}

fn ipv6_bind_failure(
    ipv6: bool,
) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::UdpSocket>> + Send>> {
    Box::pin(async move {
        if ipv6 {
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "forced bind failure",
            ))
        } else {
            tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await
        }
    })
}

#[tokio::test]
async fn dns_query_isolates_ipv6_bind_failure() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 13),
            ttl_secs: 9,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    let (nameserver, server) = spawn_fake_dns_server(answers).await?;
    let unavailable_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
    let response = query_raw_dns_with_binder(
        "service.example",
        DNS_TYPE_A,
        &[unavailable_v6, nameserver],
        test_dns_tuning().0,
        ipv6_bind_failure as DnsSocketBinder,
    )
    .await;

    server.abort();
    let _ = server.await;

    assert!(!response?.is_empty());
    Ok(())
}

fn all_bind_failure(
    ipv6: bool,
) -> Pin<Box<dyn Future<Output = io::Result<tokio::net::UdpSocket>> + Send>> {
    Box::pin(async move {
        let message = if ipv6 {
            "forced IPv6 bind failure"
        } else {
            "forced IPv4 bind failure"
        };
        Err(io::Error::new(io::ErrorKind::AddrNotAvailable, message))
    })
}

#[tokio::test]
async fn dns_query_reports_last_bind_failure_when_no_nameserver_is_usable() -> Result<()> {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
    let err = query_raw_dns_with_binder(
        "service.example",
        DNS_TYPE_A,
        &[v4, v6],
        test_dns_tuning().0,
        all_bind_failure as DnsSocketBinder,
    )
    .await
    .expect_err("no nameserver socket can be bound");
    assert_eq!(format!("{err:#}"), "forced IPv6 bind failure");
    Ok(())
}

#[tokio::test]
async fn dns_discovery_query_timeout_aborts_stalled_tcp_fallback() -> Result<()> {
    use tokio::time::{Instant, advance, pause, resume};
    let (udp, addr, tcp) = bind_fake_dns_udp_tcp_pair().await?;
    let nameservers = [addr];
    let budget = Duration::from_secs(30);
    let start = Instant::now();
    let query =
        super::super::dns::query_raw_dns("service.example", DNS_TYPE_A, &nameservers, budget);
    tokio::pin!(query);
    let resolver = async {
        let mut buf = [0; 512];
        let (len, peer) = udp.recv_from(&mut buf).await?;
        let mut response = build_test_dns_response(&buf[..len], &HashMap::new())?;
        response[2] |= 0x02;
        // Spend most of the budget in UDP. Keep real time for socket readiness.
        pause();
        advance(Duration::from_secs(20)).await;
        resume();
        udp.send_to(&response, peer).await?;
        let (mut stream, _) = tcp.accept().await?;
        stream.read_exact(&mut buf[..len + 2]).await?;
        anyhow::Ok(stream)
    };
    let _stalled = tokio::select! {
        stream = resolver => stream?,
        result = &mut query => panic!("expected TCP fallback, got {result:?}"),
    };
    pause();
    let err = query.await.expect_err("stalled TCP fallback must fail");
    assert!(err.to_string().contains("timed out"));
    assert!((budget..budget + Duration::from_secs(1)).contains(&start.elapsed()));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_uses_configured_ttl_fallback_without_records() -> Result<()> {
    let (nameserver, server) = spawn_fake_dns_server(HashMap::new()).await?;
    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let ttl_fallback = Duration::from_secs(7);
    let (endpoints, delay) = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        Duration::from_secs(2),
        ttl_fallback,
        false,
    )
    .await?;

    server.abort();
    let _ = server.await;

    assert!(endpoints.is_empty());
    assert_eq!(delay, ttl_fallback);
    Ok(())
}

#[tokio::test]
async fn dns_discovery_keeps_address_ttl_when_https_records_carry_no_h3() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 300,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    answers.insert(("service.example".to_string(), DNS_TYPE_HTTPS), Vec::new());
    let (nameserver, server) = spawn_fake_dns_server(answers).await?;
    let mut config = discovery_config(UpstreamDiscoveryKind::Dns);
    config.max_ttl_ms = 600_000;

    let (endpoints, delay) = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        true,
    )
    .await?;

    server.abort();
    let _ = server.await;

    assert_eq!(endpoints.len(), 1);
    assert_eq!(delay, Duration::from_secs(300));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_serves_h3_alternatives_only_when_requested() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 300,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_HTTPS),
        vec![TestDnsRecord::Https {
            priority: 1,
            target: String::new(),
            alpn: vec!["h3".to_string()],
            port: None,
            ipv4_hints: vec![Ipv4Addr::new(127, 0, 0, 20)],
            ipv6_hints: Vec::new(),
            mandatory: Vec::new(),
            ttl_secs: 45,
        }],
    );
    let (nameserver, server) = spawn_fake_dns_server(answers).await?;
    let mut config = discovery_config(UpstreamDiscoveryKind::Dns);
    config.max_ttl_ms = 600_000;

    let (with_h3, h3_delay) = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        true,
    )
    .await?;
    let (without_h3, plain_delay) = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        false,
    )
    .await?;

    server.abort();
    let _ = server.await;

    assert_eq!(with_h3.len(), 2);
    let h3_endpoint = with_h3
        .iter()
        .find(|endpoint| endpoint.upstream.starts_with("h3://"))
        .expect("h3 alternative endpoint");
    assert_eq!(h3_endpoint.connect_authority(443)?, "127.0.0.20:443");
    assert_eq!(h3_delay, Duration::from_secs(45));
    assert_eq!(without_h3.len(), 1);
    assert_eq!(plain_delay, Duration::from_secs(300));
    Ok(())
}

/// Runs one discovery against the fake DNS server with HTTP/3 alternatives
/// requested, returning the endpoints and the clamped refresh delay.
async fn discover_with_h3(
    upstream: &str,
    answers: HashMap<(String, u16), Vec<TestDnsRecord>>,
) -> Result<(Vec<OriginEndpoint>, Duration)> {
    let (nameserver, server) = spawn_fake_dns_server(answers).await?;
    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        upstream,
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        true,
    )
    .await;
    server.abort();
    let _ = server.await;
    result
}

fn service_a_answers() -> HashMap<(String, u16), Vec<TestDnsRecord>> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 30,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    answers
}

#[tokio::test]
async fn dns_discovery_adds_https_rr_h3_endpoints() -> Result<()> {
    let mut answers = service_a_answers();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_HTTPS),
        vec![TestDnsRecord::HttpsRaw {
            priority: 1,
            target: String::new(),
            params: vec![
                (0, 2u16.to_be_bytes().to_vec()),
                (1, vec![2, b'h', b'3', 2, b'h', b'2']),
                (2, Vec::new()),
                (3, 9443u16.to_be_bytes().to_vec()),
                (4, Ipv4Addr::new(127, 0, 0, 12).octets().to_vec()),
            ],
            ttl_secs: 5,
        }],
    );

    let (endpoints, delay) = discover_with_h3("https://service.example", answers).await?;

    assert_eq!(delay, Duration::from_secs(5));
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:443");
    assert_eq!(endpoints[1].connect_authority(443)?, "127.0.0.12:9443");
    assert_eq!(
        endpoints[1].host_header_authority(443)?,
        "service.example:443"
    );
    assert_eq!(endpoints[1].tls_server_name()?, "service.example");
    assert!(endpoints[1].label().starts_with("h3://service.example:443"));
    Ok(())
}

#[tokio::test]
async fn dns_discovery_pins_https_h3_endpoints_to_configured_nameservers() -> Result<()> {
    let mut answers = service_a_answers();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_HTTPS),
        vec![TestDnsRecord::Https {
            priority: 1,
            target: String::new(),
            alpn: vec!["h3".to_string()],
            port: Some(9443),
            ipv4_hints: vec![Ipv4Addr::new(127, 0, 0, 12)],
            ipv6_hints: Vec::new(),
            mandatory: Vec::new(),
            ttl_secs: 5,
        }],
    );
    let (nameserver, server) = spawn_fake_dns_server(answers).await?;
    let mut config = discovery_config(UpstreamDiscoveryKind::Dns);
    config.nameservers = Some(vec![nameserver]);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
        true,
    )
    .await;
    server.abort();
    let _ = server.await;

    let (endpoints, _) = result?;
    let h3_endpoint = endpoints
        .iter()
        .find(|endpoint| endpoint.upstream.starts_with("h3://"))
        .expect("h3 alternative endpoint");
    assert_eq!(
        h3_endpoint.connect_addrs(),
        Some(
            &[std::net::SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 12)),
                9443,
            )][..]
        ),
    );
    Ok(())
}

#[tokio::test]
async fn dns_discovery_follows_https_alias_mode_for_h3_endpoints() -> Result<()> {
    let mut answers = service_a_answers();
    // A service record at the alias owner must not compete with the target.
    let service = |port| TestDnsRecord::Https {
        priority: 1,
        target: String::new(),
        alpn: vec!["h3".to_string()],
        port: Some(port),
        ipv4_hints: vec![Ipv4Addr::new(127, 0, 0, 12)],
        ipv6_hints: Vec::new(),
        mandatory: Vec::new(),
        ttl_secs: 20,
    };
    answers.insert(
        ("_8443._https.service.example".to_string(), DNS_TYPE_HTTPS),
        vec![
            TestDnsRecord::Https {
                priority: 0,
                target: "alias.example".to_string(),
                alpn: Vec::new(),
                port: None,
                ipv4_hints: Vec::new(),
                ipv6_hints: Vec::new(),
                mandatory: Vec::new(),
                ttl_secs: 2,
            },
            service(7443),
        ],
    );
    answers.insert(
        ("alias.example".to_string(), DNS_TYPE_HTTPS),
        vec![service(9443)],
    );
    let (endpoints, delay) = discover_with_h3("https://service.example:8443", answers).await?;

    assert_eq!(delay, Duration::from_secs(2));
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[1].connect_authority(443)?, "127.0.0.12:9443");
    assert_eq!(
        endpoints[1].host_header_authority(443)?,
        "service.example:8443"
    );
    assert_eq!(endpoints[1].tls_server_name()?, "service.example");
    Ok(())
}

#[tokio::test]
async fn dns_discovery_orders_hints_and_resolves_dot_owner_after_alias() -> Result<()> {
    let mut answers = service_a_answers();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_HTTPS),
        vec![TestDnsRecord::Https {
            priority: 0,
            target: "alias.example".to_string(),
            alpn: Vec::new(),
            port: None,
            ipv4_hints: Vec::new(),
            ipv6_hints: Vec::new(),
            mandatory: Vec::new(),
            ttl_secs: 20,
        }],
    );
    answers.insert(
        ("alias.example".to_string(), DNS_TYPE_HTTPS),
        vec![
            TestDnsRecord::Https {
                priority: 1,
                target: String::new(),
                alpn: vec!["h3-29".into(), "H3".into()],
                port: Some(7443),
                ipv4_hints: vec![Ipv4Addr::LOCALHOST],
                ipv6_hints: Vec::new(),
                mandatory: Vec::new(),
                ttl_secs: 1,
            },
            TestDnsRecord::Https {
                priority: 2,
                target: "hinted.example".into(),
                alpn: vec!["h3".into()],
                port: Some(8443),
                ipv4_hints: vec![Ipv4Addr::new(127, 0, 0, 12)],
                ipv6_hints: vec!["2001:db8::12".parse()?],
                mandatory: Vec::new(),
                ttl_secs: 10,
            },
            TestDnsRecord::Https {
                priority: 1,
                target: String::new(),
                alpn: vec!["h3".to_string()],
                port: Some(9443),
                ipv4_hints: Vec::new(),
                ipv6_hints: Vec::new(),
                mandatory: Vec::new(),
                ttl_secs: 4,
            },
        ],
    );
    answers.insert(
        ("alias.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 13),
            ttl_secs: 3,
        }],
    );
    answers.insert(
        ("alias.example".to_string(), DNS_TYPE_AAAA),
        vec![TestDnsRecord::Aaaa {
            addr: "2001:db8::13".parse()?,
            ttl_secs: 5,
        }],
    );

    let (endpoints, delay) = discover_with_h3("https://service.example", answers).await?;

    // The resolved dot owner's A record expires before either service or alias.
    assert_eq!(delay, Duration::from_secs(3));
    assert_eq!(endpoints.len(), 5);
    for (endpoint, authority) in endpoints[1..].iter().zip([
        "127.0.0.13:9443",
        "[2001:db8::13]:9443",
        "127.0.0.12:8443",
        "[2001:db8::12]:8443",
    ]) {
        assert_eq!(endpoint.connect_authority(443)?, authority);
        assert_eq!(endpoint.host_header_authority(443)?, "service.example:443");
        assert_eq!(endpoint.tls_server_name()?, "service.example");
    }
    Ok(())
}

#[tokio::test]
async fn dns_discovery_skips_https_rrs_with_unusable_mandatory_params() -> Result<()> {
    let mut answers = service_a_answers();
    // Unsupported key 65000, a mandatorily-required key that is absent (3),
    // and a self-reference (0) must each cause their record to be skipped;
    // the record mandating only the supported, present alpn key survives.
    let hint = |last: u8, port: Option<u16>, mandatory: Vec<u16>, ttl_secs| TestDnsRecord::Https {
        priority: 1,
        target: String::new(),
        alpn: vec!["h3".to_string()],
        port,
        ipv4_hints: vec![Ipv4Addr::new(127, 0, 0, last)],
        ipv6_hints: Vec::new(),
        mandatory,
        ttl_secs,
    };
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_HTTPS),
        vec![
            hint(12, Some(9443), vec![65000], 1),
            hint(13, None, vec![3], 1),
            hint(14, Some(9443), vec![0], 1),
            hint(15, Some(9443), vec![1], 5),
        ],
    );

    let (endpoints, delay) = discover_with_h3("https://service.example", answers).await?;

    assert_eq!(delay, Duration::from_secs(5)); // Skipped records cannot shorten the TTL.
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:443");
    assert_eq!(endpoints[1].connect_authority(443)?, "127.0.0.15:9443");
    Ok(())
}

#[tokio::test]
async fn dns_discovery_falls_back_to_a_and_aaaa_when_https_rrset_is_malformed() -> Result<()> {
    let mut answers = service_a_answers();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_AAAA),
        vec![TestDnsRecord::Aaaa {
            addr: Ipv6Addr::LOCALHOST,
            ttl_secs: 30,
        }],
    );
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_HTTPS),
        vec![
            TestDnsRecord::HttpsRaw {
                priority: 1,
                target: String::new(),
                params: vec![
                    (1, vec![2, b'h', b'3']),
                    (4, Ipv4Addr::new(127, 0, 0, 12).octets().to_vec()),
                ],
                ttl_secs: 5,
            },
            // One-byte port value: the whole RRset is malformed.
            TestDnsRecord::HttpsRaw {
                priority: 1,
                target: String::new(),
                params: vec![(1, vec![2, b'h', b'3']), (3, vec![0x12])],
                ttl_secs: 5,
            },
        ],
    );

    let (endpoints, delay) = discover_with_h3("https://service.example", answers).await?;

    // One malformed HTTPS record invalidates its whole RRset, preserving
    // only ordinary A/AAAA discovery and preventing the otherwise valid
    // h3 record.
    assert_eq!(delay, Duration::from_secs(30));
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:443");
    assert_eq!(endpoints[1].connect_authority(443)?, "[::1]:443");
    Ok(())
}
