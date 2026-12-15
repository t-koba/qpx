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
async fn dns_discovery_falls_back_after_resolver_error_rcode() -> Result<()> {
    let mut answers = HashMap::new();
    answers.insert(
        ("service.example".to_string(), DNS_TYPE_A),
        vec![TestDnsRecord::A {
            addr: Ipv4Addr::new(127, 0, 0, 10),
            ttl_secs: 30,
        }],
    );
    answers.insert(("service.example".to_string(), DNS_TYPE_AAAA), Vec::new());
    let (bad_nameserver, bad_server) = spawn_fake_dns_rcode_server(2).await?;
    let (good_nameserver, good_server) = spawn_fake_dns_server(answers).await?;

    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example:9443",
        &config,
        &[bad_nameserver, good_nameserver],
        test_dns_tuning().0,
        test_dns_tuning().1,
    )
    .await;

    bad_server.abort();
    good_server.abort();
    let _ = bad_server.await;
    let _ = good_server.await;

    let (endpoints, _) = result?;
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].connect_authority(443)?, "127.0.0.10:9443");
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
    let (nameserver, udp_server, tcp_server) = spawn_truncated_udp_with_stalling_tcp().await?;
    let config = discovery_config(UpstreamDiscoveryKind::Dns);
    let start = std::time::Instant::now();
    let result = discover_origin_endpoints_with_nameservers(
        "https://service.example",
        &config,
        &[nameserver],
        Duration::from_millis(100),
        Duration::from_secs(30),
    )
    .await;
    let elapsed = start.elapsed();

    udp_server.abort();
    tcp_server.abort();
    let _ = udp_server.await;
    let _ = tcp_server.await;

    assert!(
        result.is_err(),
        "stalled TCP fallback must fail, not hang or succeed"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "configured 100ms timeout must fail promptly, took {elapsed:?}"
    );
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
    )
    .await?;

    server.abort();
    let _ = server.await;

    assert!(endpoints.is_empty());
    assert_eq!(delay, ttl_fallback);
    Ok(())
}
