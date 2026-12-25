use super::*;
use std::collections::HashMap;
use tokio::task::JoinHandle;

#[derive(Clone)]
struct DnsAnswer {
    qtype: u16,
    ttl_secs: u32,
    rdata: Vec<u8>,
}

fn address_answer(qtype: u16, ttl_secs: u32, rdata: Vec<u8>) -> DnsAnswer {
    DnsAnswer {
        qtype,
        ttl_secs,
        rdata,
    }
}

fn https_answer(
    priority: u16,
    target: &str,
    ttl_secs: u32,
    params: &[(u16, Vec<u8>)],
) -> Result<DnsAnswer> {
    let mut rdata = priority.to_be_bytes().to_vec();
    encode_dns_name(target, &mut rdata)?;
    for (key, value) in params {
        rdata.extend_from_slice(&key.to_be_bytes());
        rdata.extend_from_slice(&(value.len() as u16).to_be_bytes());
        rdata.extend_from_slice(value);
    }
    Ok(address_answer(DNS_TYPE_HTTPS, ttl_secs, rdata))
}

async fn spawn_dns_stub(
    answers: HashMap<(String, u16), Vec<DnsAnswer>>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut request = [0u8; 2048];
        while let Ok((len, peer)) = socket.recv_from(&mut request).await {
            let query = &request[..len];
            let Ok((name, question_end)) = parse_dns_name(query, 12) else {
                continue;
            };
            if question_end + 4 > query.len() {
                continue;
            }
            let qtype = u16::from_be_bytes([query[question_end], query[question_end + 1]]);
            let key = (name.to_ascii_lowercase(), qtype);
            let records = answers.get(&key).map(Vec::as_slice).unwrap_or_default();
            let response = response_for_query(query, records);
            let _ = socket.send_to(&response, peer).await;
        }
    });
    Ok((address, task))
}

fn response_for_query(query: &[u8], records: &[DnsAnswer]) -> Vec<u8> {
    let (_, question_end) = parse_dns_name(query, 12).expect("test DNS query name");
    let question_end = question_end + 4;
    let mut response = query[..question_end].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
    response[8..12].fill(0);
    for record in records {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&record.qtype.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&record.ttl_secs.to_be_bytes());
        response.extend_from_slice(&(record.rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&record.rdata);
    }
    response
}

#[tokio::test]
async fn https_h3_discovery_follows_alias_and_orders_service_targets() -> Result<()> {
    let origin = "origin.example.test";
    let alias = "alias.example.test";
    let mut answers = HashMap::new();
    answers.insert(
        (origin.to_string(), DNS_TYPE_HTTPS),
        vec![https_answer(0, alias, 50, &[])?],
    );
    answers.insert(
        (alias.to_string(), DNS_TYPE_HTTPS),
        vec![
            https_answer(
                2,
                "hinted.example.test",
                40,
                &[
                    (1, vec![2, b'h', b'3']),
                    (3, 9443u16.to_be_bytes().to_vec()),
                    (4, vec![198, 51, 100, 12]),
                    (
                        6,
                        "2001:db8::12"
                            .parse::<Ipv6Addr>()
                            .expect("test IPv6 address")
                            .octets()
                            .to_vec(),
                    ),
                ],
            )?,
            // A root TargetName uses the service record owner for address lookup.
            https_answer(
                1,
                ".",
                30,
                &[
                    (1, vec![2, b'h', b'3']),
                    (3, 8443u16.to_be_bytes().to_vec()),
                ],
            )?,
            // Unsupported mandatory parameters make a ServiceMode record unusable.
            // It must not add an endpoint or lower the refresh TTL.
            https_answer(
                1,
                "unsupported.example.test",
                5,
                &[
                    (0, 65000u16.to_be_bytes().to_vec()),
                    (1, vec![2, b'h', b'3']),
                    (3, 9555u16.to_be_bytes().to_vec()),
                    (4, vec![203, 0, 113, 99]),
                ],
            )?,
        ],
    );
    answers.insert(
        (alias.to_string(), DNS_TYPE_A),
        vec![address_answer(DNS_TYPE_A, 20, vec![198, 51, 100, 11])],
    );
    answers.insert(
        (alias.to_string(), DNS_TYPE_AAAA),
        vec![address_answer(
            DNS_TYPE_AAAA,
            25,
            "2001:db8::11"
                .parse::<Ipv6Addr>()
                .expect("test IPv6 address")
                .octets()
                .to_vec(),
        )],
    );
    let (nameserver, task) = spawn_dns_stub(answers).await?;

    let (endpoints, refresh_delay) = resolve_https_h3_endpoints(
        origin,
        443,
        None,
        &[nameserver],
        Duration::from_secs(1),
        Duration::from_secs(60),
    )
    .await?;
    task.abort();
    let _ = task.await;

    let upstream = format!("h3://{origin}:443");
    let expected = vec![
        OriginEndpoint::discovered(
            upstream.as_str(),
            "198.51.100.11".to_string(),
            8443,
            origin.to_string(),
            443,
            origin.to_string(),
        ),
        OriginEndpoint::discovered(
            upstream.as_str(),
            "2001:db8::11".to_string(),
            8443,
            origin.to_string(),
            443,
            origin.to_string(),
        ),
        OriginEndpoint::discovered(
            upstream.as_str(),
            "198.51.100.12".to_string(),
            9443,
            origin.to_string(),
            443,
            origin.to_string(),
        ),
        OriginEndpoint::discovered(
            upstream.as_str(),
            "2001:db8::12".to_string(),
            9443,
            origin.to_string(),
            443,
            origin.to_string(),
        ),
    ];
    assert_eq!(endpoints, expected);
    assert_eq!(refresh_delay, Some(Duration::from_secs(20)));
    Ok(())
}

#[tokio::test]
async fn malformed_https_discovery_keeps_direct_origin_addresses() -> Result<()> {
    let origin = "origin.example.test";
    let base = format!("https://{origin}");
    let answers = HashMap::from([
        (
            (origin.to_string(), DNS_TYPE_A),
            vec![address_answer(DNS_TYPE_A, 30, vec![192, 0, 2, 1])],
        ),
        (
            (origin.to_string(), DNS_TYPE_AAAA),
            vec![address_answer(
                DNS_TYPE_AAAA,
                40,
                "2001:db8::1"
                    .parse::<Ipv6Addr>()
                    .expect("test IPv6 address")
                    .octets()
                    .to_vec(),
            )],
        ),
        (
            (origin.to_string(), DNS_TYPE_HTTPS),
            vec![address_answer(DNS_TYPE_HTTPS, 5, vec![0, 0])],
        ),
    ]);
    let (nameserver, task) = spawn_dns_stub(answers).await?;
    let config = UpstreamDiscoveryConfig {
        kind: UpstreamDiscoveryKind::Dns,
        name: None,
        port: None,
        interval_ms: 1_000,
        min_ttl_ms: 1_000,
        max_ttl_ms: 60_000,
        stale_hold_ms: 0,
        refresh_timeout_ms: 1_000,
    };

    let (endpoints, refresh_delay) = discover_origin_endpoints_with_nameservers(
        base.as_str(),
        &config,
        &[nameserver],
        Duration::from_secs(1),
        Duration::from_secs(60),
        true,
    )
    .await?;
    task.abort();
    let _ = task.await;

    let expected = vec![
        OriginEndpoint::discovered(
            base.as_str(),
            "192.0.2.1".to_string(),
            443,
            origin.to_string(),
            443,
            origin.to_string(),
        ),
        OriginEndpoint::discovered(
            base.as_str(),
            "2001:db8::1".to_string(),
            443,
            origin.to_string(),
            443,
            origin.to_string(),
        ),
    ];
    assert_eq!(endpoints, expected);
    assert_eq!(refresh_delay, Duration::from_secs(30));
    Ok(())
}
