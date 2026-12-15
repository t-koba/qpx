use super::*;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use qpx_core::config::{UpstreamDiscoveryConfig, UpstreamDiscoveryKind};

#[derive(Clone)]
enum TestDnsRecord {
    A {
        addr: Ipv4Addr,
        ttl_secs: u32,
    },
    Aaaa {
        addr: Ipv6Addr,
        ttl_secs: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
        ttl_secs: u32,
    },
    Https {
        target: Option<String>,
        alpn: Vec<&'static str>,
        port: Option<u16>,
        ipv4_hints: Vec<Ipv4Addr>,
        mandatory: Vec<u16>,
        ttl_secs: u32,
    },
    HttpsAlias {
        target: String,
        ttl_secs: u32,
    },
    HttpsRaw {
        priority: u16,
        target: Option<String>,
        params: Vec<(u16, Vec<u8>)>,
        ttl_secs: u32,
    },
}

async fn spawn_fake_dns_server(
    answers: HashMap<(String, u16), Vec<TestDnsRecord>>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            let response = build_test_dns_response(&buf[..n], &answers)?;
            socket.send_to(response.as_slice(), peer).await?;
        }
    });
    Ok((addr, task))
}

async fn spawn_fake_dns_ipv6_server(
    answers: HashMap<(String, u16), Vec<TestDnsRecord>>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            let response = build_test_dns_response(&buf[..n], &answers)?;
            socket.send_to(response.as_slice(), peer).await?;
        }
    });
    Ok((addr, task))
}

async fn spawn_fake_dns_rcode_server(rcode: u8) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            let mut response = build_test_dns_response(&buf[..n], &HashMap::new())?;
            response[3] = (response[3] & 0xf0) | (rcode & 0x0f);
            socket.send_to(response.as_slice(), peer).await?;
        }
    });
    Ok((addr, task))
}

async fn spawn_fake_dns_server_with_failing_qtypes(
    answers: HashMap<(String, u16), Vec<TestDnsRecord>>,
    failing_qtypes: Vec<u16>,
    rcode: u8,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await?;
            let request = &buf[..n];
            let qtype = dns_qtype_of_request(request).unwrap_or(0);
            let response = if failing_qtypes.contains(&qtype) {
                let mut response = build_test_dns_response(request, &HashMap::new())?;
                response[3] = (response[3] & 0xf0) | (rcode & 0x0f);
                response
            } else {
                build_test_dns_response(request, &answers)?
            };
            socket.send_to(response.as_slice(), peer).await?;
        }
    });
    Ok((addr, task))
}

fn dns_qtype_of_request(request: &[u8]) -> Result<u16> {
    let (_, next) = parse_dns_name(request, 12)?;
    if next + 4 > request.len() {
        return Err(anyhow!("dns question truncated"));
    }
    Ok(u16::from_be_bytes([request[next], request[next + 1]]))
}

async fn spawn_fake_dns_server_with_tcp_fallback(
    answers: HashMap<(String, u16), Vec<TestDnsRecord>>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>, JoinHandle<Result<()>>)> {
    let (udp, addr, tcp) = bind_fake_dns_udp_tcp_pair().await?;
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await?;
            let mut response = build_test_dns_response(&buf[..n], &HashMap::new())?;
            response[2] |= 0x02;
            udp.send_to(response.as_slice(), peer).await?;
        }
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await?;
            let answers = answers.clone();
            std::mem::drop(tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut request = vec![0u8; len];
                stream.read_exact(request.as_mut_slice()).await?;
                let response = build_test_dns_response(request.as_slice(), &answers)?;
                let response_len = u16::try_from(response.len())?;
                stream.write_all(&response_len.to_be_bytes()).await?;
                stream.write_all(response.as_slice()).await?;
                anyhow::Ok(())
            }));
        }
    });
    Ok((addr, udp_task, tcp_task))
}

/// Fake nameserver whose UDP answers always set the truncation bit while the
/// paired TCP listener accepts connections and never answers. Discovery must
/// therefore exercise its per-stage TCP query timeouts instead of succeeding.
async fn spawn_truncated_udp_with_stalling_tcp()
-> Result<(SocketAddr, JoinHandle<Result<()>>, JoinHandle<Result<()>>)> {
    let (udp, addr, tcp) = bind_fake_dns_udp_tcp_pair().await?;
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await?;
            let mut response = build_test_dns_response(&buf[..n], &HashMap::new())?;
            response[2] |= 0x02;
            udp.send_to(response.as_slice(), peer).await?;
        }
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let (stream, _) = tcp.accept().await?;
            std::mem::drop(tokio::spawn(async move {
                let _stream = stream;
                tokio::time::sleep(Duration::from_secs(30)).await;
                anyhow::Ok(())
            }));
        }
    });
    Ok((addr, udp_task, tcp_task))
}

async fn bind_fake_dns_udp_tcp_pair() -> Result<(UdpSocket, SocketAddr, TcpListener)> {
    let mut last_bind_error = None;
    for _ in 0..32 {
        match bind_fake_dns_udp_first().await {
            Ok(pair) => return Ok(pair),
            Err(_) => match bind_fake_dns_tcp_first().await {
                Ok(pair) => return Ok(pair),
                Err(err) => last_bind_error = Some(err),
            },
        }
    }
    Err(last_bind_error
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow!("failed to bind fake DNS TCP fallback")))
}

async fn bind_fake_dns_udp_first() -> std::io::Result<(UdpSocket, SocketAddr, TcpListener)> {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = udp.local_addr()?;
    let tcp = TcpListener::bind(addr).await?;
    Ok((udp, addr, tcp))
}

async fn bind_fake_dns_tcp_first() -> std::io::Result<(UdpSocket, SocketAddr, TcpListener)> {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let udp = UdpSocket::bind(addr).await?;
    Ok((udp, addr, tcp))
}

async fn spawn_fake_dns_ipv6_server_with_tcp_fallback(
    answers: HashMap<(String, u16), Vec<TestDnsRecord>>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>, JoinHandle<Result<()>>)> {
    let (udp, addr, tcp) = bind_fake_dns_ipv6_udp_tcp_pair().await?;
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await?;
            let mut response = build_test_dns_response(&buf[..n], &HashMap::new())?;
            response[2] |= 0x02;
            udp.send_to(response.as_slice(), peer).await?;
        }
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await?;
            let answers = answers.clone();
            std::mem::drop(tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await?;
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut request = vec![0u8; len];
                stream.read_exact(request.as_mut_slice()).await?;
                let response = build_test_dns_response(request.as_slice(), &answers)?;
                let response_len = u16::try_from(response.len())?;
                stream.write_all(&response_len.to_be_bytes()).await?;
                stream.write_all(response.as_slice()).await?;
                anyhow::Ok(())
            }));
        }
    });
    Ok((addr, udp_task, tcp_task))
}

async fn bind_fake_dns_ipv6_udp_tcp_pair() -> Result<(UdpSocket, SocketAddr, TcpListener)> {
    let tcp = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let udp = UdpSocket::bind(addr).await?;
    Ok((udp, addr, tcp))
}

fn build_test_dns_response(
    request: &[u8],
    answers: &HashMap<(String, u16), Vec<TestDnsRecord>>,
) -> Result<Vec<u8>> {
    if request.len() < 12 {
        return Err(anyhow!("dns request too short"));
    }
    let query_id = u16::from_be_bytes([request[0], request[1]]);
    let (name, next) = parse_dns_name(request, 12)?;
    if next + 4 > request.len() {
        return Err(anyhow!("dns question truncated"));
    }
    let qtype = u16::from_be_bytes([request[next], request[next + 1]]);
    let question_end = next + 4;
    let mut response = Vec::with_capacity(512);
    let records = answers
        .get(&(name.to_ascii_lowercase(), qtype))
        .cloned()
        .unwrap_or_default();

    response.extend_from_slice(&query_id.to_be_bytes());
    response.extend_from_slice(&0x8180u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&(records.len() as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&request[12..question_end]);

    for record in records {
        response.extend_from_slice(&0xc00cu16.to_be_bytes());
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        match record {
            TestDnsRecord::A { addr, ttl_secs } => {
                response.extend_from_slice(&ttl_secs.to_be_bytes());
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&addr.octets());
            }
            TestDnsRecord::Aaaa { addr, ttl_secs } => {
                response.extend_from_slice(&ttl_secs.to_be_bytes());
                response.extend_from_slice(&16u16.to_be_bytes());
                response.extend_from_slice(&addr.octets());
            }
            TestDnsRecord::Srv {
                priority,
                weight,
                port,
                target,
                ttl_secs,
            } => {
                let mut rdata = Vec::with_capacity(64);
                rdata.extend_from_slice(&priority.to_be_bytes());
                rdata.extend_from_slice(&weight.to_be_bytes());
                rdata.extend_from_slice(&port.to_be_bytes());
                encode_dns_name(target.as_str(), &mut rdata)?;
                response.extend_from_slice(&ttl_secs.to_be_bytes());
                response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                response.extend_from_slice(rdata.as_slice());
            }
            TestDnsRecord::Https {
                target,
                alpn,
                port,
                ipv4_hints,
                mandatory,
                ttl_secs,
            } => {
                let mut rdata = Vec::with_capacity(96);
                rdata.extend_from_slice(&1u16.to_be_bytes());
                if let Some(target) = target {
                    encode_dns_name(target.as_str(), &mut rdata)?;
                } else {
                    rdata.push(0);
                }
                if !mandatory.is_empty() {
                    let mut value = Vec::with_capacity(mandatory.len() * 2);
                    for key in mandatory {
                        value.extend_from_slice(&key.to_be_bytes());
                    }
                    push_svc_param(&mut rdata, 0, value.as_slice());
                }
                let mut alpn_value = Vec::new();
                for id in alpn {
                    alpn_value.push(id.len() as u8);
                    alpn_value.extend_from_slice(id.as_bytes());
                }
                push_svc_param(&mut rdata, 1, alpn_value.as_slice());
                if let Some(port) = port {
                    push_svc_param(&mut rdata, 3, &port.to_be_bytes());
                }
                if !ipv4_hints.is_empty() {
                    let mut value = Vec::with_capacity(ipv4_hints.len() * 4);
                    for addr in ipv4_hints {
                        value.extend_from_slice(&addr.octets());
                    }
                    push_svc_param(&mut rdata, 4, value.as_slice());
                }
                response.extend_from_slice(&ttl_secs.to_be_bytes());
                response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                response.extend_from_slice(rdata.as_slice());
            }
            TestDnsRecord::HttpsAlias { target, ttl_secs } => {
                let mut rdata = Vec::with_capacity(64);
                rdata.extend_from_slice(&0u16.to_be_bytes());
                encode_dns_name(target.as_str(), &mut rdata)?;
                response.extend_from_slice(&ttl_secs.to_be_bytes());
                response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                response.extend_from_slice(rdata.as_slice());
            }
            TestDnsRecord::HttpsRaw {
                priority,
                target,
                params,
                ttl_secs,
            } => {
                let mut rdata = Vec::with_capacity(96);
                rdata.extend_from_slice(&priority.to_be_bytes());
                if let Some(target) = target {
                    encode_dns_name(target.as_str(), &mut rdata)?;
                } else {
                    rdata.push(0);
                }
                for (key, value) in params {
                    push_svc_param(&mut rdata, key, value.as_slice());
                }
                response.extend_from_slice(&ttl_secs.to_be_bytes());
                response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                response.extend_from_slice(rdata.as_slice());
            }
        }
    }

    Ok(response)
}

fn push_svc_param(out: &mut Vec<u8>, key: u16, value: &[u8]) {
    out.extend_from_slice(&key.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

fn build_test_dns_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut request = Vec::with_capacity(256);
    request.extend_from_slice(&id.to_be_bytes());
    request.extend_from_slice(&0x0100u16.to_be_bytes());
    request.extend_from_slice(&1u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(name, &mut request)?;
    request.extend_from_slice(&qtype.to_be_bytes());
    request.extend_from_slice(&1u16.to_be_bytes());
    Ok(request)
}

/// Production-default DNS tuning for discovery tests: the 2s per-query
/// timeout and 30s no-TTL refresh-delay fallback from `dns.rs`.
pub(super) fn test_dns_tuning() -> (Duration, Duration) {
    (Duration::from_secs(2), Duration::from_secs(30))
}

fn discovery_config(kind: UpstreamDiscoveryKind) -> UpstreamDiscoveryConfig {
    UpstreamDiscoveryConfig {
        kind,
        name: None,
        port: None,
        interval_ms: 30_000,
        min_ttl_ms: 1_000,
        max_ttl_ms: 30_000,
        stale_hold_ms: 30_000,
        refresh_timeout_ms: 10_000,
    }
}

mod dns;
mod https;
mod srv;
mod validation;
