//! DNS wire query transport: one deadline across UDP and TCP fallback.

use super::*;

pub(crate) type DnsSocketBinder =
    fn(bool) -> Pin<Box<dyn Future<Output = std::io::Result<UdpSocket>> + Send>>;

fn bind_dns_socket(ipv6: bool) -> Pin<Box<dyn Future<Output = std::io::Result<UdpSocket>> + Send>> {
    Box::pin(async move {
        if ipv6 {
            UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await
        } else {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await
        }
    })
}

pub(crate) async fn query_raw_dns(
    name: &str,
    qtype: u16,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
) -> Result<Vec<u8>> {
    query_raw_dns_with_binder(name, qtype, nameservers, query_timeout, bind_dns_socket).await
}

pub(in crate::upstream::origin) async fn query_raw_dns_with_binder(
    name: &str,
    qtype: u16,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
    bind_socket: DnsSocketBinder,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + query_timeout;
    tokio::time::timeout_at(
        deadline,
        exchange(name, qtype, nameservers, deadline, bind_socket),
    )
    .await
    .map_err(|_| anyhow!("DNS query timed out for {name}"))?
}

async fn exchange(
    name: &str,
    qtype: u16,
    nameservers: &[SocketAddr],
    deadline: Instant,
    bind_socket: DnsSocketBinder,
) -> Result<Vec<u8>> {
    let mut request = Vec::with_capacity(256);
    let id = random_dns_query_id()?;
    request.extend_from_slice(&id.to_be_bytes());
    request.extend_from_slice(&0x0100u16.to_be_bytes());
    request.extend_from_slice(&1u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name_inner(name, &mut request)?;
    request.extend_from_slice(&qtype.to_be_bytes());
    request.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    if nameservers.is_empty() {
        return Err(anyhow!("no DNS nameservers configured"));
    }
    let mut ipv4_socket = None;
    let mut ipv6_socket = None;
    let mut last_rcode = None;
    let mut pending = HashSet::new();
    let mut last_send_err = None;
    for nameserver in nameservers.iter().copied() {
        let slot = if nameserver.is_ipv4() {
            &mut ipv4_socket
        } else {
            &mut ipv6_socket
        };
        let socket = match slot {
            Some(socket) => socket,
            None => match bind_socket(nameserver.is_ipv6()).await {
                Ok(socket) => slot.insert(socket),
                Err(err) => {
                    last_send_err = Some(err);
                    continue;
                }
            },
        };
        match socket.send_to(request.as_slice(), nameserver).await {
            Ok(_) => {
                pending.insert(nameserver);
            }
            Err(err) => {
                last_send_err = Some(err);
            }
        }
    }
    if pending.is_empty() {
        if let Some(err) = last_send_err {
            return Err(err.into());
        }
        return Err(anyhow!("DNS query timed out for {}", name));
    }

    let mut ipv4_buf = [0u8; 2048];
    let mut ipv6_buf = [0u8; 2048];
    while !pending.is_empty() {
        let (peer, response) = tokio::select! {
            result = receive(ipv4_socket.as_ref(), &mut ipv4_buf) => result?,
            result = receive(ipv6_socket.as_ref(), &mut ipv6_buf) => result?,
        };
        if !pending.contains(&peer) {
            continue;
        }
        if dns_response_is_truncated_match(response, id, name, qtype).unwrap_or(false) {
            return query_raw_dns_tcp(request.as_slice(), id, name, qtype, peer, deadline).await;
        }
        match dns_response_query_status(response, id, name, qtype) {
            Ok(DnsResponseStatus::Success) => return Ok(response.to_vec()),
            Ok(DnsResponseStatus::ErrorRcode(rcode)) => {
                last_rcode = Some(rcode);
                pending.remove(&peer);
            }
            Ok(DnsResponseStatus::Mismatch) | Err(_) => continue,
        }
    }
    if let Some(rcode) = last_rcode {
        return Err(anyhow!("DNS query failed for {name} with RCODE {rcode}"));
    }
    Err(anyhow!("DNS query timed out for {}", name))
}

async fn receive<'a>(
    socket: Option<&UdpSocket>,
    buf: &'a mut [u8],
) -> std::io::Result<(SocketAddr, &'a [u8])> {
    let Some(socket) = socket else {
        return std::future::pending().await;
    };
    let (len, peer) = socket.recv_from(buf).await?;
    Ok((peer, &buf[..len]))
}

async fn query_raw_dns_tcp(
    request: &[u8],
    id: u16,
    name: &str,
    qtype: u16,
    nameserver: SocketAddr,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut stream = qpx_core::dial::connect_tcp_staggered([nameserver], Some(deadline)).await?;
    let len = u16::try_from(request.len()).map_err(|_| anyhow!("DNS request too large"))?;
    let mut framed = Vec::with_capacity(request.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(request);
    stream.write_all(&framed).await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let response_len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0u8; response_len];
    stream.read_exact(&mut response).await?;
    match dns_response_query_status(response.as_slice(), id, name, qtype)? {
        DnsResponseStatus::Success => return Ok(response),
        DnsResponseStatus::ErrorRcode(rcode) => {
            return Err(anyhow!(
                "DNS TCP query failed for {name} with RCODE {rcode}"
            ));
        }
        DnsResponseStatus::Mismatch => {}
    }
    Err(anyhow!("DNS TCP response did not match query for {}", name))
}

fn random_dns_query_id() -> Result<u16> {
    let mut bytes = [0u8; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow!("failed to generate DNS query id"))?;
    Ok(u16::from_be_bytes(bytes))
}
