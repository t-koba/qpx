//! DNS wire query transport: socket binding, query ids and UDP exchange.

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
    query_raw_dns_with(name, qtype, nameservers, query_timeout, bind_dns_socket).await
}

#[cfg(test)]
pub(crate) async fn query_raw_dns_with_binder(
    name: &str,
    qtype: u16,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
    bind_socket: DnsSocketBinder,
) -> Result<Vec<u8>> {
    query_raw_dns_with(name, qtype, nameservers, query_timeout, bind_socket).await
}

async fn query_raw_dns_with(
    name: &str,
    qtype: u16,
    nameservers: &[SocketAddr],
    query_timeout: Duration,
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
        let socket = if nameserver.is_ipv4() {
            if ipv4_socket.is_none() {
                match bind_socket(false).await {
                    Ok(socket) => ipv4_socket = Some(socket),
                    Err(err) => {
                        last_send_err = Some(err);
                        continue;
                    }
                }
            }
            ipv4_socket.as_ref()
        } else {
            if ipv6_socket.is_none() {
                match bind_socket(true).await {
                    Ok(socket) => ipv6_socket = Some(socket),
                    Err(err) => {
                        last_send_err = Some(err);
                        continue;
                    }
                }
            }
            ipv6_socket.as_ref()
        }
        .expect("nameserver-family socket was initialized");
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
    let deadline = Instant::now() + query_timeout;
    while !pending.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let received = match (&mut ipv4_socket, &mut ipv6_socket) {
            (Some(ipv4), Some(ipv6)) => tokio::select! {
                result = timeout(remaining, ipv4.recv_from(&mut ipv4_buf)) => match result {
                    Ok(result) => result.ok().map(|(len, peer)| (peer, &ipv4_buf[..len])),
                    Err(_) => None,
                },
                result = timeout(remaining, ipv6.recv_from(&mut ipv6_buf)) => match result {
                    Ok(result) => result.ok().map(|(len, peer)| (peer, &ipv6_buf[..len])),
                    Err(_) => None,
                },
            },
            (Some(ipv4), None) => match timeout(remaining, ipv4.recv_from(&mut ipv4_buf)).await {
                Ok(result) => result.ok().map(|(len, peer)| (peer, &ipv4_buf[..len])),
                Err(_) => None,
            },
            (None, Some(ipv6)) => match timeout(remaining, ipv6.recv_from(&mut ipv6_buf)).await {
                Ok(result) => result.ok().map(|(len, peer)| (peer, &ipv6_buf[..len])),
                Err(_) => None,
            },
            (None, None) => break,
        };
        let (peer, response) = match received {
            Some(received) => received,
            None => break,
        };
        if !pending.contains(&peer) {
            continue;
        }
        if dns_response_is_truncated_match(response, id, name, qtype).unwrap_or(false) {
            return query_raw_dns_tcp(request.as_slice(), id, name, qtype, peer, query_timeout)
                .await;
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

async fn query_raw_dns_tcp(
    request: &[u8],
    id: u16,
    name: &str,
    qtype: u16,
    nameserver: SocketAddr,
    query_timeout: Duration,
) -> Result<Vec<u8>> {
    let mut stream = crate::upstream::dial::connect_tcp_staggered(
        [nameserver],
        Some(tokio::time::Instant::now() + query_timeout),
    )
    .await?;
    let len = u16::try_from(request.len()).map_err(|_| anyhow!("DNS request too large"))?;
    let mut framed = Vec::with_capacity(request.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(request);
    timeout(query_timeout, stream.write_all(framed.as_slice())).await??;

    let mut len_buf = [0u8; 2];
    timeout(query_timeout, stream.read_exact(&mut len_buf)).await??;
    let response_len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0u8; response_len];
    timeout(query_timeout, stream.read_exact(response.as_mut_slice())).await??;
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
