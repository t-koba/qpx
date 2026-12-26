//! DNS wire query transport: one deadline across UDP and TCP fallback.

use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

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

    // Each peer owns its UDP socket and any TCP retry. Returning or timing
    // out drops all outstanding exchanges, including stalled TCP reads.
    let request = request.as_slice();
    let mut replies = nameservers
        .iter()
        .map(|&peer| async move {
            let socket = bind_socket(peer.is_ipv6()).await?;
            socket.connect(peer).await?;
            socket.send(request).await?;
            let mut buf = [0; 2048];
            loop {
                let len = socket.recv(&mut buf).await?;
                let response = &buf[..len];
                match dns_response_query_status(response, id, name, qtype) {
                    Ok(DnsResponseStatus::Success) => return Ok(response.to_vec()),
                    Ok(DnsResponseStatus::Truncated) => {
                        return query_raw_dns_tcp(request, id, name, qtype, peer, deadline).await;
                    }
                    Ok(DnsResponseStatus::ErrorRcode(rcode)) => {
                        return Err(anyhow!("DNS query failed for {name} with RCODE {rcode}"));
                    }
                    Ok(DnsResponseStatus::Mismatch) | Err(_) => continue,
                }
            }
        })
        .collect::<FuturesUnordered<_>>();
    let mut last_error = None;
    while let Some(result) = replies.next().await {
        match result {
            Ok(response) => return Ok(response),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no DNS nameservers configured")))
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
        DnsResponseStatus::Truncated | DnsResponseStatus::Mismatch => {}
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
