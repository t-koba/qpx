use anyhow::{Result, anyhow};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::time::{Duration, timeout};

#[cfg(test)]
pub(super) fn redirect_host_is_private_ip(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    host.parse::<IpAddr>()
        .is_ok_and(ip_is_non_global_for_subrequest)
}

pub(super) async fn redirect_host_resolves_to_private_ip(
    uri: &http::Uri,
    host: &str,
    timeout_dur: Duration,
) -> Result<bool> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(false);
    }
    let port = default_port(uri);
    let mut addrs = timeout(timeout_dur, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow!("subrequest redirect Location DNS lookup timed out"))?
        .map_err(|err| anyhow!("subrequest redirect Location DNS lookup failed: {err}"))?;
    Ok(addrs.any(|addr| redirect_ip_is_private(addr.ip())))
}

pub(super) fn redirect_ip_is_private(ip: IpAddr) -> bool {
    ip_is_non_global_for_subrequest(ip)
}

pub(super) fn host_is_non_global_ip(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']);
    host.parse::<IpAddr>()
        .is_ok_and(ip_is_non_global_for_subrequest)
}

pub(super) async fn resolve_public_subrequest_addr(
    uri: &http::Uri,
    host: &str,
    timeout_dur: Duration,
) -> Result<Vec<SocketAddr>> {
    let port = default_port(uri);
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if ip_is_non_global_for_subrequest(ip) {
            return Err(anyhow!("target points to a private IP"));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs = timeout(timeout_dur, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow!("target DNS lookup timed out"))?
        .map_err(|err| anyhow!("target DNS lookup failed: {err}"))?
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err(anyhow!("target DNS lookup returned no addresses"));
    }
    if addrs
        .iter()
        .any(|addr| ip_is_non_global_for_subrequest(addr.ip()))
    {
        return Err(anyhow!("target resolves to a private IP"));
    }
    Ok(addrs)
}

fn default_port(uri: &http::Uri) -> u16 {
    uri.port_u16()
        .or_else(|| match uri.scheme_str() {
            Some("https") => Some(443),
            Some("http") => Some(80),
            _ => None,
        })
        .unwrap_or(80)
}

fn ip_is_non_global_for_subrequest(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ipv4_is_non_global_for_subrequest(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return ipv4_is_non_global_for_subrequest(mapped);
            }
            ipv6_is_non_global_for_subrequest(ip)
        }
    }
}

fn ipv4_is_non_global_for_subrequest(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..=127).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
        || (a == 192 && b == 0 && c == 0 && !matches!(d, 9 | 10))
        // RFC 7526 deprecates the 6to4 relay anycast prefix.
        || (a == 192 && b == 88 && c == 99)
}

fn ipv6_is_non_global_for_subrequest(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    ip.is_loopback()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        // RFC 9637 reserves 3fff::/20 for IPv6 documentation.
        || (segments[0] == 0x3fff && segments[1] < 0x1000)
        || (segments[0] & 0xe000) != 0x2000
        || ipv6_is_special_purpose_global_unicast(segments)
}

fn ipv6_is_special_purpose_global_unicast(segments: [u16; 8]) -> bool {
    let discard_only_100_64 =
        segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
    let ietf_protocol_assignment_2001_23 = segments[0] == 0x2001
        && segments[1] <= 0x01ff
        && !ipv6_is_globally_reachable_ietf_assignment(segments);
    let six_to_four_2002_16 = segments[0] == 0x2002;
    discard_only_100_64 || ietf_protocol_assignment_2001_23 || six_to_four_2002_16
}

fn ipv6_is_globally_reachable_ietf_assignment(segments: [u16; 8]) -> bool {
    let [first, second, third, fourth, fifth, sixth, seventh, eighth] = segments;
    first == 0x2001
        && ((second == 0x0001
            && third == 0
            && fourth == 0
            && fifth == 0
            && sixth == 0
            && seventh == 0
            && matches!(eighth, 1..=3))
            || second == 0x0003
            || (second == 0x0004 && third == 0x0112)
            || (second & 0xfff0) == 0x0020
            || (second & 0xfff0) == 0x0030)
}
