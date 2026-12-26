use anyhow::{Context, Result, anyhow};
use cidr::IpCidr;
use std::net::SocketAddr;
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::{Duration, timeout};

/// `None` means the configured policy denied every candidate, not a transport error.
pub(in crate::forward::h3) async fn open_direct_connect_udp_socket(
    host: &str,
    port: u16,
    upstream_timeout: Duration,
    allowed_destination_cidrs: &[String],
) -> Result<Option<UdpSocket>> {
    let allowed_cidrs = allowed_destination_cidrs
        .iter()
        .map(|cidr| cidr.parse())
        .collect::<std::result::Result<Vec<IpCidr>, _>>()
        .context("invalid CONNECT-UDP destination CIDR")?;
    let addresses = timeout(upstream_timeout, lookup_host((host, port)))
        .await
        .context("CONNECT-UDP target resolution timed out")?
        .context("CONNECT-UDP target resolution failed")?;
    let Some(target) = select_target(addresses, &allowed_cidrs) else {
        return if allowed_cidrs.is_empty() {
            Err(anyhow!(
                "CONNECT-UDP target resolution returned no addresses"
            ))
        } else {
            Ok(None)
        };
    };
    let bind_addr = if target.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    };
    let udp = UdpSocket::bind(bind_addr)
        .await
        .context("CONNECT-UDP bind failed")?;
    disable_fragmentation(&udp, target.is_ipv4())
        .context("CONNECT-UDP cannot prevent fragmentation")?;
    // Use the approved address, not the original hostname, to avoid a second resolution.
    timeout(upstream_timeout, udp.connect(target))
        .await
        .context("CONNECT-UDP connect timed out")?
        .context("CONNECT-UDP connect failed")?;
    Ok(Some(udp))
}

// RFC 9298 §3: let the kernel reject packets exceeding the path MTU.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd"
))]
fn disable_fragmentation(udp: &UdpSocket, ipv4: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (option, value) = if ipv4 {
        (libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_DO)
    } else {
        (libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_DO)
    };
    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    let (option, value) = (
        if ipv4 {
            libc::IP_DONTFRAG
        } else {
            libc::IPV6_DONTFRAG
        },
        1i32,
    );
    let level = if ipv4 {
        libc::IPPROTO_IP
    } else {
        libc::IPPROTO_IPV6
    };
    // SAFETY: the socket is live and these options take a native int by pointer.
    let result = unsafe {
        libc::setsockopt(
            udp.as_raw_fd(),
            level,
            option,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as _,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn disable_fragmentation(udp: &UdpSocket, ipv4: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock as ws;
    let (level, option) = if ipv4 {
        (ws::IPPROTO_IP, ws::IP_DONTFRAGMENT)
    } else {
        (ws::IPPROTO_IPV6, ws::IPV6_DONTFRAG)
    };
    let value = 1i32;
    // SAFETY: Winsock reads a BOOL from live storage on this borrowed socket.
    unsafe {
        if ws::setsockopt(
            udp.as_raw_socket() as _,
            level,
            option,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as _,
        ) != 0
        {
            return Err(std::io::Error::from_raw_os_error(ws::WSAGetLastError()));
        }
    }
    Ok(())
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd"
)))]
fn disable_fragmentation(_: &UdpSocket, _: bool) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn select_target(
    addresses: impl IntoIterator<Item = SocketAddr>,
    allowed_cidrs: &[IpCidr],
) -> Option<SocketAddr> {
    // Apply policy and DF to the actual address family used on the wire.
    addresses
        .into_iter()
        .map(|addr| match addr {
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map_or(addr, |ip| SocketAddr::new(ip.into(), v6.port())),
            v4 => v4,
        })
        .find(|addr| {
            allowed_cidrs.is_empty() || allowed_cidrs.iter().any(|cidr| cidr.contains(&addr.ip()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_udp_literal_target_must_match_a_cidr() {
        let v4 = "192.0.2.42:443".parse().unwrap();
        let v6 = "[2001:db8:1::42]:53".parse().unwrap();
        let allowed = [
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8:1::/48".parse().unwrap(),
        ];
        let mapped = "[::ffff:192.0.2.42]:443".parse().unwrap();
        assert_eq!(select_target([mapped], &["::/0".parse().unwrap()]), None);
        assert_eq!(select_target([mapped], &allowed), Some(v4));
        assert_eq!(select_target([v4], &allowed), Some(v4));
        assert_eq!(select_target([v6], &allowed), Some(v6));
        assert_eq!(select_target([v4], &allowed[1..]), None);
    }

    #[test]
    fn connect_udp_selects_the_first_permitted_hostname_answer() {
        // A fixed resolver answer list in resolver order; no DNS needed.
        let answers = [
            "[2001:db8:2::1]:443",
            "192.0.2.42:443",
            "[2001:db8:1::1]:443",
        ]
        .map(|addr| addr.parse().unwrap());
        let allowed = [
            "2001:db8:1::/48".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
        ];
        assert_eq!(select_target(answers, &allowed), Some(answers[1]));
        assert_eq!(select_target(answers, &[]), Some(answers[0]));
        assert_eq!(
            select_target(answers, &["198.51.100.0/24".parse().unwrap()]),
            None
        );
        assert_eq!(select_target([], &allowed), None);
    }
}
