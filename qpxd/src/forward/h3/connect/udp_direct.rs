use crate::forward::connect::target::ConnectTargetKind;
use anyhow::{Context, Result, anyhow};
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};

/// `None` means the configured policy denied every candidate, not a transport error.
pub(in crate::forward::h3) async fn open_direct_connect_udp_socket(
    host: &str,
    port: u16,
    upstream_timeout: Duration,
    allowed_destination_cidrs: &[String],
) -> Result<Option<UdpSocket>> {
    let addresses = ConnectTargetKind::Udp
        .direct_addresses(host, port, upstream_timeout, allowed_destination_cidrs)
        .await?;
    open_direct_connect_udp_socket_to_any(addresses, upstream_timeout).await
}

async fn open_direct_connect_udp_socket_to_any(
    mut addresses: impl Iterator<Item = SocketAddr>,
    upstream_timeout: Duration,
) -> Result<Option<UdpSocket>> {
    let Some(first) = addresses.next() else {
        return Ok(None);
    };
    timeout(upstream_timeout, async move {
        let mut last_error = None;
        for target in std::iter::once(first).chain(addresses) {
            match open_direct_connect_udp_socket_to(target).await {
                Ok(udp) => return Ok(Some(udp)),
                Err(error) => {
                    last_error = Some(error.context(format!("target {target}")));
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("CONNECT-UDP target setup failed")))
    })
    .await
    .context("CONNECT-UDP target setup timed out")?
}

async fn open_direct_connect_udp_socket_to(target: SocketAddr) -> Result<UdpSocket> {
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
    udp.connect(target)
        .await
        .context("CONNECT-UDP connect failed")?;
    Ok(udp)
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn direct_udp_tries_another_resolved_address_after_connect_fails() -> Result<()> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let peer_addr = peer.local_addr()?;
        let unreachable = SocketAddr::new(Ipv4Addr::BROADCAST.into(), peer_addr.port());
        let udp = open_direct_connect_udp_socket_to_any(
            [unreachable, peer_addr].into_iter(),
            Duration::from_secs(1),
        )
        .await?
        .ok_or_else(|| anyhow!("allowed CONNECT-UDP targets were omitted"))?;

        udp.send(b"fallback").await?;
        let mut received = [0; 8];
        let len = timeout(Duration::from_secs(1), peer.recv(&mut received)).await??;
        assert_eq!(&received[..len], b"fallback");
        Ok(())
    }
}
