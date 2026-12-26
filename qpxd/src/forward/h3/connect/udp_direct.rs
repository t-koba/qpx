use crate::forward::connect::target::ConnectTargetKind;
use anyhow::{Context, Result};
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
    let Some(target) = ConnectTargetKind::Udp
        .direct_addresses(host, port, upstream_timeout, allowed_destination_cidrs)
        .await?
        .next()
    else {
        return Ok(None);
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
