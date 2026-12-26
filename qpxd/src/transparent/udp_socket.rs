#[cfg(target_os = "linux")]
use anyhow::anyhow;
use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub(super) fn bind_udp_listener(addr: SocketAddr, reuse_port: bool) -> Result<UdpSocket> {
    let std_socket = bind_udp_std_listener(addr, reuse_port)?;
    UdpSocket::from_std(std_socket).context("tokio UDP socket conversion failed")
}

pub(crate) fn bind_udp_std_listener(
    addr: SocketAddr,
    reuse_port: bool,
) -> Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("failed to create transparent UDP socket")?;
    socket
        .set_reuse_address(true)
        .context("failed to set transparent UDP SO_REUSEADDR")?;
    #[cfg(unix)]
    if reuse_port {
        let _ = socket.set_reuse_port(true);
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    socket
        .set_nonblocking(true)
        .context("failed to set transparent UDP socket nonblocking")?;
    #[cfg(target_os = "linux")]
    enable_original_dst_cmsgs(&socket, addr)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("transparent UDP bind failed on {}", addr))?;
    Ok(socket.into())
}

#[cfg(target_os = "linux")]
fn enable_original_dst_cmsgs(socket: &Socket, addr: SocketAddr) -> Result<()> {
    use std::os::fd::AsRawFd;

    let fd = socket.as_raw_fd();
    let value: libc::c_int = 1;
    let (level, ty) = if addr.is_ipv4() {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    };
    // SAFETY: fd is a live UDP socket and value points to a valid c_int option value.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            ty,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(anyhow!(
            "failed to enable transparent UDP original-dst ancillary data: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub(super) async fn recv_transparent_datagram(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    #[cfg(target_os = "linux")]
    {
        use tokio::io::Interest;

        let local = socket.local_addr()?;
        loop {
            if let Some((n, src, dst)) = socket
                .async_io(Interest::READABLE, || {
                    recvmsg_with_original_dst(socket, buf)
                })
                .await?
            {
                return Ok((n, src, dst.filter(|addr| *addr != local)));
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let (n, src) = socket.recv_from(buf).await?;
        Ok((n, src, None))
    }
}

#[cfg(target_os = "linux")]
fn recvmsg_with_original_dst(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> std::io::Result<Option<(usize, SocketAddr, Option<SocketAddr>)>> {
    use socket2::{SockAddr, SockAddrStorage};
    use std::mem::{size_of, size_of_val, zeroed};
    use std::os::fd::AsRawFd;

    let mut src = SockAddrStorage::zeroed();
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // Linux aligns cmsghdr records to sizeof(size_t), not byte alignment.
    // SAFETY: CMSG_SPACE computes the padded size for one IPv6 address.
    const SPACE: usize =
        unsafe { libc::CMSG_SPACE(size_of::<libc::sockaddr_in6>() as libc::c_uint) as usize };
    let mut control = [0usize; SPACE.div_ceil(size_of::<usize>())];
    // SAFETY: msghdr is fully initialized below before recvmsg observes it.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = std::ptr::from_mut(&mut src).cast();
    msg.msg_namelen = src.size_of();
    msg.msg_iov = (&mut iov as *mut libc::iovec).cast();
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;

    // SAFETY: msg references valid source, iovec, and control buffers for this call.
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Never route a partial packet or mistake incomplete metadata for SNI fallback.
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Ok(None);
    }
    // SAFETY: recvmsg filled the source storage for this IP socket.
    let Some(src) = (unsafe { SockAddr::new(src, msg.msg_namelen) }).as_socket() else {
        return Ok(None);
    };
    // SAFETY: recvmsg populated the aligned control buffer, still alive here.
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: libc identified this header in the returned control data.
        let header = unsafe { &*cmsg };
        let len = match (header.cmsg_level, header.cmsg_type) {
            (libc::SOL_IP, libc::IP_ORIGDSTADDR) => size_of::<libc::sockaddr_in>(),
            (libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR) => size_of::<libc::sockaddr_in6>(),
            _ => {
                // SAFETY: cmsg belongs to msg and the buffer remains live.
                cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
                continue;
            }
        };
        // SAFETY: CMSG_LEN computes the header plus payload size.
        if header.cmsg_len as u64 != u64::from(unsafe { libc::CMSG_LEN(len as _) }) {
            return Ok(None);
        }
        let mut dst = SockAddrStorage::zeroed();
        // SAFETY: the kernel returned a complete IP sockaddr of the checked
        // length. Copy into aligned storage before interpreting its family.
        let dst = unsafe {
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(cmsg),
                std::ptr::from_mut(&mut dst).cast(),
                len,
            );
            SockAddr::new(dst, len as _)
        };
        return Ok(dst.as_socket().map(|dst| (n as usize, src, Some(dst))));
    }
    Ok(Some((n as usize, src, None)))
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn truncated_datagram_is_skipped_without_losing_next_destination() {
    let listener = bind_udp_listener("0.0.0.0:0".parse().unwrap(), false).unwrap();
    let dst = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(b"oversize", dst).await.unwrap();
    sender.send_to(b"ok", dst).await.unwrap();
    let mut buf = [0; 2];
    let packet = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        recv_transparent_datagram(&listener, &mut buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(packet, (2, sender.local_addr().unwrap(), Some(dst)));
    assert_eq!(&buf, b"ok");
}
