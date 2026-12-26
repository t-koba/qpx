#[cfg(unix)]
mod unix {
    use crate::unix_fd::set_cloexec;
    use anyhow::{Context, Result};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub(crate) fn adopt_inherited_udp_socket(fd: i32) -> Result<std::net::UdpSocket> {
        // SAFETY: fd is transferred by the parent handoff manifest and is uniquely adopted here.
        let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        socket
            .set_nonblocking(true)
            .context("failed to set inherited udp socket nonblocking")?;
        set_cloexec(socket.as_raw_fd(), true)?;
        Ok(socket)
    }

    pub(crate) fn duplicate_std_udp_socket_for_handoff(
        socket: &std::net::UdpSocket,
        kept_fds: &mut Vec<OwnedFd>,
    ) -> Result<i32> {
        let duplicated = OwnedFd::from(
            socket
                .try_clone()
                .context("failed to duplicate UDP socket for handoff")?,
        );
        let raw = duplicated.as_raw_fd();
        set_cloexec(raw, false)?;
        kept_fds.push(duplicated);
        Ok(raw)
    }
}

#[cfg(windows)]
mod windows {
    use anyhow::Result;

    pub(crate) fn adopt_inherited_udp_socket_windows(socket: &[u8]) -> Result<std::net::UdpSocket> {
        crate::windows_handoff::adopt_udp_socket(socket)
    }

    pub(crate) fn duplicate_std_udp_socket_for_child(
        socket: &std::net::UdpSocket,
        child_pid: u32,
    ) -> Result<Vec<u8>> {
        crate::windows_handoff::duplicate_socket_for_child(socket, child_pid)
    }
}

#[cfg(unix)]
pub(crate) use unix::*;
#[cfg(windows)]
pub(crate) use windows::*;
