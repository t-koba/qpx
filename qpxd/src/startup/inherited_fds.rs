/// Inherited-fd hygiene (Linux sweep; pure allowlist parsing everywhere).
///
/// File descriptors a launcher leaves open that are not part of a sanctioned
/// upgrade handoff must not leak into listeners, child processes or accepted
/// sockets. The allowlist is the union of fd numbers named by the handoff env
/// channels, read without consuming them (adoption later takes and removes
/// the vars):
/// - `QPX_UPGRADE_READY_FD` (decimal; see upgrade/unix.rs),
/// - `QPX_INHERITED_QUIC_BROKERS` (`{forward: [{fd}], reverse_edges: [{fd}]}`;
///   see http3/quinn_socket/handoff.rs),
/// - `QPX_INHERITED_TCP_BINDINGS` (per-group `fds`, single `fd`s; see
///   tcp_bindings/mod.rs),
/// - `QPX_INHERITED_UDP_BINDINGS` (per-socket `fd`; see udp_bindings/mod.rs),
/// - `QPX_INHERITED_UDP_SESSIONS` (handoff file; see below).
///
/// `QPX_INHERITED_UDP_SESSIONS` names a handoff *file* listing duplicated
/// session socket fds; see udp_session_handoff/types.rs
/// `PersistedUdpSessionHandoff` with `transparent`/`reverse_passthrough`
/// listener `sessions` each naming an `fd`.
///
/// Malformed values contribute nothing here; adoption still fails later
/// exactly as today.
#[cfg(any(target_os = "linux", test))]
use serde::Deserialize;
#[cfg(any(target_os = "linux", test))]
use std::collections::HashSet;
#[cfg(any(target_os = "linux", test))]
use std::ffi::OsStr;
#[cfg(test)]
use std::ffi::OsString;

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
struct FdEntry {
    fd: i32,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
struct FdGroup {
    fds: Vec<i32>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
struct QuicBrokerManifest {
    forward: Vec<FdEntry>,
    reverse_edges: Vec<FdEntry>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
struct TcpBindingsManifest {
    forward_edges: Vec<FdGroup>,
    reverse_edge: Vec<FdGroup>,
    metrics: Option<FdEntry>,
    acme_http01: Option<FdEntry>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
struct UdpBindingsManifest {
    forward_edges: Vec<FdEntry>,
    reverse_edge: Vec<FdEntry>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize)]
struct UdpSessionListener {
    #[serde(default)]
    sessions: Vec<FdEntry>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Deserialize, Default)]
struct UdpSessionHandoffManifest {
    #[serde(default)]
    transparent: Vec<UdpSessionListener>,
    #[serde(default)]
    reverse_passthrough: Vec<UdpSessionListener>,
}

/// Union of fd numbers named by the handoff env channels. `None` means
/// the channel is absent; malformed values are ignored so adoption can
/// still report them later.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_allowlist(
    ready_fd: Option<&OsStr>,
    quic_brokers: Option<&OsStr>,
    tcp_bindings: Option<&OsStr>,
    udp_bindings: Option<&OsStr>,
) -> HashSet<i32> {
    let mut allowlisted = HashSet::new();
    if let Some(raw) = ready_fd
        && let Ok(fd) = raw.to_string_lossy().parse::<i32>()
    {
        allowlisted.insert(fd);
    }
    if let Some(raw) = quic_brokers
        && let Ok(manifest) =
            serde_json::from_str::<QuicBrokerManifest>(raw.to_string_lossy().as_ref())
    {
        allowlisted.extend(
            manifest
                .forward
                .iter()
                .chain(&manifest.reverse_edges)
                .map(|entry| entry.fd),
        );
    }
    if let Some(raw) = tcp_bindings
        && let Ok(manifest) =
            serde_json::from_str::<TcpBindingsManifest>(raw.to_string_lossy().as_ref())
    {
        allowlisted.extend(
            manifest
                .forward_edges
                .iter()
                .chain(&manifest.reverse_edge)
                .flat_map(|group| &group.fds)
                .copied(),
        );
        allowlisted.extend(
            manifest
                .metrics
                .iter()
                .chain(manifest.acme_http01.iter())
                .map(|single| single.fd),
        );
    }
    if let Some(raw) = udp_bindings
        && let Ok(manifest) =
            serde_json::from_str::<UdpBindingsManifest>(raw.to_string_lossy().as_ref())
    {
        allowlisted.extend(
            manifest
                .forward_edges
                .iter()
                .chain(&manifest.reverse_edge)
                .map(|socket| socket.fd),
        );
    }
    allowlisted
}

/// Fds named by UDP session handoff file contents. Read errors and
/// malformed JSON contribute nothing so adoption can still report them.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_udp_session_handoff_fds(contents: &str) -> HashSet<i32> {
    let Ok(manifest) = serde_json::from_str::<UdpSessionHandoffManifest>(contents) else {
        return HashSet::new();
    };
    manifest
        .transparent
        .iter()
        .chain(&manifest.reverse_passthrough)
        .flat_map(|listener| &listener.sessions)
        .map(|session| session.fd)
        .collect()
}

#[cfg(target_os = "linux")]
pub(super) fn allowlisted_fds() -> HashSet<i32> {
    let mut allowlisted = parse_allowlist(
        std::env::var_os("QPX_UPGRADE_READY_FD").as_deref(),
        std::env::var_os("QPX_INHERITED_QUIC_BROKERS").as_deref(),
        std::env::var_os("QPX_INHERITED_TCP_BINDINGS").as_deref(),
        std::env::var_os("QPX_INHERITED_UDP_BINDINGS").as_deref(),
    );
    if let Some(path) = std::env::var_os("QPX_INHERITED_UDP_SESSIONS")
        && let Ok(contents) = std::fs::read_to_string(std::path::Path::new(&path))
    {
        allowlisted.extend(parse_udp_session_handoff_fds(&contents));
    }
    allowlisted
}

/// Close every fd above stderr that is not in the handoff allowlist.
/// Best effort; runs once before anything else opens descriptors.
#[cfg(target_os = "linux")]
pub(super) fn close_unlisted_inherited_fds() {
    let allowlisted = allowlisted_fds();
    let mut closed = 0u32;
    // SAFETY: opendir/readdir/closedir bracket a live directory stream for
    // /proc/self/fd; dirfd identifies the listing fd so it is never closed
    // mid-iteration; only fds > 2 outside the allowlist are closed.
    unsafe {
        let dir = libc::opendir(c"/proc/self/fd".as_ptr());
        if dir.is_null() {
            return;
        }
        let listing = libc::dirfd(dir);
        loop {
            let entry = libc::readdir(dir);
            if entry.is_null() {
                break;
            }
            let Ok(name) = std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()).to_str() else {
                continue;
            };
            if name == "." || name == ".." {
                continue;
            }
            let Ok(fd) = name.parse::<i32>() else {
                continue;
            };
            if fd <= 2 || fd == listing || allowlisted.contains(&fd) {
                continue;
            }
            if libc::close(fd) == 0 {
                closed += 1;
            }
        }
        libc::closedir(dir);
    }
    tracing::debug!(closed, "closed unlisted inherited fds");
}

#[cfg(test)]
mod tests;
