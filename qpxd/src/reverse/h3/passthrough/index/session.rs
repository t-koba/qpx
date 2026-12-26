use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::relay_task::RelayTask;
use tokio::net::UdpSocket;

pub(in crate::reverse::h3::passthrough) struct PassthroughSession {
    pub(in crate::reverse::h3::passthrough) socket: UdpSocket,
    pub(in crate::reverse::h3::passthrough) client_addr: SocketAddr,
    last_seen_ms: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    pub(in crate::reverse::h3::passthrough) relay_task: RelayTask,
}

impl PassthroughSession {
    pub(in crate::reverse::h3::passthrough) fn new(
        socket: UdpSocket,
        client_addr: SocketAddr,
        seen_ms: u64,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Self {
        Self {
            socket,
            client_addr,
            last_seen_ms: AtomicU64::new(seen_ms),
            bytes_in: AtomicU64::new(bytes_in),
            bytes_out: AtomicU64::new(bytes_out),
            relay_task: RelayTask::default(),
        }
    }

    pub(in crate::reverse::h3::passthrough) fn mark_client_seen(&self, seen_ms: u64, bytes: u64) {
        self.last_seen_ms.fetch_max(seen_ms, Ordering::Relaxed);
        self.bytes_in.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(in crate::reverse::h3::passthrough) fn mark_upstream_seen(&self, seen_ms: u64) {
        self.last_seen_ms.fetch_max(seen_ms, Ordering::Relaxed);
    }

    pub(in crate::reverse::h3::passthrough) fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms.load(Ordering::Relaxed)
    }

    pub(in crate::reverse::h3::passthrough) fn try_reserve_upstream_bytes(
        &self,
        bytes: u64,
        max_amplification: u64,
    ) -> bool {
        loop {
            let budget = self
                .bytes_in
                .load(Ordering::Relaxed)
                .saturating_mul(max_amplification);
            let current = self.bytes_out.load(Ordering::Relaxed);
            let proposed = current.saturating_add(bytes);
            if proposed > budget {
                return false;
            }
            if self
                .bytes_out
                .compare_exchange(current, proposed, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub(in crate::reverse::h3::passthrough) fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    pub(in crate::reverse::h3::passthrough) fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }
}
