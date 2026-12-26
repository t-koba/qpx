use self::cid_index::CidState;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use crate::relay_task::RelayTask;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::UdpSocket;

mod cid_index;
mod index;

pub(super) use self::index::SharedSessionIndex;

pub(super) use crate::http3::quic_packet::QuicConnectionId;

pub(super) struct TransparentUdpSession {
    pub(super) socket: UdpSocket,
    pub(super) client_addr: SocketAddr,
    pub(super) original_target: Option<SocketAddr>,
    pub(super) matched_rule: Option<String>,
    pub(super) rate_limit_profile: Option<String>,
    last_seen_ms: AtomicU64,
    pub(super) cid_state: CidState,
    pub(super) relay_task: RelayTask,
    pub(super) limits: AppliedRateLimits,
    pub(super) rate_limit_ctx: RateLimitContext,
    pub(super) _concurrency_permits: crate::rate_limit::ConcurrencyPermits,
}

pub(super) struct TransparentUdpSessionInit {
    pub(super) socket: UdpSocket,
    pub(super) client_addr: SocketAddr,
    pub(super) original_target: Option<SocketAddr>,
    pub(super) matched_rule: Option<String>,
    pub(super) rate_limit_profile: Option<String>,
    pub(super) seen_ms: u64,
    pub(super) limits: AppliedRateLimits,
    pub(super) rate_limit_ctx: RateLimitContext,
    pub(super) concurrency_permits: crate::rate_limit::ConcurrencyPermits,
}

impl TransparentUdpSession {
    pub(super) fn new(init: TransparentUdpSessionInit) -> Self {
        let TransparentUdpSessionInit {
            socket,
            client_addr,
            original_target,
            matched_rule,
            rate_limit_profile,
            seen_ms,
            limits,
            rate_limit_ctx,
            concurrency_permits,
        } = init;
        Self {
            socket,
            client_addr,
            original_target,
            matched_rule,
            rate_limit_profile,
            last_seen_ms: AtomicU64::new(seen_ms),
            cid_state: CidState::new(),
            relay_task: RelayTask::default(),
            limits,
            rate_limit_ctx,
            _concurrency_permits: concurrency_permits,
        }
    }

    pub(super) fn mark_client_seen(&self, seen_ms: u64) {
        self.last_seen_ms.fetch_max(seen_ms, Ordering::Relaxed);
    }

    pub(super) fn mark_upstream_seen(&self, seen_ms: u64) {
        self.last_seen_ms.fetch_max(seen_ms, Ordering::Relaxed);
    }

    pub(super) fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms.load(Ordering::Relaxed)
    }
}
