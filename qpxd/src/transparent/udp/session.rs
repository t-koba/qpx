#[cfg(test)]
use crate::http3::cid_index::CidIndex;
use crate::http3::cid_index::CidState;
use crate::rate_limit::{AppliedRateLimits, RateLimitContext};
use crate::relay_task::RelayTask;
#[cfg(test)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::net::UdpSocket;
use tokio::sync::watch;

mod index;

pub(super) use self::index::SharedSessionIndex;

pub(super) use crate::http3::quic_packet::QuicConnectionId;
#[cfg(test)]
pub(super) use crate::http3::quic_packet::parse_quic_long_header;

pub(super) struct TransparentUdpSession {
    pub(super) socket: Arc<UdpSocket>,
    pub(super) close_tx: watch::Sender<bool>,
    client_addr: StdMutex<SocketAddr>,
    pub(super) target_key: String,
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
    pub(super) socket: Arc<UdpSocket>,
    pub(super) close_tx: watch::Sender<bool>,
    pub(super) client_addr: SocketAddr,
    pub(super) target_key: String,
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
            close_tx,
            client_addr,
            target_key,
            matched_rule,
            rate_limit_profile,
            seen_ms,
            limits,
            rate_limit_ctx,
            concurrency_permits,
        } = init;
        Self {
            socket,
            close_tx,
            client_addr: StdMutex::new(client_addr),
            target_key,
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

    pub(super) fn current_client_addr(&self) -> SocketAddr {
        *self
            .client_addr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn update_client_addr(&self, client_addr: SocketAddr) -> Option<SocketAddr> {
        let mut guard = self
            .client_addr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *guard == client_addr {
            return None;
        }
        let old = *guard;
        *guard = client_addr;
        Some(old)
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

#[cfg(test)]
pub(super) struct SessionIndex {
    pub(super) sessions: HashMap<u64, Arc<TransparentUdpSession>>,
    pub(super) by_target: HashMap<(SocketAddr, String), u64>,
    cid_index: CidIndex,
}

#[cfg(test)]
impl SessionIndex {
    pub(super) fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            by_target: HashMap::new(),
            cid_index: CidIndex::new(),
        }
    }

    pub(super) fn session(&self, session_id: u64) -> Option<Arc<TransparentUdpSession>> {
        self.sessions.get(&session_id).cloned()
    }

    pub(super) fn insert(&mut self, session_id: u64, session: Arc<TransparentUdpSession>) {
        self.by_target.insert(
            (session.current_client_addr(), session.target_key.clone()),
            session_id,
        );
        self.sessions.insert(session_id, session);
    }

    pub(super) fn insert_restored(
        &mut self,
        session_id: u64,
        session: Arc<TransparentUdpSession>,
        cids: Vec<QuicConnectionId>,
    ) {
        self.cid_index
            .record_server_cid_len(session.cid_state.server_cid_len());
        self.insert(session_id, session);
        let Some(session) = self.sessions.get(&session_id) else {
            return;
        };
        self.cid_index
            .register(session_id, &session.cid_state, cids);
    }

    pub(super) fn remove_session(&mut self, session_id: u64) -> Option<Arc<TransparentUdpSession>> {
        let session = self.sessions.remove(&session_id)?;
        self.by_target
            .remove(&(session.current_client_addr(), session.target_key.clone()));
        self.cid_index
            .forget_session(session_id, &session.cid_state.snapshot_cids());
        Some(session)
    }

    pub(super) fn observe_client_packet(&mut self, session_id: u64, packet: &[u8]) {
        let Some(session) = self.sessions.get(&session_id) else {
            return;
        };
        self.cid_index
            .observe_client_packet(session_id, &session.cid_state, packet);
    }

    pub(super) fn observe_upstream_packet(&mut self, session_id: u64, packet: &[u8]) {
        let Some(session) = self.sessions.get(&session_id) else {
            return;
        };
        self.cid_index
            .observe_upstream_packet(session_id, &session.cid_state, packet);
    }

    pub(super) fn find_session_for_client_packet(
        &self,
        client_addr: SocketAddr,
        target_key: Option<&str>,
        packet: &[u8],
    ) -> Option<u64> {
        if let Some(target_key) = target_key
            && let Some(session_id) = self
                .by_target
                .get(&(client_addr, target_key.to_string()))
                .copied()
        {
            return Some(session_id);
        }

        if let Some(long) = parse_quic_long_header(packet) {
            for cid in [long.dcid, long.scid].into_iter().flatten() {
                if let Some(id) = self.cid_index.owner(cid)
                    && self
                        .sessions
                        .get(&id)
                        .is_some_and(|session| session.current_client_addr() == client_addr)
                {
                    return Some(id);
                }
            }
        }

        let first = *packet.first()?;
        if (first & 0x80) == 0 {
            return self.cid_index.find_by_known_server_cid_len(packet, |cid| {
                let id = self.cid_index.owner(cid)?;
                self.sessions
                    .get(&id)
                    .is_some_and(|session| session.current_client_addr() == client_addr)
                    .then_some(id)
            });
        }
        None
    }

    pub(super) fn update_client_address(&mut self, session_id: u64, client_addr: SocketAddr) {
        let Some(session) = self.sessions.get(&session_id) else {
            return;
        };
        if let Some(old_addr) = session.update_client_addr(client_addr) {
            self.by_target
                .remove(&(old_addr, session.target_key.clone()));
            self.by_target
                .insert((client_addr, session.target_key.clone()), session_id);
        }
    }

    pub(super) fn evict_expired(
        &mut self,
        now_ms: u64,
        idle_timeout_ms: u64,
    ) -> Vec<Arc<TransparentUdpSession>> {
        let expired = self
            .sessions
            .iter()
            .filter_map(|(session_id, session)| {
                (now_ms.saturating_sub(session.last_seen_ms()) > idle_timeout_ms)
                    .then_some(*session_id)
            })
            .collect::<Vec<_>>();
        expired
            .into_iter()
            .filter_map(|session_id| self.remove_session(session_id))
            .collect()
    }

    pub(super) fn drain_all(&mut self) -> Vec<(u64, Arc<TransparentUdpSession>)> {
        let drained = self.sessions.drain().collect::<Vec<_>>();
        self.by_target.clear();
        self.cid_index.clear();
        drained
    }
}
