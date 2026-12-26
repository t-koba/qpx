use super::TransparentUdpSession;
use crate::http3::cid_index::CidIndex;
use crate::http3::quic_packet::{QuicConnectionId, parse_quic_long_header};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

const SESSION_INDEX_SHARDS: usize = 64;

struct SessionIndexShard {
    sessions: RwLock<HashMap<u64, Arc<TransparentUdpSession>>>,
    by_target: RwLock<HashMap<(SocketAddr, SocketAddr), u64>>,
}

pub(in crate::transparent::udp) struct SharedSessionIndex {
    shards: Vec<SessionIndexShard>,
    cid_index: CidIndex,
}

impl SharedSessionIndex {
    pub(in crate::transparent::udp) fn new() -> Self {
        Self {
            shards: (0..SESSION_INDEX_SHARDS)
                .map(|_| SessionIndexShard {
                    sessions: RwLock::new(HashMap::new()),
                    by_target: RwLock::new(HashMap::new()),
                })
                .collect(),
            cid_index: CidIndex::new(),
        }
    }

    fn session_shard(&self, session_id: u64) -> &SessionIndexShard {
        &self.shards[qpx_http::sharding::modulo_u64(session_id, self.shards.len())]
    }

    fn target_shard(&self, key: &(SocketAddr, SocketAddr)) -> &SessionIndexShard {
        &self.shards[qpx_http::sharding::modulo(key, self.shards.len())]
    }

    pub(in crate::transparent::udp) fn session(
        &self,
        session_id: u64,
    ) -> Option<Arc<TransparentUdpSession>> {
        crate::index_read::read_cloned(&self.session_shard(session_id).sessions, &session_id)
    }

    pub(in crate::transparent::udp) fn insert(
        &self,
        session_id: u64,
        session: Arc<TransparentUdpSession>,
    ) {
        if let Some(target) = session.original_target {
            let key = (session.client_addr, target);
            self.target_shard(&key)
                .by_target
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(key, session_id);
        }
        self.session_shard(session_id)
            .sessions
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session_id, session);
    }

    pub(in crate::transparent::udp) fn insert_restored(
        &self,
        session_id: u64,
        session: Arc<TransparentUdpSession>,
        cids: Vec<QuicConnectionId>,
    ) {
        if session.original_target.is_none() {
            self.cid_index
                .record_server_cid_len(session.cid_state.server_cid_len());
            self.cid_index
                .register(session_id, &session.cid_state, cids);
        }
        self.insert(session_id, session);
    }

    pub(in crate::transparent::udp) fn remove_session(
        &self,
        session_id: u64,
    ) -> Option<Arc<TransparentUdpSession>> {
        let session = self
            .session_shard(session_id)
            .sessions
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&session_id)?;
        if let Some(target) = session.original_target {
            let key = (session.client_addr, target);
            let mut targets = self
                .target_shard(&key)
                .by_target
                .write()
                .unwrap_or_else(|p| p.into_inner());
            if targets.get(&key) == Some(&session_id) {
                targets.remove(&key);
            }
        } else {
            self.cid_index
                .forget_session(session_id, &session.cid_state.snapshot_cids());
        }
        Some(session)
    }

    // Keep membership stable through CID publication so removal cannot
    // forget a session and then have its identifiers published again.
    pub(in crate::transparent::udp) fn observe_client_packet(&self, id: u64, packet: &[u8]) {
        let sessions = self
            .session_shard(id)
            .sessions
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(session) = sessions.get(&id)
            && session.original_target.is_none()
            && self
                .cid_index
                .client_packet_needs_index_update(id, &session.cid_state, packet)
        {
            self.cid_index
                .observe_client_packet(id, &session.cid_state, packet);
        }
    }

    pub(in crate::transparent::udp) fn observe_upstream_packet(&self, id: u64, packet: &[u8]) {
        let sessions = self
            .session_shard(id)
            .sessions
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(session) = sessions.get(&id)
            && session.original_target.is_none()
            && self
                .cid_index
                .upstream_packet_needs_index_update(id, &session.cid_state, packet)
        {
            self.cid_index
                .observe_upstream_packet(id, &session.cid_state, packet);
        }
    }

    pub(in crate::transparent::udp) fn find_session_for_client_packet(
        &self,
        client_addr: SocketAddr,
        original_target: Option<SocketAddr>,
        packet: &[u8],
    ) -> Option<(u64, Arc<TransparentUdpSession>)> {
        // A known kernel destination is authoritative, including on a miss.
        if let Some(target) = original_target {
            let key = (client_addr, target);
            let id = crate::index_read::read_cloned(&self.target_shard(&key).by_target, &key)?;
            return self.session(id).map(|session| (id, session));
        }

        if let Some(long) = parse_quic_long_header(packet) {
            for cid in [long.dcid, long.scid].into_iter().flatten() {
                if let Some((session_id, session)) = self.session_by_cid(cid)
                    && session.client_addr == client_addr
                {
                    return Some((session_id, session));
                }
            }
        }

        let first = *packet.first()?;
        if (first & 0x80) == 0 {
            return self.cid_index.find_by_known_server_cid_len(packet, |cid| {
                let (session_id, session) = self.session_by_cid(cid)?;
                (session.client_addr == client_addr).then_some((session_id, session))
            });
        }
        None
    }

    fn session_by_cid(&self, cid: QuicConnectionId) -> Option<(u64, Arc<TransparentUdpSession>)> {
        let session_id = self.cid_index.owner(cid)?;
        self.session(session_id)
            .map(|session| (session_id, session))
    }

    pub(in crate::transparent::udp) fn evict_expired(
        &self,
        now_ms: u64,
        idle_timeout_ms: u64,
    ) -> Vec<Arc<TransparentUdpSession>> {
        let mut expired = Vec::new();
        for shard in &self.shards {
            expired.extend(
                shard
                    .sessions
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .iter()
                    .filter_map(|(session_id, session)| {
                        (now_ms.saturating_sub(session.last_seen_ms()) > idle_timeout_ms)
                            .then_some(*session_id)
                    }),
            );
        }
        expired
            .into_iter()
            .filter_map(|session_id| self.remove_session(session_id))
            .collect()
    }

    pub(in crate::transparent::udp) fn drain_all(&self) -> Vec<(u64, Arc<TransparentUdpSession>)> {
        let mut drained = Vec::new();
        for shard in &self.shards {
            drained.extend(
                shard
                    .sessions
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .drain(),
            );
            shard
                .by_target
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
        self.cid_index.clear();
        drained
    }
}
