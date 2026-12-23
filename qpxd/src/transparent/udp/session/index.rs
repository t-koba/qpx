use super::TransparentUdpSession;
use crate::http3::cid_index::CidIndex;
use crate::http3::quic_packet::{QuicConnectionId, parse_quic_long_header};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

const SESSION_INDEX_SHARDS: usize = 64;

struct SessionIndexShard {
    sessions: RwLock<HashMap<u64, Arc<TransparentUdpSession>>>,
    by_target: RwLock<HashMap<SocketAddr, HashMap<Arc<str>, u64>>>,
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

    fn target_shard(&self, client_addr: SocketAddr, target_key: &str) -> &SessionIndexShard {
        &self.shards[qpx_http::sharding::modulo(&(client_addr, target_key), self.shards.len())]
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
        self.target_shard(session.current_client_addr(), session.target_key.as_str())
            .by_target
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(session.current_client_addr())
            .or_default()
            .insert(Arc::<str>::from(session.target_key.as_str()), session_id);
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
        self.cid_index
            .record_server_cid_len(session.cid_state.server_cid_len());
        self.insert(session_id, session);
        self.register_cids(session_id, cids);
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
        self.target_shard(session.current_client_addr(), session.target_key.as_str())
            .by_target
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove_target(session.current_client_addr(), session.target_key.as_str());
        self.cid_index
            .forget_session(session_id, &session.cid_state.snapshot_cids());
        Some(session)
    }

    fn register_cids<I>(&self, session_id: u64, cids: I)
    where
        I: IntoIterator<Item = QuicConnectionId>,
    {
        let Some(session) = self.session(session_id) else {
            return;
        };
        self.cid_index
            .register(session_id, &session.cid_state, cids);
    }

    pub(in crate::transparent::udp) fn observe_client_packet(
        &self,
        session_id: u64,
        packet: &[u8],
    ) {
        let Some(session) = self.session(session_id) else {
            return;
        };
        self.cid_index
            .observe_client_packet(session_id, &session.cid_state, packet);
    }

    pub(in crate::transparent::udp) fn observe_upstream_packet(
        &self,
        session_id: u64,
        packet: &[u8],
    ) {
        let Some(session) = self.session(session_id) else {
            return;
        };
        self.cid_index
            .observe_upstream_packet(session_id, &session.cid_state, packet);
    }

    pub(in crate::transparent::udp) fn find_session_for_client_packet(
        &self,
        client_addr: SocketAddr,
        target_key: Option<&str>,
        packet: &[u8],
    ) -> Option<(u64, Arc<TransparentUdpSession>)> {
        if let Some(target_key) = target_key
            && let Some(session_id) = self
                .target_shard(client_addr, target_key)
                .by_target
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&client_addr)
                .and_then(|targets| targets.get(target_key))
                .copied()
            && let Some(session) = self.session(session_id)
        {
            return Some((session_id, session));
        }

        if let Some(long) = parse_quic_long_header(packet) {
            for cid in [long.dcid, long.scid].into_iter().flatten() {
                if let Some((session_id, session)) = self.session_by_cid(cid)
                    && session.current_client_addr() == client_addr
                {
                    return Some((session_id, session));
                }
            }
        }

        let first = *packet.first()?;
        if (first & 0x80) == 0 {
            return self.cid_index.find_by_known_server_cid_len(packet, |cid| {
                let (session_id, session) = self.session_by_cid(cid)?;
                (session.current_client_addr() == client_addr).then_some((session_id, session))
            });
        }
        None
    }

    fn session_by_cid(&self, cid: QuicConnectionId) -> Option<(u64, Arc<TransparentUdpSession>)> {
        let session_id = self.cid_index.owner(cid)?;
        self.session(session_id)
            .map(|session| (session_id, session))
    }

    pub(in crate::transparent::udp) fn update_client_address(
        &self,
        session_id: u64,
        client_addr: SocketAddr,
    ) {
        let Some(session) = self.session(session_id) else {
            return;
        };
        if let Some(old_addr) = session.update_client_addr(client_addr) {
            self.target_shard(old_addr, session.target_key.as_str())
                .by_target
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove_target(old_addr, session.target_key.as_str());
            self.target_shard(client_addr, session.target_key.as_str())
                .by_target
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entry(client_addr)
                .or_default()
                .insert(Arc::<str>::from(session.target_key.as_str()), session_id);
        }
    }

    pub(in crate::transparent::udp) fn client_packet_needs_index_update(
        &self,
        session_id: u64,
        session: &TransparentUdpSession,
        packet: &[u8],
    ) -> bool {
        self.cid_index
            .client_packet_needs_index_update(session_id, &session.cid_state, packet)
    }

    pub(in crate::transparent::udp) fn upstream_packet_needs_index_update(
        &self,
        session_id: u64,
        session: &TransparentUdpSession,
        packet: &[u8],
    ) -> bool {
        self.cid_index
            .upstream_packet_needs_index_update(session_id, &session.cid_state, packet)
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

trait TargetIndexExt {
    fn remove_target(&mut self, client_addr: SocketAddr, target_key: &str);
}

impl TargetIndexExt for HashMap<SocketAddr, HashMap<Arc<str>, u64>> {
    fn remove_target(&mut self, client_addr: SocketAddr, target_key: &str) {
        if let Some(targets) = self.get_mut(&client_addr) {
            targets.remove(target_key);
            if targets.is_empty() {
                self.remove(&client_addr);
            }
        }
    }
}
