use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::mpsc;

use super::session::{PassthroughSession, SessionTouch};
use crate::http3::cid_index::CidIndex;
use crate::http3::quic_packet::{QuicConnectionId, parse_quic_long_header};

const PASSTHROUGH_SESSION_INDEX_SHARDS: usize = 64;

struct SharedSessionIndexShard {
    sessions: RwLock<HashMap<u64, Arc<PassthroughSession>>>,
    by_addr: RwLock<HashMap<SocketAddr, u64>>,
}

pub(in crate::reverse::h3::passthrough) struct SharedSessionIndex {
    shards: Vec<SharedSessionIndexShard>,
    cid_index: CidIndex,
    touches: Mutex<BinaryHeap<Reverse<SessionTouch>>>,
}

impl SharedSessionIndex {
    pub(in crate::reverse::h3::passthrough) fn new() -> Self {
        Self {
            shards: (0..PASSTHROUGH_SESSION_INDEX_SHARDS)
                .map(|_| SharedSessionIndexShard {
                    sessions: RwLock::new(HashMap::new()),
                    by_addr: RwLock::new(HashMap::new()),
                })
                .collect(),
            cid_index: CidIndex::new(),
            touches: Mutex::new(BinaryHeap::new()),
        }
    }

    fn session_shard(&self, session_id: u64) -> &SharedSessionIndexShard {
        &self.shards[qpx_http::sharding::modulo_u64(session_id, self.shards.len())]
    }

    fn addr_shard(&self, addr: SocketAddr) -> &SharedSessionIndexShard {
        &self.shards[qpx_http::sharding::modulo(&addr, self.shards.len())]
    }

    pub(in crate::reverse::h3::passthrough) fn session(
        &self,
        session_id: u64,
    ) -> Option<Arc<PassthroughSession>> {
        crate::index_read::read_cloned(&self.session_shard(session_id).sessions, &session_id)
    }

    pub(in crate::reverse::h3::passthrough) fn session_count(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .sessions
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .len()
            })
            .sum()
    }

    pub(in crate::reverse::h3::passthrough) fn remove_session(
        &self,
        session_id: u64,
    ) -> Option<Arc<PassthroughSession>> {
        let session = self
            .session_shard(session_id)
            .sessions
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&session_id)?;
        self.addr_shard(session.current_client_addr())
            .by_addr
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&session.current_client_addr());
        self.cid_index
            .forget_session(session_id, &session.cid_state.snapshot_cids());
        Some(session)
    }

    pub(in crate::reverse::h3::passthrough) fn record_touch(&self, session_id: u64, seen_ms: u64) {
        self.touches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Reverse(SessionTouch {
                seen_ms,
                session_id,
            }));
    }

    pub(in crate::reverse::h3::passthrough) fn insert_new(
        &self,
        session_id: u64,
        session: Arc<PassthroughSession>,
    ) {
        self.addr_shard(session.current_client_addr())
            .by_addr
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session.current_client_addr(), session_id);
        self.session_shard(session_id)
            .sessions
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(session_id, session.clone());
        self.record_touch(session_id, session.last_seen_ms());
    }

    pub(in crate::reverse::h3::passthrough) fn insert_restored(
        &self,
        session_id: u64,
        session: Arc<PassthroughSession>,
        cids: Vec<QuicConnectionId>,
    ) {
        self.cid_index
            .record_server_cid_len(session.cid_state.server_cid_len());
        self.insert_new(session_id, session);
        self.register_cids(session_id, cids);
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

    pub(in crate::reverse::h3::passthrough) fn observe_client_packet(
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

    pub(in crate::reverse::h3::passthrough) fn observe_upstream_packet(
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

    pub(in crate::reverse::h3::passthrough) fn find_session_for_client_packet(
        &self,
        client_addr: SocketAddr,
        packet: &[u8],
    ) -> Option<(u64, Arc<PassthroughSession>)> {
        if let Some(id) = self
            .addr_shard(client_addr)
            .by_addr
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&client_addr)
            .copied()
            && let Some(session) = self.session(id)
        {
            return Some((id, session));
        }

        if let Some(long) = parse_quic_long_header(packet) {
            for cid in [long.dcid, long.scid].into_iter().flatten() {
                if let Some((id, session)) = self.session_by_cid(cid)
                    && session.current_client_addr() == client_addr
                {
                    return Some((id, session));
                }
            }
        }

        let first = *packet.first()?;
        if (first & 0x80) == 0 {
            return self.cid_index.find_by_known_server_cid_len(packet, |cid| {
                let (id, session) = self.session_by_cid(cid)?;
                (session.current_client_addr() == client_addr).then_some((id, session))
            });
        }
        None
    }

    fn session_by_cid(&self, cid: QuicConnectionId) -> Option<(u64, Arc<PassthroughSession>)> {
        let id = self.cid_index.owner(cid)?;
        self.session(id).map(|session| (id, session))
    }

    pub(in crate::reverse::h3::passthrough) fn update_client_address(
        &self,
        session_id: u64,
        client_addr: SocketAddr,
    ) {
        let Some(session) = self.session(session_id) else {
            return;
        };
        if let Some(old_addr) = session.update_client_addr(client_addr) {
            self.addr_shard(old_addr)
                .by_addr
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&old_addr);
            self.addr_shard(client_addr)
                .by_addr
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(client_addr, session_id);
        }
    }

    pub(in crate::reverse::h3::passthrough) fn client_packet_needs_index_update(
        &self,
        session_id: u64,
        session: &PassthroughSession,
        packet: &[u8],
    ) -> bool {
        self.cid_index
            .client_packet_needs_index_update(session_id, &session.cid_state, packet)
    }

    pub(in crate::reverse::h3::passthrough) fn upstream_packet_needs_index_update(
        &self,
        session_id: u64,
        session: &PassthroughSession,
        packet: &[u8],
    ) -> bool {
        self.cid_index
            .upstream_packet_needs_index_update(session_id, &session.cid_state, packet)
    }

    pub(in crate::reverse::h3::passthrough) fn drain_session_touches(
        &self,
        touch_rx: &mut mpsc::Receiver<SessionTouch>,
    ) {
        let mut touches = self
            .touches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Ok(touch) = touch_rx.try_recv() {
            if self.session(touch.session_id).is_some() {
                touches.push(Reverse(touch));
            }
        }
    }

    pub(in crate::reverse::h3::passthrough) fn evict_expired(
        &self,
        now_ms: u64,
        idle_timeout_ms: u64,
    ) -> Vec<Arc<PassthroughSession>> {
        let mut removed = Vec::new();
        let mut touches = self
            .touches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Some(Reverse(touch)) = touches.peek().copied() {
            if now_ms.saturating_sub(touch.seen_ms) <= idle_timeout_ms {
                break;
            }
            touches.pop();
            let Some(session) = self.session(touch.session_id) else {
                continue;
            };
            if session.last_seen_ms() != touch.seen_ms {
                touches.push(Reverse(SessionTouch {
                    seen_ms: session.last_seen_ms(),
                    session_id: touch.session_id,
                }));
                continue;
            }
            drop(touches);
            if let Some(session) = self.remove_session(touch.session_id) {
                removed.push(session);
            }
            touches = self
                .touches
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        removed
    }

    pub(in crate::reverse::h3::passthrough) fn evict_oldest(
        &self,
    ) -> Option<Arc<PassthroughSession>> {
        let mut touches = self
            .touches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Some(Reverse(touch)) = touches.pop() {
            let Some(session) = self.session(touch.session_id) else {
                continue;
            };
            if session.last_seen_ms() != touch.seen_ms {
                touches.push(Reverse(SessionTouch {
                    seen_ms: session.last_seen_ms(),
                    session_id: touch.session_id,
                }));
                continue;
            }
            drop(touches);
            return self.remove_session(touch.session_id);
        }
        None
    }

    pub(in crate::reverse::h3::passthrough) fn drain_all(
        &self,
    ) -> Vec<(u64, Arc<PassthroughSession>)> {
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
                .by_addr
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
        self.cid_index.clear();
        self.touches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        drained
    }
}
