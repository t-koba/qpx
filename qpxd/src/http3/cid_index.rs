//! Connection-id bookkeeping shared by the QUIC datapath session indexes.
//!
//! A QUIC packet is routed to its session by the connection ids it carries, so
//! every datapath that terminates or passes QUIC through keeps the same state:
//! per session, the peer CID lengths learned so far and the set of registered
//! CIDs; globally, a sharded CID-to-session map and the server CID lengths seen
//! on the wire. The reverse H3 passthrough and the transparent UDP listener
//! both need exactly that, so it lives here once instead of in each of them.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Mutex, RwLock};

use super::quic_packet::{
    QuicConnectionId, client_packet_needs_cid_index_update, decode_cid_len, encode_cid_len,
    find_by_known_connection_id_len, observe_client_quic_packet, observe_upstream_quic_packet,
    record_known_connection_id_len, upstream_packet_needs_cid_index_update,
};

/// The most connection ids one session may register.
pub(crate) const MAX_CIDS_PER_SESSION: usize = 32;

const CID_INDEX_SHARDS: usize = 64;

/// One session's connection-id state: the lengths learned from each peer and
/// every connection id registered for it.
pub(crate) struct CidState {
    client_cid_len: AtomicU8,
    server_cid_len: AtomicU8,
    cids: Mutex<HashSet<QuicConnectionId>>,
}

impl CidState {
    pub(crate) fn new() -> Self {
        Self {
            client_cid_len: AtomicU8::new(0),
            server_cid_len: AtomicU8::new(0),
            cids: Mutex::new(HashSet::new()),
        }
    }

    pub(crate) fn client_cid_len(&self) -> Option<u8> {
        decode_cid_len(self.client_cid_len.load(Ordering::Relaxed))
    }

    pub(crate) fn server_cid_len(&self) -> Option<u8> {
        decode_cid_len(self.server_cid_len.load(Ordering::Relaxed))
    }

    pub(crate) fn set_client_cid_len(&self, len: u8) {
        self.client_cid_len
            .store(encode_cid_len(Some(len)), Ordering::Relaxed);
    }

    pub(crate) fn set_server_cid_len(&self, len: u8) {
        self.server_cid_len
            .store(encode_cid_len(Some(len)), Ordering::Relaxed);
    }

    pub(crate) fn set_client_cid_len_if_some(&self, len: Option<u8>) {
        if let Some(len) = len {
            self.set_client_cid_len(len);
        }
    }

    pub(crate) fn set_server_cid_len_if_some(&self, len: Option<u8>) {
        if let Some(len) = len {
            self.set_server_cid_len(len);
        }
    }

    pub(crate) fn snapshot_cids(&self) -> Vec<QuicConnectionId> {
        self.cids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .copied()
            .collect()
    }
}

/// Sharded connection-id to session index, plus the server CID lengths observed
/// on the wire so short-header packets can be routed without a full parse.
pub(crate) struct CidIndex {
    shards: Vec<RwLock<HashMap<QuicConnectionId, u64>>>,
    known_server_cid_len_bits: AtomicU32,
}

impl CidIndex {
    pub(crate) fn new() -> Self {
        Self {
            shards: (0..CID_INDEX_SHARDS)
                .map(|_| RwLock::new(HashMap::new()))
                .collect(),
            known_server_cid_len_bits: AtomicU32::new(0),
        }
    }

    fn shard(&self, cid: QuicConnectionId) -> &RwLock<HashMap<QuicConnectionId, u64>> {
        &self.shards[qpx_http::sharding::modulo(&cid, self.shards.len())]
    }

    pub(crate) fn owner(&self, cid: QuicConnectionId) -> Option<u64> {
        crate::index_read::read_cloned(self.shard(cid), &cid)
    }

    pub(crate) fn record_server_cid_len(&self, len: Option<u8>) {
        if let Some(len) = len {
            record_known_connection_id_len(&self.known_server_cid_len_bits, len);
        }
    }

    pub(crate) fn find_by_known_server_cid_len<T>(
        &self,
        packet: &[u8],
        f: impl FnMut(QuicConnectionId) -> Option<T>,
    ) -> Option<T> {
        find_by_known_connection_id_len(
            self.known_server_cid_len_bits.load(Ordering::Relaxed),
            packet,
            f,
        )
    }

    pub(crate) fn register<I>(&self, session_id: u64, state: &CidState, cids: I)
    where
        I: IntoIterator<Item = QuicConnectionId>,
    {
        let mut session_cids = state
            .cids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for cid in cids {
            if session_cids.contains(&cid) {
                continue;
            }
            if session_cids.len() >= MAX_CIDS_PER_SESSION {
                break;
            }
            let mut by_cid = self
                .shard(cid)
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = by_cid.get(&cid).copied()
                && existing != session_id
            {
                continue;
            }
            session_cids.insert(cid);
            by_cid.insert(cid, session_id);
        }
    }

    pub(crate) fn observe_client_packet(&self, session_id: u64, state: &CidState, packet: &[u8]) {
        let observation = observe_client_quic_packet(packet, state.server_cid_len());
        self.register(
            session_id,
            state,
            observation.connection_ids.into_iter().flatten(),
        );
        state.set_client_cid_len_if_some(observation.client_cid_len);
    }

    pub(crate) fn observe_upstream_packet(&self, session_id: u64, state: &CidState, packet: &[u8]) {
        let observation = observe_upstream_quic_packet(packet, state.client_cid_len());
        self.register(
            session_id,
            state,
            observation.connection_ids.into_iter().flatten(),
        );
        if let Some(len) = observation.server_cid_len {
            state.set_server_cid_len(len);
            record_known_connection_id_len(&self.known_server_cid_len_bits, len);
        }
        if let Some(len) = observation.client_cid_len
            && state.client_cid_len().is_none()
        {
            state.set_client_cid_len(len);
        }
    }

    pub(crate) fn forget_session(&self, session_id: u64, cids: &[QuicConnectionId]) {
        for cid in cids {
            let mut by_cid = self
                .shard(*cid)
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if by_cid.get(cid).copied() == Some(session_id) {
                by_cid.remove(cid);
            }
        }
    }

    pub(crate) fn client_packet_needs_index_update(
        &self,
        session_id: u64,
        state: &CidState,
        packet: &[u8],
    ) -> bool {
        client_packet_needs_cid_index_update(
            packet,
            session_id,
            || state.client_cid_len(),
            || state.server_cid_len(),
            |cid| self.owner(cid),
        )
    }

    pub(crate) fn upstream_packet_needs_index_update(
        &self,
        session_id: u64,
        state: &CidState,
        packet: &[u8],
    ) -> bool {
        upstream_packet_needs_cid_index_update(
            packet,
            session_id,
            || state.server_cid_len(),
            || state.client_cid_len(),
            |cid| self.owner(cid),
        )
    }

    pub(crate) fn clear(&self) {
        for shard in &self.shards {
            shard
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
        self.known_server_cid_len_bits.store(0, Ordering::Relaxed);
    }
}
