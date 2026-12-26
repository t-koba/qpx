mod session;

use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

pub(super) use session::PassthroughSession;

// Passthrough cannot authenticate QUIC migration. A source address and port
// owns one upstream socket, regardless of the connection IDs on that path.
#[derive(Default)]
pub(super) struct SharedSessionIndex(Mutex<Index>);

#[derive(Default)]
struct Index {
    by_addr: HashMap<SocketAddr, (u64, Arc<PassthroughSession>)>,
    // One lower bound per live session. Only repair the oldest candidate
    // when it could be evicted; packet traffic never appends expiry records.
    oldest: BTreeSet<(u64, SocketAddr)>,
}

impl SharedSessionIndex {
    pub(super) fn session(&self, addr: SocketAddr) -> Option<Arc<PassthroughSession>> {
        self.0
            .lock()
            .by_addr
            .get(&addr)
            .map(|(_, session)| session.clone())
    }

    pub(super) fn insert(&self, session: Arc<PassthroughSession>) {
        let mut index = self.0.lock();
        let addr = session.client_addr;
        let stamp = session.last_seen_ms();
        if let Some((old, replaced)) = index.by_addr.insert(addr, (stamp, session)) {
            index.oldest.remove(&(old, addr));
            replaced.relay_task.abort();
        }
        index.oldest.insert((stamp, addr));
    }

    pub(super) fn remove(&self, session: &Arc<PassthroughSession>) {
        let mut index = self.0.lock();
        let addr = session.client_addr;
        if let Some(&(stamp, ref current)) = index.by_addr.get(&addr)
            && Arc::ptr_eq(current, session)
        {
            index.by_addr.remove(&addr);
            index.oldest.remove(&(stamp, addr));
        }
    }

    pub(super) fn evict(&self, keep: usize, expired_before: u64) {
        let mut index = self.0.lock();
        while let Some(&(stamp, addr)) = index.oldest.first() {
            if index.by_addr.len() <= keep && stamp >= expired_before {
                break;
            }
            index.oldest.pop_first();
            let Some((bound, session)) = index.by_addr.get_mut(&addr) else {
                continue;
            };
            let seen = session.last_seen_ms();
            if seen > stamp {
                *bound = seen;
                index.oldest.insert((seen, addr));
            } else {
                session.relay_task.abort();
                index.by_addr.remove(&addr);
            }
        }
    }

    pub(super) fn drain_all(&self) -> Vec<Arc<PassthroughSession>> {
        let mut index = self.0.lock();
        index.oldest.clear();
        index
            .by_addr
            .drain()
            .map(|(_, (_, session))| session)
            .collect()
    }
}

impl Drop for SharedSessionIndex {
    fn drop(&mut self) {
        for (_, session) in self.0.get_mut().by_addr.values() {
            session.relay_task.abort();
        }
    }
}
