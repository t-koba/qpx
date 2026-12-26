//! Per-runtime direct-origin pool registry and sharded slot maps.

use hashbrown::Equivalent;
use parking_lot::Mutex;
use std::cell::RefCell;
use std::hash::Hash;
use std::hash::RandomState;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tracing::warn;

use crate::http::codec::h2::H2TransportTuning;

use super::connection::{
    MAX_CONNECTION_AGE_UNSET_MILLIS, max_connection_age_from_millis, store_max_connection_age,
};
use super::idle::{Http1IdleShards, MAX_POOLED_HTTP1_CONNECTIONS_PER_ORIGIN};
use super::key::{HttpsOriginPoolKey, PlainHttpOriginPoolKey, PlainHttpOriginPoolLookup};
use super::slot::{
    H2PoolState, HttpsOriginSlot, MAX_ACTIVE_HTTP1_CONNECTIONS_PER_ORIGIN, PlainHttpOriginSlot,
};

const DIRECT_ORIGIN_POOL_SHARDS: usize = 32;

const DIRECT_ORIGIN_POOL_MAX_SLOTS: usize = 4096;

const DIRECT_ORIGIN_POOL_MAX_SLOTS_PER_SHARD: usize =
    DIRECT_ORIGIN_POOL_MAX_SLOTS / DIRECT_ORIGIN_POOL_SHARDS;

static DIRECT_ORIGIN_POOL_EVICTIONS: AtomicU64 = AtomicU64::new(0);

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

// Repeated requests to one origin can bypass both hashing and the shard lock.
// A weak hint owns no key or connection; generations are unique across pools.
thread_local! {
    static LAST_PLAIN: RefCell<(u64, Weak<PlainHttpOriginSlot>)> = const { RefCell::new((0, Weak::new())) };
}

type HashMap<K, V> = hashbrown::HashMap<K, V, RandomState>;
type PlainHttpOriginPoolShard = RwLock<HashMap<PlainHttpOriginPoolKey, Arc<PlainHttpOriginSlot>>>;

type HttpsOriginPoolShard = RwLock<HashMap<HttpsOriginPoolKey, Arc<HttpsOriginSlot>>>;

/// Per-runtime direct-origin connection pools (plain HTTP/1 + HTTPS H1/H2).
/// Owned by [`crate::pool::PoolRegistry`] (formerly process-global `OnceLock`s).
pub(crate) struct DirectOriginPools {
    generation: AtomicU64,
    plain: Vec<PlainHttpOriginPoolShard>,
    https: Vec<HttpsOriginPoolShard>,
    http1_max_header_bytes: Arc<AtomicUsize>,
    http1_max_idle_per_origin: Arc<AtomicUsize>,
    max_connection_age: Arc<AtomicU64>,
    h2_tuning: Arc<Mutex<H2TransportTuning>>,
}

impl Default for DirectOriginPools {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectOriginPools {
    pub(crate) fn new() -> Self {
        let http1_max_idle_per_origin =
            Arc::new(AtomicUsize::new(MAX_POOLED_HTTP1_CONNECTIONS_PER_ORIGIN));
        Self {
            generation: AtomicU64::new(NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)),
            plain: init_sharded_pool(),
            https: init_sharded_pool(),
            http1_max_header_bytes: Arc::new(AtomicUsize::new(
                qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
            )),
            http1_max_idle_per_origin,
            max_connection_age: Arc::new(AtomicU64::new(MAX_CONNECTION_AGE_UNSET_MILLIS)),
            h2_tuning: Arc::new(Mutex::new(H2TransportTuning::default())),
        }
    }

    pub(crate) fn clear(&self) {
        clear_pool(&self.plain);
        clear_pool(&self.https);
        self.invalidate_hint();
    }

    fn invalidate_hint(&self) {
        self.generation.store(
            NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            Ordering::Release,
        );
    }

    pub(crate) fn plain_slot_for(
        &self,
        connect_authority: &str,
        host_authority: &str,
        pins: Option<&[std::net::SocketAddr]>,
    ) -> Arc<PlainHttpOriginSlot> {
        let lookup = PlainHttpOriginPoolLookup {
            connect_authority,
            host_authority,
            pins,
        };
        let generation = self.generation.load(Ordering::Acquire);
        if let Some(slot) = LAST_PLAIN.with_borrow(|(epoch, weak)| {
            if *epoch != generation {
                return None;
            }
            weak.upgrade().filter(|slot| lookup.equivalent(&slot.key))
        }) {
            return slot;
        }
        let slot = typed_pool_slot(
            &self.plain,
            lookup,
            || self.invalidate_hint(),
            |key| PlainHttpOriginSlot {
                key: key.clone(),
                idle: Http1IdleShards::new(),
                max_header_bytes: self.http1_max_header_bytes.clone(),
                max_http1_idle: self.http1_max_idle_per_origin.clone(),
                max_connection_age: self.max_connection_age.clone(),
                active: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP1_CONNECTIONS_PER_ORIGIN)),
            },
        );
        // Keep the pre-lookup generation: an intervening eviction or clear
        // must also invalidate this hint, even if the slot is still active.
        LAST_PLAIN.replace((generation, Arc::downgrade(&slot)));
        slot
    }

    pub(crate) fn https_slot(&self, key: HttpsOriginPoolKey) -> Arc<HttpsOriginSlot> {
        typed_pool_slot(
            &self.https,
            key,
            || {},
            |_| HttpsOriginSlot {
                http1_idle: Http1IdleShards::new(),
                max_header_bytes: self.http1_max_header_bytes.clone(),
                max_http1_idle: self.http1_max_idle_per_origin.clone(),
                max_connection_age: self.max_connection_age.clone(),
                h2: Mutex::new(H2PoolState::default()),
                changed: Notify::new(),
                h2_rr: AtomicUsize::new(0),
            },
        )
    }

    pub(crate) fn set_http1_max_header_bytes(&self, bytes: usize) {
        self.http1_max_header_bytes.store(bytes, Ordering::Relaxed);
    }
    pub(crate) fn http1_max_header_bytes(&self) -> usize {
        self.http1_max_header_bytes.load(Ordering::Relaxed)
    }
    pub(crate) fn set_http1_max_idle_per_origin(&self, max: usize) {
        let max = max.max(1);
        self.http1_max_idle_per_origin.store(max, Ordering::Relaxed);
        self.trim_http1_idle(max);
    }

    pub(crate) fn http1_max_idle_per_origin(&self) -> usize {
        self.http1_max_idle_per_origin.load(Ordering::Relaxed)
    }

    pub(crate) fn set_max_connection_age(&self, max_age: Option<Duration>) {
        store_max_connection_age(&self.max_connection_age, max_age);
    }

    pub(crate) fn max_connection_age(&self) -> Option<Duration> {
        max_connection_age_from_millis(&self.max_connection_age)
    }

    pub(crate) fn set_h2_tuning(&self, tuning: H2TransportTuning) {
        *self.h2_tuning.lock() = tuning;
    }

    pub(crate) fn h2_tuning(&self) -> H2TransportTuning {
        *self.h2_tuning.lock()
    }

    fn trim_http1_idle(&self, max: usize) {
        for_each_pool_slot(&self.plain, |slot| slot.idle.trim(max));
        for_each_pool_slot(&self.https, |slot| slot.http1_idle.trim(max));
    }
}

fn clear_pool<K, V>(pool: &[RwLock<HashMap<K, Arc<V>>>]) {
    for shard in pool {
        shard
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}

fn for_each_pool_slot<K, V, F>(pool: &[RwLock<HashMap<K, Arc<V>>>], mut f: F)
where
    F: FnMut(&Arc<V>),
{
    for shard in pool {
        for slot in shard
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
        {
            f(slot);
        }
    }
}

fn init_sharded_pool<K, V>() -> Vec<RwLock<HashMap<K, Arc<V>>>> {
    (0..DIRECT_ORIGIN_POOL_SHARDS)
        .map(|_| RwLock::new(HashMap::default()))
        .collect()
}

fn typed_pool_slot<K, V, Q>(
    pool: &[RwLock<HashMap<K, Arc<V>>>],
    lookup: Q,
    on_evict: impl FnOnce(),
    init: impl FnOnce(&K) -> V,
) -> Arc<V>
where
    K: Eq + Hash + Clone + std::fmt::Debug,
    Q: Hash + Equivalent<K> + Into<K>,
{
    let shard = &pool[qpx_http::sharding::modulo(&lookup, DIRECT_ORIGIN_POOL_SHARDS)];
    if let Some(slot) = shard
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&lookup)
        .cloned()
    {
        return slot;
    }
    let mut guard = shard
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(slot) = guard.get(&lookup) {
        return slot.clone();
    }
    if guard.len() >= DIRECT_ORIGIN_POOL_MAX_SLOTS_PER_SHARD {
        evict_direct_origin_pool_slot(&mut guard);
        on_evict();
    }
    let key = lookup.into();
    let slot = Arc::new(init(&key));
    guard.insert(key, slot.clone());
    slot
}

fn evict_direct_origin_pool_slot<K, V>(guard: &mut HashMap<K, Arc<V>>)
where
    K: Eq + Hash + Clone + std::fmt::Debug,
{
    let Some(key) = guard
        .iter()
        .find(|(_, slot)| Arc::strong_count(slot) == 1)
        .map(|(key, _)| key.clone())
        .or_else(|| guard.keys().next().cloned())
    else {
        return;
    };
    let evicted_active = guard
        .get(&key)
        .is_some_and(|slot| Arc::strong_count(slot) > 1);
    guard.remove(&key);
    let evictions = DIRECT_ORIGIN_POOL_EVICTIONS.fetch_add(1, Ordering::Relaxed) + 1;
    super::super::metrics::direct_origin_pool_eviction();
    warn!(
        ?key,
        evicted_active,
        evictions,
        "direct origin connection pool evicted origin slot after reaching cardinality cap"
    );
}
