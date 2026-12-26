//! Per-runtime direct-origin pool registry and sharded slot maps.

use parking_lot::Mutex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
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
use super::key::{
    HttpsOriginPoolKey, PlainHttpOriginPoolKey, PlainHttpOriginPoolLookup,
    plain_http_origin_pool_key,
};
use super::slot::{
    H2PoolState, HttpsOriginSlot, MAX_ACTIVE_HTTP1_CONNECTIONS_PER_ORIGIN, PlainHttpOriginSlot,
};

const DIRECT_ORIGIN_POOL_SHARDS: usize = 32;

const DIRECT_ORIGIN_POOL_MAX_SLOTS: usize = 4096;

const DIRECT_ORIGIN_POOL_MAX_SLOTS_PER_SHARD: usize =
    DIRECT_ORIGIN_POOL_MAX_SLOTS / DIRECT_ORIGIN_POOL_SHARDS;

static DIRECT_ORIGIN_POOL_EVICTIONS: AtomicU64 = AtomicU64::new(0);

static NEXT_DIRECT_ORIGIN_POOL_ID: AtomicU64 = AtomicU64::new(1);

const THREAD_PLAIN_SLOT_CACHE_CAPACITY: usize = 16;

struct CachedPlainOriginSlot {
    pool_id: u64,
    generation: u64,
    connect_authority: Arc<str>,
    host_authority: Arc<str>,
    slot: Weak<PlainHttpOriginSlot>,
}

thread_local! {
    static PLAIN_ORIGIN_SLOTS: RefCell<Vec<CachedPlainOriginSlot>> =
        const { RefCell::new(Vec::new()) };
}

type PlainHttpOriginPoolShard = RwLock<HashMap<PlainHttpOriginPoolKey, Arc<PlainHttpOriginSlot>>>;

type HttpsOriginPoolShard = RwLock<HashMap<HttpsOriginPoolKey, Arc<HttpsOriginSlot>>>;

/// Per-runtime direct-origin connection pools (plain HTTP/1 + HTTPS H1/H2).
/// Owned by [`crate::pool::PoolRegistry`] (formerly process-global `OnceLock`s).
pub(crate) struct DirectOriginPools {
    id: u64,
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
            id: NEXT_DIRECT_ORIGIN_POOL_ID.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(0),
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
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn plain_slot(&self, key: PlainHttpOriginPoolKey) -> Arc<PlainHttpOriginSlot> {
        typed_pool_slot(&self.plain, key, || PlainHttpOriginSlot {
            idle: Http1IdleShards::new(),
            max_header_bytes: self.http1_max_header_bytes.clone(),
            max_http1_idle: self.http1_max_idle_per_origin.clone(),
            max_connection_age: self.max_connection_age.clone(),
            active: Arc::new(Semaphore::new(MAX_ACTIVE_HTTP1_CONNECTIONS_PER_ORIGIN)),
        })
    }

    pub(crate) fn plain_slot_for(
        &self,
        connect_authority: &str,
        host_authority: &str,
        pins: Option<&[std::net::SocketAddr]>,
    ) -> Arc<PlainHttpOriginSlot> {
        // The thread cache only identifies unpinned authorities. A staggered
        // dial can have connected to any candidate, not just the first.
        if pins.is_some() {
            return self.plain_slot(plain_http_origin_pool_key(
                connect_authority,
                host_authority,
                pins,
            ));
        }
        let generation = self.generation.load(Ordering::Relaxed);
        if let Some(slot) =
            cached_plain_slot(self.id, generation, connect_authority, host_authority)
        {
            return slot;
        }
        let lookup = PlainHttpOriginPoolLookup {
            connect_authority,
            host_authority,
            pins,
        };
        let shard = &self.plain[qpx_http::sharding::modulo(&lookup, DIRECT_ORIGIN_POOL_SHARDS)];
        let slot = if let Some(slot) = shard
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .find(|(key, _)| {
                key.connect_authority.as_ref() == connect_authority
                    && key.host_authority.as_ref() == host_authority
                    && key.pins.is_none()
            })
            .map(|(_, slot)| slot.clone())
        {
            slot
        } else {
            self.plain_slot(plain_http_origin_pool_key(
                connect_authority,
                host_authority,
                pins,
            ))
        };
        cache_plain_slot(
            self.id,
            generation,
            connect_authority,
            host_authority,
            &slot,
        );
        slot
    }

    pub(crate) fn https_slot(&self, key: HttpsOriginPoolKey) -> Arc<HttpsOriginSlot> {
        typed_pool_slot(&self.https, key, || HttpsOriginSlot {
            http1_idle: Http1IdleShards::new(),
            max_header_bytes: self.http1_max_header_bytes.clone(),
            max_http1_idle: self.http1_max_idle_per_origin.clone(),
            max_connection_age: self.max_connection_age.clone(),
            h2: Mutex::new(H2PoolState::default()),
            h2_ready: Arc::new(Notify::new()),
            h2_rr: AtomicUsize::new(0),
        })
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

fn cached_plain_slot(
    pool_id: u64,
    generation: u64,
    connect_authority: &str,
    host_authority: &str,
) -> Option<Arc<PlainHttpOriginSlot>> {
    PLAIN_ORIGIN_SLOTS.with_borrow_mut(|slots| {
        let index = slots.iter().rposition(|cached| {
            cached.pool_id == pool_id
                && cached.generation == generation
                && cached.connect_authority.as_ref() == connect_authority
                && cached.host_authority.as_ref() == host_authority
        })?;
        let Some(slot) = slots[index].slot.upgrade() else {
            slots.remove(index);
            return None;
        };
        if index + 1 != slots.len() {
            let cached = slots.remove(index);
            slots.push(cached);
        }
        Some(slot)
    })
}

fn cache_plain_slot(
    pool_id: u64,
    generation: u64,
    connect_authority: &str,
    host_authority: &str,
    slot: &Arc<PlainHttpOriginSlot>,
) {
    PLAIN_ORIGIN_SLOTS.with_borrow_mut(|slots| {
        if slots.len() == THREAD_PLAIN_SLOT_CACHE_CAPACITY {
            slots.remove(0);
        }
        slots.push(CachedPlainOriginSlot {
            pool_id,
            generation,
            connect_authority: Arc::from(connect_authority),
            host_authority: Arc::from(host_authority),
            slot: Arc::downgrade(slot),
        });
    });
}

fn init_sharded_pool<K, V>() -> Vec<RwLock<HashMap<K, Arc<V>>>> {
    (0..DIRECT_ORIGIN_POOL_SHARDS)
        .map(|_| RwLock::new(HashMap::new()))
        .collect()
}

fn typed_pool_slot<K, V, F>(pool: &[RwLock<HashMap<K, Arc<V>>>], key: K, init: F) -> Arc<V>
where
    K: Eq + Hash + Clone + std::fmt::Debug,
    F: FnOnce() -> V,
{
    let shard = &pool[qpx_http::sharding::modulo(&key, DIRECT_ORIGIN_POOL_SHARDS)];
    if let Some(slot) = crate::index_read::read_cloned(shard, &key) {
        return slot;
    }
    let mut guard = shard
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.contains_key(&key) && guard.len() >= DIRECT_ORIGIN_POOL_MAX_SLOTS_PER_SHARD {
        evict_direct_origin_pool_slot(&mut guard);
    }
    guard.entry(key).or_insert_with(|| Arc::new(init())).clone()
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
