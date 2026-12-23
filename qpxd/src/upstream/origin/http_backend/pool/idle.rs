//! Sharded idle HTTP/1 connection storage with per-thread shard affinity.

use bytes::BytesMut;
use parking_lot::Mutex;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub(super) const MAX_POOLED_HTTP1_CONNECTIONS_PER_ORIGIN: usize = 128;

pub(super) const MAX_RETAINED_HTTP1_BUFFER_CAPACITY: usize = 64 * 1024;

pub(super) const INITIAL_HTTP1_BUFFER_CAPACITY: usize = 2 * 1024;

pub(super) const HTTP1_IDLE_POOL_SHARDS: usize = 8;

static NEXT_HTTP1_IDLE_AFFINITY: AtomicU64 = AtomicU64::new(1);

static NEXT_HTTP1_IDLE_SHARD: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct Http1IdleShards<T> {
    shards: Box<[Mutex<Vec<T>>]>,
    pub(super) len: AtomicUsize,
}

impl<T> Http1IdleShards<T> {
    pub(super) fn new() -> Self {
        Self {
            shards: (0..HTTP1_IDLE_POOL_SHARDS)
                .map(|_| Mutex::new(Vec::new()))
                .collect(),
            len: AtomicUsize::new(0),
        }
    }

    pub(super) fn pop(&self) -> Option<T> {
        let preferred = HTTP1_IDLE_SHARD.with(Cell::get);
        self.pop_preferred_with_fallback(preferred)
    }

    pub(super) fn pop_preferred_with_fallback(&self, preferred: usize) -> Option<T> {
        for offset in 0..HTTP1_IDLE_POOL_SHARDS {
            let shard = (preferred + offset) % HTTP1_IDLE_POOL_SHARDS;
            if let Some(entry) = self.pop_preferred(shard) {
                return Some(entry);
            }
        }
        None
    }

    fn pop_preferred(&self, shard: usize) -> Option<T> {
        let entry = self.shards[shard % HTTP1_IDLE_POOL_SHARDS].lock().pop()?;
        self.len.fetch_sub(1, Ordering::Relaxed);
        Some(entry)
    }

    pub(super) fn pop_matching<F>(&self, preferred: usize, mut predicate: F) -> Option<T>
    where
        F: FnMut(&T) -> bool,
    {
        (0..HTTP1_IDLE_POOL_SHARDS).find_map(|offset| {
            let mut entries = self.shards[(preferred + offset) % HTTP1_IDLE_POOL_SHARDS].lock();
            let index = entries.iter().rposition(&mut predicate)?;
            let entry = entries.swap_remove(index);
            self.len.fetch_sub(1, Ordering::Relaxed);
            Some(entry)
        })
    }

    pub(super) fn remove_matching<F>(&self, mut predicate: F)
    where
        F: FnMut(&T) -> bool,
    {
        let mut removed = Vec::new();
        for shard in self.shards.iter() {
            let mut entries = shard.lock();
            let mut index = 0;
            while index < entries.len() {
                if predicate(&entries[index]) {
                    removed.push(entries.swap_remove(index));
                } else {
                    index += 1;
                }
            }
        }
        self.len.fetch_sub(removed.len(), Ordering::Relaxed);
        drop(removed);
    }

    pub(super) fn push(&self, entry: T, max: &AtomicUsize) {
        let shard = HTTP1_IDLE_SHARD.with(Cell::get);
        self.push_preferred(entry, max, shard);
    }

    pub(super) fn push_preferred(&self, entry: T, max: &AtomicUsize, shard: usize) {
        let reserved = self
            .len
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |len| {
                (len < max.load(Ordering::Relaxed)).then_some(len + 1)
            });
        let Ok(previous_len) = reserved else {
            return;
        };
        if previous_len >= max.load(Ordering::Relaxed) {
            self.len.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        let mut entries = self.shards[shard % HTTP1_IDLE_POOL_SHARDS].lock();
        if self.len.load(Ordering::Relaxed) > max.load(Ordering::Relaxed) {
            self.len.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        entries.push(entry);
    }

    pub(super) fn trim(&self, max: usize) {
        let mut removed = Vec::new();
        while self.len.load(Ordering::Relaxed) > max {
            let Some(entry) =
                (0..HTTP1_IDLE_POOL_SHARDS).find_map(|shard| self.pop_preferred(shard))
            else {
                break;
            };
            removed.push(entry);
        }
        drop(removed);
    }
}

pub(crate) fn next_http1_idle_affinity() -> u64 {
    NEXT_HTTP1_IDLE_AFFINITY.fetch_add(1, Ordering::Relaxed)
}

pub(super) fn trim_recycled_http1_buffers(read_buf: &mut BytesMut, write_buf: &mut BytesMut) {
    if read_buf.capacity() > MAX_RETAINED_HTTP1_BUFFER_CAPACITY {
        *read_buf = BytesMut::with_capacity(INITIAL_HTTP1_BUFFER_CAPACITY);
    }
    if write_buf.capacity() > MAX_RETAINED_HTTP1_BUFFER_CAPACITY {
        *write_buf = BytesMut::with_capacity(INITIAL_HTTP1_BUFFER_CAPACITY);
    }
}

thread_local! {
    static HTTP1_IDLE_SHARD: Cell<usize> =
        Cell::new(NEXT_HTTP1_IDLE_SHARD.fetch_add(1, Ordering::Relaxed) % HTTP1_IDLE_POOL_SHARDS);
}

pub(super) fn current_http1_idle_shard() -> usize {
    HTTP1_IDLE_SHARD.with(Cell::get)
}
