// Extracted from rate_limit.rs; public surface is re-exported by mod.rs.
use super::RateLimitContext;
use super::key::{
    KeyKind, LimiterKey, make_limiter_key, max_entries_for_key_kind, shard_count_for_key_kind,
};
use super::nonzero_capacity;
use arc_swap::ArcSwapOption;
use lru::LruCache;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

const HOT_BUCKET_LAST_SEEN_REFRESH_NANOS: u64 = 1_000_000_000;

#[derive(Debug, Clone)]
struct TokenBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            refill_per_sec,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill);
        let add = elapsed.as_secs_f64() * self.refill_per_sec;
        if add > 0.0 {
            self.tokens = (self.tokens + add).min(self.capacity);
            self.last_refill = now;
        }
    }

    fn try_take(&mut self, now: Instant, cost: f64) -> Option<Duration> {
        self.refill(now);
        if self.tokens >= cost {
            self.tokens -= cost;
            return None;
        }
        let missing = (cost - self.tokens).max(0.0);
        Some(Duration::from_secs_f64(missing / self.refill_per_sec))
    }

    fn reserve_delay(&mut self, now: Instant, cost: f64) -> Duration {
        self.refill(now);
        self.tokens -= cost;
        if self.tokens >= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64((-self.tokens) / self.refill_per_sec)
    }
}

#[derive(Debug)]
struct AtomicGcra {
    theoretical_arrival_nanos: AtomicU64,
    interval_nanos: u64,
    burst_nanos: u64,
}

impl AtomicGcra {
    fn new(capacity: f64, refill_per_sec: f64) -> Option<Self> {
        if !capacity.is_finite()
            || !refill_per_sec.is_finite()
            || capacity < 1.0
            || refill_per_sec < 1.0
            || capacity.fract() != 0.0
            || refill_per_sec.fract() != 0.0
            || capacity > u64::MAX as f64
            || refill_per_sec > 1_000_000_000.0
        {
            return None;
        }
        let capacity = capacity as u64;
        let refill_per_sec = refill_per_sec as u64;
        if 1_000_000_000 % refill_per_sec != 0 {
            return None;
        }
        let interval_nanos = 1_000_000_000 / refill_per_sec;
        let burst_nanos = capacity.checked_mul(interval_nanos)?;
        Some(Self {
            theoretical_arrival_nanos: AtomicU64::new(0),
            interval_nanos,
            burst_nanos,
        })
    }

    fn try_take(&self, now_nanos: u64, cost: u64) -> Option<Duration> {
        loop {
            let current = self.theoretical_arrival_nanos.load(Ordering::Acquire);
            let base = current.max(now_nanos) as u128;
            let next = base.saturating_add((cost as u128) * (self.interval_nanos as u128));
            let limit = (now_nanos as u128).saturating_add(self.burst_nanos as u128);
            if next > limit {
                return Some(duration_from_nanos(next - limit));
            }
            let next = next.min(u64::MAX as u128) as u64;
            if self
                .theoretical_arrival_nanos
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return None;
            }
        }
    }

    fn reserve_delay(&self, now_nanos: u64, cost: u64) -> Duration {
        loop {
            let current = self.theoretical_arrival_nanos.load(Ordering::Acquire);
            let base = current.max(now_nanos) as u128;
            let next = base.saturating_add((cost as u128) * (self.interval_nanos as u128));
            let stored = next.min(u64::MAX as u128) as u64;
            if self
                .theoretical_arrival_nanos
                .compare_exchange_weak(current, stored, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let limit = (now_nanos as u128).saturating_add(self.burst_nanos as u128);
                return duration_from_nanos(next.saturating_sub(limit));
            }
        }
    }
}

fn duration_from_nanos(nanos: u128) -> Duration {
    let seconds = nanos / 1_000_000_000;
    if seconds > u64::MAX as u128 {
        return Duration::MAX;
    }
    Duration::new(
        seconds as u64,
        (nanos % 1_000_000_000).min(u32::MAX as u128) as u32,
    )
}

#[derive(Debug)]
enum BucketState {
    Atomic(AtomicGcra),
    Locked(Mutex<TokenBucket>),
}

impl BucketState {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        AtomicGcra::new(capacity, refill_per_sec).map_or_else(
            || Self::Locked(Mutex::new(TokenBucket::new(capacity, refill_per_sec, now))),
            Self::Atomic,
        )
    }

    fn is_full(&mut self, now: Instant, now_nanos: u64) -> bool {
        match self {
            Self::Atomic(bucket) => *bucket.theoretical_arrival_nanos.get_mut() <= now_nanos,
            Self::Locked(bucket) => {
                let mut projected = bucket.get_mut().clone();
                projected.refill(now);
                projected.tokens >= projected.capacity
            }
        }
    }

    fn try_take(&self, now: Instant, now_nanos: u64, cost: u64) -> Option<Duration> {
        match self {
            Self::Atomic(bucket) => bucket.try_take(now_nanos, cost),
            Self::Locked(bucket) => bucket.lock().try_take(now, cost as f64),
        }
    }

    fn reserve_delay(&self, now: Instant, now_nanos: u64, cost: u64) -> Duration {
        match self {
            Self::Atomic(bucket) => bucket.reserve_delay(now_nanos, cost),
            Self::Locked(bucket) => bucket.lock().reserve_delay(now, cost as f64),
        }
    }
}

#[derive(Debug)]
struct BucketEntry {
    bucket: BucketState,
    last_seen_nanos: AtomicU64,
}

#[derive(Debug)]
struct LimiterInner {
    buckets: LruCache<LimiterKey, Arc<BucketEntry>>,
    ttl_nanos: u64,
}

impl LimiterInner {
    fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            buckets: LruCache::new(nonzero_capacity(max_entries)),
            ttl_nanos: ttl.as_nanos().min(u64::MAX as u128) as u64,
        }
    }

    // Only on a miss. Return the oldest fresh replacement if TTL pruning makes no room.
    fn prune(&mut self, now: Instant, now_nanos: u64) -> Option<LimiterKey> {
        let at_capacity = self.buckets.len() == self.buckets.cap().get();
        let cutoff = now_nanos.checked_sub(self.ttl_nanos);
        if !at_capacity && cutoff.is_none() {
            return None;
        }
        let mut expired = Vec::new();
        let mut replacement = None;
        // Neither hot-cache activity nor outstanding debt follows shard LRU order.
        for (key, entry) in self.buckets.iter_mut().rev() {
            let need_victim = at_capacity && expired.is_empty() && replacement.is_none();
            if !need_victim
                && cutoff.is_none_or(|t| entry.last_seen_nanos.load(Ordering::Relaxed) > t)
            {
                continue;
            }
            // Recheck idleness after excluding hot-cache readers and in-flight operations.
            let Some(entry) = Arc::get_mut(entry) else {
                continue;
            };
            if !entry.bucket.is_full(now, now_nanos) {
                continue;
            }
            if cutoff.is_some_and(|t| *entry.last_seen_nanos.get_mut() <= t) {
                expired.push(key.clone());
            } else if need_victim {
                replacement = Some(key.clone());
                if cutoff.is_none() {
                    break;
                }
            }
        }
        if expired.is_empty() {
            return replacement;
        }
        for key in expired {
            self.buckets.pop(&key);
        }
        None
    }

    fn entry(
        &mut self,
        key: LimiterKey,
        now: Instant,
        now_nanos: u64,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Arc<BucketEntry> {
        if let Some(entry) = self.buckets.get(&key) {
            return entry.clone();
        }
        // Leave put's LRU eviction as a last resort when no unshared bucket is full.
        if let Some(victim) = self.prune(now, now_nanos) {
            self.buckets.pop(&victim);
        }
        let entry = Arc::new(BucketEntry {
            bucket: BucketState::new(capacity, refill_per_sec, now),
            last_seen_nanos: AtomicU64::new(now_nanos),
        });
        self.buckets.put(key, entry.clone());
        entry
    }
}

#[derive(Debug)]
struct HotBucketEntry {
    key: LimiterKey,
    entry: Arc<BucketEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct RateLimiter {
    key_kind: KeyKind,
    capacity: f64,
    refill_per_sec: f64,
    shards: Arc<Vec<Mutex<LimiterInner>>>,
    hot: Arc<ArcSwapOption<HotBucketEntry>>,
    epoch: Instant,
    shard_mask: usize,
}

impl RateLimiter {
    pub(super) fn new(
        key_kind: KeyKind,
        capacity: f64,
        refill_per_sec: f64,
        entry_ttl: Duration,
    ) -> Self {
        let max_entries = max_entries_for_key_kind(key_kind);
        let shard_count = shard_count_for_key_kind(key_kind);
        debug_assert!(shard_count.is_power_of_two());
        let per_shard_max_entries = (max_entries / shard_count).max(1);
        let shards = (0..shard_count)
            .map(|_| Mutex::new(LimiterInner::new(per_shard_max_entries, entry_ttl)))
            .collect::<Vec<_>>();
        Self {
            key_kind,
            capacity,
            refill_per_sec,
            shards: Arc::new(shards),
            hot: Arc::new(ArcSwapOption::empty()),
            epoch: Instant::now(),
            shard_mask: shard_count.saturating_sub(1),
        }
    }

    fn with_bucket<R>(
        &self,
        key: LimiterKey,
        now: Instant,
        now_nanos: u64,
        operation: impl FnOnce(&BucketState) -> R,
    ) -> R {
        let cached = self.hot.load();
        if let Some(cached) = cached.as_ref()
            && cached.key == key
        {
            refresh_hot_bucket_last_seen(&cached.entry, now_nanos);
            return operation(&cached.entry.bucket);
        }
        drop(cached);

        let shard = qpx_http::sharding::masked(&key, self.shard_mask);
        let entry = self.shards[shard].lock().entry(
            key.clone(),
            now,
            now_nanos,
            self.capacity,
            self.refill_per_sec,
        );
        self.hot.store(Some(Arc::new(HotBucketEntry {
            key,
            entry: entry.clone(),
        })));
        entry.last_seen_nanos.store(now_nanos, Ordering::Relaxed);
        operation(&entry.bucket)
    }

    pub(crate) fn try_acquire_with_context(
        &self,
        ctx: &RateLimitContext,
        cost: u64,
    ) -> Option<Duration> {
        let now = Instant::now();
        let now_nanos = now
            .duration_since(self.epoch)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let key = make_limiter_key(self.key_kind, ctx);
        self.with_bucket(key, now, now_nanos, |bucket| {
            bucket.try_take(now, now_nanos, cost)
        })
    }

    pub(crate) fn reserve_delay_with_context(&self, ctx: &RateLimitContext, cost: u64) -> Duration {
        let now = Instant::now();
        let now_nanos = now
            .duration_since(self.epoch)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let key = make_limiter_key(self.key_kind, ctx);
        self.with_bucket(key, now, now_nanos, |bucket| {
            bucket.reserve_delay(now, now_nanos, cost)
        })
    }

    #[cfg(test)]
    pub(super) fn test_entry_count_for_context(&self, ctx: &RateLimitContext) -> usize {
        let key = make_limiter_key(self.key_kind, ctx);
        let shard = qpx_http::sharding::masked(&key, self.shard_mask);
        self.shards[shard].lock().buckets.len()
    }
}

fn refresh_hot_bucket_last_seen(entry: &BucketEntry, now_nanos: u64) {
    let current = entry.last_seen_nanos.load(Ordering::Relaxed);
    if current > now_nanos {
        return;
    }
    let retain_until = now_nanos.saturating_add(HOT_BUCKET_LAST_SEEN_REFRESH_NANOS);
    let _ = entry.last_seen_nanos.compare_exchange(
        current,
        retain_until,
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
}

#[cfg(test)]
mod atomic_tests {
    use super::*;

    #[test]
    fn configured_entry_ttl_controls_idle_bucket_pruning() {
        let limiter = RateLimiter::new(KeyKind::Global, 1.0, 1.0, Duration::from_millis(1));
        let mut shard = limiter.shards[0].lock();
        let start = Instant::now();
        shard.entry(LimiterKey::Global, start, 0, 1.0, 1.0);
        shard.prune(start + Duration::from_nanos(999_999), 999_999);
        assert_eq!(shard.buckets.len(), 1);
        shard.prune(start + Duration::from_millis(1), 1_000_000);
        assert!(shard.buckets.is_empty());
    }

    #[test]
    fn idle_pruning_preserves_spent_quota_and_byte_debt_until_full() {
        let start = Instant::now();
        for rate in [1.0, 0.5] {
            // Atomic GCRA and locked token bucket
            for debt in [false, true] {
                let mut shard = LimiterInner::new(2, Duration::from_millis(100));
                let entry = shard.entry(LimiterKey::Global, start, 0, 1.0, rate);
                assert_eq!(entry.bucket.try_take(start, 0, 1), None);
                if debt {
                    assert!(!entry.bucket.reserve_delay(start, 0, 1).is_zero());
                }
                drop(entry);

                if debt {
                    shard.prune(start + Duration::from_millis(200), 200_000_000);
                    assert_eq!(shard.buckets.len(), 1, "reservation still outstanding");
                }

                // Half a second short of full, including after any pacing delay has elapsed.
                let full_secs = if debt { 2.0 } else { 1.0 } / rate;
                let early = start + Duration::from_secs_f64(full_secs - 0.5);
                let nanos = early.duration_since(start).as_nanos() as u64;
                shard.prune(early, nanos);
                assert_eq!(shard.buckets.len(), 1);
                let entry = shard.entry(LimiterKey::Global, early, nanos, 1.0, rate);
                assert_eq!(
                    entry.bucket.try_take(early, nanos, 1),
                    Some(Duration::from_millis(500))
                );
                drop(entry);

                let full = start + Duration::from_secs_f64(full_secs);
                let nanos = full.duration_since(start).as_nanos() as u64;
                shard.prune(full, nanos);
                assert!(shard.buckets.is_empty());
                let fresh = shard.entry(LimiterKey::Global, full, nanos, 1.0, rate);
                assert_eq!(fresh.bucket.try_take(full, nanos, 1), None);
            }
        }
    }

    #[test]
    fn insertion_preserves_oldest_debt_over_newer_full_bucket() {
        let start = Instant::now();
        let now = start + Duration::from_secs(1);
        let nanos = 1_000_000_000;
        let a = LimiterKey::Text("a".into());
        let b = LimiterKey::Text("b".into());
        let c = LimiterKey::Text("c".into());
        // Exercise both idle pruning and capacity replacement before TTL.
        for ttl in [1, 2] {
            let mut shard = LimiterInner::new(2, Duration::from_secs(ttl));
            shard
                .entry(a.clone(), start, 0, 1.0, 1.0)
                .bucket
                .reserve_delay(start, 0, 3);
            shard.entry(b.clone(), start, 0, 1.0, 1.0);
            if ttl == 1 {
                shard.prune(now, nanos);
                assert!(!shard.buckets.contains(&b));
            }
            shard.entry(c.clone(), now, nanos, 1.0, 1.0);
            assert!(!shard.buckets.contains(&b));
            let retained = shard.entry(a.clone(), now, nanos, 1.0, 1.0);
            assert_eq!(
                retained.bucket.try_take(now, nanos, 1),
                Some(Duration::from_secs(2))
            );
        }
    }

    #[test]
    fn hot_lru_does_not_shield_idle_buckets() {
        let start = Instant::now();
        let mut shard = LimiterInner::new(2, Duration::from_secs(1));
        let hot = shard.entry(LimiterKey::Global, start, 0, 1.0, 1.0);
        shard.entry(LimiterKey::Text("b".into()), start, 0, 1.0, 1.0);
        shard.prune(start + Duration::from_secs(1), 1_000_000_000);
        assert_eq!(shard.buckets.len(), 1);
        assert!(Arc::ptr_eq(
            shard.buckets.peek(&LimiterKey::Global).unwrap(),
            &hot
        ));
    }

    #[test]
    fn gcra_preserves_burst_rejection_and_refill_without_advancing_on_reject() {
        let bucket = AtomicGcra::new(2.0, 1.0).expect("atomic GCRA");
        let now = 1_000;

        assert_eq!(bucket.try_take(now, 1), None);
        assert_eq!(bucket.try_take(now, 1), None);
        assert_eq!(bucket.try_take(now, 1), Some(Duration::from_secs(1)));
        assert_eq!(
            bucket.try_take(now + 1_000_000_000, 1),
            None,
            "a rejected request must not consume future capacity"
        );
    }

    #[test]
    fn gcra_reservation_accumulates_exact_delay() {
        let bucket = AtomicGcra::new(1.0, 1.0).expect("atomic GCRA");
        let now = 1_000;

        assert_eq!(bucket.reserve_delay(now, 1), Duration::ZERO);
        assert_eq!(bucket.reserve_delay(now, 1), Duration::from_secs(1));
        assert_eq!(bucket.reserve_delay(now, 1), Duration::from_secs(2));
    }

    #[test]
    fn gcra_uses_locked_fallback_when_nanoseconds_cannot_represent_rate_exactly() {
        assert!(AtomicGcra::new(10.0, 7.0).is_none());
        let state = BucketState::new(10.0, 7.0, Instant::now());
        assert!(matches!(state, BucketState::Locked(_)));
    }

    #[test]
    fn hot_bucket_last_seen_refresh_is_amortized_and_conservative() {
        let entry = BucketEntry {
            bucket: BucketState::new(1.0, 1.0, Instant::now()),
            last_seen_nanos: AtomicU64::new(0),
        };
        let now = 123;

        refresh_hot_bucket_last_seen(&entry, now);
        let retained = entry.last_seen_nanos.load(Ordering::Relaxed);
        assert_eq!(retained, now + HOT_BUCKET_LAST_SEEN_REFRESH_NANOS);

        refresh_hot_bucket_last_seen(&entry, now + 1);
        assert_eq!(entry.last_seen_nanos.load(Ordering::Relaxed), retained);

        refresh_hot_bucket_last_seen(&entry, retained);
        assert_eq!(
            entry.last_seen_nanos.load(Ordering::Relaxed),
            retained + HOT_BUCKET_LAST_SEEN_REFRESH_NANOS
        );
    }
}
