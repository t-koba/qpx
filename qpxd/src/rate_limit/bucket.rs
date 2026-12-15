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

    fn full_at(&self, now: Instant, now_nanos: u64) -> u64 {
        match self {
            Self::Atomic(bucket) => bucket.theoretical_arrival_nanos.load(Ordering::Acquire),
            Self::Locked(bucket) => {
                let mut projected = bucket.lock().clone();
                projected.refill(now);
                if projected.tokens >= projected.capacity {
                    return now_nanos;
                }
                let seconds = (projected.capacity - projected.tokens) / projected.refill_per_sec;
                let delay = (seconds * 1e9).round() as u64;
                let skew = projected
                    .last_refill
                    .saturating_duration_since(now)
                    .as_nanos();
                now_nanos
                    .saturating_add(skew.min(u64::MAX as u128) as u64)
                    .saturating_add(delay.max(1))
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
    next_scan_at_nanos: u64,
    next_victim_at_nanos: u64,
    /// Shared byte-pacing allowance for saturated shards. Held outside the
    /// LRU cap (never counted in `buckets.len()`) and charged for every
    /// uninsertable byte operation so aggregate pacing is bounded
    /// conservatively without per-key state. Never used by the request path.
    overflow: Option<BucketEntry>,
}

impl LimiterInner {
    fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            next_scan_at_nanos: u64::MAX,
            next_victim_at_nanos: u64::MAX,
            buckets: LruCache::new(nonzero_capacity(max_entries)),
            ttl_nanos: ttl.as_nanos().min(u64::MAX as u128) as u64,
            overflow: None,
        }
    }

    // Touches only postpone idleness or full refill. Fold new entries into both
    // minima after their first charge: pruning must wait at least another TTL,
    // but capacity replacement need only wait for refill.
    fn track(&mut self, last_seen: u64, full_at: u64) {
        let idle_at = last_seen.saturating_add(self.ttl_nanos);
        self.next_scan_at_nanos = self.next_scan_at_nanos.min(idle_at.max(full_at));
        self.next_victim_at_nanos = self.next_victim_at_nanos.min(full_at);
    }

    fn prune(&mut self, now: Instant, now_nanos: u64) -> Option<LimiterKey> {
        let prune_due = now_nanos >= self.next_scan_at_nanos;
        let at_capacity = self.buckets.len() == self.buckets.cap().get();
        if !prune_due && (!at_capacity || now_nanos < self.next_victim_at_nanos) {
            return None;
        }
        let mut expired = Vec::new();
        let mut replacement = None;
        let mut next_scan = u64::MAX;
        let mut next_victim = u64::MAX;
        // Neither hot-cache activity nor outstanding debt follows shard LRU order.
        for (key, entry) in self.buckets.iter_mut().rev() {
            // Check uniqueness before reading state for removal.
            let removable = Arc::get_mut(entry).is_some();
            let full_at = entry.bucket.full_at(now, now_nanos);
            let seen = entry.last_seen_nanos.load(Ordering::Relaxed);
            let idle_at = seen.saturating_add(self.ttl_nanos);
            if removable && full_at <= now_nanos {
                if idle_at <= now_nanos {
                    expired.push(key.clone());
                    continue;
                }
                if at_capacity && expired.is_empty() && replacement.is_none() {
                    if !prune_due {
                        // Partial victim search: keep the conservative gates.
                        return Some(key.clone());
                    }
                    replacement = Some((key.clone(), seen, full_at));
                    continue;
                }
            }
            // Release has no notification. Retry a shared full bucket on the
            // hot-cache refresh cadence. Deferring idle cleanup only costs
            // memory; saturation deny retries on these gates instead of evicting.
            let eligible_at = if !removable && full_at <= now_nanos {
                now_nanos.saturating_add(HOT_BUCKET_LAST_SEEN_REFRESH_NANOS)
            } else {
                full_at
            };
            next_scan = next_scan.min(idle_at.max(eligible_at));
            next_victim = next_victim.min(eligible_at);
        }
        self.next_scan_at_nanos = next_scan;
        self.next_victim_at_nanos = next_victim;
        if let Some((key, seen, full_at)) = replacement {
            if expired.is_empty() {
                return Some(key);
            }
            self.track(seen, full_at);
        }
        for key in expired {
            self.buckets.pop(&key);
        }
        None
    }

    fn saturation_retry_after(&self, now_nanos: u64) -> Duration {
        if self.next_victim_at_nanos != u64::MAX {
            let nanos = self.next_victim_at_nanos.saturating_sub(now_nanos);
            return duration_from_nanos(nanos as u128).max(Duration::from_nanos(1));
        }
        Duration::from_nanos(self.ttl_nanos.max(1))
    }

    /// Charges the per-shard shared overflow bucket for one uninsertable byte
    /// operation. Created lazily with the same quota parameters as shard
    /// entries; works for both [`BucketState`] representations since it
    /// delegates to `BucketState::reserve_delay`.
    fn overflow_delay(
        &mut self,
        now: Instant,
        now_nanos: u64,
        cost: u64,
        capacity: f64,
        refill_per_sec: f64,
    ) -> Duration {
        let entry = self.overflow.get_or_insert_with(|| BucketEntry {
            bucket: BucketState::new(capacity, refill_per_sec, now),
            last_seen_nanos: AtomicU64::new(now_nanos),
        });
        entry.bucket.reserve_delay(now, now_nanos, cost)
    }

    fn try_insert<R>(
        &mut self,
        key: LimiterKey,
        now: Instant,
        now_nanos: u64,
        bucket: BucketState,
        operation: impl FnOnce(&BucketState) -> R,
    ) -> Result<(Arc<BucketEntry>, R), Duration> {
        // Saturation deny is O(1) after `prune`: never evict indebted buckets
        // via LRU fallback. Only expired-idle or unshared-full safe victims
        // from the single gated `prune` scan are replaced; otherwise an unseen
        // key is denied immediately with a retry_after hint from the victim
        // gates. A released shared-full bucket becomes eligible on its gate
        // (`+1s` refresh cadence in `prune`); until then the deny stands.
        if let Some(victim) = self.prune(now, now_nanos) {
            self.buckets.pop(&victim);
        }
        if self.buckets.len() == self.buckets.cap().get() {
            return Err(self.saturation_retry_after(now_nanos));
        }
        let result = operation(&bucket);
        self.track(now_nanos, bucket.full_at(now, now_nanos));
        let entry = Arc::new(BucketEntry {
            bucket,
            last_seen_nanos: AtomicU64::new(now_nanos),
        });
        // Below capacity `put` cannot evict; saturation deny above guarantees no
        // LRU fallback ever removes indebted state.
        self.buckets.put(key, entry.clone());
        Ok((entry, result))
    }

    #[cfg(test)]
    fn entry(
        &mut self,
        key: LimiterKey,
        now: Instant,
        now_nanos: u64,
        capacity: f64,
        rate: f64,
    ) -> Arc<BucketEntry> {
        if let Some(entry) = self.buckets.get(&key) {
            return entry.clone();
        }
        self.try_insert(
            key,
            now,
            now_nanos,
            BucketState::new(capacity, rate, now),
            |_| (),
        )
        .expect("test insertion should have a safe victim or spare capacity")
        .0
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
    ) -> Result<R, Duration> {
        let cached = self.hot.load();
        if let Some(cached) = cached.as_ref()
            && cached.key == key
        {
            refresh_hot_bucket_last_seen(&cached.entry, now_nanos);
            return Ok(operation(&cached.entry.bucket));
        }
        drop(cached);

        let shard = qpx_http::sharding::masked(&key, self.shard_mask);
        let mut inner = self.shards[shard].lock();
        if let Some(entry) = inner.buckets.get(&key).cloned() {
            let hot_entry = entry.clone();
            drop(inner);
            hot_entry
                .last_seen_nanos
                .fetch_max(now_nanos, Ordering::Relaxed);
            let result = operation(&hot_entry.bucket);
            self.hot.store(Some(Arc::new(HotBucketEntry {
                key,
                entry: hot_entry,
            })));
            return Ok(result);
        }
        match inner.try_insert(
            key.clone(),
            now,
            now_nanos,
            BucketState::new(self.capacity, self.refill_per_sec, now),
            operation,
        ) {
            Ok((entry, result)) => {
                drop(inner);
                self.hot
                    .store(Some(Arc::new(HotBucketEntry { key, entry })));
                Ok(result)
            }
            Err(retry_after) => Err(retry_after),
        }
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
        match self.with_bucket(key, now, now_nanos, |bucket| {
            bucket.try_take(now, now_nanos, cost)
        }) {
            Ok(result) => result,
            // Saturation deny feeds the existing 429 path via retry_after.
            Err(retry_after) => Some(retry_after),
        }
    }

    pub(crate) fn reserve_delay_with_context(&self, ctx: &RateLimitContext, cost: u64) -> Duration {
        let now = Instant::now();
        let now_nanos = now
            .duration_since(self.epoch)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.reserve_delay_at(ctx, cost, now, now_nanos)
    }

    fn reserve_delay_at(
        &self,
        ctx: &RateLimitContext,
        cost: u64,
        now: Instant,
        now_nanos: u64,
    ) -> Duration {
        self.reserve_bytes_at(&make_limiter_key(self.key_kind, ctx), cost, now, now_nanos)
    }

    fn reserve_bytes_at(
        &self,
        key: &LimiterKey,
        cost: u64,
        now: Instant,
        now_nanos: u64,
    ) -> Duration {
        match self.with_bucket(key.clone(), now, now_nanos, |bucket| {
            bucket.reserve_delay(now, now_nanos, cost)
        }) {
            Ok(delay) => delay,
            // Byte pacing never denies: charge the per-shard shared overflow
            // bucket so aggregate pacing stays bounded without per-key state.
            // No `put` runs at capacity and no indebted state is evicted.
            // The request path (`try_acquire`) never reaches here.
            Err(_) => {
                let shard = qpx_http::sharding::masked(key, self.shard_mask);
                self.shards[shard].lock().overflow_delay(
                    now,
                    now_nanos,
                    cost,
                    self.capacity,
                    self.refill_per_sec,
                )
            }
        }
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
    fn fresh_miss_skips_scan_until_refreshed_ttl() {
        let start = Instant::now();
        let mut shard = LimiterInner::new(4, Duration::from_nanos(100));
        let entry = shard.entry(LimiterKey::Global, start, 0, 1.0, 1.0);
        entry.last_seen_nanos.store(90, Ordering::Relaxed);
        drop(entry);
        shard.prune(start + Duration::from_nanos(100), 100);
        assert_eq!(shard.next_scan_at_nanos, 190);
        // A rescan would notice this touch and advance the gate.
        shard
            .buckets
            .peek(&LimiterKey::Global)
            .unwrap()
            .last_seen_nanos
            .store(150, Ordering::Relaxed);
        shard.entry(
            LimiterKey::Text("b".into()),
            start + Duration::from_nanos(189),
            189,
            1.0,
            1.0,
        );
        assert_eq!(shard.next_scan_at_nanos, 190);
        assert_eq!(shard.buckets.len(), 2);
    }

    #[test]
    fn capacity_miss_waits_for_refill_not_idle_ttl() {
        let start = Instant::now();
        let mut shard = LimiterInner::new(2, Duration::from_secs(10));
        for key in ["a", "b"] {
            shard
                .entry(LimiterKey::Text(key.into()), start, 0, 1.0, 1.0)
                .bucket
                .reserve_delay(start, 0, 2);
        }
        assert_eq!(shard.prune(start, 0), None);
        assert_eq!(shard.next_victim_at_nanos, 2_000_000_000);
        let b = LimiterKey::Text("b".into());
        let early = start + Duration::from_secs(1);
        let denied = shard.try_insert(
            LimiterKey::Global,
            early,
            1_000_000_000,
            BucketState::new(1.0, 1.0, early),
            |bucket| bucket.reserve_delay(early, 1_000_000_000, 3),
        );
        // Saturation deny: indebted buckets are never evicted for an unseen key.
        assert_eq!(
            denied.expect_err("saturated shard must deny"),
            Duration::from_secs(1)
        );
        assert!(!shard.buckets.contains(&LimiterKey::Global));
        assert_eq!(shard.buckets.len(), 2);
        assert_eq!(shard.next_victim_at_nanos, 2_000_000_000);
        assert_eq!(shard.next_scan_at_nanos, 10_000_000_000);
        let victim = shard.prune(start + Duration::from_secs(2), 2_000_000_000);
        assert!(
            victim == Some(b) || victim == Some(LimiterKey::Text("a".into())),
            "refilled debt must offer a safe victim, got {victim:?}"
        );
    }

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

                let full_secs = if debt { 2.0 } else { 1.0 } / rate;
                if debt {
                    shard.prune(start + Duration::from_millis(200), 200_000_000);
                    assert_eq!(shard.buckets.len(), 1, "reservation still outstanding");
                    assert_eq!(shard.next_scan_at_nanos, (full_secs * 1e9) as u64);
                }

                // Half a second short of full, including after any pacing delay has elapsed.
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
    fn shared_full_bucket_retries_once_per_refresh_during_churn() {
        let start = Instant::now();
        let mut shard = LimiterInner::new(32, Duration::from_secs(1));
        let insert_debt = |shard: &mut LimiterInner, i: u64, nanos: u64| {
            let now = start + Duration::from_nanos(nanos);
            shard
                .try_insert(
                    LimiterKey::Text(i.to_string().into()),
                    now,
                    nanos,
                    BucketState::new(1.0, 1.0, now),
                    |bucket| bucket.reserve_delay(now, nanos, 100),
                )
                .expect("filling below capacity must succeed")
        };
        for i in 0..31 {
            insert_debt(&mut shard, i, 0);
        }
        let held = shard.entry(LimiterKey::Global, start, 0, 1.0, 1.0);
        assert_eq!(shard.buckets.len(), 32);
        let mut prev_hint: Option<Duration> = None;
        for i in 0..20 {
            let nanos = 1_000_000_000 + i * 100_000_000;
            let now = start + Duration::from_nanos(nanos);
            let denied = shard.try_insert(
                LimiterKey::Text((31 + i).to_string().into()),
                now,
                nanos,
                BucketState::new(1.0, 1.0, now),
                |bucket| bucket.reserve_delay(now, nanos, 100),
            );
            let hint = denied.expect_err("saturated shard must deny unseen keys");
            // Saturation deny: never admitted, never evicts indebted state.
            assert!(!hint.is_zero(), "saturation hint must be positive");
            assert!(
                !shard
                    .buckets
                    .contains(&LimiterKey::Text((31 + i).to_string().into()))
            );
            assert_eq!(shard.buckets.len(), 32);
            // Oldest debt is still present and still denies quota.
            let oldest = LimiterKey::Text("0".into());
            assert!(shard.buckets.contains(&oldest));
            assert!(
                shard
                    .buckets
                    .peek(&oldest)
                    .unwrap()
                    .bucket
                    .try_take(now, nanos, 1)
                    .is_some()
            );
            // Hint is monotonic-clamped and sane: within one refresh window it
            // decreases as `now` advances, then resets after a rescan.
            if i % 10 != 0 {
                assert!(
                    hint < prev_hint.unwrap(),
                    "hint {hint:?} should decrease within a refresh window"
                );
            }
            assert!(
                hint <= Duration::from_secs(1),
                "hint {hint:?} exceeds refresh cadence"
            );
            prev_hint = Some(hint);
            // A rescan between retries moves these deadlines forward.
            let retry = if i < 10 { 2_000_000_000 } else { 3_000_000_000 };
            assert_eq!(shard.next_victim_at_nanos, retry);
            assert_eq!(shard.next_scan_at_nanos, retry);
        }
        assert!(Arc::ptr_eq(
            shard.buckets.peek(&LimiterKey::Global).unwrap(),
            &held
        ));
    }

    #[test]
    fn saturation_deny_lifts_after_refill_and_ttl() {
        let start = Instant::now();
        // Refill lifts the deny: a hot-shared full bucket still denies unseen
        // keys, then its release plus refill admits them as a safe victim.
        let mut shard = LimiterInner::new(2, Duration::from_secs(10));
        shard
            .entry(LimiterKey::Text("a".into()), start, 0, 1.0, 1.0)
            .bucket
            .reserve_delay(start, 0, 3);
        let held = shard.entry(LimiterKey::Text("b".into()), start, 0, 1.0, 1.0);
        let early = start + Duration::from_secs(1);
        let denied = shard.try_insert(
            LimiterKey::Global,
            early,
            1_000_000_000,
            BucketState::new(1.0, 1.0, early),
            |_| (),
        );
        let hint = denied.expect_err("indebted shard must deny");
        assert!(!hint.is_zero());
        assert!(hint <= Duration::from_secs(2));
        drop(held);
        // After the 3-token debt refills, an unseen key replaces a safe
        // unshared-full victim instead of denying.
        let full = start + Duration::from_secs(3);
        let admitted = shard.try_insert(
            LimiterKey::Global,
            full,
            3_000_000_000,
            BucketState::new(1.0, 1.0, full),
            |_| (),
        );
        assert!(admitted.is_ok());
        assert!(shard.buckets.contains(&LimiterKey::Global));

        // TTL expiry lifts the deny: idle-expired buckets are pruned first.
        let mut shard = LimiterInner::new(1, Duration::from_secs(1));
        shard.entry(LimiterKey::Text("a".into()), start, 0, 1.0, 1.0);
        let late = start + Duration::from_secs(2);
        let admitted = shard.try_insert(
            LimiterKey::Global,
            late,
            2_000_000_000,
            BucketState::new(1.0, 1.0, late),
            |_| (),
        );
        assert!(admitted.is_ok());
        assert!(!shard.buckets.contains(&LimiterKey::Text("a".into())));
    }

    #[test]
    fn saturated_byte_charges_accumulate_on_shared_overflow() {
        // Saturated shard: per-key insertion is denied, but byte pacing is
        // preserved on one shared overflow bucket outside the LRU cap.
        let start = Instant::now();
        let mut shard = LimiterInner::new(1, Duration::from_secs(10));
        shard
            .entry(LimiterKey::Text("a".into()), start, 0, 1.0, 1.0)
            .bucket
            .reserve_delay(start, 0, 100);
        let now = start + Duration::from_nanos(500_000_000);
        // Unseen keys are denied at saturation without per-key state.
        for key in [LimiterKey::Global, LimiterKey::Text("b".into())] {
            let denied = shard.try_insert(
                key,
                now,
                500_000_000,
                BucketState::new(1.0, 1.0, now),
                |bucket| bucket.reserve_delay(now, 500_000_000, 1),
            );
            assert!(denied.is_err(), "indebted shard must deny unseen keys");
        }
        // Every uninsertable byte operation charges the same overflow bucket,
        // so pacing accumulates instead of granting a full burst each time.
        let first = shard.overflow_delay(now, 500_000_000, 1, 1.0, 1.0);
        let second = shard.overflow_delay(now, 500_000_000, 1, 1.0, 1.0);
        assert_eq!(first, Duration::ZERO, "fresh overflow keeps its burst");
        assert_eq!(second, Duration::from_secs(1));
        assert!(shard.overflow.is_some());
        // Overflow sits outside the LRU cap: no `put`, no eviction.
        assert!(shard.buckets.contains(&LimiterKey::Text("a".into())));
        assert!(!shard.buckets.contains(&LimiterKey::Global));
        assert_eq!(shard.buckets.len(), 1);
        assert!(
            shard
                .buckets
                .peek(&LimiterKey::Text("a".into()))
                .unwrap()
                .bucket
                .try_take(now, 500_000_000, 1)
                .is_some(),
            "original debt must survive the overflow charge"
        );
    }

    #[test]
    fn saturated_byte_overflow_covers_locked_fallback_representation() {
        // Same accumulation for rates GCRA cannot represent exactly.
        let start = Instant::now();
        let mut shard = LimiterInner::new(1, Duration::from_secs(10));
        assert!(matches!(
            BucketState::new(10.0, 7.0, start),
            BucketState::Locked(_)
        ));
        let first = shard.overflow_delay(start, 0, 7, 10.0, 7.0);
        let second = shard.overflow_delay(start, 0, 7, 10.0, 7.0);
        assert_eq!(first, Duration::ZERO);
        assert!(!second.is_zero(), "locked overflow must accumulate debt");
        assert_eq!(shard.buckets.len(), 0);
    }

    #[test]
    fn byte_reserve_at_saturation_charges_shared_overflow_without_per_key_state() {
        // End-to-end byte path with injected time: unseen keys deny on
        // `try_insert` but pace on the shared overflow bucket.
        let limiter = RateLimiter::new(KeyKind::Global, 1.0, 1.0, Duration::from_secs(10));
        let start = Instant::now();
        let first_key = LimiterKey::Text("a".into());
        assert!(
            !limiter
                .reserve_bytes_at(&first_key, 100, start, 0)
                .is_zero(),
            "filling charge takes on debt"
        );
        assert_eq!(limiter.shards[0].lock().buckets.len(), 1);
        let now = start + Duration::from_nanos(500_000_000);
        // Request path keeps deny semantics and never touches overflow.
        let denied = limiter.shards[0].lock().try_insert(
            LimiterKey::Text("unseen-req".into()),
            now,
            500_000_000,
            BucketState::new(1.0, 1.0, now),
            |bucket| bucket.try_take(now, 500_000_000, 1),
        );
        assert!(denied.is_err());
        assert!(
            limiter.shards[0].lock().overflow.is_none(),
            "request deny must not create overflow"
        );
        // Repeated unseen-key byte charges accumulate on one shared bucket.
        let d1 = limiter.reserve_bytes_at(&LimiterKey::Text("b".into()), 1, now, 500_000_000);
        let d2 = limiter.reserve_bytes_at(&LimiterKey::Text("c".into()), 1, now, 500_000_000);
        assert_eq!(d1, Duration::ZERO);
        assert_eq!(d2, Duration::from_secs(1));
        let inner = limiter.shards[0].lock();
        assert_eq!(inner.buckets.len(), 1);
        assert!(inner.overflow.is_some());
        assert!(!inner.buckets.contains(&LimiterKey::Text("b".into())));
        assert!(!inner.buckets.contains(&LimiterKey::Text("c".into())));
    }

    #[test]
    fn denied_unseen_key_performs_no_scan() {
        // Denial before the victim gate is O(1): no scan runs, so gates and
        // contents are unchanged even though the shared bucket was released.
        let start = Instant::now();
        let first = start + Duration::from_secs(1);
        let mut shard = LimiterInner::new(2, Duration::from_secs(10));
        shard
            .entry(LimiterKey::Text("a".into()), start, 0, 1.0, 1.0)
            .bucket
            .reserve_delay(start, 0, 100);
        let held = shard.entry(LimiterKey::Text("b".into()), start, 0, 1.0, 1.0);
        assert_eq!(shard.prune(first, 1_000_000_000), None);
        let scan_gate = shard.next_scan_at_nanos;
        let victim_gate = shard.next_victim_at_nanos;
        assert_eq!(victim_gate, 2_000_000_000);
        drop(held);
        let pre_gate = start + Duration::from_nanos(1_000_000_001);
        let denied = shard.try_insert(
            LimiterKey::Global,
            pre_gate,
            1_000_000_001,
            BucketState::new(1.0, 1.0, pre_gate),
            |_| (),
        );
        assert!(denied.is_err(), "pre-gate deny must stand without a rescan");
        assert_eq!(shard.next_scan_at_nanos, scan_gate);
        assert_eq!(shard.next_victim_at_nanos, victim_gate);
        assert!(shard.buckets.contains(&LimiterKey::Text("b".into())));
        // After the gate the released bucket is a safe victim again.
        let at_gate = start + Duration::from_secs(2);
        let admitted = shard.try_insert(
            LimiterKey::Global,
            at_gate,
            2_000_000_000,
            BucketState::new(1.0, 1.0, at_gate),
            |_| (),
        );
        assert!(admitted.is_ok());
        assert!(!shard.buckets.contains(&LimiterKey::Text("b".into())));
    }

    #[test]
    fn insertion_preserves_oldest_debt_over_newer_full_bucket() {
        let start = Instant::now();
        let first = start + Duration::from_secs(1);
        let a = LimiterKey::Text("a".into());
        let b = LimiterKey::Text("b".into());
        // Force capacity replacement before TTL, or idle pruning below capacity.
        // At capacity, release plus gate expiry replaces the newer full
        // bucket while preserving debt (pre-gate denies are covered by
        // `denied_unseen_key_performs_no_scan`).
        for (limit, ttl, rate, nanos) in [(2, 10, 1.0, 2_000_000_000), (3, 1, 0.5, 2_000_000_000)] {
            let now = start + Duration::from_nanos(nanos);
            let mut shard = LimiterInner::new(limit, Duration::from_secs(ttl));
            shard
                .entry(a.clone(), start, 0, 1.0, rate)
                .bucket
                .reserve_delay(start, 0, 100);
            let held = shard.entry(b.clone(), start, 0, 1.0, rate);
            assert_eq!(shard.prune(first, 1_000_000_000), None);
            assert!(shard.buckets.contains(&b));
            drop(held);
            shard.entry(LimiterKey::Global, now, nanos, 1.0, rate);
            assert!(!shard.buckets.contains(&b));
            let retained = shard.buckets.peek(&a).unwrap();
            assert!(retained.bucket.try_take(now, nanos, 1).is_some());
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
