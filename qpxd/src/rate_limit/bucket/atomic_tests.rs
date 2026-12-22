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
fn saturated_shard_denies_requests_paces_bytes_and_recovers() {
    // Single externally-observable saturation contract: deny with a hint,
    // shared byte pacing without per-key state, debt survival, and refill
    // recovery. Default Atomic representation only: Locked-vs-Atomic
    // selection is internal to `BucketState::new` (quota numbers), public
    // outcome does not differ; the locked fallback stays covered by
    // `gcra_uses_locked_fallback_when_nanoseconds_cannot_represent_rate_exactly`
    // and the dual-representation `idle_pruning_preserves_spent_quota_and_byte_debt_until_full`.
    let limiter = RateLimiter::new(KeyKind::User, 1.0, 1.0, Duration::from_secs(10));
    let ctx_for = |user: &str| RateLimitContext {
        user: Some(user.to_owned()),
        ..RateLimitContext::default()
    };
    let shard_of = |user: &str| {
        qpx_http::sharding::masked(
            &make_limiter_key(KeyKind::User, &ctx_for(user)),
            limiter.shard_mask,
        )
    };
    let target = shard_of("saturation-target");
    let mut users = Vec::new();
    for i in 0.. {
        let user = format!("saturation-fill-{i}");
        if shard_of(&user) == target {
            users.push(user);
            if users.len() == 1028 {
                break;
            }
        }
    }
    let start = Instant::now();
    for user in users.iter().take(1024) {
        assert!(
            !limiter
                .reserve_delay_at(&ctx_for(user), 3, start, 0)
                .is_zero(),
            "filling charge must take on debt",
        );
    }
    let now = start + Duration::from_millis(500);
    // (a) Unseen request is denied with a retry hint.
    let hint = limiter
        .try_acquire_at(&ctx_for(&users[1024]), 1, now, 500_000_000)
        .expect("saturated shard must deny unseen keys");
    assert!(!hint.is_zero());
    // (b) Unseen byte charges share one pacing budget: the first keeps the
    // burst, the next accumulates instead of resetting.
    assert_eq!(
        limiter.reserve_delay_at(&ctx_for(&users[1025]), 1, now, 500_000_000),
        Duration::ZERO,
    );
    assert_eq!(
        limiter.reserve_delay_at(&ctx_for(&users[1026]), 1, now, 500_000_000),
        Duration::from_secs(1),
    );
    // (c) Oldest debt still denies after the churn above.
    assert!(
        limiter
            .try_acquire_at(&ctx_for(&users[0]), 1, now, 500_000_000)
            .is_some(),
        "original debt must survive saturation churn",
    );
    // (d) After the debt refills, an unseen key is admitted.
    let full = start + Duration::from_secs(3);
    assert_eq!(
        limiter.try_acquire_at(&ctx_for(&users[1027]), 1, full, 3_000_000_000),
        None,
    );
    // (e) TTL expiry lifts the deny: with a short TTL the same saturated
    // footprint admits an unseen key once idle entries expire.
    let ttl_limiter = RateLimiter::new(KeyKind::User, 1.0, 1.0, Duration::from_secs(1));
    for user in users.iter().take(1024) {
        ttl_limiter.reserve_delay_at(&ctx_for(user), 1, start, 0);
    }
    let late = start + Duration::from_secs(2);
    assert_eq!(
        ttl_limiter.try_acquire_at(&ctx_for(&users[1027]), 1, late, 2_000_000_000),
        None,
        "idle TTL expiry must lift the saturation deny",
    );
}

#[test]
fn insertion_preserves_oldest_debt_over_newer_full_bucket() {
    let start = Instant::now();
    let first = start + Duration::from_secs(1);
    let a = LimiterKey::Text("a".into());
    let b = LimiterKey::Text("b".into());
    // Force capacity replacement before TTL, or idle pruning below capacity.
    // At capacity, release plus gate expiry replaces the newer full
    // bucket while preserving debt (saturation denies are covered by
    // `saturated_shard_denies_requests_paces_bytes_and_recovers`).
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
