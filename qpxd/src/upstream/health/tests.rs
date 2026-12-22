use super::*;

#[test]
fn half_open_passive_success_waits_for_cooldown() {
    let policy = HalfOpenPolicy {
        successes_to_close: 2,
        ..Default::default()
    };
    let state = HalfOpenState::default();
    let inflight = std::sync::atomic::AtomicUsize::new(0);
    let reserve = |now| state.reserve(policy, now, &inflight, None).unwrap();
    let healthy = reserve(1);
    state.eject(100);
    assert!(!state.recover(policy, healthy, false, 99));
    assert!(!state.recover(policy, healthy, false, 101));
    assert_eq!(state.window().streak, 0);
    for i in 1..=policy.successes_to_close {
        let probe = reserve(102);
        assert!(state.reserve(policy, 102, &inflight, None).is_err());
        state.release(probe);
        assert_eq!(
            state.recover(policy, probe, false, 103),
            i == policy.successes_to_close
        );
    }
    assert_eq!(state.until(), 0);
    state.eject(200);
    let active = state.active_probe(policy, 110);
    state.eject(200);
    assert!(!state.recover(policy, active, true, 111));
    assert!(state.recover(policy, state.active_probe(policy, 112), true, 113));
}

#[test]
fn half_open_renews_only_on_admission_and_ignores_expired_generation() {
    let policy = HalfOpenPolicy {
        successes_to_close: 2,
        probe_timeout_ms: Some(10),
        ..Default::default()
    };
    let state = HalfOpenState::default();
    let inflight = std::sync::atomic::AtomicUsize::new(0);
    let reserve = |now| state.reserve(policy, now, &inflight, None).unwrap();
    state.eject(100);
    let first = reserve(200);
    state.release(first);
    assert!(!state.recover(policy, first, false, 201));
    let old = reserve(210);
    assert!(state.admits(policy, 211));
    let fresh = reserve(211);
    state.release(old);
    assert!(!state.admits(policy, 211));
    assert!(!state.recover(policy, old, false, 212));
    state.release(fresh);
    assert!(!state.recover(policy, fresh, false, 213));
    let last = reserve(214);
    assert!(state.admits(policy, 222));
    assert!(state.recover(policy, last, false, 223));
    assert_eq!(state.until(), 0);
}

#[test]
fn adaptive_window_is_unchanged_at_or_below_bound() {
    for (success_count, failure_count) in [(0, 0), (7, 4), (15, 17)] {
        let successes = AtomicU32::new(success_count);
        let failures = AtomicU32::new(failure_count);
        let latency_total_ms = AtomicU64::new(101);
        let latency_samples = AtomicU32::new(37);
        let latency_lock = Mutex::new(());
        maybe_trim_adaptive_window(
            &successes,
            &failures,
            &latency_total_ms,
            &latency_samples,
            &latency_lock,
            32,
        );
        assert_eq!(successes.load(Ordering::Relaxed), success_count);
        assert_eq!(failures.load(Ordering::Relaxed), failure_count);
        assert_eq!(latency_total_ms.load(Ordering::Relaxed), 101);
        assert_eq!(latency_samples.load(Ordering::Relaxed), 37);
    }
}

#[test]
fn adaptive_window_halves_all_counters_above_caller_bound() {
    for max_samples in [0, 16, 32] {
        let successes = AtomicU32::new(17);
        let failures = AtomicU32::new(18);
        let latency_total_ms = AtomicU64::new(101);
        let latency_samples = AtomicU32::new(36);
        let latency_lock = Mutex::new(());
        maybe_trim_adaptive_window(
            &successes,
            &failures,
            &latency_total_ms,
            &latency_samples,
            &latency_lock,
            max_samples,
        );
        assert_eq!(successes.load(Ordering::Relaxed), 8);
        assert_eq!(failures.load(Ordering::Relaxed), 9);
        assert_eq!(latency_total_ms.load(Ordering::Relaxed), 50);
        assert_eq!(latency_samples.load(Ordering::Relaxed), 18);
    }
}

#[test]
fn adaptive_window_trim_keeps_odd_sample_latency_average() {
    let successes = AtomicU32::new(17);
    let failures = AtomicU32::new(18);
    let latency_total_ms = AtomicU64::new(3300);
    let latency_samples = AtomicU32::new(33);
    let latency_lock = Mutex::new(());
    maybe_trim_adaptive_window(
        &successes,
        &failures,
        &latency_total_ms,
        &latency_samples,
        &latency_lock,
        32,
    );
    assert_eq!(latency_total_ms.load(Ordering::Relaxed), 1600);
    assert_eq!(latency_samples.load(Ordering::Relaxed), 16);
}

#[test]
fn adaptive_stats_reset_to_zero_without_changing_backoff() {
    let adaptive = AdaptiveEjection {
        successes: AtomicU32::new(17),
        failures: AtomicU32::new(18),
        latency_total_ms: AtomicU64::new(101),
        latency_samples: AtomicU32::new(36),
        latency_lock: Mutex::new(()),
        backoff_shift: AtomicU32::new(3),
    };
    adaptive.reset();
    assert_eq!(adaptive.successes.load(Ordering::Relaxed), 0);
    assert_eq!(adaptive.failures.load(Ordering::Relaxed), 0);
    assert_eq!(adaptive.latency_total_ms.load(Ordering::Relaxed), 0);
    assert_eq!(adaptive.latency_samples.load(Ordering::Relaxed), 0);
    assert_eq!(adaptive.backoff_shift.load(Ordering::Relaxed), 3);
}

#[test]
fn the_component_answers_the_success_rate_and_the_latency_decisions() {
    let adaptive = AdaptiveEjection::new();
    for _ in 0..7 {
        adaptive.note_success();
    }
    // The failures are still fewer than the successes, so no ejection yet.
    for _ in 0..6 {
        assert!(!adaptive.note_failure());
    }
    // The seventh failure makes the failures half of the requests.
    assert!(adaptive.note_failure());

    // The latency decision needs a full sample floor before it answers.
    for _ in 0..7 {
        assert!(!adaptive.note_latency(Duration::from_millis(90), Duration::from_millis(1)));
    }
    assert!(adaptive.note_latency(Duration::from_millis(90), Duration::from_millis(1)));
}

#[test]
fn empty_window_p95_is_zero() {
    let window = LatencyWindow::new();
    assert_eq!(window.total(), 0);
    assert_eq!(window.p95_ms(), 0);
}

#[test]
fn window_is_bounded_but_count_is_cumulative() {
    let window = LatencyWindow::new();
    for _ in 0..(LATENCY_P95_WINDOW + 50) {
        window.observe(Duration::from_millis(7));
    }
    assert_eq!(window.total(), (LATENCY_P95_WINDOW + 50) as u64);
    let guarded = window
        .samples_ms
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    assert_eq!(guarded.len(), LATENCY_P95_WINDOW);
}

#[test]
fn count_never_resets_and_p95_tracks_trailing_window() {
    let window = LatencyWindow::new();
    for _ in 0..LATENCY_P95_WINDOW {
        window.observe(Duration::from_millis(1));
    }
    assert_eq!(window.total(), LATENCY_P95_WINDOW as u64);
    assert_eq!(window.p95_ms(), 1);
    for _ in 0..LATENCY_P95_WINDOW {
        window.observe(Duration::from_millis(50));
    }
    assert_eq!(window.total(), (2 * LATENCY_P95_WINDOW) as u64);
    assert_eq!(window.p95_ms(), 50);
}

#[test]
fn p95_ejection_predicate_requires_slow_sample_minimum_and_window_tail() {
    let threshold = Duration::from_millis(10);
    let window = LatencyWindow::new();
    assert!(!window.observe_and_meets_p95_threshold(threshold, threshold, 2));
    assert!(window.observe_and_meets_p95_threshold(threshold, threshold, 2));
    assert!(!window.observe_and_meets_p95_threshold(Duration::from_millis(9), threshold, 2));

    let window = LatencyWindow::new();
    let min_samples = LATENCY_P95_WINDOW as u64;
    for _ in 0..LATENCY_P95_WINDOW - 1 {
        window.observe(Duration::from_millis(1));
    }
    assert!(!window.observe_and_meets_p95_threshold(threshold, threshold, min_samples));
    // With a 100-sample window, five slow samples still leave p95 below
    // the threshold; the sixth makes the rank meet it.
    for _ in 0..4 {
        assert!(!window.observe_and_meets_p95_threshold(threshold, threshold, min_samples));
    }
    assert!(window.observe_and_meets_p95_threshold(threshold, threshold, min_samples));
}

#[test]
fn peer_success_rate_ejects_clear_outlier() {
    // Five healthy hosts at 100% over 10 requests each, one failing host
    // at 0% over 10 requests: the failing host sits far below
    // mean - 1.9 * sigma.
    let counters = vec![(10, 0), (10, 0), (10, 0), (10, 0), (10, 0), (0, 10)];
    assert!(success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
    for healthy in 0..5 {
        assert!(
            !success_rate_is_outlier(&counters, healthy, 8, 5, 1_900),
            "healthy host {healthy} must stay"
        );
    }
}

#[test]
fn peer_success_rate_skips_thin_samples() {
    // The failing host has only 3 requests, below the 8-request floor.
    let counters = vec![(10, 0), (10, 0), (10, 0), (10, 0), (10, 0), (0, 3)];
    assert!(!success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
}

#[test]
fn peer_success_rate_skips_small_populations() {
    // Only two hosts qualify, below the five-host floor.
    let counters = vec![(10, 0), (0, 10)];
    assert!(!success_rate_is_outlier(&counters, 1, 8, 5, 1_900));
    // ... but the same pair is decided when the floor allows two hosts.
    // With k = 0.1 the threshold is 0.45: the failing host ejects.
    assert!(success_rate_is_outlier(&counters, 1, 8, 2, 100));
    assert!(!success_rate_is_outlier(&counters, 0, 8, 2, 100));
}

#[test]
fn peer_success_rate_keeps_hosts_at_or_above_threshold() {
    // All hosts share the same rate: nobody is below the mean.
    let counters = vec![(5, 5), (5, 5), (5, 5), (5, 5), (5, 5)];
    for target in 0..5 {
        assert!(!success_rate_is_outlier(&counters, target, 8, 5, 1_900));
    }
    // A middling host inside the band stays even while a worse sibling
    // would eject: spread keeps the threshold below it.
    let counters = vec![(10, 0), (10, 0), (10, 0), (10, 0), (9, 1), (0, 10)];
    assert!(!success_rate_is_outlier(&counters, 4, 8, 5, 1_900));
    assert!(success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
}

#[test]
fn peer_success_rate_zero_deviation_ejects_nobody() {
    // Identical rates give sigma = 0, so rate < mean - 0 is false for
    // every host, including out-of-range targets.
    let counters = vec![(8, 2), (8, 2), (8, 2), (8, 2), (8, 2)];
    for target in 0..5 {
        assert!(!success_rate_is_outlier(&counters, target, 8, 5, 1_900));
    }
    assert!(!success_rate_is_outlier(&counters, 5, 8, 5, 1_900));
}

#[test]
fn passive_counters_track_kinds_independently() {
    let counters = PassiveFailureCounters::new();
    assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 1);
    assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 2);
    assert_eq!(counters.increment(PassiveFailureKind::Timeout), 1);
    counters.reset_except(PassiveFailureKind::Timeout);
    assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 1);
    assert_eq!(counters.increment(PassiveFailureKind::Timeout), 2);
    counters.reset_all();
    assert_eq!(counters.increment(PassiveFailureKind::ConnectError), 1);
    assert_eq!(counters.increment(PassiveFailureKind::Reset), 1);
    assert_eq!(counters.increment(PassiveFailureKind::Timeout), 1);
    assert_eq!(counters.increment(PassiveFailureKind::Http5xx), 1);
}

#[test]
fn adaptive_latency_trim_preserves_constant_stream_average() {
    let adaptive = AdaptiveEjection::new();
    for response in 1..=50 {
        adaptive.note_success_and_maybe_trim();
        assert!(
            !adaptive.note_latency(Duration::from_millis(100), Duration::from_millis(51)),
            "constant 100ms latency ejected on response {response}"
        );
    }
}

#[test]
fn success_window_splits_local_and_upstream_failures() {
    let window = SuccessRateWindow::new();
    let now = 1_000_000u64;
    window.record_success(now, 10_000);
    window.record_failure(PassiveFailureKind::Http5xx, now, 10_000);
    window.record_failure(PassiveFailureKind::ConnectError, now, 10_000);
    window.record_failure(PassiveFailureKind::Timeout, now, 10_000);
    window.record_failure(PassiveFailureKind::Reset, now, 10_000);
    // One success, one upstream failure, three local failures.
    assert_eq!(window.snapshot(now, 10_000, true), (1, 4));
    // Excluding local origin leaves only the 5xx failure.
    assert_eq!(window.snapshot(now, 10_000, false), (1, 1));
    assert!(!PassiveFailureKind::Http5xx.is_local_origin());
    assert!(PassiveFailureKind::Timeout.is_local_origin());
    assert!(PassiveFailureKind::ConnectError.is_local_origin());
    assert!(PassiveFailureKind::Reset.is_local_origin());
}

#[test]
fn success_window_expires_after_idle_interval() {
    let window = SuccessRateWindow::new();
    let start = 1_000_000u64;
    for _ in 0..10 {
        window.record_success(start, 1_000);
    }
    assert_eq!(window.snapshot(start + 999, 1_000, true), (10, 0));
    // A full idle interval expires the bucket: the host stops qualifying.
    assert_eq!(window.snapshot(start + 1_000, 1_000, true), (0, 0));
    assert_eq!(window.snapshot(start + 60_000, 1_000, true), (0, 0));
}

#[test]
fn success_windows_share_epoch_aligned_interval_boundaries() {
    let first = SuccessRateWindow::new();
    let second = SuccessRateWindow::new();
    // The records arrive at opposite ends of the same one-second bucket.
    first.record_success(1_001, 1_000);
    second.record_failure(PassiveFailureKind::Http5xx, 1_999, 1_000);
    assert_eq!(first.snapshot(1_999, 1_000, true), (1, 0));
    assert_eq!(second.snapshot(1_999, 1_000, true), (0, 1));
    // Both become stale at the same boundary, independent of when their
    // last request arrived in the preceding bucket.
    assert_eq!(first.snapshot(2_000, 1_000, true), (0, 0));
    assert_eq!(second.snapshot(2_000, 1_000, true), (0, 0));
}

#[test]
fn delayed_previous_interval_outcomes_do_not_rotate_bucket_backwards() {
    let window = SuccessRateWindow::new();
    for _ in 0..8 {
        window.record_success(10_000, 10_000);
    }
    // A request that captured a prior-interval timestamp before acquiring
    // the mutex must not replace the current bucket or become current data.
    window.record_failure(PassiveFailureKind::Http5xx, 9_999, 10_000);
    assert_eq!(window.snapshot(10_001, 10_000, true), (8, 0));

    window.record_failure(PassiveFailureKind::Http5xx, 10_000, 10_000);
    window.record_success(9_999, 10_000);
    assert_eq!(window.snapshot(10_001, 10_000, true), (8, 1));
}

#[test]
fn success_window_rotates_on_next_record_after_interval() {
    let window = SuccessRateWindow::new();
    let start = 5_000u64;
    window.record_success(start, 1_000);
    window.record_failure(PassiveFailureKind::Http5xx, start, 1_000);
    assert_eq!(window.snapshot(start + 500, 1_000, true), (1, 1));
    // The next record after the interval starts a fresh bucket with only
    // the new outcome; the old interval never leaks into the new one.
    window.record_success(start + 1_000, 1_000);
    assert_eq!(window.snapshot(start + 1_000, 1_000, true), (1, 0));
    assert_eq!(window.snapshot_interval(start, true), (1, 1));
}

#[test]
fn success_rate_cohort_compares_each_closed_interval_once() {
    let cohort = SuccessRateCohort::new();
    let window = SuccessRateWindow::new();
    let mut comparisons = 0;
    for (now_ms, expected) in [
        (999, None),
        (1_000, Some(())),
        (1_999, None),
        (2_000, Some(())),
    ] {
        let (_, comparison) = cohort.record_success_and_compare(
            &window,
            now_ms,
            1_000,
            Some(|completed_start: u64, _cursor: u64| {
                comparisons += 1;
                Some((completed_start, ()))
            }),
        );
        assert_eq!(comparison, expected, "at {now_ms}ms");
    }
    assert_eq!(comparisons, 2);
}

#[test]
fn success_rate_cohort_scans_retained_interval_after_idle_gap() {
    let cohort = SuccessRateCohort::new();
    let window = SuccessRateWindow::new();
    assert_eq!(
        cohort.record_success_and_compare(
            &window,
            0,
            1_000,
            None::<fn(u64, u64) -> Option<(u64, (u32, u32))>>,
        ),
        (true, None)
    );
    // No outcome arrives in the interval starting at 1_000; the next
    // outcome two boundaries later must still compare the retained
    // interval starting at 0, not the empty interval starting at 1_000.
    // The closure picks the interval from group state, as owners do.
    assert_eq!(
        cohort.record_success_and_compare(
            &window,
            2_000,
            1_000,
            Some(|completed_start: u64, cursor: u64| {
                let scan_start = window
                    .latest_sampled_start(cursor, completed_start)
                    .unwrap_or(completed_start);
                Some((scan_start, window.snapshot_interval(scan_start, true)))
            }),
        ),
        (true, Some((1, 0)))
    );
}

#[test]
fn success_rate_policy_resolves_new_defaults() {
    let policy =
        SuccessRatePolicy::from_config(Some(&qpx_core::config::AdaptiveThresholdConfig::default()))
            .expect("defaults");
    assert_eq!(
        policy.interval_ms,
        qpx_core::config::AdaptiveThresholdConfig::DEFAULT_INTERVAL_MS
    );
    assert_eq!(
        policy.include_local_failures,
        qpx_core::config::AdaptiveThresholdConfig::DEFAULT_INCLUDE_LOCAL_FAILURES
    );
    assert_eq!(
        policy.allow_probe_uneject,
        qpx_core::config::AdaptiveThresholdConfig::DEFAULT_ALLOW_PROBE_UNEJECT
    );
    assert!(policy.interval_ms >= 1);
}
