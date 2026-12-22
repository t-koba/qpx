use super::*;

#[test]
fn forward_local_failures_follow_include_flag() {
    use crate::upstream::health::SuccessRatePolicy;
    fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
        Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ))
    }
    fn policy_with(include_local: bool) -> PassiveHealthPolicy {
        PassiveHealthPolicy {
            half_open: Default::default(),
            consecutive_5xx: 100,
            consecutive_timeouts: 100,
            consecutive_connect_errors: 100,
            consecutive_resets: 100,
            max_ejection: Duration::from_secs(30),
            latency_threshold: None,
            latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
            success_rate: Some(SuccessRatePolicy {
                min_requests: 8,
                min_hosts: 5,
                stdev_factor_milli: 100,
                interval_ms: 10_000,
                include_local_failures: include_local,
                allow_probe_uneject: false,
            }),
        }
    }
    let now = 2_000_000u64;
    for include_local in [true, false] {
        let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let cohort = SuccessRateCohort::new();
        let policy = policy_with(include_local);
        for peer in &healthy {
            for _ in 0..10 {
                peer.mark_passive_success_at_with_cohort(
                    None,
                    Some(&policy),
                    Some(group_compare(&peers, &policy)),
                    Some(&cohort),
                    now,
                );
            }
        }
        for _ in 0..9 {
            failing.mark_passive_success_at_with_cohort(
                None,
                Some(&policy),
                Some(group_compare(&peers, &policy)),
                Some(&cohort),
                now,
            );
        }
        // Eight local-origin timeouts: counted when included, ignored when not.
        for _ in 0..8 {
            failing.mark_passive_failure_at_with_cohort(
                Some(&policy),
                PassiveFailureKind::Timeout,
                Some(group_compare(&peers, &policy)),
                Some(&cohort),
                now + 1,
            );
        }
        assert!(failing.is_healthy(now_millis()), "the cohort is still open");
        healthy[0].mark_passive_success_at_with_cohort(
            None,
            Some(&policy),
            Some(group_compare(&peers, &policy)),
            Some(&cohort),
            now + 10_000,
        );
        if include_local {
            assert!(
                !failing.is_healthy(now_millis()),
                "local failures must eject when included"
            );
        } else {
            assert!(
                failing.is_healthy(now_millis()),
                "local failures must not affect the completed success rate"
            );
            assert_eq!(
                failing.success_snapshot(&policy, now),
                (9, 0),
                "excluded local failures contribute neither volume nor rate"
            );
        }
    }
}

#[test]
fn unconfigured_failure_kind_breaks_forward_consecutive_streaks() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let policy = PassiveHealthPolicy {
        half_open: Default::default(),
        consecutive_5xx: 2,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 0,
        max_ejection: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    };

    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx);
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Reset);
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx);
    assert!(
        endpoint.is_healthy(now_millis()),
        "an unconfigured reset interrupts the 5xx streak"
    );

    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx);
    assert!(
        !endpoint.is_healthy(now_millis()),
        "two adjacent 5xx failures still eject"
    );
}

#[test]
fn discovery_healthy_cadence_never_withdraws_without_failure() {
    let mut hold = DiscoveryStaleHold::new();
    hold.on_valid(1_000);
    assert_eq!(hold.last_valid_ms(), Some(1_000));
    assert_eq!(hold.deadline_ms(), None);
    assert!(!hold.is_withdrawn());
    // A healthy cadence never arms the hold: no deadline, no withdrawal, no
    // sleep cap even when the normal cadence far exceeds the hold.
    assert!(!hold.withdraw_if_expired(1_000 + 299_999));
    assert_eq!(
        hold.delay(Duration::from_secs(300), 1_000 + 200_000, 30_000),
        Duration::from_secs(300)
    );
    // A failure long after the last valid answer finds the freshly armed
    // deadline (1_000 + 30_000) already past, so it withdraws immediately.
    assert!(hold.on_failure(1_000 + 300_000, 30_000));
    assert!(hold.is_withdrawn());
}

#[test]
fn discovery_failure_arms_deadline_and_withdraws_at_it_then_recovers() {
    let normal = Duration::from_secs(300);
    let mut hold = DiscoveryStaleHold::new();
    hold.on_valid(0);
    // First failure arms the deadline from the last valid answer.
    assert!(!hold.on_failure(20_000, 30_000));
    assert!(!hold.is_withdrawn());
    assert_eq!(hold.deadline_ms(), Some(30_000));
    assert_eq!(hold.remaining_ms(20_000), Some(10_000));
    // Re-arming from the unchanged last valid answer is idempotent.
    assert!(!hold.on_failure(20_000, 30_000));
    assert_eq!(hold.deadline_ms(), Some(30_000));
    // Before the deadline: no withdrawal, sleep capped at the remainder.
    assert!(!hold.withdraw_if_expired(29_999));
    assert_eq!(hold.delay(normal, 20_000, 30_000), Duration::from_secs(10));
    assert_eq!(
        hold.delay(Duration::from_secs(5), 20_000, 30_000),
        Duration::from_secs(5),
        "a normal cadence shorter than the remaining hold is kept"
    );
    // An expired-but-not-yet-withdrawn positive hold wakes immediately so
    // withdrawal is not delayed by a full refresh interval.
    assert_eq!(hold.delay(normal, 35_000, 30_000), Duration::ZERO);
    // At the deadline the loop-top wake check withdraws.
    assert!(hold.withdraw_if_expired(30_000));
    assert!(hold.is_withdrawn());
    assert_eq!(hold.deadline_ms(), None);
    assert_eq!(hold.delay(normal, 30_000, 30_000), normal);
    // Further failures while withdrawn change nothing and never re-withdraw.
    assert!(!hold.on_failure(31_000, 30_000));
    assert!(hold.is_withdrawn());
    assert_eq!(hold.deadline_ms(), None);
    // A fresh valid answer clears the withdrawn state and the deadline.
    hold.on_valid(40_000);
    assert!(!hold.is_withdrawn());
    assert_eq!(hold.deadline_ms(), None);
    assert_eq!(hold.last_valid_ms(), Some(40_000));
    assert!(!hold.withdraw_if_expired(40_000 + 10_000_000));
    assert_eq!(hold.delay(normal, 40_000 + 10_000_000, 30_000), normal);
    // Deadline arithmetic saturates instead of wrapping.
    let mut saturating = DiscoveryStaleHold::new();
    saturating.on_valid(u64::MAX - 1);
    assert!(!saturating.on_failure(u64::MAX - 1, 30_000));
    assert_eq!(saturating.deadline_ms(), Some(u64::MAX));
    assert_eq!(saturating.remaining_ms(u64::MAX - 1), Some(1));
    assert!(saturating.withdraw_if_expired(u64::MAX));
}

#[test]
fn discovery_zero_hold_withdraws_on_failure_but_never_caps_unarmed() {
    let normal = Duration::from_secs(300);
    // Zero hold arms at the valid instant itself, so any later failure has an
    // already-expired deadline and withdraws immediately.
    let mut hold = DiscoveryStaleHold::new();
    hold.on_valid(5_000);
    assert_eq!(hold.deadline_ms(), None);
    assert!(hold.on_failure(6_000, 0));
    assert!(hold.is_withdrawn());
    assert_eq!(hold.delay(normal, 6_000, 0), normal);
    // A fresh valid answer with zero hold never caps the sleep before a
    // failure arms the deadline.
    let mut fresh = DiscoveryStaleHold::new();
    fresh.on_valid(5_000);
    assert_eq!(fresh.delay(normal, 999_000, 0), normal);
}

#[test]
fn discovery_before_first_valid_failure_retains_seeds() {
    let normal = Duration::from_secs(300);
    // No valid answer yet: failures arm nothing, never withdraw, never cap.
    let mut hold = DiscoveryStaleHold::new();
    assert!(!hold.on_failure(1_000_000, 30_000));
    assert!(!hold.is_withdrawn());
    assert_eq!(hold.deadline_ms(), None);
    assert_eq!(hold.remaining_ms(1_000_000), None);
    assert!(!hold.withdraw_if_expired(1_000_000));
    assert_eq!(hold.delay(normal, 1_000_000, 30_000), normal);
}
