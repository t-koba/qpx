use crate::reverse::health::*;
use crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES;
use crate::upstream::health::{PassiveFailureKind, SuccessRateCohort};

fn passive_policy() -> PassiveHealthRuntime {
    PassiveHealthRuntime {
        consecutive_5xx: 100,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        ejection_base: Duration::from_secs(30),
        ejection_max: Duration::from_secs(30),
        latency_threshold: Some(Duration::from_millis(10)),
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    }
}

#[test]
fn adaptive_failure_rate_ejects_endpoint() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let policy = passive_policy();
    for _ in 0..4 {
        endpoint.mark_passive_success(&EndpointLifecycleRuntime::default(), Some(&policy));
    }
    for _ in 0..4 {
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::ConnectError, None);
    }
    assert!(!endpoint.is_healthy(now_millis()));
}

#[test]
fn completed_peer_cohort_handles_late_eligibility_and_minimum_hosts() {
    fn scenario(incomplete: bool) -> bool {
        fn endpoint() -> Arc<UpstreamEndpoint> {
            Arc::new(UpstreamEndpoint::new("http://example".to_string()))
        }
        let healthy: Vec<Arc<UpstreamEndpoint>> = (0..4).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let cohort = SuccessRateCohort::new();
        let policy = success_policy_with(|policy| {
            policy.interval_ms = 1_000;
        });
        let lifecycle = EndpointLifecycleRuntime::default();
        let start = 1_000_000u64;
        for peer in &healthy {
            for _ in 0..7 {
                peer.mark_passive_success_at_with_cohort(
                    None,
                    &lifecycle,
                    Some(&policy),
                    Some(peers.as_slice()),
                    Some(&cohort),
                    start,
                );
            }
        }
        for _ in 0..8 {
            failing.mark_passive_success_at_with_cohort(
                None,
                &lifecycle,
                Some(&policy),
                Some(peers.as_slice()),
                Some(&cohort),
                start,
            );
        }
        for _ in 0..2 {
            failing.mark_passive_failure_at_with_cohort(
                Some(&policy),
                PassiveFailureKind::Http5xx,
                Some(peers.as_slice()),
                Some(&cohort),
                start + 10,
            );
        }
        assert!(
            failing.is_healthy(start + 10),
            "open cohort is not compared"
        );

        for (index, peer) in healthy.iter().enumerate() {
            let late_successes = if incomplete && index == 3 { 0 } else { 3 };
            for _ in 0..late_successes {
                peer.mark_passive_success_at_with_cohort(
                    None,
                    &lifecycle,
                    Some(&policy),
                    Some(peers.as_slice()),
                    Some(&cohort),
                    start + 20,
                );
            }
        }
        healthy[0].mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            Some(peers.as_slice()),
            Some(&cohort),
            start + 1_000,
        );
        failing.is_healthy(start + 1_000)
    }

    assert!(
        !scenario(false),
        "the 8/2 target must eject after four peers finish 10/0 without another target failure"
    );
    assert!(
        scenario(true),
        "four eligible hosts do not meet the configured five-host minimum"
    );
}

#[test]
fn adaptive_latency_ejects_endpoint() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let policy = passive_policy();
    for _ in 0..8 {
        endpoint.mark_passive_success(&EndpointLifecycleRuntime::default(), Some(&policy));
        endpoint.mark_passive_latency(Some(&policy), Duration::from_millis(25));
    }
    assert!(!endpoint.is_healthy(now_millis()));
}

fn success_policy_with(now_opts: impl FnOnce(&mut SuccessRatePolicy)) -> PassiveHealthRuntime {
    use crate::upstream::health::SuccessRatePolicy;
    let mut success_rate = SuccessRatePolicy {
        min_requests: 8,
        min_hosts: 5,
        stdev_factor_milli: 1_900,
        interval_ms: 10_000,
        include_local_failures: true,
        allow_probe_uneject: false,
    };
    now_opts(&mut success_rate);
    PassiveHealthRuntime {
        consecutive_5xx: 100,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        ejection_base: Duration::from_secs(30),
        ejection_max: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: Some(success_rate),
    }
}

#[test]
fn probe_success_does_not_feed_interval_or_uneject_by_default() {
    fn endpoint() -> Arc<UpstreamEndpoint> {
        Arc::new(UpstreamEndpoint::new("http://example".to_string()))
    }
    let healthy: Vec<Arc<UpstreamEndpoint>> = (0..4).map(|_| endpoint()).collect();
    let failing = endpoint();
    let mut peers = healthy.clone();
    peers.push(failing.clone());
    let cohort = SuccessRateCohort::new();
    let policy = success_policy_with(|policy| {
        policy.interval_ms = 1_000;
    });
    let lifecycle = EndpointLifecycleRuntime::default();
    let now = 2_000_000u64;
    for peer in &healthy {
        for _ in 0..10 {
            peer.mark_passive_success_at_with_cohort(
                None,
                &lifecycle,
                Some(&policy),
                Some(peers.as_slice()),
                Some(&cohort),
                now,
            );
        }
    }
    for _ in 0..8 {
        failing.mark_passive_success_at_with_cohort(
            None,
            &lifecycle,
            Some(&policy),
            Some(peers.as_slice()),
            Some(&cohort),
            now,
        );
    }
    for _ in 0..2 {
        failing.mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            Some(peers.as_slice()),
            Some(&cohort),
            now + 10,
        );
    }
    healthy[0].mark_passive_success_at_with_cohort(
        None,
        &lifecycle,
        Some(&policy),
        Some(peers.as_slice()),
        Some(&cohort),
        now + 1_000,
    );
    assert!(
        !failing.is_healthy(now_millis()),
        "setup must eject the outlier before probing"
    );
    let before = failing.success_snapshot(&policy, now);
    // Active probe success must neither feed the interval nor clear the
    // passive ejection when the knob is at its default (false).
    failing.mark_success(
        failing.active_probe(&lifecycle, Some(&policy)),
        &lifecycle,
        Some(&policy),
    );
    assert!(
        !failing.is_healthy(now_millis()),
        "probe success must not uneject a success-rate ejection by default"
    );
    assert_eq!(
        failing.success_snapshot(&policy, now),
        before,
        "probe success must not feed interval counters"
    );
    // Advance admission and recovery to the cooldown boundary without sleeping.
    let until = failing.health.recovery().until();
    let half_open = lifecycle.half_open;
    assert!(failing.try_hold_inflight(half_open).is_none());
    assert!(!failing.admits_probe(half_open, until - 1));
    assert!(failing.admits_probe(half_open, until));
    let guard = InflightAttemptGuard {
        endpoint: failing.clone(),
        probe: failing
            .health
            .recovery()
            .reserve(half_open, until, &failing.inflight, None)
            .unwrap(),
    };
    assert!(
        failing
            .health
            .recovery()
            .recover(half_open, guard.release(), false, until)
    );
}

#[test]
fn probe_success_unejects_only_when_explicitly_allowed() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let lifecycle = EndpointLifecycleRuntime::default();
    let denied = success_policy_with(|_| {});
    let allowed = success_policy_with(|policy| {
        policy.allow_probe_uneject = true;
    });
    let denied_policy = PassiveHealthRuntime {
        consecutive_5xx: 100,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        ejection_base: Duration::from_secs(30),
        ejection_max: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: denied.success_rate,
    };
    let allowed_policy = PassiveHealthRuntime {
        success_rate: allowed.success_rate,
        ..denied_policy.clone()
    };
    // Eject via the consecutive path so the test does not need peers.
    let eject_policy = PassiveHealthRuntime {
        consecutive_5xx: 1,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        ejection_base: Duration::from_secs(30),
        ejection_max: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: denied_policy.success_rate,
    };
    endpoint.mark_passive_failure(Some(&eject_policy), PassiveFailureKind::Http5xx, None);
    assert!(!endpoint.is_healthy(now_millis()));
    endpoint.mark_success(
        endpoint.active_probe(&lifecycle, Some(&denied_policy)),
        &lifecycle,
        Some(&denied_policy),
    );
    assert!(
        !endpoint.is_healthy(now_millis()),
        "default must keep the ejection"
    );
    let allowed_eject_policy = PassiveHealthRuntime {
        consecutive_5xx: 1,
        ..allowed_policy.clone()
    };
    // Re-eject under the allowing policy, then let the probe clear it.
    endpoint.mark_passive_failure(
        Some(&allowed_eject_policy),
        PassiveFailureKind::Http5xx,
        None,
    );
    assert!(!endpoint.is_healthy(now_millis()));
    endpoint.mark_success(
        endpoint.active_probe(&lifecycle, Some(&allowed_policy)),
        &lifecycle,
        Some(&allowed_policy),
    );
    assert!(
        endpoint.is_healthy(now_millis()),
        "allow_probe_uneject=true must let probes recover"
    );
}

#[test]
fn local_failures_follow_include_flag_on_reverse() {
    fn endpoint() -> Arc<UpstreamEndpoint> {
        Arc::new(UpstreamEndpoint::new("http://example".to_string()))
    }
    let lifecycle = EndpointLifecycleRuntime::default();
    let now = 3_000_000u64;
    for include_local in [true, false] {
        let healthy: Vec<Arc<UpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let cohort = SuccessRateCohort::new();
        let policy = success_policy_with(|policy| {
            policy.stdev_factor_milli = 100;
            policy.include_local_failures = include_local;
        });
        for peer in &healthy {
            for _ in 0..10 {
                peer.mark_passive_success_at_with_cohort(
                    None,
                    &lifecycle,
                    Some(&policy),
                    Some(peers.as_slice()),
                    Some(&cohort),
                    now,
                );
            }
        }
        for _ in 0..9 {
            failing.mark_passive_success_at_with_cohort(
                None,
                &lifecycle,
                Some(&policy),
                Some(peers.as_slice()),
                Some(&cohort),
                now,
            );
        }
        for _ in 0..8 {
            failing.mark_passive_failure_at_with_cohort(
                Some(&policy),
                PassiveFailureKind::Timeout,
                Some(peers.as_slice()),
                Some(&cohort),
                now + 1,
            );
        }
        assert!(failing.is_healthy(now_millis()), "the cohort is still open");
        healthy[0].mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            Some(peers.as_slice()),
            Some(&cohort),
            now + policy.success_rate.expect("success policy").interval_ms,
        );
        if include_local {
            assert!(
                !failing.is_healthy(now_millis()),
                "local failures must eject when included"
            );
        } else {
            assert!(
                failing.is_healthy(now_millis()),
                "local failures must not eject when excluded"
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
fn unsampled_peer_triggers_group_chosen_cohort_scan() {
    fn endpoint() -> Arc<UpstreamEndpoint> {
        Arc::new(UpstreamEndpoint::new("http://example".to_string()))
    }
    let lifecycle = EndpointLifecycleRuntime::default();
    let healthy: Vec<Arc<UpstreamEndpoint>> = (0..4).map(|_| endpoint()).collect();
    let failing = endpoint();
    let unsampled = endpoint();
    let mut peers = healthy.clone();
    peers.push(failing.clone());
    peers.push(unsampled.clone());
    assert_eq!(peers.len(), 6);
    let cohort = SuccessRateCohort::new();
    let policy = success_policy_with(|policy| {
        policy.interval_ms = 1_000;
    });
    // Seed interval zero: four peers at 10/0, the target at 8/2, the
    // sixth peer idle.
    let start = 1_000_000u64;
    for peer in &healthy {
        for _ in 0..10 {
            peer.mark_passive_success_at_with_cohort(
                None,
                &lifecycle,
                Some(&policy),
                Some(peers.as_slice()),
                Some(&cohort),
                start,
            );
        }
    }
    for _ in 0..8 {
        failing.mark_passive_success_at_with_cohort(
            None,
            &lifecycle,
            Some(&policy),
            Some(peers.as_slice()),
            Some(&cohort),
            start,
        );
    }
    for _ in 0..2 {
        failing.mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            Some(peers.as_slice()),
            Some(&cohort),
            start + 10,
        );
    }
    assert!(failing.is_healthy(start + 10));
    // Idle gap of a full interval, then the never-sampled sixth peer's
    // success closes the next boundary. Group state still points at the
    // sampled interval zero, so the target ejects even though the
    // recording host never sampled it.
    unsampled.mark_passive_success_at_with_cohort(
        None,
        &lifecycle,
        Some(&policy),
        Some(peers.as_slice()),
        Some(&cohort),
        start + 2_000,
    );
    assert!(
        !failing.is_healthy(start + 2_000),
        "group-chosen scan must eject the interval-zero outlier"
    );
    // A repeat boundary trigger must not re-scan the consumed interval.
    healthy[0].mark_passive_success_at_with_cohort(
        None,
        &lifecycle,
        Some(&policy),
        Some(peers.as_slice()),
        Some(&cohort),
        start + 2_000,
    );
    for peer in &healthy {
        assert!(
            peer.is_healthy(start + 2_000),
            "repeat trigger must not eject healthy peers"
        );
    }
    assert!(!failing.is_healthy(start + 2_000));
}

fn bounded_policy() -> PassiveHealthRuntime {
    PassiveHealthRuntime {
        consecutive_5xx: 1,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        ejection_base: Duration::from_millis(1_000),
        ejection_max: Duration::from_millis(5_000),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    }
}

fn latency_policy() -> PassiveHealthRuntime {
    PassiveHealthRuntime {
        consecutive_5xx: 100,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        ejection_base: Duration::from_millis(1_000),
        ejection_max: Duration::from_millis(5_000),
        latency_threshold: Some(Duration::from_millis(100)),
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    }
}

fn observe(endpoint: &UpstreamEndpoint, policy: &PassiveHealthRuntime, ms: u64) {
    endpoint.mark_passive_latency(Some(policy), Duration::from_millis(ms));
}

#[test]
fn rare_latency_outlier_does_not_trip_p95() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let policy = latency_policy();
    for _ in 0..99 {
        observe(&endpoint, &policy, 1);
    }
    observe(&endpoint, &policy, 101);
    assert!(
        endpoint.is_healthy(now_millis()),
        "single 101ms sample ejected an endpoint with p95 1ms"
    );
}

#[test]
fn sustained_slow_latency_trips_p95() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let policy = latency_policy();
    for _ in 0..100 {
        observe(&endpoint, &policy, 150);
    }
    assert!(!endpoint.is_healthy(now_millis()));
}

#[test]
fn p95_waits_for_min_requests() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let mut policy = latency_policy();
    policy.latency_min_samples = 10_000;
    for _ in 0..100 {
        observe(&endpoint, &policy, 150);
    }
    assert!(
        endpoint.is_healthy(now_millis()),
        "p95 ejected before min_requests observations"
    );
}

fn ejection_span_ms(endpoint: &UpstreamEndpoint) -> u64 {
    endpoint
        .health
        .recovery()
        .until()
        .saturating_sub(now_millis())
}

#[test]
fn passive_ejection_starts_at_base_and_never_exceeds_max() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let policy = bounded_policy();
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    let first = ejection_span_ms(&endpoint);
    assert!(
        first <= 1_000,
        "first ejection {first}ms exceeds base_ms 1000"
    );
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    let second = ejection_span_ms(&endpoint);
    assert!(
        second > first,
        "backoff stalled: first {first}ms second {second}ms"
    );
    for _ in 0..8 {
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    }
    let worst = ejection_span_ms(&endpoint);
    assert!(worst <= 5_000, "ejection {worst}ms exceeds max_ms 5000");
}

#[test]
fn response_success_keeps_the_clean_path_free_of_adaptive_updates() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());

    endpoint.mark_response_success(None, &EndpointLifecycleRuntime::default());

    assert_eq!(endpoint.health.adaptive().successes(), 0);
    assert!(!endpoint.has_time_dependent_admission_state());
    assert!(endpoint.is_healthy(now_millis()));
}

#[test]
fn response_success_resets_failures_and_closes_half_open_only_after_cooldown() {
    let policy = HealthCheckRuntime {
        interval: Duration::from_secs(1),
        timeout: Duration::from_secs(1),
        fail_threshold: 1,
        cooldown: Duration::from_secs(30),
        http: None,
    };
    for required in [1, 2] {
        let endpoint = UpstreamEndpoint::new("http://example".to_string());
        let mut lifecycle = EndpointLifecycleRuntime::default();
        lifecycle.half_open.successes_to_close = required;
        endpoint.mark_failure(&policy);
        assert!(!endpoint.is_healthy(now_millis()));

        endpoint.mark_response_success(None, &lifecycle);
        assert!(!endpoint.is_healthy(now_millis()));
        assert_eq!(endpoint.failures.load(Ordering::Relaxed), 0);

        // A healthy attempt survives an ejection and its entire cooldown.
        let endpoint = Arc::new(UpstreamEndpoint::new("http://example".to_string()));
        let healthy = endpoint.try_hold_inflight(lifecycle.half_open).unwrap();
        endpoint.mark_failure_at(&policy, 1);
        let until = endpoint.health.recovery().until();
        let success = || {
            let guard = endpoint.try_hold_inflight(lifecycle.half_open).unwrap();
            endpoint.mark_response_success(guard.release(), &lifecycle);
        };
        endpoint.mark_response_success(healthy.release(), &lifecycle);
        assert_eq!(endpoint.health.recovery().until(), until);
        for _ in 1..required {
            success();
            assert_eq!(endpoint.health.recovery().until(), until);
        }
        success();
        assert_eq!(endpoint.health.recovery().until(), 0);
        assert!(endpoint.is_healthy(now_millis()));
    }
}

#[test]
fn mark_draining_sets_deadline_only_on_transition() {
    // The drain deadline must be fixed at the removal transition: a later
    // refresh must not renew it, or removed endpoints would never retire
    // while refreshes outpace the timeout. Uses a synthetic clock instead
    // of sleeping between the two marks.
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: None,
        warmup: None,
        drain_timeout: Some(Duration::from_secs(10)),
    };
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let marked_at = 1_000_000u64;
    assert!(endpoint.mark_draining_at(&lifecycle, marked_at));
    let first = endpoint.drain_deadline_ms.load(Ordering::Relaxed);
    assert_ne!(first, 0);
    assert!(endpoint.mark_draining_at(&lifecycle, marked_at.saturating_add(50)));
    let second = endpoint.drain_deadline_ms.load(Ordering::Relaxed);
    assert_eq!(
        first, second,
        "second mark_draining must not renew the drain deadline"
    );
    assert!(endpoint.should_retain_draining(first.saturating_sub(1)));
    assert!(!endpoint.should_retain_draining(first));
    assert!(!endpoint.should_retain_draining(first.saturating_add(1)));
}

#[test]
fn unconfigured_failure_kind_breaks_other_consecutive_streaks() {
    let endpoint = UpstreamEndpoint::new("http://example".to_string());
    let mut policy = bounded_policy();
    policy.consecutive_5xx = 2;
    policy.consecutive_resets = 0;

    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Reset, None);
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    assert_eq!(
        endpoint.health.recovery().until(),
        0,
        "an unconfigured reset interrupts the 5xx streak"
    );

    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    assert_ne!(
        endpoint.health.recovery().until(),
        0,
        "two adjacent 5xx failures still eject"
    );
}
