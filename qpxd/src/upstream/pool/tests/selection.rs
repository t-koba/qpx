use super::*;

#[test]
fn cluster_skips_ejected_endpoint() {
    let first = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let second = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.2:3128").expect("endpoint"),
    ));
    let cluster = Arc::new(UpstreamProxyCluster {
        key: Arc::<str>::from("corp"),
        static_endpoints: Arc::new(vec![first.clone(), second.clone()]),
        endpoints: ArcSwap::from_pointee(vec![first.clone(), second.clone()]),
        discovery: None,
        trust: None,
        discovery_started: AtomicBool::new(false),
        passive_health: Some(policy()),
        success_rate_cohort: Arc::new(crate::upstream::health::SuccessRateCohort::new()),
        max_concurrency: None,
        rr_counter: AtomicUsize::new(0),
    });

    let first_pick = cluster.select().expect("first pick");
    assert_eq!(first_pick.endpoint().authority, "127.0.0.1:3128");
    first_pick.mark_connect_error();
    drop(first_pick);

    let second_pick = cluster.select().expect("second pick");
    assert_eq!(second_pick.endpoint().authority, "127.0.0.2:3128");
}

#[test]
fn upstream_proxy_pool_key_includes_trust_policy() {
    let endpoint = parse_upstream_proxy_endpoint("https://proxy.example:8443").expect("endpoint");
    let trust_a =
        CompiledUpstreamTlsTrust::from_config(Some(&qpx_core::config::UpstreamTlsTrustConfig {
            pin_sha256: vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            ],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))
        .expect("compile trust a")
        .expect("trust a");
    let trust_b =
        CompiledUpstreamTlsTrust::from_config(Some(&qpx_core::config::UpstreamTlsTrustConfig {
            pin_sha256: vec![
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            ],
            issuer: Vec::new(),
            san_dns: Vec::new(),
            san_uri: Vec::new(),
            client_cert: None,
            client_key: None,
        }))
        .expect("compile trust b")
        .expect("trust b");
    assert_ne!(
        upstream_proxy_pool_key(&endpoint, Some(&trust_a)),
        upstream_proxy_pool_key(&endpoint, Some(&trust_b))
    );
    assert_eq!(
        upstream_proxy_pool_key(&endpoint, Some(&trust_a)),
        upstream_proxy_pool_key(&endpoint, Some(&trust_a))
    );
}

#[test]
fn cluster_respects_max_concurrency() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let cluster = Arc::new(UpstreamProxyCluster {
        key: Arc::<str>::from("corp"),
        static_endpoints: Arc::new(vec![endpoint.clone()]),
        endpoints: ArcSwap::from_pointee(vec![endpoint]),
        discovery: None,
        trust: None,
        discovery_started: AtomicBool::new(false),
        passive_health: None,
        success_rate_cohort: Arc::new(crate::upstream::health::SuccessRateCohort::new()),
        max_concurrency: Some(1),
        rr_counter: AtomicUsize::new(0),
    });

    let first = cluster.select().expect("first selection");
    assert!(cluster.select().is_err());
    drop(first);
    assert!(cluster.select().is_ok());
}

#[test]
fn dynamic_discovery_refresh_reuses_existing_endpoint_state() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let cluster = Arc::new(UpstreamProxyCluster {
        key: Arc::<str>::from("corp"),
        static_endpoints: Arc::new(Vec::new()),
        endpoints: ArcSwap::from_pointee(vec![endpoint.clone()]),
        discovery: None,
        trust: None,
        discovery_started: AtomicBool::new(false),
        passive_health: Some(policy()),
        success_rate_cohort: Arc::new(crate::upstream::health::SuccessRateCohort::new()),
        max_concurrency: None,
        rr_counter: AtomicUsize::new(0),
    });

    endpoint.mark_passive_failure(
        cluster.passive_health.as_ref(),
        PassiveFailureKind::ConnectError,
    );
    assert!(!endpoint.is_healthy(now_millis()));

    let combined = cluster.reconcile_dynamic_endpoints(vec![
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ]);
    let refreshed = combined
        .iter()
        .find(|candidate| candidate.endpoint.authority == "127.0.0.1:3128")
        .expect("refreshed endpoint");

    assert!(Arc::ptr_eq(refreshed, &endpoint));
    assert!(!refreshed.is_healthy(now_millis()));
}

#[test]
fn pooled_endpoint_outlier_does_not_trip_p95() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let policy = PassiveHealthPolicy {
        half_open: Default::default(),
        consecutive_5xx: 100,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        max_ejection: Duration::from_secs(30),
        latency_threshold: Some(Duration::from_millis(100)),
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    };
    for _ in 0..99 {
        endpoint.mark_passive_latency(Some(&policy), Duration::from_millis(1));
    }
    endpoint.mark_passive_latency(Some(&policy), Duration::from_millis(101));
    assert!(
        endpoint.is_healthy(now_millis()),
        "single 101ms sample ejected a pooled endpoint with p95 1ms"
    );
    for _ in 0..100 {
        endpoint.mark_passive_latency(Some(&policy), Duration::from_millis(150));
    }
    assert!(!endpoint.is_healthy(now_millis()));
}

#[test]
fn completed_peer_cohort_handles_late_eligibility_and_minimum_hosts() {
    use crate::upstream::health::SuccessRatePolicy;

    fn scenario(incomplete: bool) -> bool {
        fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
            Arc::new(ManagedUpstreamEndpoint::new(
                parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
            ))
        }
        let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..4).map(|_| endpoint()).collect();
        let failing = endpoint();
        let mut peers = healthy.clone();
        peers.push(failing.clone());
        let cohort = SuccessRateCohort::new();
        let policy = PassiveHealthPolicy {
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
                stdev_factor_milli: 1_900,
                interval_ms: 1_000,
                include_local_failures: true,
                allow_probe_uneject: false,
            }),
        };
        let start = 1_000_000u64;
        for peer in &healthy {
            for _ in 0..7 {
                peer.mark_passive_success_at_with_cohort(
                    None,
                    Some(&policy),
                    Some(group_compare(&peers, &policy)),
                    Some(&cohort),
                    start,
                );
            }
        }
        for _ in 0..8 {
            failing.mark_passive_success_at_with_cohort(
                None,
                Some(&policy),
                Some(group_compare(&peers, &policy)),
                Some(&cohort),
                start,
            );
        }
        for _ in 0..2 {
            failing.mark_passive_failure_at_with_cohort(
                Some(&policy),
                PassiveFailureKind::Http5xx,
                Some(group_compare(&peers, &policy)),
                Some(&cohort),
                start + 10,
            );
        }
        assert!(
            failing.is_healthy(now_millis()),
            "open cohort is not compared"
        );

        for (index, peer) in healthy.iter().enumerate() {
            let late_successes = if incomplete && index == 3 { 0 } else { 3 };
            for _ in 0..late_successes {
                peer.mark_passive_success_at_with_cohort(
                    None,
                    Some(&policy),
                    Some(group_compare(&peers, &policy)),
                    Some(&cohort),
                    start + 20,
                );
            }
        }
        healthy[0].mark_passive_success_at_with_cohort(
            None,
            Some(&policy),
            Some(group_compare(&peers, &policy)),
            Some(&cohort),
            start + 1_000,
        );
        failing.is_healthy(now_millis())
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
fn stale_selection_snapshot_does_not_consume_completed_cohort() {
    use crate::upstream::health::SuccessRatePolicy;

    fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
        Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ))
    }

    let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..4).map(|_| endpoint()).collect();
    let failing = endpoint();
    // Membership at selection time: three healthy peers plus the target.
    let mut old_peers = healthy[..3].to_vec();
    old_peers.push(failing.clone());
    let mut all_peers = healthy.clone();
    all_peers.push(failing.clone());
    let cohort = Arc::new(SuccessRateCohort::new());
    let policy = PassiveHealthPolicy {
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
            stdev_factor_milli: 1_900,
            interval_ms: 1_000,
            include_local_failures: true,
            allow_probe_uneject: false,
        }),
    };
    let cluster = Arc::new(UpstreamProxyCluster {
        key: Arc::<str>::from("discovery-growth"),
        static_endpoints: Arc::new(old_peers.clone()),
        endpoints: ArcSwap::from_pointee(old_peers.clone()),
        discovery: None,
        trust: None,
        discovery_started: AtomicBool::new(false),
        passive_health: Some(policy.clone()),
        success_rate_cohort: cohort.clone(),
        max_concurrency: None,
        // Start selection at the failing endpoint (last of the old set).
        rr_counter: AtomicUsize::new(3),
    });
    let mut resolved = cluster.select().expect("target selection");
    assert!(
        Arc::ptr_eq(&resolved.endpoint, &failing),
        "selection must return the failing endpoint"
    );

    // Seed the completed interval without scanning: every host reaches 10
    // requests; the target stands at 8 successes / 2 failures.
    let start = 1_000_000u64;
    type CompareNone = fn(u64, u64) -> Option<(u64, ())>;
    for peer in &healthy {
        for _ in 0..10 {
            peer.mark_passive_success_at_with_cohort(
                None,
                Some(&policy),
                None::<CompareNone>,
                Some(&cohort),
                start,
            );
        }
    }
    for _ in 0..8 {
        failing.mark_passive_success_at_with_cohort(
            None,
            Some(&policy),
            None::<CompareNone>,
            Some(&cohort),
            start,
        );
    }
    for _ in 0..2 {
        failing.mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            None::<CompareNone>,
            Some(&cohort),
            start + 10,
        );
    }
    assert!(
        failing.is_healthy(now_millis()),
        "open cohort is not compared"
    );

    // Discovery adds the fourth healthy peer before the interval closes
    // and before the in-flight attempt completes.
    cluster.endpoints.store(Arc::new(all_peers.clone()));

    // The production recorder resolves the current five-endpoint
    // membership inside the boundary closure, so the grown set performs
    // the scan even though selection happened before the growth.
    resolved.mark_success_at(start + 1_000);
    assert!(
        !failing.is_healthy(now_millis()),
        "the completed cohort must eject the outlier through the current membership"
    );

    // With success-rate disabled the outcome path builds no comparison and
    // records without scanning cluster membership.
    let mut disabled = policy.clone();
    disabled.success_rate = None;
    resolved.passive_health = Some(disabled);
    assert!(
        resolved.success_rate_compare().is_none(),
        "no peer comparison without a configured success-rate policy"
    );
    // Recording through the disabled policy stays O(1) and does not eject.
    let survivor = healthy[0].clone();
    assert!(survivor.is_healthy(now_millis()));
    resolved.mark_success_at(start + 1_000);
    assert!(
        survivor.is_healthy(now_millis()),
        "disabled success-rate must not scan"
    );
}

#[test]
fn removed_forward_endpoint_late_outcome_does_not_consume_live_scan() {
    use crate::upstream::health::SuccessRatePolicy;

    fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
        Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ))
    }

    let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..3).map(|_| endpoint()).collect();
    let failing = endpoint();
    let removed = endpoint();
    let replacements: Vec<Arc<ManagedUpstreamEndpoint>> = (0..2).map(|_| endpoint()).collect();
    // Old set holds the endpoint that is about to leave; the new set swaps
    // it for two fresh peers so the live set still qualifies.
    let mut old_peers = healthy.clone();
    old_peers.push(failing.clone());
    old_peers.push(removed.clone());
    let mut new_peers = healthy.clone();
    new_peers.push(failing.clone());
    new_peers.extend(replacements.iter().cloned());
    assert_eq!(new_peers.len(), 6);
    let cohort = Arc::new(SuccessRateCohort::new());
    let policy = PassiveHealthPolicy {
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
            stdev_factor_milli: 1_900,
            interval_ms: 1_000,
            include_local_failures: true,
            allow_probe_uneject: false,
        }),
    };
    let cluster = Arc::new(UpstreamProxyCluster {
        key: Arc::<str>::from("discovery-shrink"),
        static_endpoints: Arc::new(old_peers.clone()),
        endpoints: ArcSwap::from_pointee(old_peers.clone()),
        discovery: None,
        trust: None,
        discovery_started: AtomicBool::new(false),
        passive_health: Some(policy.clone()),
        success_rate_cohort: cohort.clone(),
        max_concurrency: None,
        // Select the endpoint that is about to leave (last of the old set).
        rr_counter: AtomicUsize::new(old_peers.len() - 1),
    });
    let removed_resolved = cluster.select().expect("removed selection");
    assert!(
        Arc::ptr_eq(&removed_resolved.endpoint, &removed),
        "selection must return the endpoint that later leaves"
    );

    // Seed the completed interval without scanning: healthy hosts at 10/0,
    // the target at 8/2.
    let start = 1_000_000u64;
    type CompareNone = fn(u64, u64) -> Option<(u64, ())>;
    for peer in healthy.iter().chain(replacements.iter()) {
        for _ in 0..10 {
            peer.mark_passive_success_at_with_cohort(
                None,
                Some(&policy),
                None::<CompareNone>,
                Some(&cohort),
                start,
            );
        }
    }
    for _ in 0..10 {
        removed.mark_passive_success_at_with_cohort(
            None,
            Some(&policy),
            None::<CompareNone>,
            Some(&cohort),
            start,
        );
    }
    for _ in 0..8 {
        failing.mark_passive_success_at_with_cohort(
            None,
            Some(&policy),
            None::<CompareNone>,
            Some(&cohort),
            start,
        );
    }
    for _ in 0..2 {
        failing.mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            None::<CompareNone>,
            Some(&cohort),
            start + 10,
        );
    }
    assert!(failing.is_healthy(now_millis()));

    // Membership drops the selected endpoint before its in-flight attempt
    // completes; replacements keep the live set eligible.
    cluster.endpoints.store(Arc::new(new_peers.clone()));

    // The removed endpoint's late outcome after the boundary must decline
    // without consuming the live cluster's one scan.
    removed_resolved.mark_success_at(start + 1_000);
    assert!(
        failing.is_healthy(now_millis()),
        "removed endpoint must not consume the live scan"
    );

    // A current member's outcome then performs the scan and ejects the
    // outlier, proving the cursor was still pending.
    let trigger = cluster.select().expect("live selection");
    assert!(
        new_peers
            .iter()
            .any(|peer| Arc::ptr_eq(peer, &trigger.endpoint)),
        "trigger must come from the live set"
    );
    trigger.mark_success_at(start + 1_000);
    assert!(
        !failing.is_healthy(now_millis()),
        "live member must still scan and eject the outlier"
    );
}

#[test]
fn unsampled_peer_triggers_group_chosen_cohort_scan() {
    use crate::upstream::health::SuccessRatePolicy;

    fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
        Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ))
    }

    let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..4).map(|_| endpoint()).collect();
    let failing = endpoint();
    let unsampled = endpoint();
    let mut members = healthy.clone();
    members.push(failing.clone());
    members.push(unsampled.clone());
    assert_eq!(members.len(), 6);
    let cohort = Arc::new(SuccessRateCohort::new());
    let policy = PassiveHealthPolicy {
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
            stdev_factor_milli: 1_900,
            interval_ms: 1_000,
            include_local_failures: true,
            allow_probe_uneject: false,
        }),
    };
    let cluster = Arc::new(UpstreamProxyCluster {
        key: Arc::<str>::from("idle-gap"),
        static_endpoints: Arc::new(members.clone()),
        endpoints: ArcSwap::from_pointee(members.clone()),
        discovery: None,
        trust: None,
        discovery_started: AtomicBool::new(false),
        passive_health: Some(policy.clone()),
        success_rate_cohort: cohort.clone(),
        max_concurrency: None,
        rr_counter: AtomicUsize::new(0),
    });
    // Seed interval zero: four peers at 10/0, the target at 8/2, the sixth
    // peer idle. Record without scanning so the boundary chooses.
    let start = 1_000_000u64;
    type CompareNone = fn(u64, u64) -> Option<(u64, ())>;
    for peer in &healthy {
        for _ in 0..10 {
            peer.mark_passive_success_at_with_cohort(
                None,
                Some(&policy),
                None::<CompareNone>,
                Some(&cohort),
                start,
            );
        }
    }
    for _ in 0..8 {
        failing.mark_passive_success_at_with_cohort(
            None,
            Some(&policy),
            None::<CompareNone>,
            Some(&cohort),
            start,
        );
    }
    for _ in 0..2 {
        failing.mark_passive_failure_at_with_cohort(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            None::<CompareNone>,
            Some(&cohort),
            start + 10,
        );
    }
    assert!(failing.is_healthy(now_millis()));

    // Idle gap of a full interval, then the never-sampled sixth peer's
    // success closes the next boundary. Group state still points at the
    // sampled interval zero, so the target ejects even though the
    // recording host never sampled it.
    cluster
        .endpoints
        .load_full()
        .iter()
        .find(|peer| Arc::ptr_eq(peer, &unsampled))
        .expect("unsampled member");
    // Select the unsampled peer deterministically: rotate until it is picked.
    let unsampled_resolved = loop {
        let candidate = cluster.select().expect("selection");
        if Arc::ptr_eq(&candidate.endpoint, &unsampled) {
            break candidate;
        }
    };
    unsampled_resolved.mark_success_at(start + 2_000);
    assert!(
        !failing.is_healthy(now_millis()),
        "group-chosen scan must eject the interval-zero outlier"
    );

    // A repeat boundary trigger must not re-scan the consumed interval.
    let repeat = cluster.select().expect("repeat selection");
    repeat.mark_success_at(start + 2_000);
    for peer in &healthy {
        assert!(
            peer.is_healthy(now_millis()),
            "repeat trigger must not eject healthy peers"
        );
    }
    assert!(!failing.is_healthy(now_millis()), "target stays ejected");
}

#[test]
fn cluster_adaptive_failure_rate_ejects_endpoint() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let policy = PassiveHealthPolicy {
        half_open: Default::default(),
        consecutive_5xx: 100,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 100,
        max_ejection: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    };
    for _ in 0..4 {
        endpoint.mark_passive_success(Some(&policy));
    }
    for _ in 0..4 {
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::ConnectError);
    }
    assert!(!endpoint.is_healthy(now_millis()));
}

#[tokio::test]
async fn existing_endpoint_slot_adopts_increased_concurrency_limit() {
    let pool = UpstreamProxyPool::new();
    pool.set_max_concurrent_per_endpoint(1);
    let initial = pool.slot_for("existing").await;
    let first = initial.try_acquire().expect("initial permit");
    assert!(initial.try_acquire().is_err());

    pool.set_max_concurrent_per_endpoint(2);
    let existing = pool.slot_for("existing").await;
    assert!(Arc::ptr_eq(&initial, &existing));
    let fresh = pool.slot_for("fresh").await;
    let fresh_first = fresh.try_acquire().expect("fresh first permit");
    let fresh_second = fresh.try_acquire().expect("fresh second permit");
    assert!(fresh.try_acquire().is_err());

    let existing_second = existing.try_acquire();
    assert!(
        existing_second.is_ok(),
        "existing endpoint slot remained at the old concurrency limit after reload"
    );
    drop((first, existing_second, fresh_first, fresh_second));
}

#[tokio::test]
async fn existing_endpoint_slot_adopts_decreased_concurrency_limit_with_held_permits() {
    let pool = UpstreamProxyPool::new();
    pool.set_max_concurrent_per_endpoint(4);
    let initial = pool.slot_for("shrinking").await;
    let mut held: Vec<_> = (0..4)
        .map(|_| initial.try_acquire().expect("initial permit"))
        .collect();
    assert_eq!(initial.semaphore.available_permits(), 0);

    pool.set_max_concurrent_per_endpoint(1);
    let slot = pool.slot_for("shrinking").await;
    assert!(slot.try_acquire().is_err());
    assert_eq!(slot.semaphore.available_permits(), 0);

    let released = held.remove(0);
    drop(released);
    assert_eq!(
        slot.semaphore.available_permits(),
        0,
        "released permit must be forgotten while the limiter shrinks"
    );
    drop(held);

    let only = slot.try_acquire().expect("single permit after shrink");
    assert!(slot.try_acquire().is_err());
    drop(only);
}

#[tokio::test]
async fn repeated_limit_reloads_do_not_overshoot_or_panic() {
    let pool = UpstreamProxyPool::new();
    pool.set_max_concurrent_per_endpoint(4);
    let slot = pool.slot_for("reloads").await;
    let mut held: Vec<_> = (0..4)
        .map(|_| slot.try_acquire().expect("initial permit"))
        .collect();

    pool.set_max_concurrent_per_endpoint(1);
    let _ = pool.slot_for("reloads").await;
    pool.set_max_concurrent_per_endpoint(3);
    let _ = pool.slot_for("reloads").await;
    drop(held.remove(0));
    assert_eq!(slot.semaphore.available_permits(), 0);
    drop(held);
    assert_eq!(slot.semaphore.available_permits(), 3);

    let first = slot.try_acquire().expect("first permit");
    let second = slot.try_acquire().expect("second permit");
    let third = slot.try_acquire().expect("third permit");
    assert!(slot.try_acquire().is_err());
    drop((first, second, third));
}
