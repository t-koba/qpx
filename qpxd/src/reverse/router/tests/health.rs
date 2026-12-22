use super::*;

#[test]
fn draining_endpoint_is_not_selected_while_healthy_peers_exist() {
    let policy = RoutePolicy {
        retry_attempts: 1,
        retry_backoff: Duration::ZERO,
        retry_body_replay: false,
        retry_body_threshold_bytes: 64 * 1024,
        retry_budget: RetryBudgetRuntime::new(1),
        timeout: Duration::from_secs(30),
        health: HealthCheckRuntime::from_config(None),
        passive_health: None,
        lifecycle: EndpointLifecycleRuntime {
            half_open: Default::default(),
            slow_start: None,
            warmup: None,
            drain_timeout: Some(Duration::from_secs(30)),
        },
        max_upstream_concurrency: None,
        lb: LoadBalanceStrategy::RoundRobin,
    };
    let stable = Arc::new(UpstreamEndpoint::new("http://stable".to_string()));
    let draining = Arc::new(UpstreamEndpoint::new("http://drain".to_string()));
    assert!(draining.mark_draining_at(&policy.lifecycle, now_millis()));
    let selected = select_upstream_inner(
        &[stable.clone(), draining],
        &policy,
        &AtomicUsize::new(0),
        1,
        1,
    )
    .expect("selected");
    assert_eq!(selected.target, stable.target);
}

#[test]
fn half_open_reverse_selection_and_recovery() {
    let mut policy = policy_for(LoadBalanceStrategy::RoundRobin);
    policy.max_upstream_concurrency = None;
    policy.health.fail_threshold = 1;
    policy.health.cooldown = Duration::from_millis(1);
    policy.lifecycle.half_open.max_probes = 2;
    policy.lifecycle.half_open.successes_to_close = 2;
    let endpoint = Arc::new(UpstreamEndpoint::new("http://recovering".to_string()));
    endpoint.mark_failure_at(&policy.health, 100);
    let select = |policy: &RoutePolicy, now| {
        select_upstream_inner_at(
            std::slice::from_ref(&endpoint),
            policy,
            &AtomicUsize::new(0),
            0,
            0,
            now,
        )
        .is_some()
    };
    policy.lifecycle.half_open.probe_timeout_ms = Some(10);
    assert!(select(&policy, 111));
    assert!(select(&policy, 112));
    policy.lifecycle.half_open.probe_timeout_ms = None;
    let reserve = || endpoint.try_hold_inflight(policy.lifecycle.half_open);
    let first = reserve().unwrap();
    assert!(select(&policy, 101));
    let second = reserve().unwrap();
    assert!(reserve().is_none());
    endpoint.mark_passive_success_with_cohort(first.probe, &policy.lifecycle, None, None, None);
    assert!(!select(&policy, 101));
    endpoint.mark_passive_success_with_cohort(second.probe, &policy.lifecycle, None, None, None);
    assert!(select(&policy, 101));
}

#[test]
fn half_open_endpoint_requires_zero_inflight() {
    let policy = RoutePolicy {
        retry_attempts: 1,
        retry_backoff: Duration::ZERO,
        retry_body_replay: false,
        retry_body_threshold_bytes: 64 * 1024,
        retry_budget: RetryBudgetRuntime::new(1),
        timeout: Duration::from_secs(30),
        health: HealthCheckRuntime {
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            fail_threshold: 1,
            cooldown: Duration::from_millis(1),
            http: None,
        },
        passive_health: None,
        lifecycle: EndpointLifecycleRuntime::default(),
        max_upstream_concurrency: None,
        lb: LoadBalanceStrategy::RoundRobin,
    };
    let healthy = Arc::new(UpstreamEndpoint::new("http://healthy".to_string()));
    let half_open = Arc::new(UpstreamEndpoint::new("http://half-open".to_string()));
    // Synthetic clock: fail at t0, observe at the half-open transition
    // (t0 + cooldown) instead of sleeping on the wall clock.
    let failed_at = 1_000_000u64;
    half_open.mark_failure_at(&policy.health, failed_at);
    let now_ms = failed_at.saturating_add(policy.health.cooldown.as_millis() as u64);
    let held = half_open
        .try_hold_inflight(policy.lifecycle.half_open)
        .unwrap();

    let selected = select_upstream_inner_at(
        &[healthy.clone(), half_open.clone()],
        &policy,
        &AtomicUsize::new(0),
        7,
        7,
        now_ms,
    )
    .expect("selected");
    assert_eq!(selected.target, healthy.target);

    drop(held);
    let selected = select_upstream_inner_at(
        std::slice::from_ref(&half_open),
        &policy,
        &AtomicUsize::new(0),
        11,
        11,
        now_ms,
    )
    .expect("selected");
    assert_eq!(selected.target, half_open.target);
}

#[test]
fn recovered_endpoint_enters_warmup_then_slow_start() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://recover".to_string()));
    let health = HealthCheckRuntime::from_config(None);
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: Some(Duration::from_secs(30)),
        warmup: Some(Duration::from_secs(5)),
        drain_timeout: None,
    };
    endpoint.mark_failure(&health);
    endpoint.mark_failure(&health);
    endpoint.mark_failure(&health);
    endpoint.mark_success(endpoint.active_probe(&lifecycle, None), &lifecycle, None);

    let now_ms = now_millis();
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, now_ms),
        EndpointLifecycleState::Warming
    ));
    let after_warmup = endpoint.warmup_until_ms().saturating_add(1);
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, after_warmup),
        EndpointLifecycleState::Ramping(progress) if progress < 0.01
    ));
    let ready_at = endpoint
        .recovery_start_ms()
        .saturating_add(Duration::from_secs(31).as_millis() as u64);
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, ready_at),
        EndpointLifecycleState::Ready
    ));
}

#[test]
fn dynamic_discovery_churn_reuses_draining_endpoint_when_target_returns() {
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: Some(Duration::from_secs(30)),
        warmup: Some(Duration::from_secs(5)),
        drain_timeout: Some(Duration::from_secs(10)),
    };
    let first = Arc::new(UpstreamEndpoint::new("http://a".to_string()));
    let pool = UpstreamEndpointSet::new(vec![], vec![first.clone()], vec![], lifecycle.clone());

    let combined =
        pool.reconcile_dynamic_endpoints(vec![OriginEndpoint::direct("http://b".to_string())]);
    let drained_first = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://a")
        .expect("draining first endpoint")
        .clone();
    let replacement = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://b")
        .expect("replacement endpoint")
        .clone();
    assert!(Arc::ptr_eq(&drained_first, &first));
    assert!(drained_first.is_draining());
    assert!(replacement.warmup_until_ms() > 0);

    pool.publish_endpoints(combined);

    let combined =
        pool.reconcile_dynamic_endpoints(vec![OriginEndpoint::direct("http://a".to_string())]);
    let reactivated_first = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://a")
        .expect("reactivated first endpoint")
        .clone();
    let draining_replacement = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://b")
        .expect("draining replacement endpoint")
        .clone();
    assert!(Arc::ptr_eq(&reactivated_first, &first));
    assert!(!reactivated_first.is_draining());
    assert!(reactivated_first.warmup_until_ms() > 0);
    assert!(draining_replacement.is_draining());
}

#[test]
fn round_robin_excludes_warming_peers_even_at_zero_ramp_weight() {
    let mut policy = policy_for(LoadBalanceStrategy::RoundRobin);
    policy.lifecycle.warmup = Some(Duration::from_millis(100));
    policy.lifecycle.slow_start = Some(Duration::from_millis(1000));
    let pool = ["http://a", "http://b", "http://c"]
        .map(|target| Arc::new(UpstreamEndpoint::new(target.into())));
    for (endpoint, start) in pool.iter().zip([1000, 1000, 1050]) {
        endpoint.begin_recovery_window_at(&policy.lifecycle, start);
    }
    let counter = AtomicUsize::new(0);
    for (now, rotation) in [(1099, [0, 1, 2, 0, 1, 2]), (1100, [0, 1, 0, 1, 0, 1])] {
        for expected in rotation {
            let selected = select_upstream_inner_at(&pool, &policy, &counter, 7, 7, now).unwrap();
            assert!(Arc::ptr_eq(&selected, &pool[expected]), "at {now} ms");
        }
    }
}

#[test]
fn round_robin_slow_start_scales_even_for_a_single_hot_key() {
    let mut policy = policy_for(LoadBalanceStrategy::RoundRobin);
    policy.lifecycle.slow_start = Some(Duration::from_millis(1000));
    let pool =
        ["http://a", "http://b"].map(|target| Arc::new(UpstreamEndpoint::new(target.into())));
    pool[1].begin_recovery_window_at(&policy.lifecycle, 1000);
    let counter = AtomicUsize::new(0);
    let hits = [1000, 1250, 1500, 2000].map(|now| {
        (0..3000)
            .filter(|_| {
                let selected =
                    select_upstream_inner_at(&pool, &policy, &counter, 7, 7, now).unwrap();
                Arc::ptr_eq(&selected, &pool[1])
            })
            .count()
    });
    assert!(matches!(hits, [0, 595..=605, 995..=1005, 1500]), "{hits:?}");
}

#[test]
fn selection_never_returns_rejected_endpoint_when_peer_flaps() {
    use std::sync::atomic::AtomicBool;

    // Endpoint[0] is draining for the whole test, so it is rejected in every
    // scan. Endpoint[1] flaps admission via its inflight counter while
    // selections run: whenever it is eligible at the count scan but gone at
    // the selection scan, the old upstreams[0] fallback returned the draining
    // endpoint. Every strategy must yield [1] or None, never [0].
    for lb in [
        LoadBalanceStrategy::RoundRobin,
        LoadBalanceStrategy::Random,
        LoadBalanceStrategy::LeastConnections,
        LoadBalanceStrategy::PowerOfTwo,
        LoadBalanceStrategy::ConsistentHash,
        LoadBalanceStrategy::Sticky,
    ] {
        let policy = policy_for(lb);
        let rejected = Arc::new(UpstreamEndpoint::new("http://rejected".to_string()));
        assert!(rejected.mark_draining_at(&policy.lifecycle, now_millis()));
        let flapping = Arc::new(UpstreamEndpoint::new("http://flapping".to_string()));
        let upstreams = vec![rejected.clone(), flapping.clone()];
        let stop = Arc::new(AtomicBool::new(false));
        let hammer = std::thread::spawn({
            let flapping = flapping.clone();
            let stop = stop.clone();
            move || {
                let mut n = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    flapping.inflight.store((n % 2) as usize, Ordering::Relaxed);
                    n = n.wrapping_add(1);
                }
            }
        });
        let rr_counter = AtomicUsize::new(0);
        for seed in 0..4_000u64 {
            if let Some(selected) =
                select_upstream_inner(&upstreams, &policy, &rr_counter, seed, seed)
            {
                assert_ne!(
                    selected.target, rejected.target,
                    "strategy {lb:?} returned the draining endpoint"
                );
            }
        }
        stop.store(true, Ordering::Relaxed);
        hammer.join().expect("hammer thread");
    }
}

#[test]
fn stale_count_scan_never_falls_back_to_rejected_endpoint() {
    // Deterministic scan-transition regression: the count scan runs while the
    // flapping endpoint is eligible, then admission flips (inflight hits the
    // concurrency cap) before the selection scan replays with the stale
    // counts. A stale index must resolve to None so the caller takes the
    // no-upstream path; the old `unwrap_or_else(|| upstreams[0].clone())`
    // fallback returned the draining endpoint, rejected in both scans.
    let policy = policy_for(LoadBalanceStrategy::RoundRobin);
    let rejected = Arc::new(UpstreamEndpoint::new("http://rejected".to_string()));
    assert!(rejected.mark_draining_at(&policy.lifecycle, now_millis()));
    let flapping = Arc::new(UpstreamEndpoint::new("http://flapping".to_string()));
    let upstreams = vec![rejected.clone(), flapping.clone()];

    // Steady state while the peer is eligible: the flapping endpoint serves.
    let selected = select_upstream_inner(&upstreams, &policy, &AtomicUsize::new(0), 7, 7)
        .expect("flapping endpoint is eligible");
    assert_eq!(selected.target, flapping.target);

    // Count scan: exactly one candidate (the flapping peer; the draining
    // endpoint is rejected).
    let now_ms = now_millis();
    let gate_seed = 7u64 ^ 7u64;
    let counts = count_candidates(&upstreams, &policy, now_ms, gate_seed);
    let scope = selection_scope(counts);
    let effective_len = scope_len(counts, scope);
    assert_eq!(effective_len, 1);

    // Admission flips between the scans: the peer hits its concurrency cap.
    flapping.inflight.store(1, Ordering::Relaxed);

    // Selection scan with the stale counts: every stale index must miss (None),
    // never fall back to the draining endpoint at upstreams[0].
    for idx in 0..effective_len {
        assert!(
            nth_candidate(&upstreams, &policy, now_ms, gate_seed, scope, counts, idx).is_none(),
            "stale index {idx} must miss after admission flipped"
        );
    }
    // Steady state once both endpoints are rejected: no upstream selected.
    assert!(select_upstream_inner(&upstreams, &policy, &AtomicUsize::new(0), 7, 7).is_none());
    flapping.inflight.store(0, Ordering::Relaxed);
}

#[test]
fn removed_dynamic_endpoint_retires_after_drain_timeout() {
    // A removed endpoint drains once and then retires: repeated discovery
    // refreshes must not renew its drain deadline. Uses a synthetic clock
    // instead of sleeping past the 100ms drain timeout.
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: None,
        warmup: None,
        drain_timeout: Some(Duration::from_millis(100)),
    };
    let first = Arc::new(UpstreamEndpoint::new("http://a".to_string()));
    let pool = UpstreamEndpointSet::new(vec![], vec![first.clone()], vec![], lifecycle.clone());
    let removed_at = 1_000_000u64;

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at,
    );
    assert!(
        combined
            .iter()
            .any(|endpoint| endpoint.target == "http://a")
    );
    pool.publish_endpoints(combined);

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at.saturating_add(150),
    );
    assert!(
        !combined
            .iter()
            .any(|endpoint| endpoint.target == "http://a"),
        "removed endpoint must retire after its drain timeout"
    );
}

#[test]
fn removed_dynamic_endpoint_retires_after_repeated_refreshes() {
    // Repeated discovery refreshes must not renew the drain deadline: the
    // removed endpoint retires once the original timeout elapses even though
    // refreshes outpace it. Uses a synthetic clock (2s drain timeout,
    // refreshes every 300ms, final check past the deadline) instead of
    // sleeping on the wall clock. No in-flight requests, so retention
    // depends only on the deadline.
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: None,
        warmup: None,
        drain_timeout: Some(Duration::from_millis(2000)),
    };
    let first = Arc::new(UpstreamEndpoint::new("http://a".to_string()));
    let pool = UpstreamEndpointSet::new(vec![], vec![first.clone()], vec![], lifecycle.clone());
    let removed_at = 1_000_000u64;

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at,
    );
    let draining = combined
        .iter()
        .find(|endpoint| endpoint.target == "http://a")
        .expect("draining removed endpoint")
        .clone();
    assert!(draining.is_draining());
    assert_eq!(draining.inflight.load(Ordering::Relaxed), 0);
    pool.publish_endpoints(combined);

    for step in 1..=3u64 {
        let now_ms = removed_at.saturating_add(step.saturating_mul(300));
        let combined = pool.reconcile_dynamic_endpoints_at(
            vec![OriginEndpoint::direct("http://b".to_string())],
            now_ms,
        );
        let draining = combined
            .iter()
            .find(|endpoint| endpoint.target == "http://a")
            .expect("removed endpoint stays while its drain timeout holds");
        assert_eq!(draining.inflight.load(Ordering::Relaxed), 0);
        pool.publish_endpoints(combined);
    }

    let combined = pool.reconcile_dynamic_endpoints_at(
        vec![OriginEndpoint::direct("http://b".to_string())],
        removed_at.saturating_add(2400),
    );
    assert!(
        !combined
            .iter()
            .any(|endpoint| endpoint.target == "http://a"),
        "removed endpoint must retire after its drain timeout despite refreshes"
    );
}

#[test]
fn slow_start_starts_at_zero_progress_when_warmup_ends() {
    let endpoint = Arc::new(UpstreamEndpoint::new("http://boundary".to_string()));
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        slow_start: Some(Duration::from_millis(1_000)),
        warmup: Some(Duration::from_millis(100)),
        drain_timeout: None,
    };
    endpoint.begin_recovery_window_at(&lifecycle, 1_000);
    assert_eq!(endpoint.recovery_start_ms(), 1_100);

    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, 1_099),
        EndpointLifecycleState::Warming
    ));
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, 1_100),
        EndpointLifecycleState::Ramping(progress) if progress == 0.0
    ));
    assert!(matches!(
        endpoint_lifecycle_state(&endpoint, &lifecycle, 2_100),
        EndpointLifecycleState::Ready
    ));
}

#[test]
fn power_of_two_respects_route_admission() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("qpx.yaml");
    std::fs::write(
        &path,
        r#"edges:
- kind: reverse
  name: balanced
  listen: 127.0.0.1:19080
  routes:
  - match: {host: [app.example.com]}
    resilience: {max_upstream_concurrency: 3}
    target:
      type: upstream
      lb: power_of_two
      upstreams: [http://a.example.com, http://b.example.com, http://c.example.com]
"#,
    )
    .unwrap();
    let config = qpx_core::config::load_config(&path).unwrap();
    let policy =
        RoutePolicy::from_http_config(&config.reverse_edge_configs()[0].routes[0]).unwrap();
    assert!(matches!(policy.lb, LoadBalanceStrategy::PowerOfTwo));
    let pool =
        ["a", "b", "c"].map(|name| Arc::new(UpstreamEndpoint::new(format!("http://{name}"))));
    let rr = AtomicUsize::new(0);
    let select = || select_upstream_inner(&pool, &policy, &rr, 42, 0);
    for (endpoint, load) in pool.iter().zip([3, 2, 1]) {
        endpoint.inflight.store(load, Ordering::Relaxed);
    }
    assert!(Arc::ptr_eq(&select().unwrap(), &pool[2]));
    pool[2].inflight.store(3, Ordering::Relaxed);
    assert!(Arc::ptr_eq(&select().unwrap(), &pool[1]));
    pool[1].inflight.store(3, Ordering::Relaxed);
    assert!(select().is_none());
}

#[test]
fn power_of_two_preserves_draw_order_and_requires_both_ranks() {
    use super::super::selection::power_of_two;
    let pool =
        ["a", "b", "c"].map(|name| Arc::new(UpstreamEndpoint::new(format!("http://{name}"))));
    let pick = |first, other| {
        let mut draws = [(3, first), (2, other)].into_iter();
        power_of_two(pool.iter(), 3, |bound| {
            let (expected, value) = draws.next().unwrap();
            assert_eq!(bound, expected);
            Some(value)
        })
        .unwrap()
    };
    assert!(Arc::ptr_eq(&pick(2, 0), &pool[2]));
    pool[1].inflight.store(1, Ordering::Relaxed);
    assert!(Arc::ptr_eq(&pick(1, 1), &pool[2]));
    assert!(Arc::ptr_eq(&pick(1, 0), &pool[0]));
    assert!(power_of_two(pool[..2].iter(), 3, |bound| Some(bound - 1)).is_none());
}
