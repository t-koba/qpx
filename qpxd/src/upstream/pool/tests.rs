use super::cluster::{
    DiscoveryStaleHold, ManagedUpstreamEndpoint, PassiveHealthPolicy, UpstreamProxyCluster,
};
use super::send::upstream_proxy_pool_key;
use super::sender_pool::UpstreamProxyPool;
use crate::runtime::now_millis;
use crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES;
use crate::upstream::health::{PassiveFailureKind, SuccessRateCohort};
use crate::upstream::http1::parse_upstream_proxy_endpoint;
use arc_swap::ArcSwap;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::time::Duration;

fn policy() -> PassiveHealthPolicy {
    PassiveHealthPolicy {
        half_open: Default::default(),
        consecutive_5xx: 1,
        consecutive_timeouts: 1,
        consecutive_connect_errors: 1,
        consecutive_resets: 1,
        max_ejection: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    }
}

/// Group-state comparison for endpoint-level tests: picks the completed
/// interval from group state and ejects healthy outliers, mirroring the
/// production `ResolvedUpstreamProxy::success_rate_compare` closure.
fn group_compare<'a>(
    peers: &'a [Arc<ManagedUpstreamEndpoint>],
    policy: &'a PassiveHealthPolicy,
) -> impl FnOnce(u64, u64) -> Option<(u64, ())> + 'a {
    move |completed_start: u64, cursor: u64| {
        let mut scan_start = completed_start;
        let mut best: Option<u64> = None;
        for peer in peers.iter() {
            if let Some(sampled) = peer.latest_sampled_start(cursor, completed_start) {
                best = Some(best.map_or(sampled, |current| current.max(sampled)));
            }
        }
        if let Some(candidate) = best {
            scan_start = candidate;
        }
        let success_rate = policy.success_rate.expect("success policy");
        let counters: Vec<(u32, u32)> = peers
            .iter()
            .map(|peer| peer.completed_success_snapshot(policy, scan_start))
            .collect();
        for index in success_rate.outliers(&counters) {
            let endpoint = &peers[index];
            if endpoint.is_healthy(now_millis()) {
                endpoint.eject(
                    policy.max_ejection,
                    crate::upstream::health::EjectionReason::SuccessRate,
                );
            }
        }
        Some((scan_start, ()))
    }
}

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

// ---- Forward discovery scheduler scenarios (through run_discovery_loop) ----

type SchedOutcome = anyhow::Result<(Vec<crate::upstream::http1::UpstreamProxyEndpoint>, Duration)>;

enum SchedStub {
    Ready(SchedOutcome),
    Delayed(u64, SchedOutcome),
    Hang,
}

fn discovery_sched_cluster(
    interval_ms: u64,
    stale_hold_ms: u64,
    refresh_timeout_ms: u64,
) -> (
    Arc<UpstreamProxyCluster>,
    qpx_core::config::UpstreamDiscoveryConfig,
) {
    let cfg = qpx_core::config::UpstreamConfig {
        name: "discovery-sched".to_string(),
        url: "http://127.0.0.1:3128".to_string(),
        tls_trust_profile: None,
        tls_trust: None,
        discovery: Some(qpx_core::config::UpstreamDiscoveryConfig {
            kind: Default::default(),
            name: None,
            port: None,
            interval_ms,
            min_ttl_ms: 1_000,
            max_ttl_ms: 300_000,
            stale_hold_ms,
            refresh_timeout_ms,
        }),
        resilience: None,
    };
    let config = cfg.discovery.clone().expect("discovery config");
    let cluster = UpstreamProxyCluster::from_config(
        &cfg,
        crate::upstream::origin::nameserver_cache_ttl(&Default::default()),
        crate::upstream::origin::dns_query_timeout(&Default::default()),
        crate::upstream::origin::dns_ttl_fallback(&Default::default()),
    )
    .expect("cluster");
    (cluster, config)
}

fn sched_endpoint(url: &str) -> crate::upstream::http1::UpstreamProxyEndpoint {
    parse_upstream_proxy_endpoint(url).expect("endpoint")
}

fn sched_authorities(cluster: &Arc<UpstreamProxyCluster>) -> Vec<String> {
    cluster
        .endpoints
        .load_full()
        .iter()
        .map(|managed| managed.endpoint.authority.clone())
        .collect()
}

async fn sched_pump() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

async fn sched_advance(clock_ms: &Arc<AtomicU64>, ms: u64) {
    clock_ms.fetch_add(ms, Ordering::Relaxed);
    tokio::time::advance(Duration::from_millis(ms)).await;
    sched_pump().await;
}

fn sched_script(stubs: Vec<SchedStub>) -> Arc<Mutex<VecDeque<SchedStub>>> {
    Arc::new(Mutex::new(VecDeque::from(stubs)))
}

fn sched_refresh(
    script: Arc<Mutex<VecDeque<SchedStub>>>,
) -> impl FnMut() -> Pin<Box<dyn Future<Output = SchedOutcome> + Send>> + Send + 'static {
    move || {
        let next =
            script.lock().expect("script lock").pop_front().expect(
                "scripted refresh exhausted: advance/pump drove more attempts than stubbed",
            );
        match next {
            SchedStub::Ready(outcome) => Box::pin(async move { outcome })
                as Pin<Box<dyn Future<Output = SchedOutcome> + Send>>,
            SchedStub::Delayed(ms, outcome) => Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                outcome
            })
                as Pin<Box<dyn Future<Output = SchedOutcome> + Send>>,
            SchedStub::Hang => {
                Box::pin(async move { std::future::pending::<SchedOutcome>().await })
                    as Pin<Box<dyn Future<Output = SchedOutcome> + Send>>
            }
        }
    }
}

fn sched_now(clock_ms: Arc<AtomicU64>) -> impl Fn() -> u64 + Send + Sync + 'static {
    move || clock_ms.load(Ordering::Relaxed)
}

#[tokio::test(start_paused = true)]
async fn discovery_sched_healthy_wait_never_withdraws() {
    let (cluster, config) = discovery_sched_cluster(10_000, 30_000, 30_000);
    let endpoint_a = sched_endpoint("http://127.0.0.10:3128");
    let authority_a = endpoint_a.authority.clone();
    let script = sched_script(vec![
        SchedStub::Ready(Ok((
            vec![endpoint_a.clone()],
            Duration::from_millis(300_000),
        ))),
        SchedStub::Ready(Ok((
            vec![endpoint_a.clone()],
            Duration::from_millis(300_000),
        ))),
    ]);
    let clock_ms = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(UpstreamProxyCluster::run_discovery_loop(
        Arc::downgrade(&cluster),
        config,
        sched_refresh(script),
        sched_now(clock_ms.clone()),
    ));
    sched_pump().await;
    assert_eq!(sched_authorities(&cluster), vec![authority_a.clone()]);

    sched_advance(&clock_ms, 299_999).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "healthy wait below the scheduled refresh must not withdraw"
    );

    sched_advance(&clock_ms, 1).await;
    sched_pump().await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "second scheduled refresh keeps the healthy set"
    );

    task.abort();
}

#[tokio::test(start_paused = true)]
async fn discovery_sched_expiry_while_retry_pending_then_recovers() {
    let (cluster, config) = discovery_sched_cluster(10_000, 30_000, 30_000);
    let endpoint_a = sched_endpoint("http://127.0.0.10:3128");
    let endpoint_b = sched_endpoint("http://127.0.0.11:3128");
    let authority_a = endpoint_a.authority.clone();
    let authority_b = endpoint_b.authority.clone();
    let script = sched_script(vec![
        SchedStub::Ready(Ok((
            vec![endpoint_a.clone()],
            Duration::from_millis(10_000),
        ))),
        SchedStub::Ready(Err(anyhow::anyhow!("boom"))),
        SchedStub::Hang,
        SchedStub::Ready(Ok((
            vec![endpoint_b.clone()],
            Duration::from_millis(10_000),
        ))),
    ]);
    let clock_ms = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(UpstreamProxyCluster::run_discovery_loop(
        Arc::downgrade(&cluster),
        config,
        sched_refresh(script),
        sched_now(clock_ms.clone()),
    ));
    sched_pump().await;
    assert_eq!(sched_authorities(&cluster), vec![authority_a.clone()]);

    // t=10s: failed refresh arms the deadline at t=30s, retry capped to 10s.
    sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "armed hold retains endpoints before the deadline"
    );

    // t=20s: hanging retry starts (budget would expire at t=50s).
    sched_advance(&clock_ms, 10_000).await;
    assert_eq!(sched_authorities(&cluster), vec![authority_a.clone()]);

    // t=29s: still before the armed deadline.
    sched_advance(&clock_ms, 9_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "endpoints survive until the armed deadline while the retry is pending"
    );

    // t=30s: armed deadline expires mid-retry and withdraws.
    sched_advance(&clock_ms, 1_000).await;
    assert!(
        sched_authorities(&cluster).is_empty(),
        "armed deadline withdraws dynamic endpoints while the refresh is still hanging"
    );

    // t=40s: attempt budget (t=50s) not yet exhausted, still hanging.
    sched_advance(&clock_ms, 10_000).await;
    assert!(
        sched_authorities(&cluster).is_empty(),
        "hung refresh stays withdrawn until the attempt budget converts it to a failure"
    );

    // t=50s: attempt budget expires into a synthetic failure; t=60s recovers.
    sched_advance(&clock_ms, 10_000).await;
    sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_b.clone()],
        "next scheduled refresh after the timed-out attempt recovers"
    );

    task.abort();
}

#[tokio::test(start_paused = true)]
async fn discovery_sched_stalled_first_refresh_bounded_then_recovers() {
    let (cluster, config) = discovery_sched_cluster(10_000, 30_000, 30_000);
    let endpoint_a = sched_endpoint("http://127.0.0.10:3128");
    let endpoint_b = sched_endpoint("http://127.0.0.11:3128");
    let authority_a = endpoint_a.authority.clone();
    let authority_b = endpoint_b.authority.clone();
    let script = sched_script(vec![
        SchedStub::Ready(Ok((
            vec![endpoint_a.clone()],
            Duration::from_millis(300_000),
        ))),
        SchedStub::Hang,
        SchedStub::Ready(Ok((
            vec![endpoint_b.clone()],
            Duration::from_millis(10_000),
        ))),
    ]);
    let clock_ms = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(UpstreamProxyCluster::run_discovery_loop(
        Arc::downgrade(&cluster),
        config,
        sched_refresh(script),
        sched_now(clock_ms.clone()),
    ));
    sched_pump().await;
    assert_eq!(sched_authorities(&cluster), vec![authority_a.clone()]);

    // t=300s: stalled refresh starts with a 30s attempt budget.
    sched_advance(&clock_ms, 300_000).await;
    assert_eq!(sched_authorities(&cluster), vec![authority_a.clone()]);

    sched_advance(&clock_ms, 29_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "stalled refresh within budget retains endpoints"
    );

    // Budget exhausted: synthetic failure arms from the last valid answer
    // (already past) and withdraws immediately.
    sched_advance(&clock_ms, 1_000).await;
    assert!(
        sched_authorities(&cluster).is_empty(),
        "attempt-budget expiry withdraws the stalled set"
    );

    sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_b.clone()],
        "refresh after the timed-out attempt recovers"
    );

    task.abort();
}

#[tokio::test(start_paused = true)]
async fn discovery_sched_slow_valid_answer_within_refresh_timeout_survives_small_hold() {
    // Hold (25ms) is far smaller than a valid answer taking 50ms of fake time;
    // the dedicated refresh budget (1000ms) must accept it. A later stalled
    // attempt still expires at refresh_timeout_ms and counts as failure.
    let (cluster, config) = discovery_sched_cluster(10_000, 25, 1_000);
    let endpoint_a = sched_endpoint("http://127.0.0.10:3128");
    let endpoint_b = sched_endpoint("http://127.0.0.11:3128");
    let authority_a = endpoint_a.authority.clone();
    let authority_b = endpoint_b.authority.clone();
    let seed_authority = sched_authorities(&cluster);
    assert_eq!(seed_authority.len(), 1);
    let script = sched_script(vec![
        SchedStub::Delayed(
            50,
            Ok((vec![endpoint_a.clone()], Duration::from_millis(10_000))),
        ),
        SchedStub::Hang,
        SchedStub::Ready(Ok((
            vec![endpoint_b.clone()],
            Duration::from_millis(10_000),
        ))),
    ]);
    let clock_ms = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(UpstreamProxyCluster::run_discovery_loop(
        Arc::downgrade(&cluster),
        config,
        sched_refresh(script),
        sched_now(clock_ms.clone()),
    ));
    // Slow first refresh still in flight: seed retained before the first valid
    // answer, with no armed hold to withdraw.
    sched_pump().await;
    assert_eq!(
        sched_authorities(&cluster),
        seed_authority,
        "seed retained while the first slow refresh is in flight"
    );

    // t=50ms: slow refresh completes. 50ms exceeds stale_hold_ms (25ms) but is
    // within refresh_timeout_ms (1000ms), so the answer must be accepted.
    sched_advance(&clock_ms, 50).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "valid answer slower than the hold but within the refresh budget is accepted"
    );

    // Next refresh at t=10_050ms hangs; the unarmed hold withdraws nothing.
    sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "hanging retry retains endpoints until the refresh budget expires"
    );

    // t=11_049ms: still within the 1000ms refresh budget.
    sched_advance(&clock_ms, 999).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_a.clone()],
        "stalled refresh within budget retains endpoints"
    );

    // t=11_050ms: refresh budget expires into a synthetic failure; the hold
    // (armed from the last valid answer, long past) withdraws immediately.
    sched_advance(&clock_ms, 1).await;
    assert!(
        sched_authorities(&cluster).is_empty(),
        "refresh-timeout expiry counts as a failed refresh and withdraws"
    );

    // Next scheduled refresh recovers.
    sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        sched_authorities(&cluster),
        vec![authority_b.clone()],
        "refresh after the timed-out attempt recovers"
    );

    task.abort();
}
