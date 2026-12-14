use super::cluster::{ManagedUpstreamEndpoint, PassiveHealthPolicy, UpstreamProxyCluster};
use super::send::upstream_proxy_pool_key;
use super::sender_pool::UpstreamProxyPool;
use crate::runtime::now_millis;
use crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES;
use crate::upstream::health::PassiveFailureKind;
use crate::upstream::http1::parse_upstream_proxy_endpoint;
use arc_swap::ArcSwap;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::time::Duration;

fn policy() -> PassiveHealthPolicy {
    PassiveHealthPolicy {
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
        max_concurrency: None,
        rr_counter: AtomicUsize::new(0),
    });

    endpoint.mark_passive_failure(
        cluster.passive_health.as_ref(),
        PassiveFailureKind::ConnectError,
        None,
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
fn cluster_peer_success_rate_ejects_failing_endpoint() {
    use crate::upstream::health::SuccessRatePolicy;

    fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
        Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ))
    }
    let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
    let failing = endpoint();
    let mut peers = healthy.clone();
    peers.push(failing.clone());
    let policy = PassiveHealthPolicy {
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
            interval_ms: 10_000,
            include_local_failures: true,
            allow_probe_uneject: false,
        }),
    };
    for peer in &healthy {
        for _ in 0..20 {
            peer.mark_passive_success(Some(&policy));
        }
    }
    for _ in 0..9 {
        failing.mark_passive_success(Some(&policy));
    }
    assert!(failing.is_healthy(now_millis()));
    // Nine successes keep the fixed 50% rule quiet (failures < successes);
    // only the peer comparison can eject here.
    for _ in 0..8 {
        failing.mark_passive_failure(
            Some(&policy),
            PassiveFailureKind::ConnectError,
            Some(peers.as_slice()),
        );
    }
    assert!(
        !failing.is_healthy(now_millis()),
        "a host far below its peers must eject"
    );
    for peer in &healthy {
        assert!(
            peer.is_healthy(now_millis()),
            "healthy peers must stay selectable"
        );
    }
}

#[test]
fn cluster_adaptive_failure_rate_ejects_endpoint() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let policy = PassiveHealthPolicy {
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
        endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::ConnectError, None);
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
fn forward_interval_expiry_stops_outlier_without_new_traffic() {
    use crate::upstream::health::SuccessRatePolicy;
    fn endpoint() -> Arc<ManagedUpstreamEndpoint> {
        Arc::new(ManagedUpstreamEndpoint::new(
            parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
        ))
    }
    let healthy: Vec<Arc<ManagedUpstreamEndpoint>> = (0..5).map(|_| endpoint()).collect();
    let failing = endpoint();
    let mut peers = healthy.clone();
    peers.push(failing.clone());
    let policy = PassiveHealthPolicy {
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
        for _ in 0..10 {
            peer.mark_passive_success_at(Some(&policy), start);
        }
        // Touch the failing host's window start so every peer shares one
        // coherent interval; the failing host itself records below.
    }
    for _ in 0..8 {
        failing.mark_passive_success_at(Some(&policy), start);
    }
    // Eight data-plane failures in the same interval eject the outlier.
    for _ in 0..8 {
        failing.mark_passive_failure_at(
            Some(&policy),
            PassiveFailureKind::Http5xx,
            Some(peers.as_slice()),
            start + 10,
        );
    }
    assert!(
        !failing.is_healthy(start + 10),
        "interval outlier must eject within its window"
    );
    // After a full idle interval every window expires: a fresh host with the
    // same shape but an expired window must not eject on one more failure
    // because the volume floor no longer qualifies.
    let idle = start + 1_000 + 10;
    let fresh = endpoint();
    let mut peers2 = healthy.clone();
    peers2.push(fresh.clone());
    for _ in 0..8 {
        fresh.mark_passive_success_at(Some(&policy), idle);
    }
    // Healthy peers are also stale now, so fewer than min_hosts qualify.
    fresh.mark_passive_failure_at(
        Some(&policy),
        PassiveFailureKind::Http5xx,
        Some(peers2.as_slice()),
        idle,
    );
    assert!(
        fresh.is_healthy(idle),
        "stale windows must not carry volume into a new interval"
    );
    for peer in &healthy {
        assert_eq!(
            peer.success_snapshot(&policy, idle),
            (0, 0),
            "idle hosts expire even without new records"
        );
    }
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
        let policy = policy_with(include_local);
        for peer in &healthy {
            for _ in 0..10 {
                peer.mark_passive_success_at(Some(&policy), now);
            }
        }
        for _ in 0..9 {
            failing.mark_passive_success_at(Some(&policy), now);
        }
        // Eight local-origin timeouts: counted when included, ignored when not.
        for _ in 0..8 {
            failing.mark_passive_failure_at(
                Some(&policy),
                PassiveFailureKind::Timeout,
                Some(peers.as_slice()),
                now,
            );
        }
        if include_local {
            assert!(
                !failing.is_healthy(now),
                "local failures must eject when included"
            );
        } else {
            assert!(
                failing.is_healthy(now),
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
fn unconfigured_failure_kind_breaks_forward_consecutive_streaks() {
    let endpoint = Arc::new(ManagedUpstreamEndpoint::new(
        parse_upstream_proxy_endpoint("http://127.0.0.1:3128").expect("endpoint"),
    ));
    let policy = PassiveHealthPolicy {
        consecutive_5xx: 2,
        consecutive_timeouts: 100,
        consecutive_connect_errors: 100,
        consecutive_resets: 0,
        max_ejection: Duration::from_secs(30),
        latency_threshold: None,
        latency_min_samples: LATENCY_P95_DEFAULT_MIN_SAMPLES,
        success_rate: None,
    };

    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Reset, None);
    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    assert!(
        endpoint.is_healthy(now_millis()),
        "an unconfigured reset interrupts the 5xx streak"
    );

    endpoint.mark_passive_failure(Some(&policy), PassiveFailureKind::Http5xx, None);
    assert!(
        !endpoint.is_healthy(now_millis()),
        "two adjacent 5xx failures still eject"
    );
}
