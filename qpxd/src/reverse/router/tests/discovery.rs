use super::*;

#[test]
fn explicit_resolvers_never_publish_a_direct_seed() -> Result<()> {
    let mut config = reverse_discovery_config(1000, 0);
    config.nameservers = Some(vec!["127.0.0.1:5353".parse()?]);
    let upstream = UpstreamConfig {
        name: "private".into(),
        url: "https://service.example".into(),
        discovery: Some(config.clone()),
        resilience: None,
        tls_trust: None,
        tls_trust_profile: None,
    };
    let pool = super::super::compile::compile_upstream_pool(
        vec![upstream.name.clone()],
        &HashMap::from([("private", &upstream)]),
        false,
        &Default::default(),
    )?;
    assert!(pool.endpoints().is_empty());
    let entry = reverse_entry(&upstream.url, &config);
    assert!(discovery_origins(&[entry]).is_empty());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_refresh_is_bounded_by_refresh_timeout() {
    let start = tokio::time::Instant::now();
    let budget = Duration::from_millis(25);
    let (stalled, later) = tokio::join!(
        bounded_refresh(std::future::pending(), budget, None),
        bounded_refresh(
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok((Vec::new(), Duration::from_secs(5)))
            },
            Duration::from_secs(10),
            None
        ),
    );
    assert!(stalled.unwrap_err().to_string().contains("timed out"));
    assert!(later.is_ok(), "each entry has its own attempt budget");
    assert_eq!(start.elapsed(), Duration::from_millis(50));
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_refresh_is_bounded_by_armed_deadline() {
    let budget = Duration::from_secs(10);
    let remaining = Duration::from_secs(3);
    let start = tokio::time::Instant::now();
    let stalled = bounded_refresh(std::future::pending(), budget, Some(remaining)).await;
    assert!(stalled.unwrap_err().to_string().contains("timed out"));
    assert_eq!(start.elapsed(), remaining);

    let start = tokio::time::Instant::now();
    let early = bounded_refresh(
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok((vec![OriginEndpoint::direct("http://resolved")], budget))
        },
        budget,
        Some(remaining),
    )
    .await;
    assert!(early.is_ok());
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert!(
        bounded_refresh(std::future::ready(early), budget, Some(Duration::ZERO))
            .await
            .is_err()
    );
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

#[test]
fn reverse_discovery_stale_hold_retains_withdraws_and_recovers() {
    // Synthetic clock: valid at t0, empty failure before the deadline retains
    // last-good, repeated failures withdraw at/after the deadline, and a later
    // valid answer recovers the entry.
    let pool = UpstreamEndpointSet::new(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    );
    let config = reverse_discovery_config(10_000, 30_000);
    let mut entries = vec![reverse_entry("upstream-a", &config)];
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let label_a = endpoint_a.label().to_string();
    let ttl = Duration::from_secs(300);

    let (flattened, delay) =
        apply_reverse_discovery_outcomes(&mut entries, &[Ok((vec![endpoint_a.clone()], ttl))], 0);
    assert_eq!(delay, ttl, "unarmed hold keeps the TTL cadence");
    reverse_reconcile_and_store(&pool, flattened, 0);
    assert!(reverse_targets(&pool).contains(&label_a));

    // Empty answers are that entry's failed refresh: last-good is retained.
    let (flattened, delay) =
        apply_reverse_discovery_outcomes(&mut entries, &[Ok((Vec::new(), ttl))], 20_000);
    assert_eq!(
        delay,
        Duration::from_millis(10_000),
        "armed hold caps the wake at the remaining hold"
    );
    assert!(flattened.iter().any(|origin| origin.label() == label_a));
    reverse_reconcile_and_store(&pool, flattened, 20_000);
    assert!(reverse_targets(&pool).contains(&label_a));

    // Still retained just before the deadline.
    let (flattened, _) =
        apply_reverse_discovery_outcomes(&mut entries, &[Err(anyhow::anyhow!("boom"))], 29_999);
    assert!(flattened.iter().any(|origin| origin.label() == label_a));
    reverse_reconcile_and_store(&pool, flattened, 29_999);
    assert!(reverse_targets(&pool).contains(&label_a));

    // At the deadline the entry is withdrawn: the store loses its endpoints.
    let (flattened, delay) =
        apply_reverse_discovery_outcomes(&mut entries, &[Err(anyhow::anyhow!("boom"))], 30_000);
    assert!(flattened.is_empty());
    reverse_reconcile_and_store(&pool, flattened, 30_000);
    assert!(!reverse_targets(&pool).contains(&label_a));
    assert_eq!(
        delay,
        Duration::from_millis(10_000),
        "withdrawn hold falls back to the failure cadence"
    );

    // A later valid answer recovers the entry.
    let (flattened, delay) = apply_reverse_discovery_outcomes(
        &mut entries,
        &[Ok((vec![endpoint_a.clone()], ttl))],
        40_000,
    );
    assert_eq!(delay, ttl);
    reverse_reconcile_and_store(&pool, flattened, 40_000);
    assert!(reverse_targets(&pool).contains(&label_a));
}

#[test]
fn reverse_discovery_zero_stale_hold_withdraws_on_first_failure() {
    let pool = UpstreamEndpointSet::new(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    );
    let config = reverse_discovery_config(10_000, 0);
    let mut entries = vec![reverse_entry("upstream-a", &config)];
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let label_a = endpoint_a.label().to_string();
    let ttl = Duration::from_secs(300);

    let (flattened, _) = apply_reverse_discovery_outcomes(
        &mut entries,
        &[Ok((vec![endpoint_a.clone()], ttl))],
        5_000,
    );
    reverse_reconcile_and_store(&pool, flattened, 5_000);
    assert!(reverse_targets(&pool).contains(&label_a));

    // Zero hold arms at the valid instant itself, so the first failure has an
    // already-expired deadline and withdraws immediately.
    let (flattened, _) =
        apply_reverse_discovery_outcomes(&mut entries, &[Err(anyhow::anyhow!("boom"))], 6_000);
    assert!(flattened.is_empty());
    reverse_reconcile_and_store(&pool, flattened, 6_000);
    assert!(!reverse_targets(&pool).contains(&label_a));
}

#[test]
fn reverse_discovery_failures_before_first_valid_never_withdraw() {
    let seed = Arc::new(UpstreamEndpoint::new("http://seed:8080".to_string()));
    let pool = UpstreamEndpointSet::new(
        Vec::new(),
        vec![seed.clone()],
        Vec::new(),
        EndpointLifecycleRuntime::default(),
    );
    let config = reverse_discovery_config(10_000, 30_000);
    let mut entries = vec![reverse_entry(&seed.target, &config)];
    for (now, outcome) in [
        (20_000, Err(anyhow::anyhow!("boom"))),
        (120_000, Ok((Vec::new(), Duration::from_secs(300)))),
    ] {
        let (flattened, _) = apply_reverse_discovery_outcomes(&mut entries, &[outcome], now);
        reverse_reconcile_and_store(&pool, flattened, now);
        assert_eq!(pool.endpoints().len(), 1);
        assert!(Arc::ptr_eq(&pool.endpoints()[0], &seed));
    }
}

#[test]
fn reverse_discovery_entry_expiry_keeps_static_and_healthy_entries() {
    for b_recovers in [false, true] {
        let fixed = Arc::new(UpstreamEndpoint::new("http://static:8080".to_string()));
        let seed_b = Arc::new(UpstreamEndpoint::new("http://seed-b:8080".to_string()));
        let pool = UpstreamEndpointSet::new(
            vec![fixed.clone()],
            vec![fixed.clone(), seed_b.clone()],
            Vec::new(),
            EndpointLifecycleRuntime::default(),
        );
        let config = reverse_discovery_config(10_000, 30_000);
        let mut entries = [
            reverse_entry("http://seed-a:8080", &config),
            reverse_entry(&seed_b.target, &config),
        ];
        let a = OriginEndpoint::direct("http://10.0.0.1:8081");
        let b = OriginEndpoint::direct("http://10.0.0.2:8082");
        let ttl = Duration::from_secs(300);
        for now in [0, 10_000, 20_000, 30_000] {
            let resolved_b = b_recovers && now >= 20_000;
            let outcomes = [
                if now == 0 {
                    Ok((vec![a.clone()], ttl))
                } else {
                    Err(anyhow::anyhow!("A failed"))
                },
                if resolved_b {
                    Ok((vec![b.clone()], ttl))
                } else {
                    Err(anyhow::anyhow!("B failed"))
                },
            ];
            let (flattened, delay) = apply_reverse_discovery_outcomes(&mut entries, &outcomes, now);
            assert_eq!(delay, Duration::from_secs(10));
            reverse_reconcile_and_store(&pool, flattened, now);
            let mut expected = vec![fixed.target.clone()];
            if now < 30_000 {
                expected.push(a.label().to_string());
            }
            if resolved_b {
                expected.push(b.label().to_string());
            } else {
                expected.push(seed_b.target.clone());
                assert!(pool.endpoints().iter().any(|e| Arc::ptr_eq(e, &seed_b)));
            }
            assert_eq!(reverse_targets(&pool), expected);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_ready_changes_publish_once() {
    let targets: Vec<_> = (1..=8).map(|i| format!("http://10.0.0.{i}:8080")).collect();
    let pool = UpstreamEndpointSet::new(
        vec![],
        vec![],
        (0..targets.len())
            .map(|i| DynamicDiscovery {
                base_upstream: format!("upstream-{i}").into(),
                config: reverse_sched_config(10_000, 30_000, 5_000),
            })
            .collect(),
        EndpointLifecycleRuntime::default(),
    );
    let answers = targets.clone();
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(run_reverse_discovery_loop(
        pool.clone(),
        shutdown_rx,
        || 0,
        move |i| {
            std::future::ready(Ok((
                vec![OriginEndpoint::direct(&answers[i])],
                Duration::from_secs(10),
            )))
        },
    ));
    reverse_sched_pump().await;
    assert_eq!(reverse_targets(&pool), targets);
    assert_eq!(pool.publications.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn reverse_discovery_scheduler_withdraws_at_monotonic_deadline() {
    // Three entries share one pool and one published endpoint set: A fails
    // into a 30s hold, B hangs a refresh with a long attempt budget, C has a
    // zero hold. The manual clock is the loop's whole scheduling time base
    // (as monotonic_now_ms is in production); virtual time only fires the
    // Tokio sleeps. A wall clock would not move under paused time, so this
    // test pins the monotonic base: deadlines must expire on schedule.
    let t0 = 1_000_000u64;
    let clock_ms = Arc::new(AtomicU64::new(t0));
    let sched_now = {
        let clock_ms = clock_ms.clone();
        move || clock_ms.load(Ordering::Relaxed)
    };

    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let endpoint_c = OriginEndpoint::direct("http://10.0.0.3:8083");
    let label_a = endpoint_a.label().to_string();
    let label_c = endpoint_c.label().to_string();
    let ttl = Duration::from_secs(10);

    let scripts = vec![
        Arc::new(Mutex::new(VecDeque::from(vec![
            ReverseSchedStub::Ready(Ok((vec![endpoint_a.clone()], ttl))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("a boom"))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("a boom"))),
        ]))),
        Arc::new(Mutex::new(VecDeque::from(vec![ReverseSchedStub::Hang]))),
        Arc::new(Mutex::new(VecDeque::from(vec![
            ReverseSchedStub::Ready(Ok((vec![endpoint_c.clone()], ttl))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("c boom"))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("c boom"))),
            ReverseSchedStub::Ready(Err(anyhow::anyhow!("c boom"))),
        ]))),
    ];

    let pool = UpstreamEndpointSet::new(
        vec![Arc::new(UpstreamEndpoint::new(
            "http://static:8080".to_string(),
        ))],
        vec![
            Arc::new(UpstreamEndpoint::new("upstream-a".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-b".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-c".to_string())),
        ],
        vec![
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-a"),
                config: reverse_sched_config(10_000, 30_000, 5_000),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-b"),
                config: reverse_sched_config(10_000, 30_000, 3_600_000),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-c"),
                config: reverse_sched_config(10_000, 0, 5_000),
            },
        ],
        EndpointLifecycleRuntime::default(),
    );

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(run_reverse_discovery_loop(
        pool.clone(),
        shutdown_rx,
        sched_now,
        reverse_sched_refresh(scripts.clone()),
    ));
    reverse_sched_pump().await;

    // t0: both valid entries publish; B never saw a valid answer, so its
    // seed is retained while its first refresh hangs.
    assert_eq!(
        reverse_targets(&pool),
        vec![
            "http://static:8080".to_string(),
            label_a.clone(),
            "upstream-b".to_string(),
            label_c.clone(),
        ]
    );

    // t0+10s: A fails once (armed to t0+30s, retained); C fails once and its
    // zero hold withdraws on that first failure.
    reverse_sched_advance(&clock_ms, 10_000).await;
    assert_eq!(
        reverse_targets(&pool),
        vec![
            "http://static:8080".to_string(),
            label_a.clone(),
            "upstream-b".to_string(),
        ],
        "zero stale hold withdraws on the first failed refresh while the armed hold retains"
    );

    // t0+20s: A fails again, still retained before the deadline.
    reverse_sched_advance(&clock_ms, 10_000).await;
    assert!(
        reverse_targets(&pool).contains(&label_a),
        "armed hold retains endpoints before the deadline"
    );

    // Just before the deadline A is still retained ...
    reverse_sched_advance(&clock_ms, 9_999).await;
    assert!(
        reverse_targets(&pool).contains(&label_a),
        "armed hold retains endpoints just before the deadline"
    );

    // ... and at the deadline A is withdrawn even though B's refresh is
    // still pending; the static endpoint and B's seed survive.
    reverse_sched_advance(&clock_ms, 1).await;
    assert_eq!(
        reverse_targets(&pool),
        vec!["http://static:8080".to_string(), "upstream-b".to_string(),],
        "armed deadline withdraws the entry while another entry's refresh is still pending"
    );

    // Every scripted attempt ran exactly once: A and C attempts at
    // t0/t0+10s/t0+20s (A's due-hold attempt at t0+30s never polls), C again
    // at t0+30s, and B's single hanging attempt never finished.
    for (index, script) in scripts.iter().enumerate() {
        assert!(
            script.lock().expect("script lock").is_empty(),
            "entry {index} ran exactly its scripted attempts"
        );
    }

    task.abort();
}

/// Unchanged discovery outcomes skip the flatten/reuse-map rebuild and
/// publish; changed outcomes and deadline expiries still publish. Mirrors the
/// `run_reverse_discovery_loop` publish gate (`apply` changed flag plus
/// expired-drain check) with a synthetic clock, observing publication via
/// `Arc` identity of the published pool snapshot.
#[test]
fn reverse_discovery_unchanged_outcomes_skip_pool_rebuild() {
    fn apply_and_maybe_publish(
        pool: &Arc<UpstreamEndpointSet>,
        entries: &mut [ReverseDiscoveryEntry],
        outcomes: Vec<anyhow::Result<(Vec<OriginEndpoint>, Duration)>>,
        now_ms: u64,
    ) -> bool {
        assert_eq!(entries.len(), outcomes.len());
        let mut membership_changed = false;
        for (entry, outcome) in entries.iter_mut().zip(&outcomes) {
            membership_changed |= entry.apply(outcome, now_ms);
        }
        if !membership_changed && !pool.has_expired_draining_at(now_ms) {
            return false;
        }
        let flattened = discovery_origins(entries);
        let combined = pool.reconcile_dynamic_endpoints_at(flattened, now_ms);
        pool.publish_endpoints(combined);
        true
    }

    let fixed = Arc::new(UpstreamEndpoint::new("http://static:8080".to_string()));
    let config = reverse_discovery_config(10_000, 30_000);
    let pool = UpstreamEndpointSet::new(
        vec![fixed.clone()],
        vec![
            Arc::new(UpstreamEndpoint::new("upstream-a".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-b".to_string())),
            Arc::new(UpstreamEndpoint::new("upstream-c".to_string())),
        ],
        vec![
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-a"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-b"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-c"),
                config: config.clone(),
            },
        ],
        EndpointLifecycleRuntime::default(),
    );
    let mut entries = vec![
        reverse_entry("upstream-a", &config),
        reverse_entry("upstream-b", &config),
        reverse_entry("upstream-c", &config),
    ];
    let ttl = Duration::from_secs(300);
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let endpoint_b = OriginEndpoint::direct("http://10.0.0.2:8082");
    let endpoint_c = OriginEndpoint::direct("http://10.0.0.3:8083");
    let label_a = endpoint_a.label().to_string();
    let label_b = endpoint_b.label().to_string();
    let label_c = endpoint_c.label().to_string();

    // Initial valid answers publish the full pool (no drain timeout, so the
    // never-valid seeds leave immediately).
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        0,
    ));
    assert_eq!(
        reverse_targets(&pool),
        vec![
            fixed.target.clone(),
            label_a.clone(),
            label_b.clone(),
            label_c.clone(),
        ]
    );

    // One entry refreshing with the identical set (and the others failing
    // within their unexpired holds) changes only scheduling state: no
    // flatten, reuse-map rebuild or publish happens. Repeat many times to
    // cover the old O(N^2) per-round cost.
    let published = pool.endpoints();
    for now in [10_000, 20_000, 21_000, 22_000, 23_000] {
        let published_now = apply_and_maybe_publish(
            &pool,
            &mut entries,
            vec![
                Ok((vec![endpoint_a.clone()], ttl)),
                Err(anyhow::anyhow!("b boom")),
                Err(anyhow::anyhow!("c boom")),
            ],
            now,
        );
        assert!(
            !published_now,
            "unchanged outcome at {now} must skip publish"
        );
        assert!(
            Arc::ptr_eq(&published, &pool.endpoints()),
            "pool snapshot must stay identical across unchanged rounds"
        );
        assert_eq!(
            reverse_targets(&pool),
            vec![
                fixed.target.clone(),
                label_a.clone(),
                label_b.clone(),
                label_c.clone(),
            ]
        );
    }

    // A changed endpoint set still publishes promptly, reusing the
    // untouched entries' endpoint Arcs and keeping the static endpoint.
    let survivor_b = pool.endpoints()[2].clone();
    let survivor_c = pool.endpoints()[3].clone();
    let endpoint_a2 = OriginEndpoint::direct("http://10.0.0.9:8089");
    let label_a2 = endpoint_a2.label().to_string();
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        24_000,
    ));
    assert!(!Arc::ptr_eq(&published, &pool.endpoints()));
    assert_eq!(
        reverse_targets(&pool),
        vec![
            fixed.target.clone(),
            label_a2.clone(),
            label_b.clone(),
            label_c.clone(),
        ]
    );
    assert!(Arc::ptr_eq(&survivor_b, &pool.endpoints()[2]));
    assert!(Arc::ptr_eq(&survivor_c, &pool.endpoints()[3]));

    // A hold expiry withdraws its entry promptly even while the other
    // entries refresh unchanged. B/C stay valid (identical) so their holds
    // stay unarmed; B then fails once within its hold (no publish) and again
    // past its deadline (publishes the withdrawal).
    assert!(
        !apply_and_maybe_publish(
            &pool,
            &mut entries,
            vec![
                Ok((vec![endpoint_a2.clone()], ttl)),
                Err(anyhow::anyhow!("b boom")),
                Ok((vec![endpoint_c.clone()], ttl)),
            ],
            40_000,
        ),
        "failure within the hold must skip publish"
    );
    let pre_withdraw = pool.endpoints();
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Err(anyhow::anyhow!("b expired")),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        70_001,
    ));
    assert!(!Arc::ptr_eq(&pre_withdraw, &pool.endpoints()));
    let targets = reverse_targets(&pool);
    assert!(
        !targets.contains(&label_b),
        "expired hold withdraws its entry"
    );
    assert!(targets.contains(&fixed.target));
    assert!(targets.contains(&label_a2));
    assert!(targets.contains(&label_c));

    // With a drain timeout, an unchanged outcome still publishes once a
    // draining endpoint reaches its deadline, so expiry is not deferred.
    let drain_lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        drain_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let drain_pool = UpstreamEndpointSet::new(
        vec![fixed.clone()],
        Vec::new(),
        vec![DynamicDiscovery {
            base_upstream: Arc::<str>::from("upstream-a"),
            config: config.clone(),
        }],
        drain_lifecycle,
    );
    let mut drain_entries = vec![reverse_entry("upstream-a", &config)];
    assert!(apply_and_maybe_publish(
        &drain_pool,
        &mut drain_entries,
        vec![Ok((vec![endpoint_a.clone()], ttl))],
        0,
    ));
    assert!(drain_pool.endpoints().iter().any(|e| e.target == label_a));
    // Swap to a new endpoint: the predecessor drains but is retained.
    assert!(apply_and_maybe_publish(
        &drain_pool,
        &mut drain_entries,
        vec![Ok((vec![endpoint_a2.clone()], ttl))],
        1_000,
    ));
    assert!(drain_pool.endpoints().iter().any(|e| e.target == label_a));
    let draining_snapshot = drain_pool.endpoints();
    // Before the drain deadline the identical refresh skips the publish and
    // keeps the draining endpoint.
    assert!(
        !apply_and_maybe_publish(
            &drain_pool,
            &mut drain_entries,
            vec![Ok((vec![endpoint_a2.clone()], ttl))],
            5_000,
        ),
        "unchanged outcome before the drain deadline must skip publish"
    );
    assert!(Arc::ptr_eq(&draining_snapshot, &drain_pool.endpoints()));
    // Past the deadline the same unchanged outcome publishes the removal.
    assert!(apply_and_maybe_publish(
        &drain_pool,
        &mut drain_entries,
        vec![Ok((vec![endpoint_a2.clone()], ttl))],
        11_001,
    ));
    assert!(!Arc::ptr_eq(&draining_snapshot, &drain_pool.endpoints()));
    assert!(!drain_pool.endpoints().iter().any(|e| e.target == label_a));
    assert!(drain_pool.endpoints().iter().any(|e| e.target == label_a2));
    assert!(
        drain_pool
            .endpoints()
            .iter()
            .any(|e| e.target == fixed.target)
    );
}

/// Drain-aware unchanged path stays O(1): with a drain timeout configured and
/// a draining endpoint published, many unchanged outcomes skip the rebuild
/// without scanning the full pool, and the same unchanged outcome still
/// publishes once the cached drain deadline passes. The cached deadline plus
/// the small draining snapshot (refreshed only at publish) are the whole
/// time base for the unchanged-path check.
#[test]
fn reverse_discovery_unchanged_outcomes_skip_scan_with_draining_endpoints() {
    fn apply_and_maybe_publish(
        pool: &Arc<UpstreamEndpointSet>,
        entries: &mut [ReverseDiscoveryEntry],
        outcomes: Vec<anyhow::Result<(Vec<OriginEndpoint>, Duration)>>,
        now_ms: u64,
    ) -> bool {
        assert_eq!(entries.len(), outcomes.len());
        let mut membership_changed = false;
        for (entry, outcome) in entries.iter_mut().zip(&outcomes) {
            membership_changed |= entry.apply(outcome, now_ms);
        }
        if !membership_changed && !pool.has_expired_draining_at(now_ms) {
            return false;
        }
        let flattened = discovery_origins(entries);
        let combined = pool.reconcile_dynamic_endpoints_at(flattened, now_ms);
        pool.publish_endpoints(combined);
        true
    }

    let fixed = Arc::new(UpstreamEndpoint::new("http://static:8080".to_string()));
    let config = reverse_discovery_config(10_000, 30_000);
    let lifecycle = EndpointLifecycleRuntime {
        half_open: Default::default(),
        drain_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let pool = UpstreamEndpointSet::new(
        vec![fixed.clone()],
        Vec::new(),
        vec![
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-a"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-b"),
                config: config.clone(),
            },
            DynamicDiscovery {
                base_upstream: Arc::<str>::from("upstream-c"),
                config: config.clone(),
            },
        ],
        lifecycle,
    );
    let mut entries = vec![
        reverse_entry("upstream-a", &config),
        reverse_entry("upstream-b", &config),
        reverse_entry("upstream-c", &config),
    ];
    let ttl = Duration::from_secs(300);
    let endpoint_a = OriginEndpoint::direct("http://10.0.0.1:8081");
    let endpoint_a2 = OriginEndpoint::direct("http://10.0.0.9:8089");
    let endpoint_b = OriginEndpoint::direct("http://10.0.0.2:8082");
    let endpoint_c = OriginEndpoint::direct("http://10.0.0.3:8083");
    let label_a = endpoint_a.label().to_string();
    let label_a2 = endpoint_a2.label().to_string();
    let label_b = endpoint_b.label().to_string();
    let label_c = endpoint_c.label().to_string();

    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        0,
    ));

    // Swap entry A: the predecessor drains but stays published until its
    // deadline (removed at 1s, 10s timeout => deadline at 11s wall clock).
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        1_000,
    ));
    assert!(pool.endpoints().iter().any(|e| e.target == label_a));
    assert_eq!(pool.draining.load().len(), 1);
    assert_eq!(pool.drain_deadline_min_ms.load(Ordering::Relaxed), 11_000);

    // Many unchanged rounds before the deadline skip the publish entirely:
    // the cached deadline short-circuits without touching the full pool, so
    // per-round cost stays O(1) rather than O(pool) per entry. The published
    // pool and the draining snapshot both keep their Arc identity.
    let published = pool.endpoints();
    let draining = pool.draining.load_full();
    assert!(!pool.has_expired_draining_at(5_000));
    for now in [
        2_000, 3_000, 4_000, 5_000, 6_000, 7_000, 8_000, 9_000, 10_999,
    ] {
        assert!(
            !apply_and_maybe_publish(
                &pool,
                &mut entries,
                vec![
                    Ok((vec![endpoint_a2.clone()], ttl)),
                    Ok((vec![endpoint_b.clone()], ttl)),
                    Ok((vec![endpoint_c.clone()], ttl)),
                ],
                now,
            ),
            "unchanged outcome at {now} must skip publish while drains hold"
        );
        assert!(
            Arc::ptr_eq(&published, &pool.endpoints()),
            "pool snapshot must stay identical across unchanged rounds"
        );
        assert!(
            Arc::ptr_eq(&draining, &pool.draining.load_full()),
            "draining snapshot must stay identical while no publish happens"
        );
        assert_eq!(
            reverse_targets(&pool),
            vec![
                fixed.target.clone(),
                label_a2.clone(),
                label_b.clone(),
                label_c.clone(),
                label_a.clone(),
            ]
        );
    }

    // At the cached deadline the same unchanged outcome expires the drain
    // and publishes its removal promptly.
    assert!(pool.has_expired_draining_at(11_000));
    assert!(apply_and_maybe_publish(
        &pool,
        &mut entries,
        vec![
            Ok((vec![endpoint_a2.clone()], ttl)),
            Ok((vec![endpoint_b.clone()], ttl)),
            Ok((vec![endpoint_c.clone()], ttl)),
        ],
        11_000,
    ));
    assert!(!Arc::ptr_eq(&published, &pool.endpoints()));
    assert!(!pool.endpoints().iter().any(|e| e.target == label_a));
    assert!(pool.endpoints().iter().any(|e| e.target == label_a2));
    assert_eq!(pool.draining.load().len(), 0);
    assert_eq!(pool.drain_deadline_min_ms.load(Ordering::Relaxed), 0);
    assert!(!pool.has_expired_draining_at(11_000));
}
