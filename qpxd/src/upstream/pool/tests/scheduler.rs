use super::*;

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
