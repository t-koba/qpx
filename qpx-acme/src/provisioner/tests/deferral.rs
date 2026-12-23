#[cfg(unix)]
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn failure_deferral_suppresses_new_orders_until_eligible() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let mut fixture = CertFixture::new();
    let healthy = "healthy.example";
    let ca = FakeAcmeCa::start_issuing_for(&fixture.0.certs_dir, healthy);
    fixture.0.directory_url = ca.directory_url.clone();
    let account = ca.account().await;
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    let err = ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || now)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("no http-01 challenge for authorization"),
        "unexpected error: {err:#}"
    );
    assert_eq!(ca.new_order_count(), 1);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((now + FAILURE_BACKOFF_INITIAL, 1))
    );

    // Still deferred: the pass returns without touching the CA.
    ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || {
        now + Duration::from_secs(60)
    })
    .await
    .unwrap();
    assert_eq!(ca.new_order_count(), 1);

    // A different SNI opens its own order. The fake CA issues a certificate
    // for that order's CSR, so this completes a real issuance and installation.
    ensure_certificate_if_eligible(&fixture.0, &account, healthy, || now)
        .await
        .unwrap();
    assert_eq!(ca.new_order_count(), 2);
    assert_eq!(failure_entry(&fixture, healthy), None);
    assert_eq!(failure_entry(&fixture, TEST_SNI).unwrap().1, 1);
    assert!(fixture.0.store.get(TEST_SNI).is_none());
    #[cfg(feature = "http3")]
    assert!(fixture.0.quic_store.get(TEST_SNI).is_none());

    let issued = ca.issued_cert();
    let loaded = fixture
        .0
        .store
        .get(healthy)
        .expect("issued certificate was not installed");
    assert_eq!(
        loaded.cert.len(),
        2,
        "expected the leaf and the CA certificate"
    );
    assert_eq!(loaded.cert[0].as_ref(), issued.der);
    loaded.keys_match().unwrap();
    #[cfg(feature = "http3")]
    {
        let loaded = fixture.0.quic_store.get(healthy).unwrap();
        assert_eq!(loaded.cert[0].as_ref(), issued.der);
        loaded.keys_match().unwrap();
    }
    let (_, cert) = x509_parser::parse_x509_certificate(&issued.der).unwrap();
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert!(
        san.value.general_names.iter().any(|name| matches!(
            name,
            x509_parser::extensions::GeneralName::DNSName("healthy.example")
        )),
        "issued certificate has no SAN for {healthy}"
    );

    // Reuse of the freshly issued pair needs no order; the failing name stays
    // deferred during that same interval.
    ensure_certificate_if_eligible(&fixture.0, &account, healthy, || now)
        .await
        .unwrap();
    ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || {
        now + Duration::from_secs(120)
    })
    .await
    .unwrap();
    assert_eq!(ca.new_order_count(), 2);
    assert_eq!(failure_entry(&fixture, TEST_SNI).unwrap().1, 1);

    // Once the first deadline passes, the same SNI retries with a doubled backoff.
    let retry_at = now + FAILURE_BACKOFF_INITIAL + Duration::from_secs(1);
    ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || retry_at)
        .await
        .unwrap_err();
    assert_eq!(ca.new_order_count(), 3);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((retry_at + 2 * FAILURE_BACKOFF_INITIAL, 2))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn restored_due_pair_is_served_during_failure_backoff() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let mut fixture = CertFixture::new();
    let ca = FakeAcmeCa::start(&fixture.0.certs_dir);
    fixture.0.directory_url = ca.directory_url.clone();
    let account = ca.account().await;
    let now = SystemTime::now();

    let err = ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || now)
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("no http-01 challenge for authorization"),
        "unexpected error: {err:#}"
    );
    let entry = (now + FAILURE_BACKOFF_INITIAL, 1);
    assert_eq!(failure_entry(&fixture, TEST_SNI), Some(entry));
    assert_eq!(ca.new_order_count(), 1);
    fixture.assert_empty();

    // The restored pair is still valid but already due under the configured
    // lead, so ordinary reuse declines it; only the validating loader serves it.
    let (cert, key) = backdated_due_pair();
    fixture.write_pair(&cert, &key);
    assert!(matches!(
        reuse_decision_at(&fixture.0, TEST_SNI, now).unwrap(),
        ReuseDecision::Due
    ));
    fixture.assert_empty();

    ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || {
        now + Duration::from_secs(60)
    })
    .await
    .unwrap();

    let loaded = fixture
        .0
        .store
        .get(TEST_SNI)
        .expect("restored pair was not installed");
    assert_eq!(loaded.cert, vec![cert.der().clone()]);
    loaded.keys_match().unwrap();
    #[cfg(feature = "http3")]
    {
        let loaded = fixture.0.quic_store.get(TEST_SNI).unwrap();
        assert_eq!(loaded.cert, vec![cert.der().clone()]);
        loaded.keys_match().unwrap();
    }
    assert_eq!(failure_entry(&fixture, TEST_SNI), Some(entry));
    assert_eq!(ca.new_order_count(), 1);
}

#[cfg(unix)]
#[test]
fn issuance_deferral_is_bounded_and_recorded_only_for_due_leaves() {
    let fixture = CertFixture::new();
    let (cert, key) = backdated_due_pair();
    fixture.write_pair(&cert, &key);
    let (cert_path, _) = cert_paths_for_sni(&fixture.0, TEST_SNI);
    let (not_before, not_after) = read_leaf_validity(&cert_path).unwrap();
    let receipt = SystemTime::now();
    assert!(not_before <= receipt && receipt < not_after);
    assert!(should_renew_at(not_before, not_after, 30, None, receipt).unwrap());
    assert!(!reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());

    record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, receipt).unwrap();
    // Production clamps the post-issuance deferral before the expiry
    // margin; the fixture's backdated leaf makes that clamp depend on the
    // wall-clock time of day unless the expectation applies it too.
    let expected_deadline =
        (receipt + POST_ISSUANCE_DEFERRAL).min(not_after - POST_ISSUANCE_EXPIRY_MARGIN);
    let deadline = deferral_until(&fixture).expect("deferral recorded after issuance");
    assert_eq!(deadline, expected_deadline);
    assert!(deadline < not_after, "leaf must still be valid at deadline");

    // The bounded deferral suppresses renewal of a usable due pair...
    for at in [receipt, receipt + Duration::from_secs(3600)] {
        assert!(reuse_or_deferred_certificate(&fixture.0, TEST_SNI, at).unwrap());
        assert_eq!(
            fixture.0.store.get(TEST_SNI).unwrap().cert,
            vec![cert.der().clone()]
        );
    }
    // ...but ordinary reuse still declines: the skip comes from the deferral.
    assert!(!reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());

    // At the deadline the deferral is gone: renewal proceeds and the entry is dropped.
    assert!(!reuse_or_deferred_certificate(&fixture.0, TEST_SNI, deadline).unwrap());
    assert!(!deferrals(&fixture.0).issuance_active(TEST_SNI, deadline));
    assert_eq!(deferral_until(&fixture), None);

    // A non-due leaf records no deferral and stays reusable.
    let fixture = CertFixture::new();
    let (cert, key) = test_pair();
    fixture.write_pair(&cert, &key);
    let (cert_path, _) = cert_paths_for_sni(&fixture.0, TEST_SNI);
    let receipt = SystemTime::now();
    record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, receipt).unwrap();
    assert_eq!(deferral_until(&fixture), None);
    assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
    assert!(
        reuse_or_deferred_certificate(&fixture.0, TEST_SNI, receipt + POST_ISSUANCE_DEFERRAL)
            .unwrap()
    );
    assert_eq!(
        fixture.0.store.get(TEST_SNI).unwrap().cert,
        vec![cert.der().clone()]
    );
}

#[cfg(unix)]
#[test]
fn unusable_due_pairs_are_not_suppressed_by_an_active_deferral() {
    let fixture = CertFixture::new();
    let (cert, key) = backdated_due_pair();
    fixture.write_pair(&cert, &key);
    let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
    let receipt = SystemTime::now();
    record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, receipt).unwrap();
    assert!(load_cert_into_store(&fixture.0, TEST_SNI).unwrap());
    let good = fixture.0.store.get(TEST_SNI).unwrap();
    let assert_renewal_required = || {
        assert!(
            !reuse_or_deferred_certificate(&fixture.0, TEST_SNI, receipt).unwrap(),
            "an unusable pair must not be suppressed by the deferral"
        );
        assert!(Arc::ptr_eq(&good, &fixture.0.store.get(TEST_SNI).unwrap()));
    };

    fs::remove_file(&key_path).unwrap();
    assert_renewal_required();
    write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();

    let (_, other_key) = test_pair();
    write_bytes_file(&key_path, other_key.serialize_pem().as_bytes(), 0o600).unwrap();
    assert_renewal_required();

    write_bytes_file(&key_path, b"not a private key", 0o600).unwrap();
    assert_renewal_required();
    write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();

    let future_key = KeyPair::generate().unwrap();
    let mut future_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
    future_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
    fixture.write_pair(
        &future_params.self_signed(&future_key).unwrap(),
        &future_key,
    );
    assert_renewal_required();

    let expired_key = KeyPair::generate().unwrap();
    let mut expired_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    expired_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    fixture.write_pair(
        &expired_params.self_signed(&expired_key).unwrap(),
        &expired_key,
    );
    assert_renewal_required();
}

#[cfg(unix)]
#[test]
fn deferral_deadline_is_capped_before_expiry_and_skipped_when_past() {
    let fixture = CertFixture::new();
    let (cert, key) = backdated_due_pair();
    fixture.write_pair(&cert, &key);
    let (cert_path, _) = cert_paths_for_sni(&fixture.0, TEST_SNI);
    let (_, not_after) = read_leaf_validity(&cert_path).unwrap();

    let almost_expired = not_after - Duration::from_secs(2 * 3600);
    record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, almost_expired).unwrap();
    assert_eq!(
        deferral_until(&fixture),
        Some(not_after - POST_ISSUANCE_EXPIRY_MARGIN)
    );

    fixture
        .0
        .deferrals
        .lock()
        .unwrap()
        .issuance
        .remove(TEST_SNI);
    let too_late = not_after - Duration::from_secs(1800);
    record_issuance_deferral(&fixture.0, TEST_SNI, &cert_path, too_late).unwrap();
    assert_eq!(deferral_until(&fixture), None);
}

#[cfg(unix)]
#[test]
fn manager_pass_delay_wakes_at_earliest_active_deferral() {
    struct Case {
        issuance: &'static [(&'static str, i64)],
        failure: &'static [(&'static str, i64, u32)],
        at: i64,
        expected: Duration,
        sweep: bool,
    }
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let fixture = CertFixture::new();
    let state = &fixture.0;
    let secs = Duration::from_secs;
    let at = |offset: i64| {
        if offset >= 0 {
            now + Duration::from_secs(offset as u64)
        } else {
            now - Duration::from_secs(offset.unsigned_abs())
        }
    };
    let cases = [
        // No deadline: the pass keeps its hourly cadence.
        Case {
            issuance: &[],
            failure: &[],
            at: 0,
            expected: MANAGER_PASS_INTERVAL,
            sweep: false,
        },
        // Issuance deadlines: the earliest one wins.
        Case {
            issuance: &[
                ("long-life.example", 2 * 3600),
                ("soon.example", 30 * 60),
                ("later.example", 5 * 3600),
            ],
            failure: &[],
            at: 0,
            expected: secs(30 * 60),
            sweep: false,
        },
        // A 62-minute expiry-bound deadline seen after the hourly pass leaves one
        // minute: that wakeup must not be replaced by another full hour of sleep.
        Case {
            issuance: &[
                ("long-life.example", 2 * 3600),
                ("soon.example", 62 * 60),
                ("later.example", 5 * 3600),
            ],
            failure: &[],
            at: 61 * 60,
            expected: secs(60),
            sweep: false,
        },
        // A deadline that became due during a pass wakes once with a positive delay.
        Case {
            issuance: &[
                ("long-life.example", 2 * 3600),
                ("soon.example", 0),
                ("later.example", 5 * 3600),
            ],
            failure: &[],
            at: 0,
            expected: MANAGER_WAKEUP_MIN_DELAY,
            sweep: false,
        },
        // An overdue deadline that outlives the pass's sweep wakes once; that pass
        // removes it, so the following delay is back to the hourly interval.
        Case {
            issuance: &[("expired.example", -1)],
            failure: &[],
            at: 0,
            expected: MANAGER_WAKEUP_MIN_DELAY,
            sweep: true,
        },
        // Failure deadlines follow the same earliest-deadline rule.
        Case {
            issuance: &[],
            failure: &[
                ("later.example", 2 * 3600, 1),
                ("soon.example", 30 * 60, 1),
                ("later_still.example", 3 * 3600, 7),
            ],
            at: 0,
            expected: secs(30 * 60),
            sweep: false,
        },
        Case {
            issuance: &[],
            failure: &[
                ("later.example", 2 * 3600, 1),
                ("soon.example", 2 * 3600, 2),
                ("later_still.example", 3 * 3600, 7),
                ("near.example", 5 * 60, 1),
            ],
            at: 0,
            expected: secs(5 * 60),
            sweep: false,
        },
        // A deadline that expired during a pass is due now, not an hour from now.
        Case {
            issuance: &[],
            failure: &[("expired.example", -1, 1)],
            at: 0,
            expected: MANAGER_WAKEUP_MIN_DELAY,
            sweep: false,
        },
        // Expired issuance deadlines keep their existing minimum-wakeup behaviour.
        Case {
            issuance: &[("expired.example", -1)],
            failure: &[("expired.example", -1, 1)],
            at: 0,
            expected: MANAGER_WAKEUP_MIN_DELAY,
            sweep: false,
        },
    ];
    for case in cases {
        {
            let mut current = deferrals(state);
            current.issuance = case
                .issuance
                .iter()
                .map(|&(sni, offset)| (sni.to_string(), at(offset)))
                .collect();
            current.failure = case
                .failure
                .iter()
                .map(|&(sni, offset, streak)| (sni.to_string(), (at(offset), streak)))
                .collect();
        }
        assert_eq!(manager_pass_delay(state, at(case.at)), case.expected);
        if case.sweep {
            deferrals(state).sweep(at(case.at));
            assert_eq!(
                manager_pass_delay(state, at(case.at)),
                MANAGER_PASS_INTERVAL
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn manager_pass_delay_schedules_only_future_ari_deadlines() {
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let fixture = CertFixture::new();
    let state = &fixture.0;
    let past = now - Duration::from_secs(60);

    // A started window is consumed by this pass's renewal attempt; the next
    // poll, not the past window, paces the loop.
    ari(state).record_window(TEST_SNI, past, Duration::from_secs(6 * 3600), now);
    assert_eq!(manager_pass_delay(state, now), MANAGER_PASS_INTERVAL);

    // A suppressed renewal must not turn the pass into a 1 ms spin: the
    // failure backoff deadline paces the retry.
    deferrals(state).record_failure(TEST_SNI, now, Duration::from_secs(300), FAILURE_BACKOFF_MAX);
    assert_eq!(manager_pass_delay(state, now), Duration::from_secs(300));

    // The same holds while a post-issuance deferral keeps the due pair in service.
    deferrals(state).clear_failure(TEST_SNI);
    deferrals(state).record_issuance(TEST_SNI, now + Duration::from_secs(20 * 3600));
    assert_eq!(manager_pass_delay(state, now), MANAGER_PASS_INTERVAL);

    // A future window still wakes the pass at its own time.
    deferrals(state).issuance.remove(TEST_SNI);
    let renew_at = now + Duration::from_secs(600);
    ari(state).record_window(TEST_SNI, renew_at, Duration::from_secs(6 * 3600), now);
    assert_eq!(manager_pass_delay(state, now), Duration::from_secs(600));
}

#[cfg(unix)]
#[test]
fn expired_deferrals_are_swept_even_when_their_sni_is_not_visited() {
    let now = SystemTime::now();
    let fixture = CertFixture::new();
    let state = &fixture.0;
    {
        let mut current = deferrals(state);
        current
            .issuance
            .insert("gone.example".to_string(), now - Duration::from_secs(1));
        current.issuance.insert(
            "active.example".to_string(),
            now + Duration::from_secs(3600),
        );
    }
    deferrals(state).sweep(now);
    let current = deferrals(state);
    assert!(!current.issuance.contains_key("gone.example"));
    assert_eq!(
        current.issuance.get("active.example"),
        Some(&(now + Duration::from_secs(3600)))
    );
}

#[cfg(unix)]
#[test]
fn failure_deferral_uses_configured_backoff_bounds() {
    let mut fixture = CertFixture::new();
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    // Simulate config-resolved bounds: init() copies the effective
    // AcmeConfig durations onto the runtime, and the deferral deadline
    // must follow the configured initial rather than the default hour.
    let configured_initial = Duration::from_secs(60);
    let configured_max = Duration::from_secs(120);
    fixture.0.failure_backoff_initial = configured_initial;
    fixture.0.failure_backoff_max = configured_max;
    let state = &fixture.0;
    record_failure(state, TEST_SNI, now);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((now + configured_initial, 1))
    );
    record_failure(state, TEST_SNI, now + configured_initial);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((now + configured_initial + configured_max, 2))
    );
}

#[cfg(unix)]
#[test]
fn failure_deferrals_are_per_sni_and_cleared() {
    let fixture = CertFixture::new();
    let state = &fixture.0;
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let other = "other.example";

    assert!(!deferrals(state).failure_active(TEST_SNI, now));
    record_failure(state, "ACME.Example", now);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((now + FAILURE_BACKOFF_INITIAL, 1))
    );
    assert!(deferrals(state).failure_active(TEST_SNI, now + Duration::from_secs(1)));
    assert!(!deferrals(state).failure_active(TEST_SNI, now + FAILURE_BACKOFF_INITIAL));
    assert!(!deferrals(state).failure_active(other, now));

    record_failure(state, TEST_SNI, now + FAILURE_BACKOFF_INITIAL);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((now + 3 * FAILURE_BACKOFF_INITIAL, 2))
    );
    record_failure(state, other, now);
    assert_eq!(
        failure_entry(&fixture, other),
        Some((now + FAILURE_BACKOFF_INITIAL, 1))
    );

    deferrals(state).clear_failure(TEST_SNI);
    assert_eq!(failure_entry(&fixture, TEST_SNI), None);
    assert!(deferrals(state).failure_active(other, now));

    {
        let mut current = deferrals(state);
        current
            .failure
            .insert("saturated.example".to_string(), (now, u32::MAX));
    }
    record_failure(state, "saturated.example", now);
    assert_eq!(
        failure_entry(&fixture, "saturated.example"),
        Some((now + FAILURE_BACKOFF_MAX, u32::MAX))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn local_reuse_clears_failure_deferral_within_and_after_backoff() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    for offset in [
        Duration::from_secs(60),
        FAILURE_BACKOFF_INITIAL + Duration::from_secs(1),
    ] {
        let fixture = CertFixture::new();
        let (cert, key) = test_pair();
        fixture.write_pair(&cert, &key);
        write_offline_account(&fixture.0);
        let account = load_or_create_account(&fixture.0).await.unwrap();
        record_failure(&fixture.0, TEST_SNI, now);
        let at = now + offset;
        assert_eq!(
            deferrals(&fixture.0).failure_active(TEST_SNI, at),
            offset < FAILURE_BACKOFF_INITIAL
        );
        assert!(fixture.0.store.get(TEST_SNI).is_none());

        // Offline account: success proves no CA order was attempted.
        ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, || at)
            .await
            .unwrap();

        assert!(fixture.0.store.get(TEST_SNI).is_some());
        assert_eq!(failure_entry(&fixture, TEST_SNI), None);
    }
}

#[cfg(unix)]
#[test]
fn failure_deferrals_drop_retired_snis() {
    let fixture = CertFixture::new();
    let desired: HashSet<String> = ["desired.example".to_string()].into_iter().collect();
    {
        let mut current = deferrals(&fixture.0);
        current
            .failure
            .insert("desired.example".to_string(), (UNIX_EPOCH, 1));
        current
            .failure
            .insert("retired.example".to_string(), (UNIX_EPOCH, 3));
    }
    deferrals(&fixture.0).retain_desired(&desired);
    let current = deferrals(&fixture.0);
    assert_eq!(
        current.failure.get("desired.example"),
        Some(&(UNIX_EPOCH, 1))
    );
    assert!(!current.failure.contains_key("retired.example"));
}

#[cfg(unix)]
#[tokio::test]
async fn failure_backoff_starts_at_failure_completion_not_pass_start() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let mut fixture = CertFixture::new();
    let ca = FakeAcmeCa::start(&fixture.0.certs_dir);
    fixture.0.directory_url = ca.directory_url.clone();
    let account = ca.account().await;
    let pass_start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let eligibility = pass_start + Duration::from_secs(60);
    let ca_work = Duration::from_secs(90);
    let completion = eligibility + ca_work;
    let reads = std::cell::Cell::new(0usize);
    // Reads in order: local reuse, per-SNI eligibility, failure completion.
    // The last two must differ or this test cannot detect a deadline dated
    // at eligibility time instead of completion time.
    let clock = || {
        let read = reads.get();
        reads.set(read + 1);
        match read {
            0 => pass_start,
            1 => eligibility,
            _ => completion,
        }
    };

    ensure_certificate_if_eligible(&fixture.0, &account, TEST_SNI, clock)
        .await
        .unwrap_err();

    assert_eq!(reads.get(), 3);
    assert_eq!(
        failure_entry(&fixture, TEST_SNI),
        Some((completion + FAILURE_BACKOFF_INITIAL, 1)),
        "deadline must start when the failing CA attempt completes"
    );
}
