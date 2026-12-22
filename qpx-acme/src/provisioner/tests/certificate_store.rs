use super::*;

#[cfg(unix)]
#[test]
fn matching_not_due_pair_is_loaded_and_reused() {
    let fixture = CertFixture::new();
    let (cert, key) = test_pair();
    fixture.write_pair(&cert, &key);
    assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
    let loaded = fixture.0.store.get(TEST_SNI).unwrap();
    assert_eq!(loaded.cert, vec![cert.der().clone()]);
    loaded.keys_match().unwrap();
    #[cfg(feature = "http3")]
    {
        let loaded = fixture.0.quic_store.get(TEST_SNI).unwrap();
        assert_eq!(loaded.cert, vec![cert.der().clone()]);
        loaded.keys_match().unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
        assert_eq!(
            fs::metadata(cert_path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::metadata(key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(unix)]
#[test]
fn key_only_replacement_is_rejected_and_requests_renewal_without_publication() {
    let fixture = CertFixture::new();
    let (cert, key) = test_pair();
    fixture.write_pair(&cert, &key);
    let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
    let (not_before, not_after) = read_leaf_validity(&cert_path).unwrap();
    assert!(!should_renew(not_before, not_after, 30).unwrap());
    let (replacement_cert, replacement_key) = test_pair();
    // Simulate interruption after key.pem is replaced but before cert.pem is written.
    write_bytes_file(&key_path, replacement_key.serialize_pem().as_bytes(), 0o600).unwrap();
    let err = load_cert_into_store(&fixture.0, TEST_SNI).unwrap_err();
    assert!(format!("{err:#}").contains("certificate/key pair"));
    fixture.assert_empty();
    // This is the decision used by ensure: only Ok(true) avoids renewal.
    assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).is_err());
    fixture.assert_empty();

    // Completing/retrying issuance repairs the persisted pair and permits reuse.
    fixture.write_pair(&replacement_cert, &replacement_key);
    assert!(reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
    assert_eq!(
        fixture.0.store.get(TEST_SNI).unwrap().cert,
        vec![replacement_cert.der().clone()]
    );
}

#[cfg(unix)]
#[test]
fn invalid_persisted_material_preserves_last_known_good_stores() {
    let fixture = CertFixture::new();
    let (cert, key) = test_pair();
    fixture.write_pair(&cert, &key);
    assert!(load_cert_into_store(&fixture.0, TEST_SNI).unwrap());
    let good = fixture.0.store.get(TEST_SNI).unwrap();
    #[cfg(feature = "http3")]
    let quic_good = fixture.0.quic_store.get(TEST_SNI).unwrap();
    let (_, key_path) = cert_paths_for_sni(&fixture.0, TEST_SNI);
    let assert_rejected = || {
        assert!(!matches!(
            load_cert_into_store(&fixture.0, TEST_SNI),
            Ok(true)
        ));
        assert!(!matches!(
            reuse_existing_certificate(&fixture.0, TEST_SNI),
            Ok(true)
        ));
        assert!(Arc::ptr_eq(&good, &fixture.0.store.get(TEST_SNI).unwrap()));
        #[cfg(feature = "http3")]
        assert!(Arc::ptr_eq(
            &quic_good,
            &fixture.0.quic_store.get(TEST_SNI).unwrap()
        ));
    };
    let replacement_key = KeyPair::generate().unwrap();
    for contents in [
        Some(replacement_key.serialize_pem()),
        Some("invalid key".to_string()),
        None,
    ] {
        match contents {
            Some(contents) => write_bytes_file(&key_path, contents.as_bytes(), 0o600).unwrap(),
            None => fs::remove_file(&key_path).unwrap(),
        }
        assert_rejected();
    }
    // A directory causes a deterministic read failure even when tests run as root.
    fs::create_dir(&key_path).unwrap();
    assert_rejected();
}

#[cfg(unix)]
#[test]
fn future_dated_certificate_is_neither_reused_nor_loaded() {
    let fixture = CertFixture::new();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2099, 1, 1);
    params.not_after = rcgen::date_time_ymd(2100, 1, 1);
    fixture.write_pair(&params.self_signed(&key).unwrap(), &key);
    let checks: [fn(&AcmeRuntime, &str) -> Result<bool>; 2] =
        [load_cert_into_store, reuse_existing_certificate];
    for check in checks {
        assert!(!matches!(check(&fixture.0, TEST_SNI), Ok(true)));
        fixture.assert_empty();
    }
}

#[cfg(unix)]
#[test]
fn installed_chain_controls_certificate_validity() {
    let fixture = CertFixture::new();
    let key = KeyPair::generate().unwrap();
    let mut valid_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    valid_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
    fixture.write_pair(&valid_params.self_signed(&key).unwrap(), &key);

    let mut future_params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    future_params.not_before = rcgen::date_time_ymd(2099, 1, 1);
    future_params.not_after = rcgen::date_time_ymd(2100, 1, 1);
    let future = future_params.self_signed(&key).unwrap();
    let chain = vec![CertificateDer::from(future.der().to_vec())];

    assert!(!matches!(
        load_cert_into_store_from_chain(&fixture.0, TEST_SNI, chain),
        Ok(true)
    ));
    fixture.assert_empty();
}

#[cfg(unix)]
#[test]
fn expired_or_missing_certificate_is_neither_reused_nor_loaded() {
    let fixture = CertFixture::new();
    assert!(!reuse_existing_certificate(&fixture.0, TEST_SNI).unwrap());
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    params.not_after = rcgen::date_time_ymd(2000, 1, 1);
    fixture.write_pair(&params.self_signed(&key).unwrap(), &key);
    let checks: [fn(&AcmeRuntime, &str) -> Result<bool>; 2] =
        [load_cert_into_store, reuse_existing_certificate];
    for check in checks {
        assert!(!matches!(check(&fixture.0, TEST_SNI), Ok(true)));
        fixture.assert_empty();
    }
}

#[cfg(unix)]
#[test]
fn certificate_due_for_renewal_is_still_loaded_into_store() {
    let mut fixture = CertFixture::new();
    fixture.0.renew_before_days = 40_000;
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![TEST_SNI.to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2030, 1, 1);
    fixture.write_pair(&params.self_signed(&key).unwrap(), &key);
    let (not_before, not_after) =
        read_leaf_validity(&cert_paths_for_sni(&fixture.0, TEST_SNI).0).unwrap();
    assert!(should_renew(not_before, not_after, fixture.0.renew_before_days).unwrap());
    assert!(load_cert_into_store(&fixture.0, TEST_SNI).unwrap());
}

/// The ACME material is written through the secure file path, and
/// Windows gives that path owner-only semantics: the material is
/// written, and only the owner can read it.
#[cfg(windows)]
#[test]
fn secure_file_output_writes_the_material_on_windows() {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "qpx-acme-secure-{}-{}-{}.pem",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&path);
    write_bytes_file(&path, b"synthetic-acme-contents", 0o600)
        .expect("the ACME material must be written through the secure file path");
    assert_eq!(
        fs::read(&path).expect("read the ACME material"),
        b"synthetic-acme-contents"
    );
    let _ = fs::remove_file(&path);
}

/// A platform without owner-only semantics has no secure file, so the
/// ACME material must fail closed and leave no output file behind.
#[cfg(not(any(unix, windows)))]
#[test]
fn secure_file_output_fails_closed_without_owner_only_semantics() {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "qpx-acme-unsupported-{}-{}-{}.pem",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&path);
    let err = write_bytes_file(&path, b"synthetic-acme-contents", 0o600).unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains(
            "secure file creation is not supported on this platform without owner-only file permissions"
        ),
        "ACME secure file output must fail closed without owner-only semantics: {message}"
    );
    assert!(
        !path.exists(),
        "ACME secure file output must not create output without owner-only semantics"
    );
    let _ = fs::remove_file(&path);
}

#[cfg(unix)]
#[test]
fn cert_stores_drop_entries_outside_desired_snis() {
    let fixture = CertFixture::new();
    let (cert, key) = test_pair();
    fixture.write_pair(&cert, &key);
    load_cert_into_store(&fixture.0, TEST_SNI).unwrap();

    let retired = "retired.example";
    let (retired_cert, retired_key) = test_pair();
    let (cert_path, key_path) = cert_paths_for_sni(&fixture.0, retired);
    ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
    write_bytes_file(&key_path, retired_key.serialize_pem().as_bytes(), 0o600).unwrap();
    write_bytes_file(&cert_path, retired_cert.pem().as_bytes(), 0o644).unwrap();
    load_cert_into_store(&fixture.0, retired).unwrap();

    assert!(fixture.0.store.get(TEST_SNI).is_some());
    assert!(fixture.0.store.get(retired).is_some());
    #[cfg(feature = "http3")]
    {
        assert!(fixture.0.quic_store.get(TEST_SNI).is_some());
        assert!(fixture.0.quic_store.get(retired).is_some());
    }

    let desired: HashSet<String> = [TEST_SNI.to_string()].into_iter().collect();
    fixture.0.store.retain_snis(&desired);
    #[cfg(feature = "http3")]
    fixture.0.quic_store.retain_snis(&desired);

    assert!(fixture.0.store.get(TEST_SNI).is_some());
    assert!(fixture.0.store.get(retired).is_none());
    #[cfg(feature = "http3")]
    {
        assert!(fixture.0.quic_store.get(TEST_SNI).is_some());
        assert!(fixture.0.quic_store.get(retired).is_none());
    }
}
