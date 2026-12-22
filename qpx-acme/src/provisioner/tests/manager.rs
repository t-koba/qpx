use super::*;

#[test]
fn account_for_another_directory_is_rejected() {
    let path = Path::new("account.json");
    let configured = "https://acme.example/directory";
    let stored = |directory: serde_json::Value| serde_json::json!({ "directory": directory });
    assert!(
        ensure_account_directory(
            path,
            configured,
            &stored("https://acme.example/directory/".into())
        )
        .is_ok()
    );
    let error = ensure_account_directory(
        path,
        configured,
        &stored("https://staging.example/directory".into()),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("https://staging.example/directory") && error.contains(configured),
        "{error}"
    );
    assert!(ensure_account_directory(path, configured, &stored(serde_json::Value::Null)).is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn manager_drops_retired_snis_while_account_init_fails() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let retired = "retired.example";
    let fixture = ManagerFixture::new("desired.example");
    let state = Arc::clone(&fixture.state);

    let (cert, key) = test_pair();
    let (cert_path, key_path) = cert_paths_for_sni(&state, retired);
    ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
    write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
    write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();
    assert!(load_cert_into_store(&state, retired).unwrap());
    assert!(state.store.get(retired).is_some());
    #[cfg(feature = "http3")]
    assert!(state.quic_store.get(retired).is_some());

    // A valid pair restored after startup must be loaded even though
    // account init will keep failing; the loader still validates it.
    let desired = "desired.example";
    let (cert_path, key_path) = cert_paths_for_sni(&state, desired);
    ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
    write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
    write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();

    // Nonempty, malformed credentials make account init fail locally, before
    // any ACME client or network access, while retention must still run.
    fs::write(&state.account_path, b"not-json").unwrap();

    let task = tokio::spawn(run_manager(Arc::clone(&state)));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut dropped = false;
    while tokio::time::Instant::now() < deadline {
        let tls_dropped = state.store.get(retired).is_none();
        #[cfg(feature = "http3")]
        let quic_dropped = state.quic_store.get(retired).is_none();
        #[cfg(not(feature = "http3"))]
        let quic_dropped = true;
        if tls_dropped && quic_dropped {
            dropped = true;
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(fs::read(&state.account_path).unwrap(), b"not-json");
    assert!(
        dropped,
        "retired SNI must be dropped while account init fails"
    );
    assert!(
        state.store.get(desired).is_some(),
        "desired pair restored after startup must be reused while account init fails"
    );
    #[cfg(feature = "http3")]
    assert!(state.quic_store.get(desired).is_some());
    assert!(state.store.get(retired).is_none());
    #[cfg(feature = "http3")]
    assert!(state.quic_store.get(retired).is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn manager_loads_due_local_pair_while_account_init_fails() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let desired = "desired.example";
    let fixture = ManagerFixture::new(desired);
    let state = Arc::clone(&fixture.state);

    // A restored, still-valid pair inside its renewal window must be served
    // without an issuance deferral or an available CA account.
    let (cert, key) = backdated_due_pair_for_sni(desired);
    let (cert_path, key_path) = cert_paths_for_sni(&state, desired);
    ensure_dir(cert_path.parent().unwrap(), 0o700).unwrap();
    write_bytes_file(&key_path, key.serialize_pem().as_bytes(), 0o600).unwrap();
    write_bytes_file(&cert_path, cert.pem().as_bytes(), 0o644).unwrap();
    fs::write(&state.account_path, b"not-json").unwrap();

    let task = tokio::spawn(run_manager(Arc::clone(&state)));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut loaded = false;
    while tokio::time::Instant::now() < deadline {
        let tls_loaded = state.store.get(desired).is_some();
        #[cfg(feature = "http3")]
        let quic_loaded = state.quic_store.get(desired).is_some();
        #[cfg(not(feature = "http3"))]
        let quic_loaded = true;
        if tls_loaded && quic_loaded {
            loaded = true;
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(
        loaded,
        "due but valid local pair must be served while account init fails"
    );
    #[cfg(feature = "http3")]
    assert!(state.quic_store.get(desired).is_some());
    {
        let current = deferrals(&state);
        assert!(current.issuance.is_empty());
        assert!(current.failure.is_empty());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn manager_rereads_config_after_account_init_before_issuance() {
    qpx_core::tls::init_rustls_crypto_provider().unwrap();
    let retired = "retired.example";
    let desired = "desired.example";
    let mut fixture = ManagerFixture::new(desired);
    let provider = Arc::new(SwappingConfigProvider {
        initial: Arc::new(manager_config(&fixture.dir, "retired", retired)),
        updated: Arc::new(manager_config(&fixture.dir, "desired", desired)),
        reads: AtomicU64::new(0),
    });
    Arc::get_mut(&mut fixture.state)
        .unwrap()
        .operational_config_provider = provider.clone();
    let state = Arc::clone(&fixture.state);

    // Both pairs are valid and not due, so no issuance can place a CA order.
    for sni in [retired, desired] {
        let (cert, key) = pair_for_sni(sni);
        write_pair_for_sni(&state, sni, &cert, &key);
        assert!(load_cert_into_store(&state, sni).unwrap());
        #[cfg(feature = "http3")]
        assert!(state.quic_store.get(sni).is_some());
    }
    write_offline_account(&state);

    let task = tokio::spawn(run_manager(Arc::clone(&state)));
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            #[cfg(feature = "http3")]
            let quic_retired_dropped = state.quic_store.get(retired).is_none();
            #[cfg(not(feature = "http3"))]
            let quic_retired_dropped = true;
            if state.store.get(retired).is_none()
                && quic_retired_dropped
                && state.store.get(desired).is_some()
                && provider.reads.load(Ordering::SeqCst) >= 2
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(
        observed.is_ok(),
        "post-init pass must re-read config B promptly"
    );
    assert!(state.store.get(retired).is_none());
    #[cfg(feature = "http3")]
    assert!(state.quic_store.get(retired).is_none());
    assert!(state.store.get(desired).is_some());
    assert!(provider.reads.load(Ordering::SeqCst) >= 2);
}
