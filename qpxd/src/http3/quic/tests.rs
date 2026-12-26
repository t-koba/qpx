use super::*;

#[test]
fn h3_quic_windows_follow_compiled_runtime_defaults_and_overrides() {
    for (runtime_yaml, expected) in [
        (
            "{}".to_string(),
            (1024 * 1024, 4 * 1024 * 1024, 4 * 1024 * 1024),
        ),
        (
            format!(
                "h3_stream_receive_window_bytes: {}\nh3_connection_receive_window_bytes: {}\nh3_send_window_bytes: {}",
                u64::from(u32::MAX) + 1,
                quinn::VarInt::MAX.into_inner(),
                u64::MAX
            ),
            (
                u64::from(u32::MAX) + 1,
                quinn::VarInt::MAX.into_inner(),
                u64::MAX,
            ),
        ),
    ] {
        let mut config: qpx_core::config::Config =
            serde_yaml::from_str("edges: []").expect("config");
        config.runtime = serde_yaml::from_str(&runtime_yaml).expect("runtime settings");
        let plan = crate::runtime::RuntimeState::compile_plan(config).expect("compile plan");
        let (stream, connection, send) = h3_flow_control_windows(&plan.limits.h3).expect("windows");
        assert_eq!(
            (stream.into_inner(), connection.into_inner(), send),
            expected
        );

        // Invalid receive credit must fail conversion, not be clamped.
        for invalid in [quinn::VarInt::MAX.into_inner() + 1, u64::MAX] {
            let mut limits = plan.limits.h3;
            limits.stream_receive_window_bytes = invalid;
            assert!(h3_flow_control_windows(&limits).is_err());
            limits = plan.limits.h3;
            limits.connection_receive_window_bytes = invalid;
            assert!(h3_flow_control_windows(&limits).is_err());
        }
    }
}

fn test_h3_server_tls_config() -> Result<quinn::rustls::ServerConfig> {
    use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let provider = quinn::rustls::crypto::aws_lc_rs::default_provider();
    Ok(
        quinn::rustls::ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
            )?,
    )
}

#[test]
fn h3_server_tls_config_disables_early_data() -> Result<()> {
    let mut tls = test_h3_server_tls_config()?;
    tls.max_early_data_size = 1024;
    let tls = configure_h3_server_tls(tls);
    assert_eq!(
        tls.max_early_data_size, 0,
        "QUIC server TLS config must keep RFC 8470 early data disabled"
    );
    Ok(())
}

#[cfg(feature = "http3-qlog")]
#[test]
fn h3_server_config_without_connections_writes_only_qlog_header() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config: qpx_core::config::Config = serde_yaml::from_str("edges: []")?;
    let plan = crate::runtime::RuntimeState::compile_plan(config)?;
    let _server = build_h3_server_config_from_tls_with_qlog_dir(
        test_h3_server_tls_config()?,
        &plan.limits.h3,
        Some(dir.path().to_str().expect("temporary path is UTF-8")),
    )?;

    let paths = std::fs::read_dir(dir.path())?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(
        paths.len(),
        1,
        "server configuration should create one qlog"
    );
    let qlog = std::fs::read_to_string(&paths[0])?;
    let records: Vec<_> = qlog
        .split('\u{1e}')
        .filter(|record| !record.trim().is_empty())
        .collect();
    assert_eq!(records.len(), 1, "no connection means no event records");
    let header: serde_json::Value = serde_json::from_str(records[0])?;
    assert_eq!(header["qlog_format"], "JSON-SEQ");
    assert!(header.get("time").is_none());
    Ok(())
}

#[test]
fn h3_server_config_applies_compiled_runtime_window_overrides() -> Result<()> {
    let mut config: qpx_core::config::Config = serde_yaml::from_str("edges: []")?;
    config.runtime = serde_yaml::from_str(
        "h3_stream_receive_window_bytes: 123\nh3_connection_receive_window_bytes: 234\nh3_send_window_bytes: 345\nh3_max_uni_streams: 789\nh3_allow_connection_migration: true",
    )?;
    let plan = crate::runtime::RuntimeState::compile_plan(config)?;
    assert!(plan.limits.h3.allow_connection_migration);
    // Quinn exposes no migration getter: read the configured flag from the
    // ServerConfig Debug output and the window fields from TransportConfig.
    let server = build_h3_server_config_from_tls(test_h3_server_tls_config()?, &plan.limits.h3)?;
    assert!(
        format!("{server:?}").contains("migration: true"),
        "constructed ServerConfig did not apply migration=true: {server:?}"
    );

    // Quinn has no public getters for these fields; inspect the transport object
    // returned by the production builder rather than only testing its inputs.
    let transport = format!("{:?}", server.transport);
    for (field, value) in [
        ("stream_receive_window", 123_u64),
        ("receive_window", 234_u64),
        ("send_window", 345_u64),
        ("max_concurrent_uni_streams", 789_u64),
    ] {
        assert!(
            transport.contains(&format!("{field}: {value},")),
            "constructed transport did not apply {field}={value}: {transport}"
        );
    }

    let default_config: qpx_core::config::Config = serde_yaml::from_str("edges: []")?;
    let default_plan = crate::runtime::RuntimeState::compile_plan(default_config)?;
    let default_server =
        build_h3_server_config_from_tls(test_h3_server_tls_config()?, &default_plan.limits.h3)?;
    assert!(
        format!("{default_server:?}").contains("migration: false"),
        "default ServerConfig did not keep migration disabled: {default_server:?}"
    );
    Ok(())
}

#[test]
fn h3_bidi_stream_credit_covers_active_and_bounded_pending_requests() {
    assert_eq!(h3_pending_request_budget(1), 4);
    assert_eq!(h3_bidi_stream_limit(0), 5);
    assert_eq!(h3_bidi_stream_limit(1), 5);
    assert_eq!(h3_bidi_stream_limit(17), 85);
    assert_eq!(h3_bidi_stream_limit(usize::MAX), u32::MAX);
    if let Ok(over_u32) = usize::try_from(u64::from(u32::MAX) + 1) {
        assert_eq!(h3_bidi_stream_limit(over_u32), u32::MAX);
    }
}

#[tokio::test]
async fn upstream_dial_skips_a_quic_peer_that_never_sends_settings() -> Result<()> {
    use tokio::time::{Duration, Instant};

    qpx_core::tls::init_rustls_crypto_provider()?;
    let tls = configure_h3_server_tls(test_h3_server_tls_config()?);
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    let bind = SocketAddr::from(([127, 0, 0, 1], 0));
    let stalled = quinn::Endpoint::server(config.clone(), bind)?;
    let ready = quinn::Endpoint::server(config, bind)?;
    let addresses = [stalled.local_addr()?, ready.local_addr()?];
    let peers = async {
        let first = stalled.accept().await.unwrap().await?;
        let _client_control = first.accept_uni().await?;
        let second = ready.accept().await.unwrap().await?;
        let mut control = second.open_uni().await?;
        // Control stream type, SETTINGS frame, empty payload.
        control.write_all(&[0, 4, 0]).await?;
        Ok::<_, anyhow::Error>((first, second, control))
    };
    let dial = dial_h3_session(
        Some(&addresses),
        "unused.invalid:443",
        "localhost",
        false,
        None,
        Default::default(),
        Instant::now() + Duration::from_secs(5),
    );
    let (_peers, (_session, connection)) = tokio::try_join!(peers, dial)?;
    assert_eq!(connection.remote_address(), addresses[1]);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn h3_dial_phases_share_one_absolute_deadline() {
    use super::dial::h3_dial_phase;
    use tokio::time::{Duration, Instant};
    let started = Instant::now();
    let deadline = started + Duration::from_millis(100);
    // The DNS phase consumes 70ms of the shared deadline through the
    // same helper the real dial uses.
    h3_dial_phase(deadline, "dns timed out", async {
        tokio::time::sleep(Duration::from_millis(70)).await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect("dns phase within deadline");
    assert_eq!(started.elapsed(), Duration::from_millis(70));
    // The handshake phase needs 50ms but only the remaining 30ms is
    // available: it must time out at the shared deadline, not run to
    // 120ms on a fresh budget.
    let err = h3_dial_phase(deadline, "connect timed out", async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect_err("handshake phase must share the remaining budget");
    assert_eq!(err.to_string(), "connect timed out");
    assert_eq!(started.elapsed(), Duration::from_millis(100));
    // With the deadline spent, the setup phase fails immediately
    // without running its future.
    let err = h3_dial_phase(deadline, "setup timed out", async {
        Ok::<(), std::io::Error>(())
    })
    .await
    .expect_err("setup phase must not start past the shared deadline");
    assert_eq!(err.to_string(), "setup timed out");
}
