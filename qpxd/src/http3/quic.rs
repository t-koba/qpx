use crate::runtime::H3ChannelLimits;
use anyhow::{Result, anyhow};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_core::tls::UpstreamCertificateInfo;
#[cfg(feature = "tls-rustls")]
use qpx_core::tls::extract_upstream_certificate_info;
#[cfg(feature = "http3")]
use quinn::crypto::rustls::QuicClientConfig;
use quinn::crypto::rustls::QuicServerConfig;
#[cfg(feature = "http3")]
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(feature = "http3")]
pub(crate) fn upstream_client_bind_addr(remote_addr: SocketAddr) -> SocketAddr {
    if remote_addr.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
    }
}

#[cfg(feature = "http3")]
pub(crate) fn build_h3_client_config(
    verify_upstream: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<quinn::ClientConfig> {
    let mut client_cert_chain = None;
    let mut client_key = None;
    #[cfg(feature = "tls-rustls")]
    if let Some(client_auth) = trust.and_then(CompiledUpstreamTlsTrust::client_auth) {
        client_cert_chain = Some(qpx_core::tls::load_cert_chain(client_auth.cert_path())?);
        client_key = Some(qpx_core::tls::load_private_key(client_auth.key_path())?);
    }
    let mut tls = (*qpx_core::tls::build_client_config(
        None,
        client_cert_chain,
        client_key,
        !verify_upstream,
    )?)
    .clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls)
        .map_err(|_| anyhow!("failed to build upstream HTTP/3 client crypto"))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_crypto)))
}

#[cfg(feature = "http3")]
pub(crate) fn extract_h3_connection_certificate_info(
    connection: &quinn::Connection,
) -> UpstreamCertificateInfo {
    #[cfg(feature = "tls-rustls")]
    {
        connection
            .peer_identity()
            .and_then(|identity| {
                identity
                    .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                    .ok()
            })
            .and_then(|certs| {
                certs
                    .first()
                    .map(|cert| extract_upstream_certificate_info(Some(cert.as_ref())))
            })
            .unwrap_or_default()
    }
    #[cfg(not(feature = "tls-rustls"))]
    {
        let _ = connection;
        UpstreamCertificateInfo::default()
    }
}

#[cfg(feature = "http3")]
pub(crate) fn enforce_h3_connection_trust(
    connection: &quinn::Connection,
    peer_name: &str,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<()> {
    let Some(trust) = trust else {
        return Ok(());
    };
    #[cfg(feature = "tls-rustls")]
    {
        let cert = extract_h3_connection_certificate_info(connection);
        trust.validate_certificate(peer_name, &cert)?;
        Ok(())
    }
    #[cfg(not(feature = "tls-rustls"))]
    {
        let _ = (connection, peer_name, trust);
        Err(anyhow!(
            "HTTP/3 upstream TLS trust enforcement requires the tls-rustls backend"
        ))
    }
}

// These are the exact values passed to quinn; its transport fields are private.
fn h3_flow_control_windows(
    limits: &H3ChannelLimits,
) -> Result<(quinn::VarInt, quinn::VarInt, u64)> {
    Ok((
        quinn::VarInt::from_u64(limits.stream_receive_window_bytes)?,
        quinn::VarInt::from_u64(limits.connection_receive_window_bytes)?,
        limits.send_window_bytes,
    ))
}

// Matches the bounded decode/admission budget in qpx-h3; the standard H3
// scheduler and QUIC stream credit use the same pending allowance.
const H3_PENDING_REQUEST_FACTOR: usize = 4;

pub(crate) fn h3_pending_request_budget(active_requests: usize) -> usize {
    active_requests
        .max(1)
        .saturating_mul(H3_PENDING_REQUEST_FACTOR)
        .max(1)
}

fn h3_bidi_stream_limit(configured: usize) -> u32 {
    let active_requests = configured.max(1);
    let total_streams = active_requests.saturating_add(h3_pending_request_budget(active_requests));
    u32::try_from(total_streams).unwrap_or(u32::MAX).max(1)
}

fn configure_h3_server_tls(mut tls: quinn::rustls::ServerConfig) -> quinn::rustls::ServerConfig {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // Disable 0-RTT by default to avoid replay risks on non-idempotent requests.
    tls.max_early_data_size = 0;
    tls
}

#[cfg(feature = "http3-qlog")]
static H3_QLOG_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Opt-in proxy-side QUIC qlog directory. Only read when the `http3-qlog`
/// cargo feature is enabled; empty or unset means no capture.
#[cfg(feature = "http3-qlog")]
fn h3_qlog_dir() -> Option<String> {
    match std::env::var("QPX_QLOG_DIR") {
        Ok(dir) if !dir.trim().is_empty() => Some(dir),
        _ => None,
    }
}

#[cfg(feature = "http3-qlog")]
fn create_h3_qlog_file(dir: &str) -> Result<(std::fs::File, std::path::PathBuf)> {
    // Never include absolute local paths in errors: callers log only this
    // sanitized message, so runner JSON and warnings stay path-free.
    std::fs::create_dir_all(dir).map_err(|e| anyhow!("failed to create qlog directory: {e}"))?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for _ in 0..100 {
        let seq = H3_QLOG_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("qpx-h3-{pid}-{nanos}-{seq}.sqlog");
        let path = std::path::Path::new(dir).join(&name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(anyhow!("failed to create qlog file: {e}"));
            }
        }
    }
    Err(anyhow!("failed to allocate unique qlog filename"))
}

/// Attach opt-in server-side qlog capture to the QUIC transport. Failures only
/// warn and never alter proxy traffic behavior. Warning text never includes
/// local paths so logs stay free of absolute runner directories.
#[cfg(feature = "http3-qlog")]
fn apply_h3_server_qlog(transport: &mut quinn::TransportConfig, dir: &str) {
    let (file, path) = match create_h3_qlog_file(dir) {
        Ok(created) => created,
        Err(e) => {
            tracing::warn!(error = %e, "HTTP/3 qlog capture disabled");
            return;
        }
    };
    let mut config = quinn::QlogConfig::default();
    config
        .writer(Box::new(file))
        .title(Some("qpx h3 server".to_string()));
    match config.into_stream() {
        Some(stream) => {
            transport.qlog_stream(Some(stream));
        }
        None => {
            // Quinn initialization failed after the file was created: remove
            // the empty/partial file best-effort so the harness does not
            // report it as a successful trace.
            let _ = std::fs::remove_file(&path);
            tracing::warn!("HTTP/3 qlog capture disabled: failed to initialize qlog stream");
        }
    }
}

pub(crate) fn build_h3_server_config_from_tls(
    tls: quinn::rustls::ServerConfig,
    limits: &H3ChannelLimits,
) -> Result<quinn::ServerConfig> {
    #[cfg(feature = "http3-qlog")]
    let qlog_dir = h3_qlog_dir();
    #[cfg(not(feature = "http3-qlog"))]
    let qlog_dir: Option<String> = None;
    build_h3_server_config_from_tls_with_qlog_dir(tls, limits, qlog_dir.as_deref())
}

fn build_h3_server_config_from_tls_with_qlog_dir(
    tls: quinn::rustls::ServerConfig,
    limits: &H3ChannelLimits,
    qlog_dir: Option<&str>,
) -> Result<quinn::ServerConfig> {
    let (stream_receive, connection_receive, send) = h3_flow_control_windows(limits)?;
    let max_uni_streams = u32::try_from(limits.max_uni_streams)
        .map_err(|_| anyhow!("runtime.h3_max_uni_streams exceeds the QUIC API stream bound"))?;
    let tls = configure_h3_server_tls(tls);

    let quic_crypto = QuicServerConfig::try_from(tls)
        .map_err(|_| anyhow!("failed to build QUIC server crypto"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    {
        let transport = Arc::get_mut(&mut server_config.transport)
            .ok_or_else(|| anyhow!("failed to configure QUIC transport"))?;
        transport.max_concurrent_bidi_streams(
            h3_bidi_stream_limit(limits.max_h3_streams_per_connection).into(),
        );
        transport.max_concurrent_uni_streams(max_uni_streams.into());
        transport.stream_receive_window(stream_receive);
        transport.receive_window(connection_receive);
        transport.send_window(send);
        #[cfg(feature = "http3-qlog")]
        if let Some(dir) = qlog_dir {
            apply_h3_server_qlog(transport, dir);
        }
        #[cfg(not(feature = "http3-qlog"))]
        let _ = qlog_dir;
    }
    // Quinn enables client address migration by default; the configured value preserves the product's chosen posture.
    server_config.migration(limits.allow_connection_migration);
    Ok(server_config)
}

#[cfg(test)]
mod tests {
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
            let (stream, connection, send) =
                h3_flow_control_windows(&plan.limits.h3).expect("windows");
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
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        cert.signing_key.serialize_der(),
                    )),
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
        let server =
            build_h3_server_config_from_tls(test_h3_server_tls_config()?, &plan.limits.h3)?;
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
}
