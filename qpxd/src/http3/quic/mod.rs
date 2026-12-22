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
mod tests;
