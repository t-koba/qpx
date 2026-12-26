use super::{build_h3_client_config, enforce_h3_connection_trust, upstream_client_bind_addr};
use anyhow::{Result, anyhow};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_h3::{ClientSession, Settings};
use std::net::SocketAddr;
use tokio::net::{ToSocketAddrs, lookup_host};
use tokio::time::{Instant, timeout_at};

/// Race through peer SETTINGS, not just QUIC. A stalled control stream on
/// the first address must not prevent another address serving the request.
pub(crate) async fn dial_h3_session(
    pinned: Option<&[SocketAddr]>,
    authority: impl ToSocketAddrs,
    server_name: &str,
    verify: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
    settings: Settings,
    deadline: Instant,
) -> Result<(ClientSession, quinn::Connection)> {
    let addresses = match pinned {
        Some(addrs) => addrs.to_vec(),
        None => h3_dial_phase(
            deadline,
            "HTTP/3 upstream DNS resolution timed out",
            lookup_host(authority),
        )
        .await?
        .collect(),
    };
    let config = build_h3_client_config(verify, trust)?;
    match qpx_core::dial::connect_first_staggered(
        addresses,
        qpx_core::dial::CONNECTION_ATTEMPT_DELAY,
        deadline,
        |addr| {
            let config = config.clone();
            let settings = settings.clone();
            async move {
                let endpoint = quinn::Endpoint::client(upstream_client_bind_addr(addr))?;
                let connection = h3_dial_phase(
                    deadline,
                    "HTTP/3 upstream connect timed out",
                    endpoint.connect_with(config, addr, server_name)?,
                )
                .await?;
                enforce_h3_connection_trust(&connection, server_name, trust)?;
                let session = h3_dial_phase(
                    deadline,
                    "HTTP/3 upstream setup timed out",
                    ClientSession::new(
                        endpoint,
                        connection.clone(),
                        settings,
                        deadline.saturating_duration_since(Instant::now()),
                    ),
                )
                .await?;
                Ok((session, connection))
            }
        },
    )
    .await
    {
        Ok(connection) => Ok(connection),
        Err(qpx_core::dial::DialError::Failed(error)) => Err(error),
        Err(qpx_core::dial::DialError::TimedOut(error)) => Err(anyhow::Error::new(error)),
        Err(qpx_core::dial::DialError::NoAddress) => Err(anyhow!("no address to connect to")),
    }
}

pub(super) async fn h3_dial_phase<T, E: std::error::Error + Send + Sync + 'static>(
    deadline: Instant,
    timeout_message: &'static str,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T> {
    if Instant::now() >= deadline {
        return Err(anyhow!(timeout_message));
    }
    timeout_at(deadline, future)
        .await
        .map_err(|_| anyhow!(timeout_message))?
        .map_err(anyhow::Error::from)
}
