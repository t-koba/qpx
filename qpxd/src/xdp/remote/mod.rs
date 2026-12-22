use anyhow::{Result, anyhow};
use bytes::Bytes;
use std::net::SocketAddr;
use tokio::net::TcpStream;
use tokio::time::Duration;

/// The immediate TCP peer and the address asserted by trusted PROXY metadata
/// (which may differ). Trust decisions about headers must use `direct_remote`;
/// rule matching, logs and generated `Forwarded` hops use `effective_remote`.
pub(crate) struct ResolvedRemote {
    pub(crate) stream: crate::http::protocol::io_prefix::PrefixedIo<TcpStream>,
    pub(crate) effective_remote: SocketAddr,
    pub(crate) direct_remote: SocketAddr,
}

pub(crate) async fn resolve_remote_addr_with_xdp(
    stream: TcpStream,
    remote_addr: SocketAddr,
    xdp_cfg: Option<&super::CompiledXdpConfig>,
    metadata_timeout: Duration,
) -> Result<ResolvedRemote> {
    let mut stream = stream;
    if let Some(xdp_cfg) = xdp_cfg {
        let trusted = super::peer_is_trusted(remote_addr.ip(), &xdp_cfg.trusted_peers);
        if !trusted {
            if xdp_cfg.require_metadata {
                return Err(anyhow!(
                    "proxy metadata required but peer is not trusted: {}",
                    remote_addr
                ));
            }
            return Ok(ResolvedRemote {
                stream: crate::http::protocol::io_prefix::PrefixedIo::new(stream, Bytes::new()),
                effective_remote: remote_addr,
                direct_remote: remote_addr,
            });
        }
        let result =
            super::consume_proxy_metadata(&mut stream, xdp_cfg.require_metadata, metadata_timeout)
                .await?;
        let effective_remote = result.meta.and_then(|meta| meta.src).unwrap_or(remote_addr);
        return Ok(ResolvedRemote {
            stream: crate::http::protocol::io_prefix::PrefixedIo::new(stream, result.prefix),
            effective_remote,
            direct_remote: remote_addr,
        });
    }
    Ok(ResolvedRemote {
        stream: crate::http::protocol::io_prefix::PrefixedIo::new(stream, Bytes::new()),
        effective_remote: remote_addr,
        direct_remote: remote_addr,
    })
}

#[cfg(test)]
mod tests;
