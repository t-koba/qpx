pub mod connect;
pub(crate) mod health;
pub mod http1;
pub(crate) mod io_copy;
pub mod origin;
pub mod pool;
pub(crate) mod raw_http1;

/// DNS and TLS take a host, not a URI authority. `Url::host_str` retains
/// the brackets around IPv6 literals, which belong only on the wire.
pub(crate) fn url_peer_host(url: &url::Url) -> anyhow::Result<String> {
    match url.host() {
        Some(url::Host::Ipv6(addr)) => Ok(addr.to_string()),
        Some(host) => Ok(host.to_string()),
        None => Err(anyhow::anyhow!("upstream URL missing host")),
    }
}
