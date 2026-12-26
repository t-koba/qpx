//! Identity of a pooled origin: connect authority, address pins, host authority and TLS trust.

use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::Arc;

use qpx_core::tls::CompiledUpstreamTlsTrust;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PlainHttpOriginPoolKey {
    pub(super) connect_authority: Arc<str>,
    pub(super) host_authority: Arc<str>,
    pub(super) pins: Option<Arc<[SocketAddr]>>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct HttpsOriginPoolKey {
    pub(super) connect_authority: Arc<str>,
    pub(super) host_authority: Arc<str>,
    pub(super) pins: Option<Arc<[SocketAddr]>>,
    pub(super) server_name: Arc<str>,
    pub(super) verify_upstream_cert: bool,
    pub(super) trust_key: Option<qpx_core::tls::UpstreamTlsTrustKey>,
}

#[derive(Hash)]
pub(super) struct PlainHttpOriginPoolLookup<'a> {
    pub(super) connect_authority: &'a str,
    pub(super) host_authority: &'a str,
    pub(super) pins: Option<&'a [SocketAddr]>,
}

impl hashbrown::Equivalent<PlainHttpOriginPoolKey> for PlainHttpOriginPoolLookup<'_> {
    fn equivalent(&self, key: &PlainHttpOriginPoolKey) -> bool {
        self.connect_authority == key.connect_authority.as_ref()
            && self.host_authority == key.host_authority.as_ref()
            && self.pins == key.pins.as_deref()
    }
}

impl From<PlainHttpOriginPoolLookup<'_>> for PlainHttpOriginPoolKey {
    fn from(key: PlainHttpOriginPoolLookup<'_>) -> Self {
        Self {
            connect_authority: key.connect_authority.into(),
            host_authority: key.host_authority.into(),
            pins: key.pins.map(Arc::from),
        }
    }
}

pub(crate) fn https_origin_pool_key(
    connect_authority: &str,
    host_authority: &str,
    pins: Option<&[SocketAddr]>,
    server_name: &str,
    verify_upstream_cert: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> HttpsOriginPoolKey {
    HttpsOriginPoolKey {
        connect_authority: Arc::from(connect_authority),
        host_authority: Arc::from(host_authority),
        pins: pins.map(Arc::from),
        server_name: Arc::from(server_name),
        verify_upstream_cert,
        trust_key: trust.map(CompiledUpstreamTlsTrust::pool_key),
    }
}
