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
    pub(super) trust_key: Option<Arc<str>>,
}

#[derive(Hash)]
pub(super) struct PlainHttpOriginPoolLookup<'a> {
    pub(super) connect_authority: &'a str,
    pub(super) host_authority: &'a str,
    pub(super) pins: Option<&'a [SocketAddr]>,
}

pub(super) fn plain_http_origin_pool_key(
    connect_authority: &str,
    host_authority: &str,
    pins: Option<&[SocketAddr]>,
) -> PlainHttpOriginPoolKey {
    PlainHttpOriginPoolKey {
        connect_authority: Arc::from(connect_authority),
        host_authority: Arc::from(host_authority),
        pins: pins.map(Arc::from),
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
        trust_key: trust.map(|value| Arc::<str>::from(value.pool_key())),
    }
}
