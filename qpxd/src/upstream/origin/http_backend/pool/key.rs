//! Identity of a pooled origin: connect authority, host authority and TLS trust.

use std::hash::Hash;
use std::sync::Arc;

use qpx_core::tls::CompiledUpstreamTlsTrust;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PlainHttpOriginPoolKey {
    pub(super) connect_authority: Arc<str>,
    pub(super) host_authority: Arc<str>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct HttpsOriginPoolKey {
    pub(super) connect_authority: Arc<str>,
    pub(super) host_authority: Arc<str>,
    pub(super) server_name: Arc<str>,
    pub(super) verify_upstream_cert: bool,
    pub(super) trust_key: Option<Arc<str>>,
}

#[derive(Hash)]
pub(super) struct PlainHttpOriginPoolLookup<'a> {
    pub(super) connect_authority: &'a str,
    pub(super) host_authority: &'a str,
}

pub(super) fn plain_http_origin_pool_key(
    connect_authority: &str,
    host_authority: &str,
) -> PlainHttpOriginPoolKey {
    PlainHttpOriginPoolKey {
        connect_authority: Arc::from(connect_authority),
        host_authority: Arc::from(host_authority),
    }
}

pub(crate) fn https_origin_pool_key(
    connect_authority: &str,
    host_authority: &str,
    server_name: &str,
    verify_upstream_cert: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> HttpsOriginPoolKey {
    HttpsOriginPoolKey {
        connect_authority: Arc::from(connect_authority),
        host_authority: Arc::from(host_authority),
        server_name: Arc::from(server_name),
        verify_upstream_cert,
        trust_key: trust.map(|value| Arc::<str>::from(value.pool_key())),
    }
}
