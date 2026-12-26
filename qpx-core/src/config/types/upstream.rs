use super::super::defaults::*;
use super::{ResilienceConfig, UpstreamTlsTrustConfig};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct UpstreamConfig {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub tls_trust_profile: Option<String>,
    #[serde(default)]
    pub tls_trust: Option<UpstreamTlsTrustConfig>,
    #[serde(default)]
    pub discovery: Option<UpstreamDiscoveryConfig>,
    #[serde(default)]
    pub resilience: Option<ResilienceConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamDiscoveryConfig {
    #[serde(default)]
    pub kind: UpstreamDiscoveryKind,
    /// Exclusive DNS resolvers for this upstream. Omit to use the system list.
    #[serde(default)]
    #[schemars(length(min = 1))]
    pub nameservers: Option<Vec<std::net::SocketAddr>>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub port: Option<u16>,
    #[serde(default = "default_upstream_discovery_interval_ms")]
    #[schemars(range(min = 1))]
    pub interval_ms: u64,
    #[serde(default = "default_upstream_discovery_min_ttl_ms")]
    #[schemars(range(min = 1))]
    pub min_ttl_ms: u64,
    #[serde(default = "default_upstream_discovery_max_ttl_ms")]
    #[schemars(range(min = 1))]
    pub max_ttl_ms: u64,
    #[serde(default = "default_upstream_discovery_stale_hold_ms")]
    pub stale_hold_ms: u64,
    #[serde(default = "default_upstream_discovery_refresh_timeout_ms")]
    #[schemars(range(min = 1))]
    pub refresh_timeout_ms: u64,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamDiscoveryKind {
    #[default]
    Dns,
    Srv,
}
