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

impl UpstreamConfig {
    /// Parse a named or literal upstream URL. Return the RFC 7617 user-pass
    /// octets separately for HTTP proxy chaining. Neither output is log-safe.
    pub fn parse_url(raw: &str) -> anyhow::Result<(url::Url, Option<Vec<u8>>)> {
        use percent_encoding::percent_decode_str;

        // URL parsing silently strips tabs and line breaks.
        if raw.bytes().any(|b| b.is_ascii_control()) {
            anyhow::bail!("control character in upstream URL");
        }
        let url = url::Url::parse(raw)?;
        if url.username().is_empty() && url.password().is_none() {
            return Ok((url, None));
        }
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!("upstream URL includes userinfo but scheme is not http/https");
        }
        // URL components are serialized, not form encoded: '+' is literal.
        let mut bytes: Vec<_> = percent_decode_str(url.username()).collect();
        if bytes.contains(&b':') {
            anyhow::bail!("upstream Basic user ID must not contain a colon");
        }
        bytes.push(b':');
        bytes.extend(percent_decode_str(url.password().unwrap_or_default()));
        if bytes.iter().any(u8::is_ascii_control) {
            anyhow::bail!("control character in upstream Basic credentials");
        }
        Ok((url, Some(bytes)))
    }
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
