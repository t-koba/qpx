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

/// Error returned by [`UpstreamConfig::parse_url`]. Messages never include
/// the URL or its userinfo, so they are safe to surface in diagnostics.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamUrlError {
    #[error("control character in upstream URL")]
    ControlCharacter,
    #[error(transparent)]
    Url(#[from] url::ParseError),
    #[error("upstream URL includes userinfo but scheme is not http/https")]
    UserinfoScheme,
    #[error("upstream Basic user ID must not contain a colon")]
    ColonInUserId,
    #[error("control character in upstream Basic credentials")]
    ControlInCredentials,
}

impl UpstreamConfig {
    /// Parse a named or literal upstream URL. Return the RFC 7617 user-pass
    /// octets separately for HTTP proxy chaining. Neither output is log-safe.
    pub fn parse_url(
        raw: &str,
    ) -> std::result::Result<(url::Url, Option<Vec<u8>>), UpstreamUrlError> {
        use percent_encoding::percent_decode_str;

        // URL parsing silently strips tabs and line breaks.
        if raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(UpstreamUrlError::ControlCharacter);
        }
        let url = url::Url::parse(raw)?;
        if url.username().is_empty() && url.password().is_none() {
            return Ok((url, None));
        }
        if !matches!(url.scheme(), "http" | "https") {
            return Err(UpstreamUrlError::UserinfoScheme);
        }
        // URL components are serialized, not form encoded: '+' is literal.
        let mut bytes: Vec<_> = percent_decode_str(url.username()).collect();
        if bytes.contains(&b':') {
            return Err(UpstreamUrlError::ColonInUserId);
        }
        bytes.push(b':');
        bytes.extend(percent_decode_str(url.password().unwrap_or_default()));
        if bytes.iter().any(u8::is_ascii_control) {
            return Err(UpstreamUrlError::ControlInCredentials);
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
