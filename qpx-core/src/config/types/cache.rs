use super::super::defaults::*;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CacheWriterMode {
    #[default]
    SingleInstance,
    Shared,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct CacheBackendConfig {
    pub name: String,
    #[serde(default)]
    pub writer_mode: CacheWriterMode,
    #[serde(default = "default_cache_commit_lock_stripes")]
    pub commit_lock_stripes: usize,
    #[serde(default = "default_cache_backend_kind")]
    pub kind: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    #[serde(default = "default_cache_disk_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
    #[serde(default = "default_cache_timeout_ms")]
    #[schemars(range(min = 1))]
    pub timeout_ms: u64,
    #[serde(default = "default_cache_writer_lease_ttl_ms")]
    pub writer_lease_ttl_ms: u64,
    /// Permit an HTTP cache gateway without the writer-lease endpoints to
    /// proceed with process-local coordination only. Off by default because
    /// it does not protect against a second qpx instance writing the same
    /// namespace.
    #[serde(default)]
    pub allow_local_only_remote_coordination: bool,
    #[serde(default = "default_cache_max_object_bytes")]
    #[schemars(range(min = 1))]
    pub max_object_bytes: usize,
    #[serde(default)]
    pub auth_header_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct CachePolicyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub backend: String,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub default_ttl_secs: Option<u64>,
    #[serde(default = "default_cache_max_object_bytes")]
    #[schemars(range(min = 1))]
    pub max_object_bytes: usize,
    #[serde(default)]
    pub allow_set_cookie_store: bool,
    /// Fail-closed default: Authorization-bearing requests are only storable
    /// when the response carries `Vary: Authorization` (or the operator opts
    /// out). Mirrors the `Set-Cookie` gate; prevents one user's
    /// credential-varying response from being served to another credential.
    #[serde(default)]
    pub allow_authorization_without_vary_store: bool,
    /// Target CDN-Cache-Control (RFC 9213) when this cache acts as a CDN.
    #[serde(default)]
    pub target_cdn_cache_control: bool,
    /// Enable RFC 9875 Cache-Groups tracking and Cache-Group-Invalidation.
    /// Off by default because shared-host origins can otherwise invalidate
    /// responses associated with other tenants on the same origin. Enabling it
    /// selects a separate versioned cache namespace so unindexed older entries
    /// are not served before group membership is recorded.
    #[serde(default)]
    pub enable_cache_groups: bool,
    /// Opt-in exact-match caching of complete origin 206 partial responses.
    /// Off by default. When enabled, a complete GET 206 with a single parsed
    /// `bytes` Range and a matching numeric `Content-Range: bytes
    /// first-last/complete-length` is stored as a private range-specific
    /// variant and served only to requests with the identical canonical
    /// Range/If-Range (weak `If-Range` entity-tags are not reusable). URI
    /// lookup follows the cache's exact-target default;
    /// only existing origin-declared No-Vary-Search query equivalence can widen
    /// it under the cache's existing scheme/authority/path/Vary rules. No
    /// combining, slicing composition, or cross-range reuse.
    #[serde(default)]
    pub enable_partial_responses: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Enables the experimental RateLimit-Policy and RateLimit response fields.
    #[serde(default)]
    pub experimental_rate_limit_fields: bool,
    #[serde(default = "default_rate_limit_apply_to")]
    pub apply_to: Vec<RateLimitApplyTo>,
    #[serde(default = "default_rate_limit_key")]
    pub key: String,
    #[serde(default)]
    pub requests: Option<RateLimitRequestsConfig>,
    #[serde(default)]
    pub traffic: Option<RateLimitTrafficConfig>,
    #[serde(default)]
    pub sessions: Option<RateLimitSessionsConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum RateLimitApplyTo {
    Request,
    Connect,
    Udp,
    Http3Datagram,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitRequestsConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub rps: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub burst: Option<u64>,
    #[serde(default)]
    pub quota: Option<RateLimitQuotaConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitTrafficConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub bytes_per_sec: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub burst_bytes: Option<u64>,
    #[serde(default)]
    pub quota_bytes: Option<RateLimitQuotaConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSessionsConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_concurrency: Option<u64>,
    #[serde(default)]
    pub quota_sessions: Option<RateLimitQuotaConfig>,
}

/// Largest integer the structured rate-limit quota accepts. The derived
/// schema and the loader share this bound so the published contract and the
/// validation cannot drift apart.
pub(crate) const MAX_STRUCTURED_INTEGER: u64 = 999_999_999_999_999;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitQuotaConfig {
    #[serde(default = "default_rate_limit_quota_interval_secs")]
    #[schemars(range(min = 1, max = MAX_STRUCTURED_INTEGER))]
    pub interval_secs: u64,
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_STRUCTURED_INTEGER))]
    pub amount: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RateLimitProfileConfig {
    pub name: String,
    #[serde(flatten)]
    pub limit: RateLimitConfig,
}

#[cfg(test)]
mod cache_policy_tests {
    use super::CachePolicyConfig;

    #[test]
    fn cdn_cache_control_targeting_is_disabled_by_default_and_can_be_enabled() {
        let default: CachePolicyConfig = serde_yaml::from_str("{}").unwrap();
        assert!(!default.target_cdn_cache_control);

        let enabled: CachePolicyConfig =
            serde_yaml::from_str("target_cdn_cache_control: true").unwrap();
        assert!(enabled.target_cdn_cache_control);
    }

    #[test]
    fn cache_groups_are_disabled_by_default_and_can_be_enabled() {
        let default: CachePolicyConfig = serde_yaml::from_str("{}").unwrap();
        assert!(!default.enable_cache_groups);

        let enabled: CachePolicyConfig = serde_yaml::from_str("enable_cache_groups: true").unwrap();
        assert!(enabled.enable_cache_groups);
    }

    #[test]
    fn partial_responses_are_disabled_by_default_and_can_be_enabled() {
        let default: CachePolicyConfig = serde_yaml::from_str("{}").unwrap();
        assert!(!default.enable_partial_responses);

        let enabled: CachePolicyConfig =
            serde_yaml::from_str("enable_partial_responses: true").unwrap();
        assert!(enabled.enable_partial_responses);
    }
}
