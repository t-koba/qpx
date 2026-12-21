use super::super::defaults::*;
use super::{HeaderControl, LocalResponseConfig, MatchConfig};
use serde::Deserialize;
use serde::de::{self, DeserializeOwned, Visitor};
use serde_yaml::Value;
use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpModuleConfig {
    #[serde(rename = "type")]
    pub r#type: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub order: Option<i16>,
    #[serde(default)]
    #[schemars(with = "serde_json::Value")]
    pub settings: Value,
}

impl HttpModuleConfig {
    pub fn parse_settings<T>(&self) -> Result<T, serde_yaml::Error>
    where
        T: DeserializeOwned,
    {
        if self.settings.is_null() {
            return serde_yaml::from_value(Value::Mapping(Default::default()));
        }
        serde_yaml::from_value(self.settings.clone())
    }
}

/// Conversion target for [`deserialize_integral`]: accepts unsigned and
/// signed integers in range plus integral-valued floats.
trait IntegralValue: Sized {
    fn from_integral_u64(value: u64) -> Option<Self>;
    fn from_integral_i64(value: i64) -> Option<Self>;
    fn from_integral_f64(value: f64) -> Option<Self>;
}

impl IntegralValue for usize {
    fn from_integral_u64(value: u64) -> Option<Self> {
        usize::try_from(value).ok()
    }

    fn from_integral_i64(value: i64) -> Option<Self> {
        usize::try_from(value).ok()
    }

    fn from_integral_f64(value: f64) -> Option<Self> {
        if value >= 0.0 && value.fract() == 0.0 && value <= usize::MAX as f64 {
            Some(value as usize)
        } else {
            None
        }
    }
}

impl IntegralValue for u16 {
    fn from_integral_u64(value: u64) -> Option<Self> {
        u16::try_from(value).ok()
    }

    fn from_integral_i64(value: i64) -> Option<Self> {
        u16::try_from(value).ok()
    }

    fn from_integral_f64(value: f64) -> Option<Self> {
        if value >= 0.0 && value.fract() == 0.0 && value <= f64::from(u16::MAX) {
            Some(value as u16)
        } else {
            None
        }
    }
}

struct IntegralVisitor<T>(PhantomData<T>);

impl<'de, T> Visitor<'de> for IntegralVisitor<T>
where
    T: IntegralValue,
{
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an integral number")
    }

    fn visit_u64<E>(self, value: u64) -> Result<T, E>
    where
        E: de::Error,
    {
        T::from_integral_u64(value)
            .ok_or_else(|| de::Error::invalid_value(de::Unexpected::Unsigned(value), &self))
    }

    fn visit_i64<E>(self, value: i64) -> Result<T, E>
    where
        E: de::Error,
    {
        T::from_integral_i64(value)
            .ok_or_else(|| de::Error::invalid_value(de::Unexpected::Signed(value), &self))
    }

    fn visit_f64<E>(self, value: f64) -> Result<T, E>
    where
        E: de::Error,
    {
        T::from_integral_f64(value)
            .ok_or_else(|| de::Error::invalid_value(de::Unexpected::Float(value), &self))
    }
}

/// Deserializes an integer field that also accepts integral decimal
/// notation (`200.0`, `1.0`), matching JSON Schema `type: integer`
/// semantics; fractional and out-of-range values still fail.
fn deserialize_integral<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: IntegralValue,
{
    deserializer.deserialize_any(IntegralVisitor(PhantomData))
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResponseCompressionModuleConfig {
    #[serde(default = "default_http_compression_min_body_bytes")]
    #[schemars(range(min = 1))]
    pub min_body_bytes: usize,
    #[serde(default = "default_http_compression_max_body_bytes")]
    #[schemars(range(min = 1))]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub content_types: Vec<String>,
    #[serde(default)]
    pub force_compress_event_stream: bool,
    #[serde(default = "default_http_compression_enable_gzip")]
    pub gzip: bool,
    #[serde(default = "default_http_compression_enable_brotli")]
    pub brotli: bool,
    #[serde(default = "default_http_compression_enable_zstd")]
    pub zstd: bool,
    #[serde(default = "default_http_compression_gzip_level")]
    pub gzip_level: u32,
    #[serde(default = "default_http_compression_brotli_level")]
    pub brotli_level: u32,
    #[serde(default = "default_http_compression_zstd_level")]
    pub zstd_level: i32,
    #[serde(
        default = "default_http_compression_worker_count",
        deserialize_with = "deserialize_integral"
    )]
    pub worker_count: usize,
    #[serde(default)]
    pub low_latency_flush: bool,
    #[serde(default)]
    pub dictionary: Option<ResponseCompressionDictionaryConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResponseCompressionDictionaryConfig {
    pub path: String,
    #[serde(default)]
    pub id: Option<String>,
    pub encoding: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubrequestPhase {
    RequestHeaders,
    ResponseHeaders,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubrequestResponseMode {
    Ignore,
    ReturnOnError,
    ReturnAlways,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeaderCaptureConfig {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubrequestModuleConfig {
    pub name: String,
    pub phase: SubrequestPhase,
    pub url: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub allowed_schemes: Vec<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_subrequest_deny_redirects")]
    pub deny_redirects: bool,
    #[serde(default = "default_subrequest_deny_private_ip_redirects")]
    pub deny_private_ip_redirects: bool,
    #[serde(default)]
    pub pass_headers: Vec<String>,
    #[serde(default)]
    pub request_headers: HashMap<String, String>,
    #[serde(default)]
    pub copy_response_headers_to_request: Vec<HeaderCaptureConfig>,
    #[serde(default)]
    pub copy_response_headers_to_response: Vec<HeaderCaptureConfig>,
    #[serde(default)]
    pub response_mode: Option<SubrequestResponseMode>,
}

fn default_subrequest_deny_redirects() -> bool {
    true
}

fn default_subrequest_deny_private_ip_redirects() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CachePurgeModuleConfig {
    #[serde(default = "default_http_cache_purge_methods")]
    pub methods: Vec<String>,
    #[serde(default = "crate::config::defaults::default_true")]
    pub require_identity: bool,
    #[serde(default)]
    pub allowed_peers: Vec<String>,
    #[serde(
        default = "default_http_cache_purge_response_status",
        deserialize_with = "deserialize_integral"
    )]
    #[schemars(range(min = 200, max = 599))]
    pub response_status: u16,
    #[serde(default)]
    pub response_body: String,
    #[serde(default)]
    pub response_headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpPolicyConfig {
    #[serde(default)]
    pub response_rules: Vec<HttpResponseRuleConfig>,
    #[serde(default)]
    pub forwarded: Option<ForwardedConfig>,
    #[serde(default)]
    pub api_metadata: Option<ApiMetadataConfig>,
    #[serde(default)]
    pub hsts: Option<HstsConfig>,
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    #[serde(default)]
    pub client_certificate: Option<ClientCertificateForwardingConfig>,
    #[serde(default)]
    pub cookies: Option<CookieSecurityConfig>,
    #[serde(default)]
    pub fetch_metadata: Option<crate::browser_policy::FetchMetadataPolicyConfig>,
    #[serde(default)]
    pub browser_security: Option<crate::browser_policy::BrowserResponsePolicyConfig>,
    #[serde(default)]
    pub reporting_collector: Option<ReportingCollectorConfig>,
    #[serde(default)]
    pub require_precondition: bool,
    #[serde(default)]
    pub capport: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificateForwardingConfig {
    #[serde(default)]
    pub include_chain: bool,
    #[serde(default = "crate::config::defaults::default_true")]
    pub reject_inbound: bool,
    #[serde(default = "default_client_certificate_bytes")]
    #[schemars(range(min = 1))]
    pub max_certificate_bytes: usize,
    #[serde(default = "default_client_certificate_chain_length")]
    #[schemars(range(min = 1))]
    pub max_chain_certificates: usize,
    #[serde(default = "default_client_certificate_field_bytes")]
    #[schemars(range(min = 1))]
    pub max_field_bytes: usize,
    #[serde(default = "default_client_certificate_total_field_bytes")]
    #[schemars(range(min = 1))]
    pub max_total_field_bytes: usize,
}

const fn default_client_certificate_bytes() -> usize {
    64 * 1024
}

const fn default_client_certificate_chain_length() -> usize {
    16
}

const fn default_client_certificate_field_bytes() -> usize {
    128 * 1024
}

const fn default_client_certificate_total_field_bytes() -> usize {
    256 * 1024
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CookieSecurityConfig {
    #[serde(default = "crate::config::defaults::default_true")]
    pub require_secure: bool,
    #[serde(default = "crate::config::defaults::default_true")]
    pub require_http_only: bool,
    #[serde(default)]
    pub same_site: Option<CookieSameSiteConfig>,
    #[serde(default)]
    pub require_partitioned: bool,
    #[serde(default = "default_cookie_field_bytes")]
    #[schemars(range(min = 1))]
    pub max_field_bytes: usize,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CookieSameSiteConfig {
    Strict,
    Lax,
    None,
}

const fn default_cookie_field_bytes() -> usize {
    16 * 1024
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportingCollectorConfig {
    #[serde(default = "default_reporting_body_bytes")]
    #[schemars(range(min = 1))]
    pub max_body_bytes: usize,
    #[serde(default = "default_reporting_report_count")]
    #[schemars(range(min = 1))]
    pub max_reports: usize,
    #[serde(default)]
    pub accept_legacy_csp_reports: bool,
}

const fn default_reporting_body_bytes() -> usize {
    256 * 1024
}

const fn default_reporting_report_count() -> usize {
    128
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_headers: Vec<String>,
    #[serde(default)]
    pub expose_headers: Vec<String>,
    #[serde(default)]
    pub allow_credentials: bool,
    #[serde(default)]
    pub max_age_seconds: Option<u64>,
    #[serde(default)]
    pub allow_private_network: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HstsConfig {
    pub max_age_seconds: u64,
    #[serde(default)]
    pub include_subdomains: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiMetadataConfig {
    #[serde(default)]
    pub deprecation_unix_seconds: Option<i64>,
    #[serde(default)]
    pub sunset_unix_seconds: Option<i64>,
    #[serde(default)]
    pub links: Vec<ApiMetadataLinkConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiMetadataLinkConfig {
    pub target: String,
    pub relation: String,
    #[serde(default)]
    pub media_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwardedConfig {
    pub trusted_peers: Vec<String>,
    pub by: String,
    #[serde(default)]
    pub untrusted_chain: UntrustedForwardedChainPolicy,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UntrustedForwardedChainPolicy {
    #[default]
    Discard,
    Reject,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpResponseRuleConfig {
    pub name: String,
    #[serde(default)]
    pub r#match: Option<MatchConfig>,
    #[serde(default)]
    pub effects: HttpResponseEffectsConfig,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpResponseEffectsConfig {
    #[serde(default)]
    pub local_response: Option<LocalResponseConfig>,
    #[serde(default)]
    pub headers: Option<HeaderControl>,
    #[serde(default)]
    pub cache: Option<HttpResponseCacheEffectsConfig>,
    #[serde(default)]
    pub retry: Option<HttpResponseRetryEffectsConfig>,
    #[serde(default)]
    pub mirror: Option<HttpResponseMirrorEffectsConfig>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpResponseCacheEffectsConfig {
    #[serde(default)]
    pub bypass: bool,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpResponseRetryEffectsConfig {
    #[serde(default)]
    pub suppress: bool,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpResponseMirrorEffectsConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGuardProfileConfig {
    pub name: String,
    #[serde(default)]
    pub normalize: HttpGuardNormalizeConfig,
    #[serde(default)]
    pub protocol_safety: HttpGuardProtocolSafetyConfig,
    #[serde(default)]
    pub limits: HttpGuardLimitsConfig,
    #[serde(default)]
    pub json: HttpGuardJsonConfig,
    #[serde(default)]
    pub multipart: HttpGuardMultipartConfig,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGuardNormalizeConfig {
    #[serde(default)]
    pub path: bool,
    #[serde(default)]
    pub query: bool,
    #[serde(default)]
    pub headers: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGuardProtocolSafetyConfig {
    #[serde(default = "default_http_guard_enable_smuggling_checks")]
    pub smuggling: bool,
    #[serde(default = "default_http_guard_enable_invalid_framing_checks")]
    pub invalid_framing: bool,
}

impl Default for HttpGuardProtocolSafetyConfig {
    fn default() -> Self {
        Self {
            smuggling: default_http_guard_enable_smuggling_checks(),
            invalid_framing: default_http_guard_enable_invalid_framing_checks(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGuardLimitsConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub header_count: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub header_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub path_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub query_pairs: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub query_key_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub query_value_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub body_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGuardJsonConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_depth: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_fields: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGuardMultipartConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_parts: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_name_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_filename_bytes: Option<usize>,
}
