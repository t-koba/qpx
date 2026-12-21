use super::super::defaults::*;
use super::{
    ActionConfig, CachePolicyConfig, DestinationResolutionOverrideConfig, GrpcConfig,
    HttpModuleConfig, PolicyContextConfig, RateLimitConfig, SseStreamingPolicy, StreamingConfig,
    StreamingRequirement, UpstreamTlsTrustConfig,
};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IngressEdgeConfig {
    pub name: String,
    pub mode: IngressEdgeMode,
    pub listen: String,
    pub default_action: ActionConfig,
    #[serde(default)]
    pub tls_inspection: Option<TlsInspectionConfig>,
    #[serde(default)]
    pub rules: Vec<super::RuleConfig>,
    #[serde(default)]
    pub connection_filter: Vec<super::RuleConfig>,
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    #[serde(default)]
    pub http3: Option<Http3IngressEdgeConfig>,
    #[serde(default)]
    pub connect_tcp: Option<ConnectTcpConfig>,
    #[serde(default)]
    pub ftp: FtpConfig,
    #[serde(default)]
    pub xdp: Option<XdpConfig>,
    #[serde(default)]
    pub cache: Option<CachePolicyConfig>,
    #[serde(default)]
    pub capture: Option<super::CapturePolicyConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub policy_context: Option<PolicyContextConfig>,
    #[serde(default)]
    pub destination_resolution: Option<DestinationResolutionOverrideConfig>,
    #[serde(default)]
    pub http: Option<super::HttpPolicyConfig>,
    #[serde(default)]
    pub http_guard_profile: Option<String>,
    #[serde(default)]
    pub http_modules: Vec<HttpModuleConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcConfig>,
    #[serde(default)]
    pub sse: Option<SseStreamingPolicy>,
    #[serde(default)]
    pub streaming_requirement: Option<StreamingRequirement>,
    #[serde(default)]
    pub original_dst: Option<OriginalDstConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum IngressEdgeMode {
    Forward,
    Transparent,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct TlsInspectionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub ca: Option<String>,
    #[serde(default = "default_verify_upstream")]
    pub verify_upstream: bool,
    #[serde(default)]
    pub verify_exceptions: Vec<String>,
    #[serde(default)]
    pub upstream_trust_profile: Option<String>,
    #[serde(default)]
    pub upstream_trust: Option<UpstreamTlsTrustConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Http3IngressEdgeConfig {
    #[serde(default)]
    pub response_priority_enabled: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub connect_udp: Option<ConnectUdpConfig>,
    #[serde(default)]
    pub connect_ip: Option<ConnectIpConfig>,
    /// Optional explicit HTTP/3 CONNECT-TCP opt-in/out. `None` (absent) is
    /// automatic: the qpx H3 backend serves H3 CONNECT-TCP from the shared
    /// root `connect_tcp` policy, while the standard h3 backend serves H2
    /// CONNECT-TCP plus ordinary HTTP/3 but not H3 CONNECT-TCP. `Some(false)`
    /// disables only H3 CONNECT-TCP; `Some(true)` explicitly requests H3
    /// CONNECT-TCP and requires `http3.enabled`, root `connect_tcp.enabled`,
    /// and the `http3-backend-qpx` build.
    #[serde(default)]
    pub connect_tcp_enabled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct XdpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_xdp_metadata_mode")]
    pub metadata_mode: String,
    #[serde(default = "default_xdp_require_metadata")]
    pub require_metadata: bool,
    #[serde(default)]
    pub trusted_peers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OriginalDstConfig {
    #[serde(default)]
    pub source: OriginalDstSource,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OriginalDstSource {
    #[default]
    LinuxSoOriginalDst,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct ConnectUdpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_connect_udp_idle_timeout_secs")]
    #[schemars(range(min = 1))]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_connect_udp_max_capsule_buffer_bytes")]
    #[schemars(range(min = 1))]
    pub max_capsule_buffer_bytes: usize,
    #[serde(default)]
    pub uri_template: Option<String>,
    /// Optional resolved-IP allowlist for direct HTTP/3 CONNECT-UDP egress.
    /// An empty list leaves direct destinations unrestricted by CIDR.
    #[serde(default)]
    pub allowed_destination_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectTcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_connect_udp_idle_timeout_secs")]
    #[schemars(range(min = 1))]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub uri_template: Option<String>,
    /// Optional resolved-IP allowlist for direct CONNECT-TCP egress over
    /// HTTP/2 extended CONNECT and, when selected and supported, HTTP/3.
    /// An empty list leaves direct destinations unrestricted by CIDR.
    #[serde(default)]
    pub allowed_destination_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConnectIpConfig {
    #[serde(default)]
    pub enabled: bool,
    pub uri_template: String,
    #[serde(default)]
    pub allowed_source_cidrs: Vec<String>,
    #[serde(default)]
    pub allowed_destination_cidrs: Vec<String>,
    #[serde(default = "default_connect_ip_mtu")]
    #[schemars(range(min = MIN_CONNECT_IP_MTU))]
    pub mtu: u16,
    #[serde(default = "default_connect_udp_idle_timeout_secs")]
    #[schemars(range(min = 1))]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_connect_udp_max_capsule_buffer_bytes")]
    #[schemars(range(min = 1))]
    pub max_capsule_buffer_bytes: usize,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub wintun_dll: Option<String>,
}

/// IPv6 minimum link MTU, the smallest CONNECT-IP tunnel MTU that can carry
/// IPv6 datagrams. The derived schema, the loader and the default share it.
pub(crate) const MIN_CONNECT_IP_MTU: u16 = 1280;

fn default_connect_ip_mtu() -> u16 {
    MIN_CONNECT_IP_MTU
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct FtpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ftp_max_request_body_bytes")]
    #[schemars(range(min = 1))]
    pub max_request_body_bytes: usize,
    #[serde(default = "default_ftp_max_download_bytes")]
    #[schemars(range(min = 1))]
    pub max_download_bytes: usize,
    #[serde(default = "default_ftp_timeout_ms")]
    #[schemars(range(min = 1))]
    pub timeout_ms: u64,
}

impl Default for FtpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_request_body_bytes: default_ftp_max_request_body_bytes(),
            max_download_bytes: default_ftp_max_download_bytes(),
            timeout_ms: default_ftp_timeout_ms(),
        }
    }
}
