use super::super::defaults::*;
use super::{
    CachePolicyConfig, DestinationResolutionOverrideConfig, GrpcConfig, HeaderControl,
    HttpModuleConfig, LocalResponseConfig, MatchConfig, PolicyContextConfig, RateLimitConfig,
    SseStreamingPolicy, StreamingConfig, StreamingRequirement, UpstreamTlsTrustConfig,
};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseEdgeConfig {
    pub name: String,
    pub listen: String,
    #[serde(default)]
    pub tls: Option<ReverseTlsConfig>,
    #[serde(default)]
    pub http3: Option<ReverseHttp3Config>,
    #[serde(default)]
    pub xdp: Option<super::XdpConfig>,
    #[serde(default = "default_reverse_enforce_sni_host_match")]
    pub enforce_sni_host_match: bool,
    #[serde(default)]
    pub sni_host_exceptions: Vec<String>,
    #[serde(default)]
    pub policy_context: Option<PolicyContextConfig>,
    #[serde(default)]
    pub destination_resolution: Option<DestinationResolutionOverrideConfig>,
    #[serde(default)]
    pub connection_filter: Vec<super::RuleConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcConfig>,
    #[serde(default)]
    pub sse: Option<SseStreamingPolicy>,
    #[serde(default)]
    pub routes: Vec<ReverseRouteConfig>,
    #[serde(default)]
    pub tls_passthrough_routes: Vec<ReverseTlsPassthroughRouteConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseHttp3Config {
    #[serde(default)]
    pub response_priority_enabled: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub passthrough_upstreams: Vec<String>,
    #[serde(default = "default_reverse_h3_passthrough_max_sessions")]
    pub passthrough_max_sessions: usize,
    #[serde(default = "default_reverse_h3_passthrough_idle_timeout_secs")]
    pub passthrough_idle_timeout_secs: u64,
    #[serde(default = "default_reverse_h3_passthrough_max_new_sessions_per_sec")]
    pub passthrough_max_new_sessions_per_sec: u64,
    #[serde(default = "default_reverse_h3_passthrough_min_client_bytes")]
    pub passthrough_min_client_bytes: usize,
    #[serde(default = "default_reverse_h3_passthrough_max_amplification")]
    pub passthrough_max_amplification: u32,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct ReverseTlsConfig {
    #[serde(default)]
    pub certificates: Vec<TlsCertConfig>,
    #[serde(default)]
    pub client_ca: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct TlsCertConfig {
    pub sni: String,
    #[serde(default)]
    pub pkcs12: Option<String>,
    #[serde(default)]
    pub pkcs12_password_env: Option<String>,
    #[serde(default)]
    pub cert: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseRouteConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub r#match: MatchConfig,
    pub target: ReverseRouteTargetConfig,
    #[serde(default)]
    pub mirrors: Vec<ReverseRouteMirrorConfig>,
    #[serde(default)]
    pub headers: Option<HeaderControl>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub resilience: Option<ResilienceConfig>,
    #[serde(default)]
    pub cache: Option<CachePolicyConfig>,
    #[serde(default)]
    pub capture: Option<super::CapturePolicyConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub path_rewrite: Option<PathRewriteConfig>,
    #[serde(default)]
    pub upstream_trust_profile: Option<String>,
    #[serde(default)]
    pub upstream_trust: Option<UpstreamTlsTrustConfig>,
    #[serde(default)]
    pub lifecycle: Option<EndpointLifecycleConfig>,
    #[serde(default)]
    pub affinity: Option<ReverseAffinityConfig>,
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
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ReverseRouteTargetConfig {
    Upstream {
        upstreams: Vec<String>,
        #[serde(default = "default_lb")]
        lb: String,
    },
    Weighted {
        backends: Vec<ReverseRouteBackendConfig>,
        #[serde(default = "default_lb")]
        lb: String,
    },
    Ipc {
        #[serde(flatten)]
        config: IpcUpstreamConfig,
    },
    LocalResponse {
        response: Box<LocalResponseConfig>,
    },
    Webdav {
        origin: String,
    },
}

impl ReverseRouteTargetConfig {
    pub fn lb(&self) -> Option<&str> {
        match self {
            Self::Upstream { lb, .. } | Self::Weighted { lb, .. } => Some(lb.as_str()),
            Self::Ipc { .. } | Self::LocalResponse { .. } | Self::Webdav { .. } => None,
        }
    }

    pub fn is_ipc(&self) -> bool {
        matches!(self, Self::Ipc { .. })
    }

    pub fn is_local_response(&self) -> bool {
        matches!(self, Self::LocalResponse { .. })
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum IpcMode {
    #[default]
    Shm,
    Tcp,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpcUpstreamConfig {
    #[serde(default)]
    pub mode: IpcMode,
    pub address: String,
    #[serde(default = "default_ipc_timeout_ms")]
    #[schemars(range(min = 1))]
    pub timeout_ms: u64,
    #[serde(default)]
    pub body: IpcBodyLimitConfig,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IpcBodyLimitConfig {
    #[serde(default)]
    pub max_request_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_response_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseRouteBackendConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_reverse_backend_weight")]
    #[schemars(range(min = 1))]
    pub weight: u32,
    #[serde(default)]
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseRouteMirrorConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_reverse_mirror_percent")]
    #[schemars(range(min = 1, max = 100))]
    pub percent: u32,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_mirror_body_bytes: Option<usize>,
    #[serde(default)]
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EndpointLifecycleConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub slow_start_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub warmup_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub drain_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathRewriteConfig {
    #[serde(default)]
    pub strip_prefix: Option<String>,
    #[serde(default)]
    pub add_prefix: Option<String>,
    #[serde(default)]
    pub regex: Option<RegexPathRewriteConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegexPathRewriteConfig {
    pub pattern: String,
    pub replace: String,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsPassthroughMatchConfig {
    #[serde(default)]
    pub src_ip: Vec<String>,
    #[serde(default)]
    pub dst_port: Vec<u16>,
    #[serde(default)]
    pub sni: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseTlsPassthroughRouteConfig {
    pub r#match: TlsPassthroughMatchConfig,
    pub upstreams: Vec<String>,
    #[serde(default = "default_lb")]
    pub lb: String,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub resilience: Option<ResilienceConfig>,
    #[serde(default)]
    pub lifecycle: Option<EndpointLifecycleConfig>,
    #[serde(default)]
    pub affinity: Option<ReverseAffinityConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResilienceConfig {
    #[serde(default)]
    pub outlier_detection: Option<OutlierDetectionConfig>,
    #[serde(default)]
    pub retry: Option<ResilienceRetryConfig>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_upstream_concurrency: Option<usize>,
    #[serde(default)]
    pub ejection: Option<EjectionConfig>,
    #[serde(default)]
    pub half_open: Option<HalfOpenConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HalfOpenConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_probes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub successes_to_close: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub probe_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutlierDetectionConfig {
    #[serde(default)]
    pub consecutive_failures: Option<ConsecutiveFailuresConfig>,
    #[serde(default)]
    pub success_rate: Option<AdaptiveThresholdConfig>,
    #[serde(default)]
    pub latency: Option<LatencyThresholdConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsecutiveFailuresConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub http_5xx: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub timeouts: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub connect_errors: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub resets: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdaptiveThresholdConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub min_requests: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub stdev_factor_milli: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 2))]
    pub min_hosts: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub interval_ms: Option<u64>,
    #[serde(default)]
    pub include_local_failures: Option<bool>,
    #[serde(default)]
    pub allow_probe_uneject: Option<bool>,
}

impl AdaptiveThresholdConfig {
    /// Requests observed on one host before its rate counts. Matches the
    /// adaptive fixed-sampling floor (`ADAPTIVE_MIN_SAMPLES` in
    /// `qpxd/src/upstream/health.rs`); a thinner sample cannot carry a rate.
    pub const DEFAULT_MIN_REQUESTS: u32 = 8;
    /// Standard-deviation factor in milli units. Envoy's default is 1.9, so
    /// 1900 keeps the threshold `mean - 1.9 * sigma`.
    pub const DEFAULT_STDEV_FACTOR_MILLI: u32 = 1900;
    /// Hosts (including the target) that must meet the per-host volume before
    /// any comparison runs. Five keeps the mean and deviation meaningful for
    /// typical pools while leaving single- or dual-host routes to the
    /// per-endpoint rules; below two hosts a peer comparison is meaningless.
    pub const DEFAULT_MIN_HOSTS: u32 = 5;
    /// Interval over which per-host data-plane outcomes are counted. Only
    /// requests inside the current interval feed the peer comparison; an idle
    /// host's window expires and stops qualifying. Envoy defaults this to
    /// 10s, so qpx matches it.
    pub const DEFAULT_INTERVAL_MS: u64 = 10_000;
    /// Whether transport failures that never produced an upstream status
    /// (`timeouts`, `connect_errors`, `resets`) count as failures in the
    /// success-rate comparison. `true` treats them like `http_5xx`; `false`
    /// ignores them for volume and rate so only upstream 5xx responses can
    /// eject. Documented explicitly so local and upstream failures are never
    /// silently mixed.
    pub const DEFAULT_INCLUDE_LOCAL_FAILURES: bool = true;
    /// Whether an active health-check probe success may clear an ejection
    /// while `success_rate` is enabled. `false` keeps ejected hosts out until
    /// data-plane traffic recovers them; set `true` to let probes uneject.
    /// Probe outcomes never feed the interval counters either way.
    pub const DEFAULT_ALLOW_PROBE_UNEJECT: bool = false;

    /// The per-host request volume that counts, defaulting to
    /// [`Self::DEFAULT_MIN_REQUESTS`].
    pub fn resolved_min_requests(&self) -> u32 {
        self.min_requests.unwrap_or(Self::DEFAULT_MIN_REQUESTS)
    }

    /// The deviation factor in milli units, defaulting to
    /// [`Self::DEFAULT_STDEV_FACTOR_MILLI`].
    pub fn resolved_stdev_factor_milli(&self) -> u32 {
        self.stdev_factor_milli
            .unwrap_or(Self::DEFAULT_STDEV_FACTOR_MILLI)
    }

    /// The qualifying-host floor, defaulting to [`Self::DEFAULT_MIN_HOSTS`].
    pub fn resolved_min_hosts(&self) -> u32 {
        self.min_hosts.unwrap_or(Self::DEFAULT_MIN_HOSTS)
    }

    /// The counting interval, defaulting to [`Self::DEFAULT_INTERVAL_MS`].
    pub fn resolved_interval_ms(&self) -> u64 {
        self.interval_ms.unwrap_or(Self::DEFAULT_INTERVAL_MS)
    }

    /// Whether local-origin failures count, defaulting to
    /// [`Self::DEFAULT_INCLUDE_LOCAL_FAILURES`].
    pub fn resolved_include_local_failures(&self) -> bool {
        self.include_local_failures
            .unwrap_or(Self::DEFAULT_INCLUDE_LOCAL_FAILURES)
    }

    /// Whether probe success may uneject, defaulting to
    /// [`Self::DEFAULT_ALLOW_PROBE_UNEJECT`].
    pub fn resolved_allow_probe_uneject(&self) -> bool {
        self.allow_probe_uneject
            .unwrap_or(Self::DEFAULT_ALLOW_PROBE_UNEJECT)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LatencyThresholdConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub p95_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub min_requests: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResilienceRetryConfig {
    #[serde(default = "default_retry_attempts")]
    #[schemars(range(min = 1))]
    pub attempts: usize,
    #[serde(default = "default_retry_backoff")]
    pub backoff_ms: u64,
    #[serde(default)]
    pub retry_body_replay: bool,
    #[serde(default = "default_retry_body_threshold_bytes")]
    #[schemars(range(min = 1))]
    pub retry_body_threshold_bytes: usize,
    #[serde(default)]
    pub budget: Option<RetryBudgetConfig>,
}

/// Upper bound for a retry-token bucket: `retry_percent` is at most 100, so
/// a burst larger than a hundredth of the token space can never be refilled.
pub(crate) const MAX_BURST_TOKENS: u32 = u32::MAX / 100;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetryBudgetConfig {
    #[schemars(range(min = 1, max = 100))]
    pub retry_percent: u32,
    #[schemars(range(min = 1, max = MAX_BURST_TOKENS))]
    pub burst_tokens: u32,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EjectionConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub base_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct HealthCheckConfig {
    #[serde(default = "default_health_check_interval_ms")]
    #[schemars(range(min = 1))]
    pub interval_ms: u64,
    #[serde(default = "default_health_check_timeout_ms")]
    #[schemars(range(min = 1))]
    pub timeout_ms: u64,
    #[serde(default = "default_health_check_fail_threshold")]
    #[schemars(range(min = 1))]
    pub fail_threshold: u32,
    #[serde(default = "default_health_check_cooldown_ms")]
    #[schemars(range(min = 1))]
    pub cooldown_ms: u64,
    #[serde(default)]
    pub http: Option<HttpHealthCheckConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseAffinityConfig {
    #[serde(default = "default_reverse_affinity_key")]
    pub key: String,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub cookie: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
}
impl ReverseAffinityConfig {
    /// Canonical affinity key name shared by validation and runtime
    /// construction, so the accepted vocabulary cannot drift between them.
    /// Trims and lowercases the configured key.
    /// Returns `None` for unknown keys so callers can report them.
    pub fn canonical_key(&self) -> Option<&'static str> {
        match self.key.trim().to_ascii_lowercase().as_str() {
            "src_ip" => Some("src_ip"),
            "host" => Some("host"),
            "header" => Some("header"),
            "cookie" => Some("cookie"),
            "user" => Some("user"),
            "tenant" => Some("tenant"),
            "query" => Some("query"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpHealthCheckConfig {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    /// Status codes treated as healthy; each must be a real HTTP status.
    #[serde(default)]
    #[schemars(length(min = 1), inner(range(min = 100, max = 599)))]
    pub expected_status: Option<Vec<u16>>,
}
