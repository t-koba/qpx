//! Serde-facing canonical configuration data transfer objects.
//!
//! These structs mirror the YAML schema one-to-one. Field-level user
//! documentation is generated from these types and the configuration guide, so this module keeps the Rust DTOs compact instead of duplicating the
//! full schema prose on every public field.

#![allow(missing_docs)]

mod cache;
mod canonical;
mod core;
mod http;
mod listener;
mod observability;

pub(crate) use self::cache::MAX_STRUCTURED_INTEGER;
pub(crate) use self::listener::MIN_CONNECT_IP_MTU;
pub(crate) use self::observability::MAX_PLAINTEXT_BODY_SAMPLE_BYTES;
pub(crate) use self::reverse::MAX_BURST_TOKENS;
mod origin;
mod policy;
mod reverse;
mod rules;
mod security;
mod upstream;

pub use self::cache::{
    CacheBackendConfig, CachePolicyConfig, CacheWriterMode, RateLimitApplyTo, RateLimitConfig,
    RateLimitProfileConfig, RateLimitQuotaConfig, RateLimitRequestsConfig, RateLimitSessionsConfig,
    RateLimitTrafficConfig,
};
#[cfg(test)]
pub(crate) use self::canonical::derived_schema_for_test;
pub use self::canonical::{
    DecisionConfig, HttpGlobalConfig, HttpModuleChainConfig, SecurityConfig, TelemetryConfig,
    TrafficConfig, input_schema_value,
};
pub use self::core::{
    GrpcConfig, H3RequestBodyDrainConfig, H3RequestBodyDrainMode, IdentityConfig,
    MAX_GRPC_STREAM_DURATION_MS, MAX_GRPC_WEB_TRAILER_BYTES, MAX_OBSERVED_BODY_BYTES,
    MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES, MAX_SSE_EVENT_ID_BYTES, MAX_SSE_LINE_BYTES,
    MAX_SSE_STREAM_DURATION_MS, MessagesConfig, RuntimeConfig, SseFlushPolicy, SseStreamingPolicy,
    StreamingConfig, StreamingRequirement, UnknownLengthExactSizePolicy,
};
pub use self::http::{
    ApiMetadataConfig, ApiMetadataLinkConfig, CachePurgeModuleConfig,
    ClientCertificateForwardingConfig, CookieSameSiteConfig, CookieSecurityConfig, CorsConfig,
    ForwardedConfig, HeaderCaptureConfig, HstsConfig, HttpGuardJsonConfig, HttpGuardLimitsConfig,
    HttpGuardMultipartConfig, HttpGuardNormalizeConfig, HttpGuardProfileConfig,
    HttpGuardProtocolSafetyConfig, HttpModuleConfig, HttpPolicyConfig,
    HttpResponseCacheEffectsConfig, HttpResponseEffectsConfig, HttpResponseMirrorEffectsConfig,
    HttpResponseRetryEffectsConfig, HttpResponseRuleConfig, ReportingCollectorConfig,
    ResponseCompressionDictionaryConfig, ResponseCompressionModuleConfig, SubrequestModuleConfig,
    SubrequestPhase, SubrequestResponseMode, UntrustedForwardedChainPolicy,
};
pub use self::listener::{
    ConnectIpConfig, ConnectTcpConfig, ConnectUdpConfig, FtpConfig, Http3IngressEdgeConfig,
    IngressEdgeConfig, IngressEdgeMode, OriginalDstConfig, OriginalDstSource, TlsInspectionConfig,
    XdpConfig,
};
pub use self::observability::{
    AccessLogConfig, AcmeConfig, AcmeDnsHookConfig, AuditIncludeField, AuditLogConfig,
    CaptureBodyMode, CapturePlaintextPolicyConfig, CapturePolicyConfig, CaptureRedactionConfig,
    ExporterCaptureConfig, ExporterConfig, LogOutputConfig, MetricsConfig, OtelConfig,
    SystemLogConfig,
};
pub use self::origin::{OriginConfig, WebDavOriginConfig};
pub use self::policy::{
    DestinationConflictMode, DestinationEvidenceSourceKind, DestinationMergeMode,
    DestinationMinConfidenceConfig, DestinationResolutionConfig,
    DestinationResolutionOverrideConfig, DestinationResolutionPolicyConfig,
};
pub use self::reverse::{
    AdaptiveThresholdConfig, ConsecutiveFailuresConfig, EjectionConfig, EndpointLifecycleConfig,
    HalfOpenConfig, HealthCheckConfig, HttpHealthCheckConfig, IpcBodyLimitConfig, IpcMode,
    IpcUpstreamConfig, LatencyThresholdConfig, OutlierDetectionConfig, PathRewriteConfig,
    RegexPathRewriteConfig, ResilienceConfig, ResilienceRetryConfig, RetryBudgetConfig,
    ReverseAffinityConfig, ReverseEdgeConfig, ReverseHttp3Config, ReverseRouteBackendConfig,
    ReverseRouteConfig, ReverseRouteMirrorConfig, ReverseRouteTargetConfig, ReverseTlsConfig,
    ReverseTlsPassthroughRouteConfig, TlsCertConfig, TlsPassthroughMatchConfig,
};
pub use self::rules::{
    ActionConfig, ActionKind, CertificateMatchConfig, DestinationDimensionMatchConfig,
    DestinationMatchConfig, HeaderControl, HeaderMatch, LocalResponseConfig, MatchConfig,
    RegexReplace, RpcLocalResponseConfig, RpcMatchConfig, RuleAuthConfig, RuleConfig,
    TlsFingerprintMatchConfig,
};
pub use self::security::{
    AuthConfig, BearerIdentityConfig, BearerIdentitySourceConfig, DecisionServiceAuthConfig,
    DecisionServiceAuthorityConfig, DecisionServiceCacheConfig, DecisionServiceCapabilityConfig,
    DecisionServiceConfig, DecisionServiceConstraintsConfig, DecisionServiceContractConfig,
    DecisionServiceDriver, DecisionServiceHttpMessageSignaturesConfig,
    DecisionServiceMappingRuleConfig, DecisionServiceMappingTargetDocument,
    DecisionServiceMtlsConfig, DecisionServicePepSignalConfig, DecisionServiceQpxSchemasConfig,
    DecisionServiceRemoteSchemasConfig, DecisionServiceSchemaRefConfig,
    DecisionServiceSchemaResolutionConfig, DecisionServiceSchemasConfig,
    DecisionServiceSignatureAlgorithm, DpopConfig, IdentityClaimsConfig, IdentitySourceConfig,
    IdentitySourceFromConfig, IdentitySourceHeadersConfig, IdentitySourceKind, LocalUser,
    MtlsIdentityMapConfig, NamedSetConfig, NamedSetKind, OAuth2ClientAuthMethod,
    OAuth2ClientCredentialsConfig, PolicyContextConfig, SignedAssertionConfig,
    UpstreamTlsTrustConfig, UpstreamTlsTrustProfileConfig,
};
pub use self::upstream::{
    UpstreamConfig, UpstreamDiscoveryConfig, UpstreamDiscoveryKind, UpstreamUrlError,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, schemars::JsonSchema)]
pub struct Config {
    pub state_dir: Option<String>,
    pub identity: IdentityConfig,
    pub messages: MessagesConfig,
    pub runtime: RuntimeConfig,
    pub telemetry: TelemetryConfig,
    pub security: SecurityConfig,
    pub http: HttpGlobalConfig,
    pub traffic: TrafficConfig,
    pub acme: Option<AcmeConfig>,
    pub edges: Vec<EdgeConfig>,
    pub upstreams: Vec<UpstreamConfig>,
    pub caches: Vec<CacheBackendConfig>,
}

impl Config {
    pub fn ingress_edges(&self) -> impl Iterator<Item = &IngressEdgeConfig> {
        self.edges.iter().filter_map(EdgeConfig::as_ingress)
    }

    pub fn ingress_edge_configs(&self) -> Vec<&IngressEdgeConfig> {
        self.ingress_edges().collect()
    }

    pub fn ingress_edges_mut(&mut self) -> impl Iterator<Item = &mut IngressEdgeConfig> {
        self.edges.iter_mut().filter_map(EdgeConfig::as_ingress_mut)
    }

    pub fn reverse_edges(&self) -> impl Iterator<Item = &ReverseEdgeConfig> {
        self.edges.iter().filter_map(EdgeConfig::as_reverse)
    }

    pub fn reverse_edge_configs(&self) -> Vec<&ReverseEdgeConfig> {
        self.reverse_edges().collect()
    }

    pub fn reverse_edges_mut(&mut self) -> impl Iterator<Item = &mut ReverseEdgeConfig> {
        self.edges.iter_mut().filter_map(EdgeConfig::as_reverse_mut)
    }

    pub(crate) fn edge_count(&self) -> usize {
        self.edges.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema)]
pub enum EdgeConfig {
    Forward(IngressEdgeConfig),
    Reverse(ReverseEdgeConfig),
    Transparent(IngressEdgeConfig),
}

impl EdgeConfig {
    pub fn as_ingress(&self) -> Option<&IngressEdgeConfig> {
        match self {
            Self::Forward(edge) | Self::Transparent(edge) => Some(edge),
            Self::Reverse(_) => None,
        }
    }

    fn as_ingress_mut(&mut self) -> Option<&mut IngressEdgeConfig> {
        match self {
            Self::Forward(edge) | Self::Transparent(edge) => Some(edge),
            Self::Reverse(_) => None,
        }
    }

    fn as_reverse(&self) -> Option<&ReverseEdgeConfig> {
        match self {
            Self::Reverse(edge) => Some(edge),
            Self::Forward(_) | Self::Transparent(_) => None,
        }
    }

    fn as_reverse_mut(&mut self) -> Option<&mut ReverseEdgeConfig> {
        match self {
            Self::Reverse(edge) => Some(edge),
            Self::Forward(_) | Self::Transparent(_) => None,
        }
    }
}
