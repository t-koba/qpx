mod defaults;
mod load;
mod types;
mod validate;

// Tokio Semaphore::MAX_PERMITS is an intrinsic storage limit, not a tuning policy.
// Config and schema are also built without the optional Tokio dependency.
const MAX_CACHE_WRITEBACK_CONCURRENCY: usize = usize::MAX >> 3;
#[cfg(feature = "ipc-support")]
const _: () = assert!(MAX_CACHE_WRITEBACK_CONCURRENCY == tokio::sync::Semaphore::MAX_PERMITS);

/// Default wire byte limit for each HTTP/1 head or trailer block.
pub const DEFAULT_HTTP1_MAX_HEADER_BYTES: usize = 128 * 1024;

pub use defaults::{
    DEFAULT_HEALTH_CHECK_COOLDOWN_MS, DEFAULT_HEALTH_CHECK_FAIL_THRESHOLD,
    DEFAULT_HEALTH_CHECK_INTERVAL_MS, DEFAULT_HEALTH_CHECK_TIMEOUT_MS,
};

pub use load::{
    ConfigLoadError, load_config, load_config_value, load_config_with_sources, load_configs,
    load_configs_tracking_sources, load_configs_with_sources,
};
pub use types::{
    AccessLogConfig, AcmeConfig, AcmeDnsHookConfig, ActionConfig, ActionKind,
    AdaptiveThresholdConfig, ApiMetadataConfig, ApiMetadataLinkConfig, AuditIncludeField,
    AuditLogConfig, AuthConfig, BearerIdentityConfig, BearerIdentitySourceConfig,
    CacheBackendConfig, CachePolicyConfig, CachePurgeModuleConfig, CacheWriterMode,
    CaptureBodyMode, CapturePlaintextPolicyConfig, CapturePolicyConfig, CaptureRedactionConfig,
    CertificateMatchConfig, ClientCertificateForwardingConfig, Config, ConnectIpConfig,
    ConnectTcpConfig, ConnectUdpConfig, ConsecutiveFailuresConfig, CookieSameSiteConfig,
    CookieSecurityConfig, CorsConfig, DecisionConfig, DecisionServiceAuthConfig,
    DecisionServiceAuthorityConfig, DecisionServiceCacheConfig, DecisionServiceCapabilityConfig,
    DecisionServiceConfig, DecisionServiceConstraintsConfig, DecisionServiceContractConfig,
    DecisionServiceDriver, DecisionServiceHttpMessageSignaturesConfig,
    DecisionServiceMappingRuleConfig, DecisionServiceMappingTargetDocument,
    DecisionServiceMtlsConfig, DecisionServicePepSignalConfig, DecisionServiceQpxSchemasConfig,
    DecisionServiceRemoteSchemasConfig, DecisionServiceSchemaRefConfig,
    DecisionServiceSchemaResolutionConfig, DecisionServiceSchemasConfig,
    DecisionServiceSignatureAlgorithm, DestinationConflictMode, DestinationDimensionMatchConfig,
    DestinationEvidenceSourceKind, DestinationMatchConfig, DestinationMergeMode,
    DestinationMinConfidenceConfig, DestinationResolutionConfig,
    DestinationResolutionOverrideConfig, DestinationResolutionPolicyConfig, DpopConfig, EdgeConfig,
    EjectionConfig, EndpointLifecycleConfig, ExporterCaptureConfig, ExporterConfig,
    ForwardedConfig, FtpConfig, GrpcConfig, H3RequestBodyDrainConfig, H3RequestBodyDrainMode,
    HalfOpenConfig, HeaderCaptureConfig, HeaderControl, HeaderMatch, HealthCheckConfig, HstsConfig,
    Http3IngressEdgeConfig, HttpGlobalConfig, HttpGuardJsonConfig, HttpGuardLimitsConfig,
    HttpGuardMultipartConfig, HttpGuardNormalizeConfig, HttpGuardProfileConfig,
    HttpGuardProtocolSafetyConfig, HttpHealthCheckConfig, HttpModuleChainConfig, HttpModuleConfig,
    HttpPolicyConfig, HttpResponseCacheEffectsConfig, HttpResponseEffectsConfig,
    HttpResponseMirrorEffectsConfig, HttpResponseRetryEffectsConfig, HttpResponseRuleConfig,
    IdentityClaimsConfig, IdentityConfig, IdentitySourceConfig, IdentitySourceFromConfig,
    IdentitySourceHeadersConfig, IdentitySourceKind, IngressEdgeConfig, IngressEdgeMode,
    IpcBodyLimitConfig, IpcMode, IpcUpstreamConfig, LatencyThresholdConfig, LocalResponseConfig,
    LocalUser, LogOutputConfig, MAX_GRPC_STREAM_DURATION_MS, MAX_GRPC_WEB_TRAILER_BYTES,
    MAX_OBSERVED_BODY_BYTES, MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES, MAX_SSE_EVENT_ID_BYTES,
    MAX_SSE_LINE_BYTES, MAX_SSE_STREAM_DURATION_MS, MatchConfig, MessagesConfig, MetricsConfig,
    MtlsIdentityMapConfig, NamedSetConfig, NamedSetKind, OAuth2ClientAuthMethod,
    OAuth2ClientCredentialsConfig, OriginConfig, OriginalDstConfig, OriginalDstSource, OtelConfig,
    OutlierDetectionConfig, PathRewriteConfig, PolicyContextConfig, RateLimitApplyTo,
    RateLimitConfig, RateLimitProfileConfig, RateLimitQuotaConfig, RateLimitRequestsConfig,
    RateLimitSessionsConfig, RateLimitTrafficConfig, RegexPathRewriteConfig, RegexReplace,
    ReportingCollectorConfig, ResilienceConfig, ResilienceRetryConfig,
    ResponseCompressionDictionaryConfig, ResponseCompressionModuleConfig, RetryBudgetConfig,
    ReverseAffinityConfig, ReverseEdgeConfig, ReverseHttp3Config, ReverseRouteBackendConfig,
    ReverseRouteConfig, ReverseRouteMirrorConfig, ReverseRouteTargetConfig, ReverseTlsConfig,
    ReverseTlsPassthroughRouteConfig, RpcLocalResponseConfig, RpcMatchConfig, RuleAuthConfig,
    RuleConfig, RuntimeConfig, SecurityConfig, SignedAssertionConfig, SseFlushPolicy,
    SseStreamingPolicy, StreamingConfig, StreamingRequirement, SubrequestModuleConfig,
    SubrequestPhase, SubrequestResponseMode, SystemLogConfig, TelemetryConfig, TlsCertConfig,
    TlsFingerprintMatchConfig, TlsInspectionConfig, TlsPassthroughMatchConfig, TrafficConfig,
    UnknownLengthExactSizePolicy, UntrustedForwardedChainPolicy, UpstreamConfig,
    UpstreamDiscoveryConfig, UpstreamDiscoveryKind, UpstreamTlsTrustConfig,
    UpstreamTlsTrustProfileConfig, WebDavOriginConfig, XdpConfig, canonical_schema_value,
    input_schema_value,
};

#[cfg(test)]
mod tests;
