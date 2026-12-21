use super::super::defaults::*;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct SystemLogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for SystemLogConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LogOutputConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_log_output_format")]
    pub format: String,
    #[serde(default = "default_log_rotation")]
    pub rotation: String,
    #[serde(default = "default_log_rotation_count")]
    #[schemars(range(min = 1))]
    pub rotation_count: usize,
}

impl Default for LogOutputConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: None,
            format: default_log_output_format(),
            rotation: default_log_rotation(),
            rotation_count: default_log_rotation_count(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AccessLogConfig {
    #[serde(flatten)]
    pub output: LogOutputConfig,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub redact: CaptureRedactionConfig,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditLogConfig {
    #[serde(flatten)]
    pub output: LogOutputConfig,
    #[serde(default)]
    pub include: Vec<AuditIncludeField>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditIncludeField {
    Subject,
    Groups,
    DeviceId,
    Posture,
    Tenant,
    AuthStrength,
    Idp,
    IdentitySource,
    PolicyTags,
    DecisionServicePolicyId,
    MatchedRule,
    MatchedRoute,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct MetricsConfig {
    pub listen: String,
    #[serde(default = "default_metrics_path")]
    pub path: String,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default = "default_metrics_max_concurrent_connections")]
    #[schemars(range(min = 1))]
    pub max_concurrent_connections: usize,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub io_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_acme_challenge")]
    #[schemars(extend("enum" = ["http-01", "tls-alpn-01", "dns-01"]))]
    pub challenge: String,
    #[serde(default)]
    pub directory_url: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub terms_of_service_agreed: bool,
    #[serde(default)]
    pub http01_listen: Option<String>,
    #[serde(default)]
    pub dns_hook: Option<AcmeDnsHookConfig>,
    #[serde(default = "default_acme_renew_before_days")]
    #[schemars(range(min = 1))]
    pub renew_before_days: u64,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub failure_backoff_initial_secs: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub failure_backoff_max_secs: Option<u64>,
}

impl AcmeConfig {
    /// Default initial ACME failure backoff in seconds.
    pub const DEFAULT_FAILURE_BACKOFF_INITIAL_SECS: u64 = 3600;
    /// Default maximum ACME failure backoff in seconds.
    pub const DEFAULT_FAILURE_BACKOFF_MAX_SECS: u64 = 86400;

    /// Effective initial failure backoff: configured value or 3600s when omitted.
    pub fn effective_failure_backoff_initial_secs(&self) -> u64 {
        self.failure_backoff_initial_secs
            .unwrap_or(Self::DEFAULT_FAILURE_BACKOFF_INITIAL_SECS)
    }

    /// Effective maximum failure backoff: configured value or 86400s when omitted.
    pub fn effective_failure_backoff_max_secs(&self) -> u64 {
        self.failure_backoff_max_secs
            .unwrap_or(Self::DEFAULT_FAILURE_BACKOFF_MAX_SECS)
    }

    /// Effective initial failure backoff as a [`Duration`].
    pub fn effective_failure_backoff_initial(&self) -> Duration {
        Duration::from_secs(self.effective_failure_backoff_initial_secs())
    }

    /// Effective maximum failure backoff as a [`Duration`].
    pub fn effective_failure_backoff_max(&self) -> Duration {
        Duration::from_secs(self.effective_failure_backoff_max_secs())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeDnsHookConfig {
    pub set_command: String,
    pub clear_command: String,
    #[serde(default)]
    pub propagation_wait_secs: u64,
    #[serde(default = "default_acme_dns_hook_timeout_secs")]
    #[schemars(range(min = 1))]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OtelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_otel_protocol")]
    pub protocol: String,
    #[serde(default = "default_otel_level")]
    pub level: String,
    #[serde(default = "default_otel_sample_percent")]
    #[schemars(range(max = 100))]
    pub sample_percent: u32,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub redact: CaptureRedactionConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct ExporterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub shm_path: String,
    #[serde(default = "default_exporter_shm_size_mb")]
    pub shm_size_mb: usize,
    /// Drop policy for the shared-memory ring stage only: when the ring
    /// is full, `true` drops the event and `false` waits for space. The
    /// proxy-side event queue is always non-blocking regardless of this
    /// flag: a saturated queue drops captures (metered by
    /// `qpx_exporter_events_dropped_total`) instead of stalling proxied
    /// traffic.
    #[serde(default)]
    pub lossy: bool,
    #[serde(default = "default_exporter_max_queue_events")]
    pub max_queue_events: usize,
    #[serde(default)]
    pub capture: ExporterCaptureConfig,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct ExporterCaptureConfig {
    #[serde(default = "default_exporter_capture_plaintext")]
    pub plaintext: bool,
    #[serde(default = "default_exporter_capture_encrypted")]
    pub encrypted: bool,
    #[serde(default = "default_exporter_max_chunk_bytes")]
    pub max_chunk_bytes: usize,
    #[serde(default)]
    pub redact: CaptureRedactionConfig,
}

impl Default for ExporterCaptureConfig {
    fn default() -> Self {
        Self {
            plaintext: default_exporter_capture_plaintext(),
            encrypted: default_exporter_capture_encrypted(),
            max_chunk_bytes: default_exporter_max_chunk_bytes(),
            redact: CaptureRedactionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct CaptureRedactionConfig {
    #[serde(default = "default_capture_redact_headers")]
    pub headers: Vec<String>,
    #[serde(default = "default_capture_redact_query_keys")]
    pub query_keys: Vec<String>,
    #[serde(default)]
    pub json_paths: Vec<String>,
}

impl Default for CaptureRedactionConfig {
    fn default() -> Self {
        Self {
            headers: default_capture_redact_headers(),
            query_keys: default_capture_redact_query_keys(),
            json_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapturePolicyConfig {
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub plaintext: CapturePlaintextPolicyConfig,
}

/// Largest body a stream-sampled plaintext capture may keep.
pub(crate) const MAX_PLAINTEXT_BODY_SAMPLE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapturePlaintextPolicyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub headers: bool,
    #[serde(default)]
    pub body: CaptureBodyMode,
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_PLAINTEXT_BODY_SAMPLE_BYTES))]
    pub body_sample_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(max = 100))]
    pub sample_percent: Option<u32>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_body_bytes: Option<usize>,
    #[serde(default)]
    pub redact: CaptureRedactionConfig,
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureBodyMode {
    #[default]
    Disabled,
    Full,
    StreamSample,
}

impl CaptureBodyMode {
    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub fn is_full(self) -> bool {
        matches!(self, Self::Full)
    }

    pub fn is_stream_sample(self) -> bool {
        matches!(self, Self::StreamSample)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Full => "full",
            Self::StreamSample => "stream_sample",
        }
    }
}

fn default_capture_redact_headers() -> Vec<String> {
    [
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn default_capture_redact_query_keys() -> Vec<String> {
    [
        "token",
        "password",
        "session",
        "access_token",
        "code",
        "id_token",
        "refresh_token",
        "client_secret",
        "client_assertion",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}
