use super::super::defaults::*;
use serde::Deserialize;

pub const MAX_SSE_STREAM_DURATION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
pub const MAX_SSE_EVENT_ID_BYTES: usize = 4096;
pub const MAX_GRPC_STREAM_DURATION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_GRPC_WEB_TRAILER_BYTES: u64 = 1024 * 1024;
pub const MAX_OBSERVED_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Largest QUIC varint (2^62 - 1): the biggest HTTP/3 flow-control window.
const MAX_QUIC_VARINT: u64 = (1 << 62) - 1;
/// Largest value a 32-bit counter field can carry.
const MAX_U32: u64 = u32::MAX as u64;
/// Largest value an HTTP/2-style signed integer field can carry.
const MAX_HTTP_INTEGER: u64 = i32::MAX as u64;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct IdentityConfig {
    #[serde(default = "default_identity_proxy_name")]
    pub proxy_name: String,
    #[serde(default = "default_identity_auth_realm")]
    pub auth_realm: String,
    #[serde(default = "default_identity_metrics_prefix")]
    pub metrics_prefix: String,
    #[serde(default)]
    pub generated_user_agent: Option<String>,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            proxy_name: default_identity_proxy_name(),
            auth_realm: default_identity_auth_realm(),
            metrics_prefix: default_identity_metrics_prefix(),
            generated_user_agent: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct MessagesConfig {
    #[serde(default = "default_message_blocked")]
    pub blocked: String,
    #[serde(default = "default_message_forbidden")]
    pub forbidden: String,
    #[serde(default = "default_message_trace_disabled")]
    pub trace_disabled: String,
    #[serde(default = "default_message_proxy_error")]
    pub proxy_error: String,
    #[serde(default = "default_message_proxy_auth_required")]
    pub proxy_auth_required: String,
    #[serde(default = "default_message_reverse_error")]
    pub reverse_error: String,
    #[serde(default = "default_message_cache_miss")]
    pub cache_miss: String,
    #[serde(default = "default_message_unsupported_ftp_method")]
    pub unsupported_ftp_method: String,
    #[serde(default = "default_message_ftp_disabled")]
    pub ftp_disabled: String,
    #[serde(default = "default_message_connect_udp_disabled")]
    pub connect_udp_disabled: String,
    #[serde(default = "default_message_upstream_connect_udp_failed")]
    pub upstream_connect_udp_failed: String,
}

impl Default for MessagesConfig {
    fn default() -> Self {
        Self {
            blocked: default_message_blocked(),
            forbidden: default_message_forbidden(),
            trace_disabled: default_message_trace_disabled(),
            proxy_error: default_message_proxy_error(),
            proxy_auth_required: default_message_proxy_auth_required(),
            reverse_error: default_message_reverse_error(),
            cache_miss: default_message_cache_miss(),
            unsupported_ftp_method: default_message_unsupported_ftp_method(),
            ftp_disabled: default_message_ftp_disabled(),
            connect_udp_disabled: default_message_connect_udp_disabled(),
            upstream_connect_udp_failed: default_message_upstream_connect_udp_failed(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownLengthExactSizePolicy {
    #[default]
    Reject,
    Buffer,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SseStreamingPolicy {
    #[serde(default = "default_true")]
    pub disable_compression: bool,
    #[serde(default = "default_sse_flush_policy")]
    pub flush_policy: SseFlushPolicy,
    #[serde(default = "default_sse_idle_timeout_ms")]
    #[schemars(range(min = 1))]
    pub idle_timeout_ms: u64,
    #[serde(default = "default_sse_max_stream_duration_ms")]
    #[schemars(range(min = 1, max = MAX_SSE_STREAM_DURATION_MS))]
    pub max_stream_duration_ms: u64,
    #[serde(default = "default_sse_max_line_bytes")]
    #[schemars(range(min = 1, max = MAX_SSE_LINE_BYTES))]
    pub max_line_bytes: usize,
    #[serde(default = "default_sse_max_event_id_bytes")]
    #[schemars(range(min = 1, max = MAX_SSE_EVENT_ID_BYTES))]
    pub max_event_id_bytes: usize,
}

impl Default for SseStreamingPolicy {
    fn default() -> Self {
        Self {
            disable_compression: true,
            flush_policy: default_sse_flush_policy(),
            idle_timeout_ms: default_sse_idle_timeout_ms(),
            max_stream_duration_ms: default_sse_max_stream_duration_ms(),
            max_line_bytes: default_sse_max_line_bytes(),
            max_event_id_bytes: default_sse_max_event_id_bytes(),
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SseFlushPolicy {
    #[default]
    LowLatency,
    Batched,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamingConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub body_channel_capacity: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub body_read_timeout_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub body_send_timeout_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_request_body_bytes: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_response_body_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrpcConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_message_bytes: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_GRPC_WEB_TRAILER_BYTES))]
    pub max_web_trailer_bytes: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_GRPC_STREAM_DURATION_MS))]
    pub max_stream_duration_ms: Option<u64>,
    #[serde(default)]
    pub observe_messages: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StreamingRequirement {
    #[default]
    Preferred,
    Required,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum H3RequestBodyDrainMode {
    #[default]
    Bounded,
    Abort,
    BestEffort,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct H3RequestBodyDrainConfig {
    #[serde(default)]
    pub mode: H3RequestBodyDrainMode,
    #[serde(default = "default_runtime_h3_request_body_drain_max_concurrent")]
    #[schemars(range(min = 1))]
    pub max_concurrent: usize,
    #[serde(default = "default_runtime_h3_request_body_drain_timeout_ms")]
    #[schemars(range(min = 1))]
    pub timeout_ms: u64,
}

impl Default for H3RequestBodyDrainConfig {
    fn default() -> Self {
        Self {
            mode: H3RequestBodyDrainMode::default(),
            max_concurrent: default_runtime_h3_request_body_drain_max_concurrent(),
            timeout_ms: default_runtime_h3_request_body_drain_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub worker_threads: Option<usize>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_blocking_threads: Option<usize>,
    #[serde(default = "default_runtime_max_ftp_concurrency")]
    #[schemars(range(min = 1))]
    pub max_ftp_concurrency: usize,
    #[serde(default = "default_runtime_max_concurrent_connections")]
    #[schemars(range(min = 1))]
    pub max_concurrent_connections: usize,
    #[serde(default = "default_runtime_max_h3_streams_per_connection")]
    #[schemars(range(min = 1))]
    pub max_h3_streams_per_connection: usize,
    #[serde(default = "default_runtime_h3_max_uni_streams")]
    #[schemars(range(max = MAX_U32, min = 3))]
    pub h3_max_uni_streams: usize,
    #[serde(default)]
    pub h3_allow_connection_migration: bool,
    #[serde(default = "default_runtime_h3_stream_receive_window_bytes")]
    #[schemars(range(max = MAX_QUIC_VARINT, min = 1))]
    pub h3_stream_receive_window_bytes: u64,
    #[serde(default = "default_runtime_h3_connection_receive_window_bytes")]
    #[schemars(range(max = MAX_QUIC_VARINT, min = 1))]
    pub h3_connection_receive_window_bytes: u64,
    #[serde(default = "default_runtime_h3_send_window_bytes")]
    #[schemars(range(min = 1))]
    pub h3_send_window_bytes: u64,
    #[serde(default = "default_runtime_h3_origin_pool_max_connections_per_origin")]
    #[schemars(range(min = 1))]
    pub h3_origin_pool_max_connections_per_origin: usize,
    #[serde(default = "default_runtime_h3_origin_pool_max_inflight_streams_per_connection")]
    #[schemars(range(min = 1))]
    pub h3_origin_pool_max_inflight_streams_per_connection: usize,
    #[serde(default)]
    pub trace_enabled: bool,
    #[serde(default)]
    pub trace_reflect_all_headers: bool,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub acceptor_tasks_per_listener: Option<usize>,
    #[serde(default = "default_runtime_reuse_port")]
    pub reuse_port: bool,
    #[serde(default = "default_runtime_tcp_backlog")]
    #[schemars(range(max = MAX_HTTP_INTEGER, min = 1))]
    pub tcp_backlog: i32,
    #[serde(default = "default_runtime_max_h3_request_body_bytes")]
    #[schemars(range(min = 1))]
    pub max_h3_request_body_bytes: usize,
    #[serde(default = "default_runtime_max_h3_response_body_bytes")]
    #[schemars(range(min = 1))]
    pub max_h3_response_body_bytes: usize,
    #[serde(default = "default_runtime_max_reverse_retry_template_body_bytes")]
    #[schemars(range(max = 67108864, min = 1))]
    pub max_reverse_retry_template_body_bytes: usize,
    #[serde(default = "default_runtime_max_observed_request_body_bytes")]
    #[schemars(range(max = 67108864, min = 1))]
    pub max_observed_request_body_bytes: usize,
    #[serde(default = "default_runtime_max_observed_response_body_bytes")]
    #[schemars(range(max = 67108864, min = 1))]
    pub max_observed_response_body_bytes: usize,
    #[serde(default = "default_runtime_cache_writeback_concurrency")]
    #[schemars(range(max = 2305843009213693951u64, min = 1))]
    pub cache_writeback_concurrency: usize,
    #[serde(default)]
    pub unknown_length_exact_size: UnknownLengthExactSizePolicy,
    #[serde(default = "default_runtime_upstream_http_timeout_ms")]
    #[schemars(range(min = 1))]
    pub upstream_http_timeout_ms: u64,
    #[serde(default = "default_runtime_upstream_proxy_max_concurrent_per_endpoint")]
    #[schemars(range(min = 1))]
    pub upstream_proxy_max_concurrent_per_endpoint: usize,
    #[serde(default = "default_runtime_upstream_max_idle_connections_per_origin")]
    #[schemars(range(min = 1))]
    pub upstream_max_idle_connections_per_origin: usize,
    #[serde(default = "default_runtime_h2_server_max_header_list_size_bytes")]
    #[schemars(range(max = MAX_U32, min = 1))]
    pub h2_server_max_header_list_size_bytes: u32,
    #[serde(default = "default_runtime_h2_server_max_concurrent_streams")]
    #[schemars(range(max = MAX_U32, min = 1))]
    pub h2_server_max_concurrent_streams: u32,
    #[serde(default = "default_runtime_h2_initial_stream_window_size_bytes")]
    #[schemars(range(max = MAX_HTTP_INTEGER, min = 1))]
    pub h2_initial_stream_window_size_bytes: u32,
    #[serde(default = "default_runtime_h2_initial_connection_window_size_bytes")]
    #[schemars(range(max = MAX_HTTP_INTEGER, min = 1))]
    pub h2_initial_connection_window_size_bytes: u32,
    #[serde(default = "default_runtime_tls_peek_timeout_ms")]
    #[schemars(range(min = 1))]
    pub tls_peek_timeout_ms: u64,
    #[serde(default = "default_runtime_http1_max_header_bytes")]
    #[schemars(range(min = 1))]
    pub http1_max_header_bytes: usize,
    #[serde(default = "default_runtime_h3_max_field_section_size_bytes")]
    #[schemars(range(max = MAX_QUIC_VARINT, min = 1))]
    pub h3_max_field_section_size_bytes: u64,
    #[serde(default = "default_runtime_http_header_read_timeout_ms")]
    #[schemars(range(min = 1))]
    pub http_header_read_timeout_ms: u64,
    #[serde(default = "default_runtime_upgrade_wait_timeout_ms")]
    #[schemars(range(min = 1))]
    pub upgrade_wait_timeout_ms: u64,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub upgrade_drain_deadline_secs: Option<u64>,
    #[serde(default = "default_runtime_shutdown_drain_deadline_secs")]
    #[schemars(range(min = 1))]
    pub shutdown_drain_deadline_secs: u64,
    #[serde(default = "default_runtime_tunnel_idle_timeout_ms")]
    #[schemars(range(min = 1))]
    pub tunnel_idle_timeout_ms: u64,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub nameserver_cache_ttl_secs: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub dns_query_timeout_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub dns_ttl_fallback_secs: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub connect_handshake_timeout_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub idle_timeout_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub rate_limit_entry_ttl_secs: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_connection_duration_ms: Option<u64>,
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub max_upstream_connection_duration_ms: Option<u64>,
    #[serde(default = "default_runtime_h3_read_timeout_ms")]
    #[schemars(range(min = 1))]
    pub h3_read_timeout_ms: u64,
    #[serde(default)]
    pub h3_request_body_drain: H3RequestBodyDrainConfig,
    #[serde(default = "default_runtime_body_channel_capacity")]
    #[schemars(range(min = 1))]
    pub body_channel_capacity: usize,
    #[serde(default = "default_runtime_datagram_channel_capacity")]
    #[schemars(range(min = 1))]
    pub datagram_channel_capacity: usize,
    #[serde(default = "default_runtime_transparent_udp_max_active_lanes")]
    #[schemars(range(min = 1))]
    pub transparent_udp_max_active_lanes: usize,
    #[serde(default = "default_runtime_transparent_udp_max_pending_datagrams")]
    #[schemars(range(min = 1))]
    pub transparent_udp_max_pending_datagrams: usize,
    #[serde(default = "default_runtime_transparent_udp_max_pending_per_lane")]
    #[schemars(range(min = 1))]
    pub transparent_udp_max_pending_per_lane: usize,
    #[serde(default = "default_runtime_max_grpc_message_bytes")]
    #[schemars(range(min = 1))]
    pub max_grpc_message_bytes: u64,
    #[serde(default = "default_runtime_max_grpc_web_trailer_bytes")]
    #[schemars(range(max = MAX_GRPC_WEB_TRAILER_BYTES, min = 1))]
    pub max_grpc_web_trailer_bytes: u64,
    #[serde(default = "default_runtime_max_grpc_stream_duration_ms")]
    #[schemars(range(max = MAX_GRPC_STREAM_DURATION_MS, min = 1))]
    pub max_grpc_stream_duration_ms: u64,
    #[serde(default)]
    pub sse: SseStreamingPolicy,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            worker_threads: None,
            max_blocking_threads: None,
            max_ftp_concurrency: default_runtime_max_ftp_concurrency(),
            max_concurrent_connections: default_runtime_max_concurrent_connections(),
            max_h3_streams_per_connection: default_runtime_max_h3_streams_per_connection(),
            h3_max_uni_streams: default_runtime_h3_max_uni_streams(),
            h3_allow_connection_migration: false,
            h3_stream_receive_window_bytes: default_runtime_h3_stream_receive_window_bytes(),
            h3_connection_receive_window_bytes: default_runtime_h3_connection_receive_window_bytes(
            ),
            h3_send_window_bytes: default_runtime_h3_send_window_bytes(),
            h3_origin_pool_max_connections_per_origin:
                default_runtime_h3_origin_pool_max_connections_per_origin(),
            h3_origin_pool_max_inflight_streams_per_connection:
                default_runtime_h3_origin_pool_max_inflight_streams_per_connection(),
            trace_enabled: false,
            trace_reflect_all_headers: false,
            acceptor_tasks_per_listener: None,
            reuse_port: default_runtime_reuse_port(),
            tcp_backlog: default_runtime_tcp_backlog(),
            max_h3_request_body_bytes: default_runtime_max_h3_request_body_bytes(),
            max_h3_response_body_bytes: default_runtime_max_h3_response_body_bytes(),
            max_reverse_retry_template_body_bytes:
                default_runtime_max_reverse_retry_template_body_bytes(),
            max_observed_request_body_bytes: default_runtime_max_observed_request_body_bytes(),
            max_observed_response_body_bytes: default_runtime_max_observed_response_body_bytes(),
            cache_writeback_concurrency: default_runtime_cache_writeback_concurrency(),
            unknown_length_exact_size: UnknownLengthExactSizePolicy::default(),
            upstream_http_timeout_ms: default_runtime_upstream_http_timeout_ms(),
            upstream_proxy_max_concurrent_per_endpoint:
                default_runtime_upstream_proxy_max_concurrent_per_endpoint(),
            upstream_max_idle_connections_per_origin:
                default_runtime_upstream_max_idle_connections_per_origin(),
            h2_server_max_header_list_size_bytes:
                default_runtime_h2_server_max_header_list_size_bytes(),
            h2_server_max_concurrent_streams: default_runtime_h2_server_max_concurrent_streams(),
            h2_initial_stream_window_size_bytes:
                default_runtime_h2_initial_stream_window_size_bytes(),
            h2_initial_connection_window_size_bytes:
                default_runtime_h2_initial_connection_window_size_bytes(),
            tls_peek_timeout_ms: default_runtime_tls_peek_timeout_ms(),
            http1_max_header_bytes: default_runtime_http1_max_header_bytes(),
            h3_max_field_section_size_bytes: default_runtime_h3_max_field_section_size_bytes(),
            http_header_read_timeout_ms: default_runtime_http_header_read_timeout_ms(),
            upgrade_wait_timeout_ms: default_runtime_upgrade_wait_timeout_ms(),
            upgrade_drain_deadline_secs: None,
            shutdown_drain_deadline_secs: default_runtime_shutdown_drain_deadline_secs(),
            tunnel_idle_timeout_ms: default_runtime_tunnel_idle_timeout_ms(),
            nameserver_cache_ttl_secs: None,
            dns_query_timeout_ms: None,
            dns_ttl_fallback_secs: None,
            connect_handshake_timeout_ms: None,
            idle_timeout_ms: None,
            rate_limit_entry_ttl_secs: None,
            max_connection_duration_ms: None,
            max_upstream_connection_duration_ms: None,
            h3_read_timeout_ms: default_runtime_h3_read_timeout_ms(),
            h3_request_body_drain: H3RequestBodyDrainConfig::default(),
            body_channel_capacity: default_runtime_body_channel_capacity(),
            datagram_channel_capacity: default_runtime_datagram_channel_capacity(),
            transparent_udp_max_active_lanes: default_runtime_transparent_udp_max_active_lanes(),
            transparent_udp_max_pending_datagrams:
                default_runtime_transparent_udp_max_pending_datagrams(),
            transparent_udp_max_pending_per_lane:
                default_runtime_transparent_udp_max_pending_per_lane(),
            max_grpc_message_bytes: default_runtime_max_grpc_message_bytes(),
            max_grpc_web_trailer_bytes: default_runtime_max_grpc_web_trailer_bytes(),
            max_grpc_stream_duration_ms: default_runtime_max_grpc_stream_duration_ms(),
            sse: SseStreamingPolicy::default(),
        }
    }
}
