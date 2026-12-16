pub(super) fn default_log_level() -> String {
    "info".to_string()
}

pub(super) fn default_true() -> bool {
    true
}

pub(super) fn default_log_format() -> String {
    "json".to_string()
}

pub(super) fn default_log_output_format() -> String {
    "json".to_string()
}

pub(super) fn default_log_rotation() -> String {
    "daily".to_string()
}

pub(super) fn default_log_rotation_count() -> usize {
    30
}

pub(super) fn default_metrics_path() -> String {
    "/metrics".to_string()
}

pub(super) fn default_acme_renew_before_days() -> u64 {
    30
}

pub(super) fn default_acme_dns_hook_timeout_secs() -> u64 {
    60
}

pub(super) fn default_acme_challenge() -> String {
    "http-01".to_string()
}

pub(super) fn default_otel_protocol() -> String {
    "grpc".to_string()
}

pub(super) fn default_otel_level() -> String {
    "info".to_string()
}

pub(super) fn default_otel_sample_percent() -> u32 {
    100
}

pub(super) fn default_user_filter() -> String {
    "(|(uid={username})(sAMAccountName={username})(userPrincipalName={username}))".to_string()
}

pub(super) fn default_group_filter() -> String {
    "(|(member={user_dn})(memberUid={username}))".to_string()
}

pub(super) fn default_group_attr() -> String {
    "cn".to_string()
}

pub(super) fn default_ldap_require_starttls() -> bool {
    true
}

pub(super) fn default_ldap_timeout_ms() -> u64 {
    5_000
}

pub(super) fn default_verify_upstream() -> bool {
    true
}

pub(super) fn default_lb() -> String {
    "round_robin".to_string()
}

pub(super) fn default_retry_attempts() -> usize {
    2
}

pub(super) fn default_retry_backoff() -> u64 {
    100
}

pub(super) fn default_retry_body_threshold_bytes() -> usize {
    64 * 1024
}

/// Effective default lifetime for Digest authentication nonces, in seconds.
pub const DEFAULT_DIGEST_NONCE_TTL_SECS: u64 = 300;

/// Effective default lifetime for cached LDAP authentication results, in seconds.
pub const DEFAULT_LDAP_CACHE_TTL_SECS: u64 = 60;

/// Default interval between active health-check probes, in milliseconds.
pub const DEFAULT_HEALTH_CHECK_INTERVAL_MS: u64 = 5_000;

/// Default timeout for a single active health-check probe, in milliseconds.
pub const DEFAULT_HEALTH_CHECK_TIMEOUT_MS: u64 = 1_000;

/// Default number of consecutive probe failures before an endpoint is ejected.
pub const DEFAULT_HEALTH_CHECK_FAIL_THRESHOLD: u32 = 3;

/// Default cooldown before an ejected endpoint is probed again, in milliseconds.
pub const DEFAULT_HEALTH_CHECK_COOLDOWN_MS: u64 = 30_000;

pub(super) fn default_health_check_interval_ms() -> u64 {
    DEFAULT_HEALTH_CHECK_INTERVAL_MS
}

pub(super) fn default_health_check_timeout_ms() -> u64 {
    DEFAULT_HEALTH_CHECK_TIMEOUT_MS
}

pub(super) fn default_health_check_fail_threshold() -> u32 {
    DEFAULT_HEALTH_CHECK_FAIL_THRESHOLD
}

pub(super) fn default_health_check_cooldown_ms() -> u64 {
    DEFAULT_HEALTH_CHECK_COOLDOWN_MS
}

/// RFC 9298 section 3.1 recommends at least two minutes before closing
/// inactive UDP sockets. Shared by CONNECT-UDP and CONNECT-IP defaults.
pub(super) fn default_connect_udp_idle_timeout_secs() -> u64 {
    120
}

pub(super) fn default_connect_udp_max_capsule_buffer_bytes() -> usize {
    256 * 1024
}

pub(super) fn default_ftp_max_request_body_bytes() -> usize {
    8 * 1024 * 1024
}

pub(super) fn default_ftp_max_download_bytes() -> usize {
    64 * 1024 * 1024
}

pub(super) fn default_ftp_timeout_ms() -> u64 {
    10_000
}

pub(super) fn default_xdp_metadata_mode() -> String {
    "proxy-v2".to_string()
}

pub(super) fn default_xdp_require_metadata() -> bool {
    true
}

pub(super) fn default_local_response_status() -> u16 {
    200
}

pub(super) fn default_decision_service_timeout_ms() -> u64 {
    300
}

pub(super) fn default_decision_service_max_response_bytes() -> usize {
    64 * 1024
}

pub(super) fn default_reverse_enforce_sni_host_match() -> bool {
    true
}

pub(super) fn default_reverse_backend_weight() -> u32 {
    100
}

pub(super) fn default_reverse_mirror_percent() -> u32 {
    100
}

pub(super) fn default_reverse_h3_passthrough_max_sessions() -> usize {
    4096
}

pub(super) fn default_reverse_h3_passthrough_idle_timeout_secs() -> u64 {
    60
}

pub(super) fn default_reverse_h3_passthrough_max_new_sessions_per_sec() -> u64 {
    1024
}

pub(super) fn default_reverse_h3_passthrough_min_client_bytes() -> usize {
    1200
}

pub(super) fn default_reverse_h3_passthrough_max_amplification() -> u32 {
    3
}

pub(super) fn default_destination_resolution_precedence()
-> Vec<crate::config::DestinationEvidenceSourceKind> {
    vec![
        crate::config::DestinationEvidenceSourceKind::PolicyContext,
        crate::config::DestinationEvidenceSourceKind::Cert,
        crate::config::DestinationEvidenceSourceKind::Sni,
        crate::config::DestinationEvidenceSourceKind::Host,
        crate::config::DestinationEvidenceSourceKind::Ip,
        crate::config::DestinationEvidenceSourceKind::TlsFingerprint,
        crate::config::DestinationEvidenceSourceKind::Heuristic,
    ]
}

pub(super) fn default_destination_conflict_mode() -> crate::config::DestinationConflictMode {
    crate::config::DestinationConflictMode::PreferHighestConfidence
}

pub(super) fn default_destination_merge_mode() -> crate::config::DestinationMergeMode {
    crate::config::DestinationMergeMode::StrongestPerDimension
}

pub(super) fn default_http_guard_enable_smuggling_checks() -> bool {
    true
}

pub(super) fn default_http_guard_enable_invalid_framing_checks() -> bool {
    true
}

pub(super) fn default_http_compression_min_body_bytes() -> usize {
    512
}

pub(super) fn default_http_compression_max_body_bytes() -> usize {
    8 * 1024 * 1024
}

pub(super) fn default_http_compression_enable_gzip() -> bool {
    true
}

pub(super) fn default_http_compression_enable_brotli() -> bool {
    true
}

pub(super) fn default_http_compression_enable_zstd() -> bool {
    true
}

pub(super) fn default_http_compression_gzip_level() -> u32 {
    6
}

pub(super) fn default_http_compression_brotli_level() -> u32 {
    5
}

pub(super) fn default_runtime_body_channel_capacity() -> usize {
    16
}

pub(super) fn default_runtime_max_grpc_web_trailer_bytes() -> u64 {
    64 * 1024
}

pub(super) fn default_sse_flush_policy() -> crate::config::SseFlushPolicy {
    crate::config::SseFlushPolicy::LowLatency
}

pub(super) fn default_sse_idle_timeout_ms() -> u64 {
    300_000
}

pub(super) fn default_sse_max_stream_duration_ms() -> u64 {
    3_600_000
}

pub(super) fn default_sse_max_line_bytes() -> usize {
    8 * 1024
}

pub(super) fn default_sse_max_event_id_bytes() -> usize {
    256
}

pub(super) fn default_http_compression_zstd_level() -> i32 {
    3
}

pub(super) fn default_http_compression_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .clamp(1, 8)
}

pub(super) fn default_http_cache_purge_methods() -> Vec<String> {
    vec!["PURGE".to_string()]
}

pub(super) fn default_http_cache_purge_response_status() -> u16 {
    204
}

pub(super) fn default_runtime_reuse_port() -> bool {
    true
}

pub(super) fn default_runtime_tcp_backlog() -> i32 {
    4096
}

pub(super) fn default_runtime_max_ftp_concurrency() -> usize {
    32
}

pub(super) fn default_runtime_max_concurrent_connections() -> usize {
    8192
}

pub(super) fn default_runtime_max_h3_streams_per_connection() -> usize {
    128
}

pub(super) fn default_runtime_h3_stream_receive_window_bytes() -> u64 {
    1024 * 1024
}

pub(super) fn default_runtime_h3_connection_receive_window_bytes() -> u64 {
    4 * 1024 * 1024
}

pub(super) fn default_runtime_h3_send_window_bytes() -> u64 {
    4 * 1024 * 1024
}

pub(super) fn default_runtime_h3_max_uni_streams() -> usize {
    1024
}

pub(super) fn default_runtime_h3_origin_pool_max_connections_per_origin() -> usize {
    4
}

pub(super) fn default_runtime_h3_origin_pool_max_inflight_streams_per_connection() -> usize {
    128
}

pub(super) fn default_runtime_upstream_proxy_max_concurrent_per_endpoint() -> usize {
    8
}

pub(super) fn default_runtime_upstream_max_idle_connections_per_origin() -> usize {
    128
}

pub(super) fn default_runtime_h2_server_max_header_list_size_bytes() -> u32 {
    128 * 1024
}

pub(super) fn default_runtime_h2_server_max_concurrent_streams() -> u32 {
    256
}

pub(super) fn default_runtime_h2_initial_stream_window_size_bytes() -> u32 {
    1024 * 1024
}

pub(super) fn default_runtime_h2_initial_connection_window_size_bytes() -> u32 {
    4 * 1024 * 1024
}

pub(super) fn default_runtime_max_h3_request_body_bytes() -> usize {
    16 * 1024 * 1024
}

pub(super) fn default_runtime_max_h3_response_body_bytes() -> usize {
    16 * 1024 * 1024
}

pub(super) fn default_runtime_max_reverse_retry_template_body_bytes() -> usize {
    8 * 1024 * 1024
}

pub(super) fn default_runtime_max_observed_request_body_bytes() -> usize {
    8 * 1024 * 1024
}

pub(super) fn default_runtime_max_observed_response_body_bytes() -> usize {
    8 * 1024 * 1024
}

pub(super) fn default_runtime_cache_writeback_concurrency() -> usize {
    16
}

pub(super) fn default_runtime_upstream_http_timeout_ms() -> u64 {
    30_000
}

pub(super) fn default_runtime_tls_peek_timeout_ms() -> u64 {
    1_000
}

pub(super) fn default_runtime_http_header_read_timeout_ms() -> u64 {
    10_000
}

pub(super) fn default_runtime_upgrade_wait_timeout_ms() -> u64 {
    10_000
}

pub(super) fn default_runtime_tunnel_idle_timeout_ms() -> u64 {
    300_000
}

pub(super) fn default_runtime_h3_read_timeout_ms() -> u64 {
    10_000
}

pub(super) fn default_runtime_h3_request_body_drain_max_concurrent() -> usize {
    1024
}

pub(super) fn default_runtime_h3_request_body_drain_timeout_ms() -> u64 {
    30_000
}

pub(super) fn default_runtime_datagram_channel_capacity() -> usize {
    64
}

pub(super) fn default_runtime_webtransport_datagram_channel_capacity() -> usize {
    64
}

pub(super) fn default_runtime_webtransport_stream_channel_capacity() -> usize {
    64
}

pub(super) fn default_runtime_max_grpc_message_bytes() -> u64 {
    4 * 1024 * 1024
}

pub(super) fn default_runtime_max_grpc_stream_duration_ms() -> u64 {
    300_000
}

pub(super) fn default_identity_proxy_name() -> String {
    "qpx".to_string()
}

pub(super) fn default_identity_auth_realm() -> String {
    "qpx".to_string()
}

pub(super) fn default_identity_metrics_prefix() -> String {
    "qpx".to_string()
}

pub(super) fn default_message_blocked() -> String {
    "blocked".to_string()
}

pub(super) fn default_message_forbidden() -> String {
    "forbidden".to_string()
}

pub(super) fn default_message_trace_disabled() -> String {
    "trace disabled".to_string()
}

pub(super) fn default_message_proxy_error() -> String {
    "proxy error".to_string()
}

pub(super) fn default_message_proxy_auth_required() -> String {
    "proxy auth required".to_string()
}

pub(super) fn default_message_reverse_error() -> String {
    "reverse_edge error".to_string()
}

pub(super) fn default_message_cache_miss() -> String {
    "cache miss".to_string()
}

pub(super) fn default_message_unsupported_ftp_method() -> String {
    "unsupported ftp method".to_string()
}

pub(super) fn default_message_ftp_disabled() -> String {
    "ftp over http disabled".to_string()
}

pub(super) fn default_message_connect_udp_disabled() -> String {
    "connect-udp disabled".to_string()
}

pub(super) fn default_message_upstream_connect_udp_failed() -> String {
    "upstream connect-udp failed".to_string()
}

pub(super) fn default_metrics_max_concurrent_connections() -> usize {
    32
}

pub(super) fn default_exporter_max_queue_events() -> usize {
    4096
}

pub(super) fn default_exporter_shm_size_mb() -> usize {
    16
}

pub(super) fn default_exporter_capture_plaintext() -> bool {
    false
}

pub(super) fn default_exporter_capture_encrypted() -> bool {
    false
}

pub(super) fn default_exporter_max_chunk_bytes() -> usize {
    16 * 1024
}

pub(super) fn default_cache_backend_kind() -> String {
    "redis".to_string()
}

pub(super) fn default_cache_timeout_ms() -> u64 {
    1500
}

pub(super) fn default_cache_writer_lease_ttl_ms() -> u64 {
    5_000
}

pub(super) fn default_cache_max_object_bytes() -> usize {
    1024 * 1024
}

pub(super) fn default_cache_commit_lock_stripes() -> usize {
    64
}

pub(super) fn default_cache_disk_sweep_interval_secs() -> u64 {
    60
}

pub(super) fn default_upstream_discovery_interval_ms() -> u64 {
    30_000
}

pub(super) fn default_upstream_discovery_min_ttl_ms() -> u64 {
    1_000
}

pub(super) fn default_upstream_discovery_max_ttl_ms() -> u64 {
    300_000
}

pub(super) fn default_upstream_discovery_stale_hold_ms() -> u64 {
    30_000
}

/// Default per-attempt budget for one forward-DNS discovery refresh, covering
/// all lookups in the attempt. Sized to cover a multi-lookup refresh at the
/// resolver's 2s per-query timeout (`DNS_QUERY_TIMEOUT` in
/// `qpxd/src/upstream/origin/dns.rs`): up to five sequential 2s queries.
pub(super) fn default_upstream_discovery_refresh_timeout_ms() -> u64 {
    10_000
}

pub(super) fn default_rate_limit_key() -> String {
    "src_ip".to_string()
}

pub(super) fn default_rate_limit_apply_to() -> Vec<super::types::RateLimitApplyTo> {
    vec![super::types::RateLimitApplyTo::Request]
}

pub(super) fn default_rate_limit_quota_interval_secs() -> u64 {
    60
}

pub(super) fn default_reverse_affinity_key() -> String {
    "src_ip".to_string()
}

pub(super) fn default_ipc_timeout_ms() -> u64 {
    30_000
}
