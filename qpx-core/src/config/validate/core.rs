use anyhow::{Result, anyhow};

use super::super::MAX_CACHE_WRITEBACK_CONCURRENCY;
use super::super::types::{
    Config, IdentityConfig, MAX_OBSERVED_BODY_BYTES, MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES,
    MessagesConfig, RuntimeConfig,
};
use super::rules::validate_sse_policy_fields;

pub(super) fn validate_listener_topology(config: &Config) -> Result<()> {
    if config.edge_count() == 0 {
        return Err(anyhow!("no edges configured"));
    }
    Ok(())
}

pub(super) fn validate_identity_config(identity: &IdentityConfig) -> Result<()> {
    if identity.proxy_name.trim().is_empty() {
        return Err(anyhow!("identity.proxy_name must not be empty"));
    }
    if !crate::http_token::is_http_token(identity.proxy_name.as_str()) {
        return Err(anyhow!("identity.proxy_name must be a valid HTTP token"));
    }
    if identity.auth_realm.trim().is_empty() {
        return Err(anyhow!("identity.auth_realm must not be empty"));
    }
    if identity.metrics_prefix.trim().is_empty() {
        return Err(anyhow!("identity.metrics_prefix must not be empty"));
    }
    let first = identity
        .metrics_prefix
        .chars()
        .next()
        .ok_or_else(|| anyhow!("identity.metrics_prefix must not be empty"))?;
    if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
        return Err(anyhow!(
            "identity.metrics_prefix must start with [A-Za-z_:]"
        ));
    }
    if !identity
        .metrics_prefix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    {
        return Err(anyhow!(
            "identity.metrics_prefix must contain only [A-Za-z0-9_:]"
        ));
    }
    if let Some(ua) = identity.generated_user_agent.as_deref()
        && ua.trim().is_empty()
    {
        return Err(anyhow!(
            "identity.generated_user_agent must not be empty when set"
        ));
    }
    Ok(())
}

pub(super) fn validate_messages_config(messages: &MessagesConfig) -> Result<()> {
    for (field, value) in [
        ("messages.blocked", messages.blocked.as_str()),
        ("messages.forbidden", messages.forbidden.as_str()),
        ("messages.trace_disabled", messages.trace_disabled.as_str()),
        ("messages.proxy_error", messages.proxy_error.as_str()),
        (
            "messages.proxy_auth_required",
            messages.proxy_auth_required.as_str(),
        ),
        ("messages.reverse_error", messages.reverse_error.as_str()),
        ("messages.cache_miss", messages.cache_miss.as_str()),
        (
            "messages.unsupported_ftp_method",
            messages.unsupported_ftp_method.as_str(),
        ),
        ("messages.ftp_disabled", messages.ftp_disabled.as_str()),
        (
            "messages.connect_udp_disabled",
            messages.connect_udp_disabled.as_str(),
        ),
        (
            "messages.upstream_connect_udp_failed",
            messages.upstream_connect_udp_failed.as_str(),
        ),
    ] {
        if value.trim().is_empty() {
            return Err(anyhow!("{field} must not be empty"));
        }
    }
    Ok(())
}

pub(super) fn validate_runtime_config(runtime: &RuntimeConfig) -> Result<()> {
    if runtime.max_h3_request_body_bytes == 0 {
        return Err(anyhow!("runtime.max_h3_request_body_bytes must be >= 1"));
    }
    if runtime.max_h3_response_body_bytes == 0 {
        return Err(anyhow!("runtime.max_h3_response_body_bytes must be >= 1"));
    }
    if runtime.max_reverse_retry_template_body_bytes == 0 {
        return Err(anyhow!(
            "runtime.max_reverse_retry_template_body_bytes must be >= 1"
        ));
    }
    if runtime.max_reverse_retry_template_body_bytes > MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES {
        return Err(anyhow!(
            "runtime.max_reverse_retry_template_body_bytes must be <= {MAX_REVERSE_RETRY_TEMPLATE_BODY_BYTES}"
        ));
    }
    if runtime.max_observed_request_body_bytes == 0 {
        return Err(anyhow!(
            "runtime.max_observed_request_body_bytes must be >= 1"
        ));
    }
    if runtime.max_observed_request_body_bytes > MAX_OBSERVED_BODY_BYTES {
        return Err(anyhow!(
            "runtime.max_observed_request_body_bytes must be <= {MAX_OBSERVED_BODY_BYTES}"
        ));
    }
    if runtime.max_observed_response_body_bytes == 0 {
        return Err(anyhow!(
            "runtime.max_observed_response_body_bytes must be >= 1"
        ));
    }
    if runtime.max_observed_response_body_bytes > MAX_OBSERVED_BODY_BYTES {
        return Err(anyhow!(
            "runtime.max_observed_response_body_bytes must be <= {MAX_OBSERVED_BODY_BYTES}"
        ));
    }
    if !(1..=MAX_CACHE_WRITEBACK_CONCURRENCY).contains(&runtime.cache_writeback_concurrency) {
        return Err(anyhow!(
            "runtime.cache_writeback_concurrency must be in 1..={MAX_CACHE_WRITEBACK_CONCURRENCY} (Tokio semaphore maximum)"
        ));
    }
    if runtime.max_ftp_concurrency == 0 {
        return Err(anyhow!("runtime.max_ftp_concurrency must be >= 1"));
    }
    if runtime.max_concurrent_connections == 0 {
        return Err(anyhow!("runtime.max_concurrent_connections must be >= 1"));
    }
    if runtime.max_h3_streams_per_connection == 0 {
        return Err(anyhow!(
            "runtime.max_h3_streams_per_connection must be >= 1"
        ));
    }
    if runtime.h3_max_uni_streams < 3 {
        return Err(anyhow!(
            "runtime.h3_max_uni_streams must be >= 3 (HTTP/3 control, QPACK encoder and QPACK decoder streams)"
        ));
    }
    if u32::try_from(runtime.h3_max_uni_streams).is_err() {
        return Err(anyhow!(
            "runtime.h3_max_uni_streams must be <= {}",
            u32::MAX
        ));
    }
    validate_quic_receive_window(
        runtime.h3_stream_receive_window_bytes,
        "runtime.h3_stream_receive_window_bytes",
    )?;
    validate_quic_receive_window(
        runtime.h3_connection_receive_window_bytes,
        "runtime.h3_connection_receive_window_bytes",
    )?;
    validate_quic_receive_window(
        runtime.h3_max_field_section_size_bytes,
        "runtime.h3_max_field_section_size_bytes",
    )?;
    if runtime.h3_send_window_bytes == 0 {
        return Err(anyhow!("runtime.h3_send_window_bytes must be >= 1"));
    }
    if runtime.h3_origin_pool_max_connections_per_origin == 0 {
        return Err(anyhow!(
            "runtime.h3_origin_pool_max_connections_per_origin must be >= 1"
        ));
    }
    if runtime.h3_origin_pool_max_inflight_streams_per_connection == 0 {
        return Err(anyhow!(
            "runtime.h3_origin_pool_max_inflight_streams_per_connection must be >= 1"
        ));
    }
    if runtime.upstream_http_timeout_ms == 0 {
        return Err(anyhow!("runtime.upstream_http_timeout_ms must be >= 1"));
    }
    if runtime.upstream_proxy_max_concurrent_per_endpoint == 0 {
        return Err(anyhow!(
            "runtime.upstream_proxy_max_concurrent_per_endpoint must be >= 1"
        ));
    }
    if runtime.upstream_max_idle_connections_per_origin == 0 {
        return Err(anyhow!(
            "runtime.upstream_max_idle_connections_per_origin must be >= 1"
        ));
    }
    if runtime.h2_server_max_header_list_size_bytes == 0 {
        return Err(anyhow!(
            "runtime.h2_server_max_header_list_size_bytes must be >= 1"
        ));
    }
    if runtime.h2_server_max_concurrent_streams == 0 {
        return Err(anyhow!(
            "runtime.h2_server_max_concurrent_streams must be >= 1"
        ));
    }
    validate_h2_window_size(
        runtime.h2_initial_stream_window_size_bytes,
        "runtime.h2_initial_stream_window_size_bytes",
    )?;
    validate_h2_window_size(
        runtime.h2_initial_connection_window_size_bytes,
        "runtime.h2_initial_connection_window_size_bytes",
    )?;
    if runtime.tls_peek_timeout_ms == 0 {
        return Err(anyhow!("runtime.tls_peek_timeout_ms must be >= 1"));
    }
    if runtime.http1_max_header_bytes == 0 {
        return Err(anyhow!("runtime.http1_max_header_bytes must be >= 1"));
    }
    if runtime.http_header_read_timeout_ms == 0 {
        return Err(anyhow!("runtime.http_header_read_timeout_ms must be >= 1"));
    }
    if runtime.upgrade_wait_timeout_ms == 0 {
        return Err(anyhow!("runtime.upgrade_wait_timeout_ms must be >= 1"));
    }
    if matches!(runtime.upgrade_drain_deadline_secs, Some(0)) {
        return Err(anyhow!("runtime.upgrade_drain_deadline_secs must be >= 1"));
    }
    if runtime.shutdown_drain_deadline_secs == 0 {
        return Err(anyhow!("runtime.shutdown_drain_deadline_secs must be >= 1"));
    }
    if runtime.tunnel_idle_timeout_ms == 0 {
        return Err(anyhow!("runtime.tunnel_idle_timeout_ms must be >= 1"));
    }
    if matches!(runtime.nameserver_cache_ttl_secs, Some(0)) {
        return Err(anyhow!("runtime.nameserver_cache_ttl_secs must be >= 1"));
    }
    if matches!(runtime.dns_query_timeout_ms, Some(0)) {
        return Err(anyhow!("runtime.dns_query_timeout_ms must be >= 1"));
    }
    if matches!(runtime.dns_ttl_fallback_secs, Some(0)) {
        return Err(anyhow!("runtime.dns_ttl_fallback_secs must be >= 1"));
    }
    if matches!(runtime.connect_handshake_timeout_ms, Some(0)) {
        return Err(anyhow!("runtime.connect_handshake_timeout_ms must be >= 1"));
    }
    if matches!(runtime.idle_timeout_ms, Some(0)) {
        return Err(anyhow!("runtime.idle_timeout_ms must be >= 1"));
    }
    if matches!(runtime.rate_limit_entry_ttl_secs, Some(0)) {
        return Err(anyhow!("runtime.rate_limit_entry_ttl_secs must be >= 1"));
    }
    if matches!(runtime.max_connection_duration_ms, Some(0)) {
        return Err(anyhow!("runtime.max_connection_duration_ms must be >= 1"));
    }
    if matches!(runtime.max_upstream_connection_duration_ms, Some(0)) {
        return Err(anyhow!(
            "runtime.max_upstream_connection_duration_ms must be >= 1"
        ));
    }
    if runtime.h3_read_timeout_ms == 0 {
        return Err(anyhow!("runtime.h3_read_timeout_ms must be >= 1"));
    }
    if runtime.h3_request_body_drain.max_concurrent == 0 {
        return Err(anyhow!(
            "runtime.h3_request_body_drain.max_concurrent must be >= 1"
        ));
    }
    if runtime.h3_request_body_drain.timeout_ms == 0 {
        return Err(anyhow!(
            "runtime.h3_request_body_drain.timeout_ms must be >= 1"
        ));
    }
    if runtime.body_channel_capacity == 0 {
        return Err(anyhow!("runtime.body_channel_capacity must be >= 1"));
    }
    if runtime.datagram_channel_capacity == 0 {
        return Err(anyhow!("runtime.datagram_channel_capacity must be >= 1"));
    }
    if runtime.transparent_udp_max_active_lanes == 0 {
        return Err(anyhow!(
            "runtime.transparent_udp_max_active_lanes must be >= 1"
        ));
    }
    if runtime.transparent_udp_max_pending_datagrams == 0 {
        return Err(anyhow!(
            "runtime.transparent_udp_max_pending_datagrams must be >= 1"
        ));
    }
    if runtime.transparent_udp_max_pending_per_lane == 0 {
        return Err(anyhow!(
            "runtime.transparent_udp_max_pending_per_lane must be >= 1"
        ));
    }
    if runtime.max_grpc_message_bytes == 0 {
        return Err(anyhow!("runtime.max_grpc_message_bytes must be >= 1"));
    }
    if runtime.max_grpc_web_trailer_bytes == 0 {
        return Err(anyhow!("runtime.max_grpc_web_trailer_bytes must be >= 1"));
    }
    if runtime.max_grpc_web_trailer_bytes > crate::config::MAX_GRPC_WEB_TRAILER_BYTES {
        return Err(anyhow!(
            "runtime.max_grpc_web_trailer_bytes must be <= {}",
            crate::config::MAX_GRPC_WEB_TRAILER_BYTES
        ));
    }
    if runtime.max_grpc_stream_duration_ms == 0 {
        return Err(anyhow!("runtime.max_grpc_stream_duration_ms must be >= 1"));
    }
    if runtime.max_grpc_stream_duration_ms > crate::config::MAX_GRPC_STREAM_DURATION_MS {
        return Err(anyhow!(
            "runtime.max_grpc_stream_duration_ms must be <= {}",
            crate::config::MAX_GRPC_STREAM_DURATION_MS
        ));
    }
    validate_sse_policy_fields(&runtime.sse, "runtime")?;
    if let Some(worker_threads) = runtime.worker_threads
        && worker_threads == 0
    {
        return Err(anyhow!("runtime.worker_threads must be >= 1"));
    }
    if let Some(max_blocking_threads) = runtime.max_blocking_threads
        && max_blocking_threads == 0
    {
        return Err(anyhow!("runtime.max_blocking_threads must be >= 1"));
    }
    if let Some(acceptor_tasks) = runtime.acceptor_tasks_per_listener
        && acceptor_tasks == 0
    {
        return Err(anyhow!("runtime.acceptor_tasks_per_listener must be >= 1"));
    }
    if runtime.tcp_backlog <= 0 {
        return Err(anyhow!("runtime.tcp_backlog must be >= 1"));
    }
    Ok(())
}

fn validate_h2_window_size(size: u32, name: &str) -> Result<()> {
    const MAX_H2_WINDOW_SIZE: u32 = (1 << 31) - 1;
    if size == 0 {
        return Err(anyhow!("{name} must be >= 1"));
    }
    if size > MAX_H2_WINDOW_SIZE {
        return Err(anyhow!("{name} must be <= {MAX_H2_WINDOW_SIZE}"));
    }
    Ok(())
}

fn validate_quic_receive_window(size: u64, name: &str) -> Result<()> {
    // QUIC receive credit is a 62-bit variable-length integer (RFC 9000).
    const MAX_QUIC_VARINT: u64 = (1 << 62) - 1;
    if size == 0 || size > MAX_QUIC_VARINT {
        return Err(anyhow!("{name} must be in 1..={MAX_QUIC_VARINT}"));
    }
    Ok(())
}
