use anyhow::{Result, anyhow};
use cidr::IpCidr;

use crate::config::types::{
    EndpointLifecycleConfig, GrpcConfig, HealthCheckConfig, ResilienceConfig,
    ReverseAffinityConfig, SseStreamingPolicy, StreamingConfig, XdpConfig,
};

use super::header::validate_header_name;
use super::{Validate, validate_optional};

impl Validate for ResilienceConfig {
    fn validate(&self, context: &str) -> Result<()> {
        validate_resilience_fields(self, context)
    }
}

pub(crate) fn validate_resilience_config(
    resilience: Option<&ResilienceConfig>,
    context: &str,
) -> Result<()> {
    validate_optional(resilience, context)
}

pub(crate) fn validate_streaming_config(
    streaming: Option<&StreamingConfig>,
    context: &str,
) -> Result<()> {
    let Some(streaming) = streaming else {
        return Ok(());
    };
    if matches!(streaming.body_channel_capacity, Some(0)) {
        return Err(anyhow!(
            "{context} streaming.body_channel_capacity must be >= 1"
        ));
    }
    if matches!(streaming.body_read_timeout_ms, Some(0)) {
        return Err(anyhow!(
            "{context} streaming.body_read_timeout_ms must be >= 1"
        ));
    }
    if matches!(streaming.body_send_timeout_ms, Some(0)) {
        return Err(anyhow!(
            "{context} streaming.body_send_timeout_ms must be >= 1"
        ));
    }
    if matches!(streaming.max_request_body_bytes, Some(0)) {
        return Err(anyhow!(
            "{context} streaming.max_request_body_bytes must be >= 1"
        ));
    }
    if matches!(streaming.max_response_body_bytes, Some(0)) {
        return Err(anyhow!(
            "{context} streaming.max_response_body_bytes must be >= 1"
        ));
    }
    Ok(())
}

pub(crate) fn validate_grpc_config(grpc: Option<&GrpcConfig>, context: &str) -> Result<()> {
    let Some(grpc) = grpc else {
        return Ok(());
    };
    if matches!(grpc.max_message_bytes, Some(0)) {
        return Err(anyhow!("{context} grpc.max_message_bytes must be >= 1"));
    }
    if matches!(grpc.max_web_trailer_bytes, Some(0)) {
        return Err(anyhow!("{context} grpc.max_web_trailer_bytes must be >= 1"));
    }
    if let Some(max_web_trailer_bytes) = grpc.max_web_trailer_bytes
        && max_web_trailer_bytes > crate::config::MAX_GRPC_WEB_TRAILER_BYTES
    {
        return Err(anyhow!(
            "{context} grpc.max_web_trailer_bytes must be <= {}",
            crate::config::MAX_GRPC_WEB_TRAILER_BYTES
        ));
    }
    if matches!(grpc.max_stream_duration_ms, Some(0)) {
        return Err(anyhow!(
            "{context} grpc.max_stream_duration_ms must be >= 1"
        ));
    }
    if let Some(duration_ms) = grpc.max_stream_duration_ms
        && duration_ms > crate::config::MAX_GRPC_STREAM_DURATION_MS
    {
        return Err(anyhow!(
            "{context} grpc.max_stream_duration_ms must be <= {}",
            crate::config::MAX_GRPC_STREAM_DURATION_MS
        ));
    }
    Ok(())
}

pub(crate) fn validate_sse_policy(sse: Option<&SseStreamingPolicy>, context: &str) -> Result<()> {
    let Some(sse) = sse else {
        return Ok(());
    };
    validate_sse_policy_fields(sse, context)
}

pub(crate) fn validate_sse_policy_fields(sse: &SseStreamingPolicy, context: &str) -> Result<()> {
    if sse.idle_timeout_ms == 0 {
        return Err(anyhow!("{context} sse.idle_timeout_ms must be >= 1"));
    }
    if sse.max_stream_duration_ms == 0 {
        return Err(anyhow!("{context} sse.max_stream_duration_ms must be >= 1"));
    }
    if sse.max_stream_duration_ms > crate::config::MAX_SSE_STREAM_DURATION_MS {
        return Err(anyhow!(
            "{context} sse.max_stream_duration_ms must be <= {}",
            crate::config::MAX_SSE_STREAM_DURATION_MS
        ));
    }
    if sse.idle_timeout_ms > sse.max_stream_duration_ms {
        return Err(anyhow!(
            "{context} sse.idle_timeout_ms must be <= sse.max_stream_duration_ms"
        ));
    }
    if sse.max_line_bytes == 0 {
        return Err(anyhow!("{context} sse.max_line_bytes must be >= 1"));
    }
    if sse.max_line_bytes > crate::config::MAX_SSE_LINE_BYTES {
        return Err(anyhow!(
            "{context} sse.max_line_bytes must be <= {}",
            crate::config::MAX_SSE_LINE_BYTES
        ));
    }
    if sse.max_event_id_bytes == 0 {
        return Err(anyhow!("{context} sse.max_event_id_bytes must be >= 1"));
    }
    if sse.max_event_id_bytes > crate::config::MAX_SSE_EVENT_ID_BYTES {
        return Err(anyhow!(
            "{context} sse.max_event_id_bytes must be <= {}",
            crate::config::MAX_SSE_EVENT_ID_BYTES
        ));
    }
    Ok(())
}

fn validate_resilience_fields(resilience: &ResilienceConfig, context: &str) -> Result<()> {
    if let Some(policy) = &resilience.half_open {
        for (field, zero) in [
            ("max_probes", policy.max_probes == Some(0)),
            ("successes_to_close", policy.successes_to_close == Some(0)),
            ("probe_timeout_ms", policy.probe_timeout_ms == Some(0)),
        ] {
            if zero {
                return Err(anyhow!(
                    "{context} resilience.half_open.{field} must be >= 1"
                ));
            }
        }
    }
    if let Some(retry) = resilience.retry.as_ref() {
        if retry.attempts == 0 {
            return Err(anyhow!("{context} resilience.retry.attempts must be >= 1"));
        }
        if retry.retry_body_threshold_bytes == 0 {
            return Err(anyhow!(
                "{context} resilience.retry.retry_body_threshold_bytes must be >= 1"
            ));
        }
        if let Some(budget) = retry.budget.as_ref() {
            if !(1..=100).contains(&budget.retry_percent) {
                return Err(anyhow!(
                    "{context} resilience.retry.budget.retry_percent must be in 1..=100"
                ));
            }
            const MAX_BURST_TOKENS: u32 = u32::MAX / 100;
            if !(1..=MAX_BURST_TOKENS).contains(&budget.burst_tokens) {
                return Err(anyhow!(
                    "{context} resilience.retry.budget.burst_tokens must be in 1..={MAX_BURST_TOKENS}"
                ));
            }
        }
    }
    if matches!(resilience.max_upstream_concurrency, Some(0)) {
        return Err(anyhow!(
            "{context} resilience.max_upstream_concurrency must be >= 1"
        ));
    }
    if let Some(outlier) = resilience.outlier_detection.as_ref() {
        if let Some(failures) = outlier.consecutive_failures.as_ref() {
            for (name, value) in [
                ("http_5xx", failures.http_5xx),
                ("timeouts", failures.timeouts),
                ("connect_errors", failures.connect_errors),
                ("resets", failures.resets),
            ] {
                if matches!(value, Some(0)) {
                    return Err(anyhow!(
                        "{context} resilience.outlier_detection.consecutive_failures.{name} must be >= 1"
                    ));
                }
            }
        }
        if let Some(success_rate) = outlier.success_rate.as_ref() {
            if matches!(success_rate.min_requests, Some(0)) {
                return Err(anyhow!(
                    "{context} resilience.outlier_detection.success_rate.min_requests must be >= 1"
                ));
            }
            if matches!(success_rate.stdev_factor_milli, Some(0)) {
                return Err(anyhow!(
                    "{context} resilience.outlier_detection.success_rate.stdev_factor_milli must be >= 1"
                ));
            }
            // One host has no peer to be relative to; the pure decision in
            // `qpxd/src/upstream/health.rs` needs at least two rates to form
            // a mean and a deviation.
            if matches!(success_rate.min_hosts, Some(0) | Some(1)) {
                return Err(anyhow!(
                    "{context} resilience.outlier_detection.success_rate.min_hosts must be >= 2"
                ));
            }
            if matches!(success_rate.interval_ms, Some(0)) {
                return Err(anyhow!(
                    "{context} resilience.outlier_detection.success_rate.interval_ms must be >= 1"
                ));
            }
        }
        if let Some(latency) = outlier.latency.as_ref() {
            if matches!(latency.p95_ms, Some(0)) {
                return Err(anyhow!(
                    "{context} resilience.outlier_detection.latency.p95_ms must be >= 1"
                ));
            }
            if matches!(latency.min_requests, Some(0)) {
                return Err(anyhow!(
                    "{context} resilience.outlier_detection.latency.min_requests must be >= 1"
                ));
            }
        }
    }
    if let Some(ejection) = resilience.ejection.as_ref() {
        if matches!(ejection.base_ms, Some(0)) {
            return Err(anyhow!(
                "{context} resilience.ejection.base_ms must be >= 1"
            ));
        }
        if matches!(ejection.max_ms, Some(0)) {
            return Err(anyhow!("{context} resilience.ejection.max_ms must be >= 1"));
        }
        if let (Some(base_ms), Some(max_ms)) = (ejection.base_ms, ejection.max_ms)
            && max_ms < base_ms
        {
            return Err(anyhow!(
                "{context} resilience.ejection.max_ms ({max_ms}) must be >= ejection.base_ms ({base_ms}): ejection grows from base and never exceeds max"
            ));
        }
    }
    Ok(())
}
pub(crate) fn validate_health_check_config(
    reverse_name: &str,
    health: Option<&HealthCheckConfig>,
    context: &str,
) -> Result<()> {
    let Some(health) = health else {
        return Ok(());
    };
    if health.interval_ms == 0 {
        return Err(anyhow!(
            "{} {} health_check.interval_ms must be >= 1",
            context,
            reverse_name
        ));
    }
    if health.timeout_ms == 0 {
        return Err(anyhow!(
            "{} {} health_check.timeout_ms must be >= 1",
            context,
            reverse_name
        ));
    }
    if health.fail_threshold == 0 {
        return Err(anyhow!(
            "{} {} health_check.fail_threshold must be >= 1",
            context,
            reverse_name
        ));
    }
    if health.cooldown_ms == 0 {
        return Err(anyhow!(
            "{} {} health_check.cooldown_ms must be >= 1",
            context,
            reverse_name
        ));
    }
    if let Some(http) = health.http.as_ref() {
        if let Some(path) = http.path.as_deref() {
            let path = path.trim();
            if path.is_empty() {
                return Err(anyhow!(
                    "{} {} health_check.http.path must not be empty when set",
                    context,
                    reverse_name
                ));
            }
            if !path.starts_with('/') {
                return Err(anyhow!(
                    "{} {} health_check.http.path must start with '/'",
                    context,
                    reverse_name
                ));
            }
            path.parse::<http::uri::PathAndQuery>().map_err(|_| {
                anyhow!(
                    "{} {} health_check.http.path is invalid: {}",
                    context,
                    reverse_name,
                    path
                )
            })?;
        }
        if let Some(method) = http.method.as_deref() {
            let normalized = method.trim().to_ascii_uppercase();
            if normalized != "HEAD" && normalized != "GET" {
                return Err(anyhow!(
                    "{} {} health_check.http.method must be HEAD or GET",
                    context,
                    reverse_name
                ));
            }
        }
        if let Some(statuses) = http.expected_status.as_ref() {
            if statuses.is_empty() {
                return Err(anyhow!(
                    "{} {} health_check.http.expected_status must not be empty when set",
                    context,
                    reverse_name
                ));
            }
            for code in statuses {
                if !(100..=599).contains(code) {
                    return Err(anyhow!(
                        "{} {} health_check.http.expected_status has invalid status code: {}",
                        context,
                        reverse_name,
                        code
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_endpoint_lifecycle_config(
    config: Option<&EndpointLifecycleConfig>,
    context: &str,
) -> Result<()> {
    let Some(config) = config else {
        return Ok(());
    };
    if config.slow_start_ms.is_none()
        && config.warmup_ms.is_none()
        && config.drain_timeout_ms.is_none()
    {
        return Err(anyhow!(
            "{context} lifecycle must set at least one of slow_start_ms, warmup_ms, or drain_timeout_ms"
        ));
    }
    if matches!(config.slow_start_ms, Some(0)) {
        return Err(anyhow!("{context} lifecycle.slow_start_ms must be >= 1"));
    }
    if matches!(config.warmup_ms, Some(0)) {
        return Err(anyhow!("{context} lifecycle.warmup_ms must be >= 1"));
    }
    if matches!(config.drain_timeout_ms, Some(0)) {
        return Err(anyhow!("{context} lifecycle.drain_timeout_ms must be >= 1"));
    }
    Ok(())
}

pub(crate) fn validate_affinity_config(
    config: Option<&ReverseAffinityConfig>,
    context: &str,
) -> Result<()> {
    let Some(config) = config else {
        return Ok(());
    };
    let raw = config.key.trim();
    let Some(canonical) = config.canonical_key() else {
        return Err(anyhow!(
            "{context} affinity.key must be one of: src_ip, host, header, cookie, user, tenant, query (got {})",
            raw.to_ascii_lowercase()
        ));
    };
    match canonical {
        "src_ip" | "host" | "user" | "tenant" => {}
        "header" => {
            let header = config.header.as_deref().unwrap_or("").trim();
            if header.is_empty() {
                return Err(anyhow!(
                    "{context} affinity.key=header requires affinity.header"
                ));
            }
            validate_header_name(header, &format!("{context} affinity.header"))?;
        }
        "cookie" => {
            if config.cookie.as_deref().unwrap_or("").trim().is_empty() {
                return Err(anyhow!(
                    "{context} affinity.key=cookie requires affinity.cookie"
                ));
            }
        }
        "query" => {
            if config.query.as_deref().unwrap_or("").trim().is_empty() {
                return Err(anyhow!(
                    "{context} affinity.key=query requires affinity.query"
                ));
            }
        }
        other => {
            return Err(anyhow!(
                "{context} affinity.key must be one of: src_ip, host, header, cookie, user, tenant, query (got {other})"
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_xdp_config(kind: &str, name: &str, xdp: Option<&XdpConfig>) -> Result<()> {
    let Some(xdp) = xdp else {
        return Ok(());
    };
    if xdp.enabled && xdp.metadata_mode != "proxy-v2" {
        return Err(anyhow!(
            "{kind} {} has unsupported xdp metadata_mode: {}",
            name,
            xdp.metadata_mode
        ));
    }
    if xdp.enabled {
        if xdp.trusted_peers.is_empty() {
            return Err(anyhow!(
                "{kind} {} xdp.enabled requires xdp.trusted_peers",
                name
            ));
        }
        for peer in &xdp.trusted_peers {
            let _: IpCidr = peer
                .parse()
                .map_err(|_| anyhow!("{kind} {} invalid xdp trusted peer CIDR: {}", name, peer))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod affinity_key_tests {
    use super::*;
    use crate::config::ReverseAffinityConfig;

    fn affinity(key: &str) -> ReverseAffinityConfig {
        ReverseAffinityConfig {
            key: key.to_string(),
            header: Some("x-key".to_string()),
            cookie: Some("sess".to_string()),
            query: Some("k".to_string()),
        }
    }

    #[test]
    fn validated_affinity_keys_include_source_ip_alias() {
        for key in [
            "src_ip",
            "source_ip",
            "host",
            "header",
            "cookie",
            "user",
            "tenant",
            "query",
        ] {
            validate_affinity_config(Some(&affinity(key)), "test").expect("valid key");
        }
        assert_eq!(
            affinity("source_ip").canonical_key(),
            affinity("src_ip").canonical_key()
        );
    }

    #[test]
    fn unknown_affinity_key_is_rejected() {
        assert!(validate_affinity_config(Some(&affinity("dc")), "test").is_err());
    }
}

#[cfg(test)]
mod retry_budget_validation_tests {
    use super::*;
    use crate::config::{ResilienceConfig, ResilienceRetryConfig, RetryBudgetConfig};

    fn resilience(retry_percent: u32, burst_tokens: u32) -> ResilienceConfig {
        ResilienceConfig {
            retry: Some(ResilienceRetryConfig {
                attempts: 2,
                retry_body_threshold_bytes: 64 * 1024,
                budget: Some(RetryBudgetConfig {
                    retry_percent,
                    burst_tokens,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn budget_bounds_are_inclusive_at_both_ends() {
        for (percent, burst) in [(1, 1), (25, 4), (100, 1), (100, u32::MAX / 100)] {
            validate_resilience_fields(&resilience(percent, burst), "test")
                .expect("valid retry budget");
        }
    }

    #[test]
    fn budget_one_step_outside_bounds_is_rejected() {
        for (percent, burst, field) in [
            (0, 4, "retry_percent"),
            (101, 4, "retry_percent"),
            (25, 0, "burst_tokens"),
            (25, u32::MAX / 100 + 1, "burst_tokens"),
        ] {
            let err =
                validate_resilience_fields(&resilience(percent, burst), "test").expect_err(field);
            assert!(err.to_string().contains(field), "{err}");
        }
    }
}

#[cfg(test)]
mod unsupported_knob_tests {
    use super::*;
    use crate::config::{
        AdaptiveThresholdConfig, EjectionConfig, LatencyThresholdConfig, OutlierDetectionConfig,
        ResilienceConfig, ResilienceRetryConfig,
    };

    #[test]
    fn half_open_bounds() {
        let mut value = serde_json::json!({"half_open": {
            "max_probes": 2, "successes_to_close": 3, "probe_timeout_ms": 1
        }});
        let validate = |v| {
            serde_json::from_value::<ResilienceConfig>(v)
                .unwrap()
                .validate("route")
        };
        validate(value.clone()).unwrap();
        for field in ["max_probes", "successes_to_close", "probe_timeout_ms"] {
            value["half_open"][field] = 0.into();
            assert!(
                validate(value.clone())
                    .unwrap_err()
                    .to_string()
                    .contains(field)
            );
            value["half_open"][field] = 1.into();
        }
    }

    #[test]
    fn success_rate_bounds_are_rejected() {
        for success_rate in [
            AdaptiveThresholdConfig {
                min_requests: Some(0),
                ..Default::default()
            },
            AdaptiveThresholdConfig {
                stdev_factor_milli: Some(0),
                ..Default::default()
            },
            AdaptiveThresholdConfig {
                min_hosts: Some(0),
                ..Default::default()
            },
            AdaptiveThresholdConfig {
                min_hosts: Some(1),
                ..Default::default()
            },
            AdaptiveThresholdConfig {
                interval_ms: Some(0),
                ..Default::default()
            },
        ] {
            let config = ResilienceConfig {
                outlier_detection: Some(OutlierDetectionConfig {
                    success_rate: Some(success_rate),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let err = validate_resilience_fields(&config, "test").expect_err("success_rate bound");
            assert!(err.to_string().contains("must be >="), "{err}");
        }
    }

    #[test]
    fn success_rate_valid_config_is_accepted() {
        let config = ResilienceConfig {
            outlier_detection: Some(OutlierDetectionConfig {
                success_rate: Some(AdaptiveThresholdConfig {
                    min_requests: Some(100),
                    stdev_factor_milli: Some(1900),
                    min_hosts: Some(5),
                    interval_ms: Some(10_000),
                    include_local_failures: Some(false),
                    allow_probe_uneject: Some(true),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        validate_resilience_fields(&config, "test").expect("success_rate valid");
        let unset = ResilienceConfig {
            outlier_detection: Some(OutlierDetectionConfig {
                success_rate: Some(AdaptiveThresholdConfig::default()),
                ..Default::default()
            }),
            ..Default::default()
        };
        validate_resilience_fields(&unset, "test").expect("success_rate defaults");
        assert_eq!(
            AdaptiveThresholdConfig::default().resolved_min_requests(),
            AdaptiveThresholdConfig::DEFAULT_MIN_REQUESTS
        );
        assert_eq!(
            AdaptiveThresholdConfig::default().resolved_stdev_factor_milli(),
            AdaptiveThresholdConfig::DEFAULT_STDEV_FACTOR_MILLI
        );
        assert_eq!(
            AdaptiveThresholdConfig::default().resolved_min_hosts(),
            AdaptiveThresholdConfig::DEFAULT_MIN_HOSTS
        );
        assert_eq!(
            AdaptiveThresholdConfig::default().resolved_interval_ms(),
            AdaptiveThresholdConfig::DEFAULT_INTERVAL_MS
        );
        assert_eq!(
            AdaptiveThresholdConfig::default().resolved_include_local_failures(),
            AdaptiveThresholdConfig::DEFAULT_INCLUDE_LOCAL_FAILURES
        );
        assert_eq!(
            AdaptiveThresholdConfig::default().resolved_allow_probe_uneject(),
            AdaptiveThresholdConfig::DEFAULT_ALLOW_PROBE_UNEJECT
        );
    }

    #[test]
    fn zero_latency_min_requests_is_rejected() {
        let latency_floor = ResilienceConfig {
            outlier_detection: Some(OutlierDetectionConfig {
                latency: Some(LatencyThresholdConfig {
                    p95_ms: Some(100),
                    min_requests: Some(0),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let err = validate_resilience_fields(&latency_floor, "test").expect_err("min_requests");
        assert!(err.to_string().contains("must be >= 1"), "{err}");
    }

    #[test]
    fn ejection_max_below_base_is_rejected() {
        let inverted = ResilienceConfig {
            ejection: Some(EjectionConfig {
                base_ms: Some(5_000),
                max_ms: Some(1_000),
            }),
            ..Default::default()
        };
        let err = validate_resilience_fields(&inverted, "test").expect_err("max below base");
        assert!(err.to_string().contains("must be >="), "{err}");

        let ordered = ResilienceConfig {
            ejection: Some(EjectionConfig {
                base_ms: Some(1_000),
                max_ms: Some(5_000),
            }),
            ..Default::default()
        };
        validate_resilience_fields(&ordered, "test").expect("base below max");

        let single = ResilienceConfig {
            ejection: Some(EjectionConfig {
                base_ms: None,
                max_ms: Some(5_000),
            }),
            ..Default::default()
        };
        validate_resilience_fields(&single, "test").expect("max alone");
    }

    #[test]
    fn live_resilience_knobs_still_validate() {
        let live = ResilienceConfig {
            retry: Some(ResilienceRetryConfig {
                attempts: 3,
                retry_body_threshold_bytes: 1024,
                ..Default::default()
            }),
            outlier_detection: Some(OutlierDetectionConfig {
                latency: Some(LatencyThresholdConfig {
                    p95_ms: Some(100),
                    min_requests: Some(50),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        validate_resilience_fields(&live, "test").expect("live knobs");
    }
}
