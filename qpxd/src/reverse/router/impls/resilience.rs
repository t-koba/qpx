//! Compilation of resilience configuration into runtime policy.

use super::*;
use crate::reverse::health::PassiveHealthRuntime;
use crate::upstream::health::SuccessRatePolicy;

pub(super) struct RoutePolicyParts<'a> {
    pub(super) lb: &'a str,
    pub(super) retry_attempts: usize,
    pub(super) retry_backoff_ms: u64,
    pub(super) retry_body_replay: bool,
    pub(super) retry_body_threshold_bytes: usize,
    pub(super) retry_budget: Option<&'a RetryBudgetConfig>,
    pub(super) timeout_ms: Option<u64>,
    pub(super) health_check: Option<&'a qpx_core::config::HealthCheckConfig>,
    pub(super) passive_health: Option<PassiveHealthRuntime>,
    pub(super) half_open: Option<&'a qpx_core::config::HalfOpenConfig>,
    pub(super) lifecycle: Option<&'a qpx_core::config::EndpointLifecycleConfig>,
    pub(super) max_upstream_concurrency: Option<usize>,
}

pub(super) fn resilience_to_passive_health(
    resilience: &qpx_core::config::ResilienceConfig,
) -> PassiveHealthRuntime {
    let consecutive = resilience
        .outlier_detection
        .as_ref()
        .and_then(|cfg| cfg.consecutive_failures.as_ref());
    let latency = resilience
        .outlier_detection
        .as_ref()
        .and_then(|cfg| cfg.latency.as_ref());
    let success_rate = resilience
        .outlier_detection
        .as_ref()
        .and_then(|cfg| cfg.success_rate.as_ref());
    let ejection = resilience.ejection.as_ref();
    PassiveHealthRuntime {
        consecutive_5xx: consecutive.and_then(|cfg| cfg.http_5xx).unwrap_or_default(),
        consecutive_timeouts: consecutive.and_then(|cfg| cfg.timeouts).unwrap_or_default(),
        consecutive_connect_errors: consecutive
            .and_then(|cfg| cfg.connect_errors)
            .unwrap_or_default(),
        consecutive_resets: consecutive.and_then(|cfg| cfg.resets).unwrap_or_default(),
        ejection_base: Duration::from_millis(
            ejection
                .and_then(|cfg| cfg.base_ms.or(cfg.max_ms))
                .unwrap_or(30_000)
                .max(1),
        ),
        ejection_max: Duration::from_millis(
            ejection
                .and_then(|cfg| cfg.max_ms.or(cfg.base_ms))
                .unwrap_or(30_000)
                .max(1),
        ),
        latency_threshold: latency
            .and_then(|cfg| cfg.p95_ms)
            .map(|threshold| Duration::from_millis(threshold.max(1))),
        latency_min_samples: latency
            .and_then(|cfg| cfg.min_requests)
            .map(u64::from)
            .unwrap_or(crate::upstream::health::LATENCY_P95_DEFAULT_MIN_SAMPLES)
            .max(1),
        success_rate: SuccessRatePolicy::from_config(success_rate),
    }
}

pub(super) fn resilience_retry_runtime(
    resilience: &qpx_core::config::ResilienceConfig,
) -> (usize, u64, bool, usize) {
    resilience
        .retry
        .as_ref()
        .map(|retry| {
            (
                retry.attempts,
                retry.backoff_ms,
                retry.retry_body_replay,
                retry.retry_body_threshold_bytes,
            )
        })
        .unwrap_or((1, 0, false, 64 * 1024))
}
