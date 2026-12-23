use super::*;

#[derive(Debug, Clone)]
pub(crate) struct PassiveHealthPolicy {
    pub(crate) half_open: HalfOpenPolicy,
    pub(crate) consecutive_5xx: u32,
    pub(crate) consecutive_timeouts: u32,
    pub(crate) consecutive_connect_errors: u32,
    pub(crate) consecutive_resets: u32,
    pub(crate) max_ejection: Duration,
    pub(crate) latency_threshold: Option<Duration>,
    pub(crate) latency_min_samples: u64,
    pub(crate) success_rate: Option<SuccessRatePolicy>,
}

impl<'a> From<&'a PassiveHealthPolicy> for PassivePolicyView<'a> {
    fn from(policy: &'a PassiveHealthPolicy) -> Self {
        Self {
            consecutive_5xx: policy.consecutive_5xx,
            consecutive_timeouts: policy.consecutive_timeouts,
            consecutive_connect_errors: policy.consecutive_connect_errors,
            consecutive_resets: policy.consecutive_resets,
            ejection_base: policy.max_ejection,
            ejection_max: None,
            latency_threshold: policy.latency_threshold,
            latency_min_samples: policy.latency_min_samples,
            success_rate: policy.success_rate.as_ref(),
            reset_passive_on_fast_latency: false,
        }
    }
}

impl PassiveHealthPolicy {
    pub(crate) fn from_resilience(config: Option<&ResilienceConfig>) -> Option<Self> {
        let cfg = config?;
        let consecutive = cfg
            .outlier_detection
            .as_ref()
            .and_then(|policy| policy.consecutive_failures.as_ref());
        let latency = cfg
            .outlier_detection
            .as_ref()
            .and_then(|policy| policy.latency.as_ref());
        let ejection = cfg.ejection.as_ref();
        let success_rate = cfg
            .outlier_detection
            .as_ref()
            .and_then(|policy| policy.success_rate.as_ref());
        let derived = Self {
            half_open: HalfOpenPolicy::from_config(cfg.half_open.as_ref()),
            consecutive_5xx: consecutive
                .and_then(|policy| policy.http_5xx)
                .unwrap_or_default(),
            consecutive_timeouts: consecutive
                .and_then(|policy| policy.timeouts)
                .unwrap_or_default(),
            consecutive_connect_errors: consecutive
                .and_then(|policy| policy.connect_errors)
                .unwrap_or_default(),
            consecutive_resets: consecutive
                .and_then(|policy| policy.resets)
                .unwrap_or_default(),
            max_ejection: Duration::from_millis(
                ejection
                    .and_then(|policy| policy.max_ms.or(policy.base_ms))
                    .unwrap_or(30_000)
                    .max(1),
            ),
            latency_threshold: latency
                .and_then(|policy| policy.p95_ms)
                .map(|threshold| Duration::from_millis(threshold.max(1))),
            latency_min_samples: latency
                .and_then(|policy| policy.min_requests)
                .map(u64::from)
                .unwrap_or(LATENCY_P95_DEFAULT_MIN_SAMPLES)
                .max(1),
            success_rate: SuccessRatePolicy::from_config(success_rate),
        };
        if derived.consecutive_5xx == 0
            && derived.consecutive_timeouts == 0
            && derived.consecutive_connect_errors == 0
            && derived.consecutive_resets == 0
            && derived.latency_threshold.is_none()
            && derived.success_rate.is_none()
        {
            return None;
        }
        Some(derived)
    }
}
