use super::*;

#[derive(Debug)]
pub(crate) struct ManagedUpstreamEndpoint {
    pub(crate) endpoint: UpstreamProxyEndpoint,
    pub(in crate::upstream::pool) proxy_slot:
        std::sync::OnceLock<Arc<super::super::sender_pool::UpstreamProxySlot>>,
    pub(crate) health: EndpointHealthCore,
    pub(crate) inflight: AtomicUsize,
}

impl ManagedUpstreamEndpoint {
    pub(crate) fn new(endpoint: UpstreamProxyEndpoint) -> Self {
        Self {
            endpoint,
            proxy_slot: Default::default(),
            health: EndpointHealthCore::new(),
            inflight: AtomicUsize::new(0),
        }
    }

    pub(crate) fn is_healthy(&self, now_ms: u64) -> bool {
        self.health.is_healthy(now_ms)
    }

    /// Track inflight even without a concurrency cap for half-open recovery.
    pub(crate) fn try_reserve(
        &self,
        now_ms: u64,
        max_concurrency: Option<usize>,
        half_open: HalfOpenPolicy,
    ) -> Result<Option<Probe>, ()> {
        self.health
            .recovery()
            .reserve(half_open, now_ms, &self.inflight, max_concurrency)
    }

    #[cfg(test)]
    pub(crate) fn mark_passive_success(&self, policy: Option<&PassiveHealthPolicy>) {
        self.mark_passive_success_at(policy, monotonic_now_ms());
    }

    #[cfg(test)]
    pub(crate) fn mark_passive_success_at(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        now_ms: u64,
    ) {
        self.mark_passive_success_at_with_cohort(
            None,
            policy,
            None::<fn(u64, u64) -> Option<(u64, ())>>,
            None,
            now_ms,
        );
    }

    /// Data-plane success: records interval evidence, follows the existing
    /// recovery path, then evaluates a newly completed peer cohort once.
    /// The completed interval is chosen by the `compare` closure from group
    /// state; `None` declines a pending scan without consuming it.
    pub(crate) fn mark_passive_success_with_cohort<F>(
        &self,
        probe: Option<Probe>,
        policy: Option<&PassiveHealthPolicy>,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.mark_passive_success_at_with_cohort(
            probe,
            policy,
            compare,
            cohort,
            monotonic_now_ms(),
        );
    }

    pub(crate) fn mark_passive_success_at_with_cohort<F>(
        &self,
        probe: Option<Probe>,
        policy: Option<&PassiveHealthPolicy>,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.health.mark_passive_success_at_with_cohort(
            policy.map(|p| p.half_open).unwrap_or_default(),
            probe,
            policy.map(PassivePolicyView::from),
            CohortRecord { cohort, compare },
            now_ms,
            crate::upstream::pool::metrics::probe_success,
        );
    }

    /// Current interval `(successes, failures)` for diagnostics and tests.
    #[cfg(test)]
    pub(crate) fn success_snapshot(&self, policy: &PassiveHealthPolicy, now_ms: u64) -> (u32, u32) {
        self.health
            .success_snapshot(&PassivePolicyView::from(policy), now_ms)
    }

    pub(crate) fn latest_sampled_start(&self, lo: u64, hi: u64) -> Option<u64> {
        self.health.latest_sampled_start(lo, hi)
    }

    pub(crate) fn completed_success_snapshot(
        &self,
        policy: &PassiveHealthPolicy,
        start_ms: u64,
    ) -> (u32, u32) {
        self.health
            .completed_success_snapshot(&PassivePolicyView::from(policy), start_ms)
    }

    #[cfg(test)]
    pub(crate) fn mark_passive_failure(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
    ) {
        self.mark_passive_failure_at(policy, kind, monotonic_now_ms());
    }

    #[cfg(test)]
    pub(crate) fn mark_passive_failure_at(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        now_ms: u64,
    ) {
        self.mark_passive_failure_at_with_cohort(
            policy,
            kind,
            None::<fn(u64, u64) -> Option<(u64, ())>>,
            None,
            now_ms,
        );
    }

    pub(crate) fn mark_passive_failure_with_cohort<F>(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.mark_passive_failure_at_with_cohort(policy, kind, compare, cohort, monotonic_now_ms());
    }

    pub(crate) fn mark_passive_failure_at_with_cohort<F>(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        kind: PassiveFailureKind,
        compare: Option<F>,
        cohort: Option<&SuccessRateCohort>,
        now_ms: u64,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        self.health.mark_passive_failure_at_with_cohort(
            policy.map(PassivePolicyView::from),
            kind,
            CohortRecord { cohort, compare },
            now_ms,
            |reason| crate::upstream::pool::metrics::ejection(reason.as_label()),
        );
    }

    pub(crate) fn mark_passive_latency(
        &self,
        policy: Option<&PassiveHealthPolicy>,
        elapsed: Duration,
    ) {
        self.health
            .mark_passive_latency(policy.map(PassivePolicyView::from), elapsed, |reason| {
                crate::upstream::pool::metrics::ejection(reason.as_label())
            });
    }

    pub(crate) fn eject(&self, duration: Duration, reason: EjectionReason) {
        self.health
            .eject_at(duration, None, reason, now_millis(), |reason| {
                crate::upstream::pool::metrics::ejection(reason.as_label())
            });
    }
}

pub(crate) fn upstream_proxy_endpoint_identity(endpoint: &UpstreamProxyEndpoint) -> String {
    let proxy_authorization = endpoint
        .proxy_authorization
        .as_ref()
        .map(|value| String::from_utf8_lossy(value.as_bytes()))
        .unwrap_or_default();
    format!(
        "{}|host={}|logical={}|auth={}",
        endpoint.cache_key(),
        endpoint.host,
        endpoint.logical_authority.as_deref().unwrap_or_default(),
        proxy_authorization
    )
}
