//! One owner for the endpoint-health mechanism shared by the forward
//! cluster and the reverse endpoint.
//!
//! The consecutive-failure, adaptive, success-rate and latency bookkeeping
//! lives here. Each endpoint owner keeps its own policy types, lifecycle
//! state, admission checks and metric names, and injects them through
//! [`PassivePolicyView`] and the callbacks of the methods below.

use super::{
    AdaptiveEjection, EjectionReason, HalfOpenPolicy, HalfOpenState, LatencyWindow,
    PassiveFailureCounters, PassiveFailureKind, Probe, SuccessRateCohort, SuccessRatePolicy,
    SuccessRateWindow,
};
use crate::runtime::now_millis;
use tokio::time::Duration;

/// Borrowed, owner-neutral view of a passive-health policy.
///
/// Forward clusters and reverse endpoints resolve their own policy types
/// into this view, so the mechanism below depends on neither.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PassivePolicyView<'a> {
    pub(crate) consecutive_5xx: u32,
    pub(crate) consecutive_timeouts: u32,
    pub(crate) consecutive_connect_errors: u32,
    pub(crate) consecutive_resets: u32,
    /// Base span of one ejection.
    pub(crate) ejection_base: Duration,
    /// Optional cap on the backed-off ejection span.
    pub(crate) ejection_max: Option<Duration>,
    pub(crate) latency_threshold: Option<Duration>,
    pub(crate) latency_min_samples: u64,
    pub(crate) success_rate: Option<&'a SuccessRatePolicy>,
    /// Reverse endpoints clear their consecutive counters after a fast
    /// latency sample; forward clusters keep them.
    pub(crate) reset_passive_on_fast_latency: bool,
}

/// A data-plane outcome's target cohort and the owner-chosen comparison to
/// run if this outcome closes an interval.
pub(crate) struct CohortRecord<'a, F> {
    pub(crate) cohort: Option<&'a SuccessRateCohort>,
    pub(crate) compare: Option<F>,
}

/// The five health-mechanism fields both endpoint owners need.
#[derive(Debug)]
pub(crate) struct EndpointHealthCore {
    recovery: HalfOpenState,
    passive: PassiveFailureCounters,
    adaptive: AdaptiveEjection,
    success_window: SuccessRateWindow,
    latency_window: LatencyWindow,
}

impl EndpointHealthCore {
    pub(crate) fn new() -> Self {
        Self {
            recovery: HalfOpenState::default(),
            passive: PassiveFailureCounters::new(),
            adaptive: AdaptiveEjection::new(),
            success_window: SuccessRateWindow::new(),
            latency_window: LatencyWindow::new(),
        }
    }

    pub(crate) fn recovery(&self) -> &HalfOpenState {
        &self.recovery
    }

    #[cfg(test)]
    pub(crate) fn adaptive(&self) -> &AdaptiveEjection {
        &self.adaptive
    }

    pub(crate) fn is_healthy(&self, now_ms: u64) -> bool {
        self.recovery.until() <= now_ms
    }

    /// Clears the consecutive passive-failure counters.
    pub(crate) fn reset_passive(&self) {
        self.passive.reset_all();
    }

    /// Backed-off ejection span, optionally capped, applied to the half-open
    /// state. The owner supplies its metric and admission side effects.
    pub(crate) fn eject_at(
        &self,
        base: Duration,
        cap: Option<Duration>,
        reason: EjectionReason,
        now_ms: u64,
        on_eject: impl Fn(EjectionReason),
    ) {
        let shift = self.adaptive.next_backoff_shift();
        let scaled_ms = (base.as_millis() as u64).saturating_mul(1u64 << shift);
        let scaled_ms = match cap {
            Some(cap) => scaled_ms.min(cap.as_millis().min(u128::from(u64::MAX)) as u64),
            None => scaled_ms,
        };
        let until = now_ms.saturating_add(scaled_ms);
        self.recovery.eject(until);
        self.adaptive.reset();
        on_eject(reason);
    }

    /// Data-plane success: follows the half-open recovery path, clears the
    /// consecutive counters, then records interval evidence and evaluates a
    /// newly completed peer cohort once. `on_recovered` carries the owner's
    /// recovery-window and metric side effects.
    pub(crate) fn mark_passive_success_at_with_cohort<F, R>(
        &self,
        half_open: HalfOpenPolicy,
        probe: Option<Probe>,
        policy: Option<PassivePolicyView<'_>>,
        record: CohortRecord<'_, F>,
        now_ms: u64,
        on_recovered: R,
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
        R: FnOnce(),
    {
        let CohortRecord { cohort, compare } = record;
        // Recover before closing any cohort: the close-time scan checks
        // `is_healthy` and must see this recovery. Recording and scanning
        // happen atomically below, so the order between recovery and the
        // record itself does not affect bucket contents.
        let recovered = self.recovery.recover(half_open, probe, false, now_millis());
        self.passive.reset_all();
        self.adaptive.note_success_and_maybe_trim();
        if recovered {
            on_recovered();
        }
        let Some(policy) = policy else {
            return;
        };
        let Some(success_rate) = policy.success_rate.copied() else {
            return;
        };
        let Some(cohort) = cohort else {
            self.success_window
                .record_success(now_ms, success_rate.interval_ms);
            return;
        };
        // Atomically close the interval and run its exact-once peer scan:
        // a later rollover cannot replace the retained prior bucket between
        // the record and the comparison. Same-interval outcomes without a
        // pending cohort stay on the shared fast path inside the cohort.
        // The completed interval is chosen by `compare` from group state.
        let _: (bool, Option<()>) = cohort.record_success_and_compare(
            &self.success_window,
            now_ms,
            success_rate.interval_ms,
            compare,
        );
    }

    /// Current interval `(successes, failures)` for diagnostics and tests.
    #[cfg(test)]
    pub(crate) fn success_snapshot(
        &self,
        policy: &PassivePolicyView<'_>,
        now_ms: u64,
    ) -> (u32, u32) {
        let Some(success_rate) = policy.success_rate else {
            return (0, 0);
        };
        self.success_window.snapshot(
            now_ms,
            success_rate.interval_ms,
            success_rate.include_local_failures,
        )
    }

    pub(crate) fn latest_sampled_start(&self, lo: u64, hi: u64) -> Option<u64> {
        self.success_window.latest_sampled_start(lo, hi)
    }

    pub(crate) fn completed_success_snapshot(
        &self,
        policy: &PassivePolicyView<'_>,
        start_ms: u64,
    ) -> (u32, u32) {
        let Some(success_rate) = policy.success_rate else {
            return (0, 0);
        };
        self.success_window
            .snapshot_interval(start_ms, success_rate.include_local_failures)
    }

    /// Data-plane failure: keeps the consecutive/adaptive path before the
    /// close-time scan, then records interval evidence and evaluates a newly
    /// completed peer cohort once.
    pub(crate) fn mark_passive_failure_at_with_cohort<F>(
        &self,
        policy: Option<PassivePolicyView<'_>>,
        kind: PassiveFailureKind,
        record: CohortRecord<'_, F>,
        now_ms: u64,
        on_eject: impl Fn(EjectionReason),
    ) where
        F: FnOnce(u64, u64) -> Option<(u64, ())>,
    {
        let CohortRecord { cohort, compare } = record;
        self.recovery.reset_streak();
        let Some(policy) = policy else {
            return;
        };
        // Keep the consecutive/adaptive path before the close-time scan so
        // the scan's `is_healthy` check sees these ejections, as before.
        // Bucket recording happens atomically with the scan below.
        let threshold = match kind {
            PassiveFailureKind::Http5xx => policy.consecutive_5xx,
            PassiveFailureKind::Timeout => policy.consecutive_timeouts,
            PassiveFailureKind::ConnectError => policy.consecutive_connect_errors,
            PassiveFailureKind::Reset => policy.consecutive_resets,
        };
        // A failure of another kind interrupts consecutive streaks even when
        // that kind has no configured threshold of its own.
        self.passive.reset_except(kind);
        if threshold == 0 {
            // Without consecutive tracking this kind records nothing, but a
            // peer-relative policy still needs the fixed adaptive decision.
            if policy.success_rate.is_some() {
                self.note_adaptive_failure(&policy, &on_eject);
            }
        } else {
            let count = self.passive.increment(kind);
            let reason = EjectionReason::from_passive_failure(kind);
            self.note_adaptive_failure(&policy, &on_eject);
            if count >= threshold {
                self.eject_at(
                    policy.ejection_base,
                    policy.ejection_max,
                    reason,
                    now_millis(),
                    &on_eject,
                );
                self.passive.reset_all();
            }
        }
        let Some(success_rate) = policy.success_rate.copied() else {
            return;
        };
        let Some(cohort) = cohort else {
            self.success_window
                .record_failure(kind, now_ms, success_rate.interval_ms);
            return;
        };
        // Atomically close the interval and run its exact-once peer scan.
        // The completed interval is chosen by `compare` from group state.
        let _: (bool, Option<()>) = cohort.record_failure_and_compare(
            &self.success_window,
            kind,
            now_ms,
            success_rate.interval_ms,
            compare,
        );
    }

    pub(crate) fn mark_passive_latency(
        &self,
        policy: Option<PassivePolicyView<'_>>,
        elapsed: Duration,
        on_eject: impl Fn(EjectionReason),
    ) {
        let Some(policy) = policy else {
            return;
        };
        let Some(threshold) = policy.latency_threshold else {
            return;
        };
        self.note_adaptive_latency(&policy, threshold, elapsed, &on_eject);
        if self.latency_window.observe_and_meets_p95_threshold(
            elapsed,
            threshold,
            policy.latency_min_samples,
        ) {
            self.eject_at(
                policy.ejection_base,
                policy.ejection_max,
                EjectionReason::Latency,
                now_millis(),
                &on_eject,
            );
        } else if policy.reset_passive_on_fast_latency && elapsed < threshold {
            self.passive.reset_all();
        }
    }

    fn note_adaptive_failure(
        &self,
        policy: &PassivePolicyView<'_>,
        on_eject: &impl Fn(EjectionReason),
    ) {
        if self.adaptive.note_failure() {
            self.eject_at(
                policy.ejection_base,
                policy.ejection_max,
                EjectionReason::SuccessRate,
                now_millis(),
                on_eject,
            );
        } else {
            self.adaptive.maybe_trim();
        }
    }

    fn note_adaptive_latency(
        &self,
        policy: &PassivePolicyView<'_>,
        threshold: Duration,
        elapsed: Duration,
        on_eject: &impl Fn(EjectionReason),
    ) {
        if self.adaptive.note_latency(elapsed, threshold) {
            self.eject_at(
                policy.ejection_base,
                policy.ejection_max,
                EjectionReason::Latency,
                now_millis(),
                on_eject,
            );
        } else {
            self.adaptive.maybe_trim();
        }
    }
}
