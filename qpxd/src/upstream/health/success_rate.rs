//! Success-rate interval buckets, cohort comparison and outlier detection.

use super::*;

static SUCCESS_RATE_CLOCK_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Monotonic milliseconds for success-rate interval buckets.
///
/// Production callers capture this timestamp before acquiring each endpoint's
/// bucket mutex, so the values must distinguish an older concurrent outcome
/// from a newer one without depending on SystemTime wall-clock adjustments.
/// The deterministic `*_at` owner APIs remain available for tests.
pub(crate) fn monotonic_now_ms() -> u64 {
    SUCCESS_RATE_CLOCK_EPOCH
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Peer-relative success-rate policy resolved from
/// `outlier_detection.success_rate`. `None` means the knob is unset and no
/// peer comparison runs; the always-on fixed 50% rule in
/// [`AdaptiveEjection::note_failure`] is independent and unaffected.
///
/// The peer comparison counts only data-plane outcomes inside
/// [`Self::interval_ms`]. Probe and mirror outcomes never feed the interval.
/// Local-origin transport failures (`Timeout`, `ConnectError`, `Reset`) are
/// tracked separately from upstream `Http5xx` and counted only when
/// [`Self::include_local_failures`] holds; [`Self::allow_probe_uneject`]
/// gates whether an active probe success may clear an ejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SuccessRatePolicy {
    pub(crate) min_requests: u32,
    pub(crate) min_hosts: u32,
    pub(crate) stdev_factor_milli: u32,
    pub(crate) interval_ms: u64,
    pub(crate) include_local_failures: bool,
    pub(crate) allow_probe_uneject: bool,
}

impl SuccessRatePolicy {
    pub(crate) fn from_config(
        config: Option<&qpx_core::config::AdaptiveThresholdConfig>,
    ) -> Option<Self> {
        let config = config?;
        Some(Self {
            min_requests: config.resolved_min_requests().max(1),
            min_hosts: config.resolved_min_hosts().max(2),
            stdev_factor_milli: config.resolved_stdev_factor_milli().max(1),
            interval_ms: config.resolved_interval_ms().max(1),
            include_local_failures: config.resolved_include_local_failures(),
            allow_probe_uneject: config.resolved_allow_probe_uneject(),
        })
    }

    /// Outlier indices for one peer cohort; the peer rates are calculated
    /// once regardless of the number of eligible targets.
    pub(crate) fn outliers(&self, counters: &[(u32, u32)]) -> Vec<usize> {
        success_rate_outlier_indices(
            counters,
            self.min_requests,
            self.min_hosts,
            self.stdev_factor_milli,
        )
    }
}

/// Bounded per-host interval counters for the success-rate comparison.
///
/// Two bounded buckets per endpoint: the current aligned interval and the
/// immediately preceding one, plus upstream (`Http5xx`) and local-origin
/// (`Timeout`/`ConnectError`/`Reset`) failure splits. The prior bucket remains
/// available for the one close-time comparison, then ages out at the next
/// boundary. Current-window snapshots outside their boundary report `(0, 0)`;
/// no per-request storage is retained.
#[derive(Debug)]
pub(crate) struct SuccessRateWindow {
    buckets: Mutex<SuccessRateBuckets>,
}

#[derive(Debug, Default)]
struct SuccessRateBuckets {
    current: SuccessRateBucket,
    previous: Option<SuccessRateBucket>,
}

#[derive(Debug, Default, Clone, Copy)]
struct SuccessRateBucket {
    start_ms: Option<u64>,
    successes: u32,
    http_failures: u32,
    local_failures: u32,
}

/// Exact-once gate for comparing the completed interval of one peer group.
/// Owners share one gate per endpoint set, so a cohort is scanned only once
/// even when many endpoints receive outcomes after the same boundary.
#[derive(Debug, Default)]
pub(crate) struct SuccessRateCohort {
    outcomes: RwLock<()>,
    last_completed_start_plus_one: AtomicU64,
}

impl SuccessRateCohort {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Records one data-plane success and, when this outcome closes an
    /// interval, compares the group-chosen completed interval exactly once
    /// while still holding the exclusive gate.
    ///
    /// The `compare` closure chooses the completed interval from group
    /// state: it receives `(completed_start, cursor)` where `completed_start`
    /// is the aligned interval immediately preceding the recording outcome
    /// and `cursor` is the exclusive lower bound (`last_completed_start + 1`)
    /// of still-unscanned intervals. It returns `Some((scan_start, result))`
    /// to run one scan, or `None` to decline (no scan runs, the cursor is
    /// unchanged, and this call returns `(accepted, None)`).
    ///
    /// The record and the close-time comparison are atomic with respect to
    /// later interval rollovers: a second boundary cannot replace the
    /// retained prior bucket between them. Ordinary outcomes in an already
    /// compared interval keep the shared fast path; only a still-pending
    /// completed interval takes the exclusive path. Returns
    /// `(accepted, comparison)`, where `accepted` is false for delayed or
    /// out-of-order outcomes that entered neither bucket, and `comparison`
    /// is `Some` only for the single scan of each completed interval.
    pub(crate) fn record_success_and_compare<T, F>(
        &self,
        window: &SuccessRateWindow,
        now_ms: u64,
        interval_ms: u64,
        compare: Option<F>,
    ) -> (bool, Option<T>)
    where
        F: FnOnce(u64, u64) -> Option<(u64, T)>,
    {
        self.record_and_compare(window, None, now_ms, interval_ms, compare)
    }

    /// Records one data-plane failure (split into upstream vs local origin)
    /// and, when this outcome closes an interval, compares the group-chosen
    /// completed interval exactly once while still holding the exclusive
    /// gate.
    ///
    /// Same atomicity, fast-path, and decline contract as
    /// [`Self::record_success_and_compare`].
    pub(crate) fn record_failure_and_compare<T, F>(
        &self,
        window: &SuccessRateWindow,
        kind: PassiveFailureKind,
        now_ms: u64,
        interval_ms: u64,
        compare: Option<F>,
    ) -> (bool, Option<T>)
    where
        F: FnOnce(u64, u64) -> Option<(u64, T)>,
    {
        self.record_and_compare(window, Some(kind), now_ms, interval_ms, compare)
    }

    fn record_and_compare<T, F>(
        &self,
        window: &SuccessRateWindow,
        failure: Option<PassiveFailureKind>,
        now_ms: u64,
        interval_ms: u64,
        compare: Option<F>,
    ) -> (bool, Option<T>)
    where
        F: FnOnce(u64, u64) -> Option<(u64, T)>,
    {
        let interval_ms = interval_ms.max(1);
        let current_start = now_ms - now_ms % interval_ms;
        let Some(completed_start) = current_start.checked_sub(interval_ms) else {
            // No completed interval exists yet (first bucket). Record only;
            // there is nothing to compare.
            let _gate = self
                .outcomes
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buckets = window
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
                return (false, None);
            }
            Self::record_locked(&mut buckets, failure);
            return (true, None);
        };
        let completed_start_plus_one = completed_start.saturating_add(1);
        // Fast-path check only; re-checked under the exclusive gate. A stale
        // relaxed read may take the slow path unnecessarily, never skip a
        // pending comparison.
        let pending = compare.is_some()
            && self.last_completed_start_plus_one.load(Ordering::Relaxed)
                < completed_start_plus_one;
        if !pending {
            let _gate = self
                .outcomes
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buckets = window
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
                return (false, None);
            }
            Self::record_locked(&mut buckets, failure);
            return (true, None);
        }
        // Boundary-only exclusive path: close the interval and run its
        // exact-once comparison while holding the write gate, so a later
        // rollover cannot replace the retained prior bucket in between.
        let Some(compare) = compare else {
            let _gate = self
                .outcomes
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut buckets = window
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let accepted = SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms);
            if accepted {
                Self::record_locked(&mut buckets, failure);
            }
            return (accepted, None);
        };
        let _gate = self
            .outcomes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut buckets = window
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let accepted = SuccessRateWindow::rotate_if_needed(&mut buckets, now_ms, interval_ms);
        if accepted {
            Self::record_locked(&mut buckets, failure);
        }
        // Release this window before snapshotting peers: the peer scan
        // re-locks each window (including this one) while still holding the
        // cohort write gate, which is what keeps later rollovers out. Holding
        // this window across that scan would risk locking windows in a
        // different order.
        drop(buckets);
        // Re-load the cursor after recording: a concurrent boundary may have
        // scanned while this outcome waited on the write gate.
        let cursor = self.last_completed_start_plus_one.load(Ordering::Relaxed);
        if cursor >= completed_start_plus_one {
            return (accepted, None);
        }
        let Some((scan_start, result)) = compare(completed_start, cursor) else {
            return (accepted, None);
        };
        let scan_start_plus_one = scan_start.saturating_add(1);
        // Owners guarantee `scan_start + 1 > cursor`; clamp defensively so a
        // buggy closure cannot move the cursor backwards.
        let cursor_now = self.last_completed_start_plus_one.load(Ordering::Relaxed);
        self.last_completed_start_plus_one
            .store(cursor_now.max(scan_start_plus_one), Ordering::Relaxed);
        (accepted, Some(result))
    }

    fn record_locked(buckets: &mut SuccessRateBuckets, failure: Option<PassiveFailureKind>) {
        if let Some(kind) = failure {
            if kind.is_local_origin() {
                buckets.current.local_failures = buckets.current.local_failures.saturating_add(1);
            } else {
                buckets.current.http_failures = buckets.current.http_failures.saturating_add(1);
            }
        } else {
            buckets.current.successes = buckets.current.successes.saturating_add(1);
        }
    }
}

impl SuccessRateWindow {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Mutex::new(SuccessRateBuckets::default()),
        }
    }

    fn rotate_if_needed(buckets: &mut SuccessRateBuckets, now_ms: u64, interval_ms: u64) -> bool {
        let interval_ms = interval_ms.max(1);
        // Use a shared epoch-aligned interval boundary, rather than starting
        // each host's window at its first request. This keeps peer rates on
        // the same sample even when their traffic arrives at different times.
        let start_ms = now_ms - now_ms % interval_ms;
        match buckets.current.start_ms {
            // Callers capture timestamps before taking this mutex, so an older
            // request may arrive after a newer interval has already been
            // recorded. Ignore that stale outcome rather than rotating back
            // and destroying the newer interval's observations.
            Some(current) if start_ms < current => false,
            Some(current) if start_ms == current => true,
            _ => {
                buckets.previous = buckets.current.start_ms.map(|_| buckets.current);
                buckets.current = SuccessRateBucket {
                    start_ms: Some(start_ms),
                    ..SuccessRateBucket::default()
                };
                true
            }
        }
    }

    /// Records one data-plane success in the current interval. Returns false
    /// for an out-of-order outcome that did not enter either bucket.
    pub(crate) fn record_success(&self, now_ms: u64, interval_ms: u64) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Self::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
            buckets.current.successes = buckets.current.successes.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Records one data-plane failure, split into upstream vs local origin.
    /// Returns false for an out-of-order outcome that did not enter either
    /// bucket.
    pub(crate) fn record_failure(
        &self,
        kind: PassiveFailureKind,
        now_ms: u64,
        interval_ms: u64,
    ) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if Self::rotate_if_needed(&mut buckets, now_ms, interval_ms) {
            if kind.is_local_origin() {
                buckets.current.local_failures = buckets.current.local_failures.saturating_add(1);
            } else {
                buckets.current.http_failures = buckets.current.http_failures.saturating_add(1);
            }
            true
        } else {
            false
        }
    }

    /// Interval-filtered `(successes, failures)` for the peer comparison.
    /// Stale windows (never written or idle for a full interval) report
    /// `(0, 0)` and never qualify for `min_requests`.
    #[cfg(test)]
    pub(crate) fn snapshot(
        &self,
        now_ms: u64,
        interval_ms: u64,
        include_local: bool,
    ) -> (u32, u32) {
        let buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let interval_ms = interval_ms.max(1);
        let start_ms = now_ms - now_ms % interval_ms;
        if buckets.current.start_ms != Some(start_ms) {
            return (0, 0);
        }
        let failures = buckets
            .current
            .http_failures
            .saturating_add(if include_local {
                buckets.current.local_failures
            } else {
                0
            });
        (buckets.current.successes, failures)
    }

    /// Latest sampled interval start in `[lo, hi]` from the current and
    /// previous buckets. A bucket counts only when it holds at least one
    /// data-plane outcome. Returns the maximum qualifying start, if any.
    pub(crate) fn latest_sampled_start(&self, lo: u64, hi: u64) -> Option<u64> {
        let buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut best: Option<u64> = None;
        for bucket in [buckets.current, buckets.previous.unwrap_or_default()] {
            let Some(start) = bucket.start_ms else {
                continue;
            };
            if start < lo || start > hi {
                continue;
            }
            if bucket
                .successes
                .saturating_add(bucket.http_failures)
                .saturating_add(bucket.local_failures)
                == 0
            {
                continue;
            }
            best = Some(best.map_or(start, |current: u64| current.max(start)));
        }
        best
    }

    /// Snapshot an exact interval whether it is still current on an idle host
    /// or has just moved into the retained previous bucket.
    pub(crate) fn snapshot_interval(&self, start_ms: u64, include_local: bool) -> (u32, u32) {
        let buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bucket = if buckets.current.start_ms == Some(start_ms) {
            Some(buckets.current)
        } else {
            buckets
                .previous
                .filter(|previous| previous.start_ms == Some(start_ms))
        };
        let Some(bucket) = bucket else {
            return (0, 0);
        };
        let failures = bucket.http_failures.saturating_add(if include_local {
            bucket.local_failures
        } else {
            0
        });
        (bucket.successes, failures)
    }
}

/// Whether the target host is a success-rate outlier against its peers.
///
/// `counters` holds `(successes, failures)` per host and `target` is the
/// index of the host that just failed. Only hosts with at least
/// `min_requests` total requests qualify; if fewer than `min_hosts` qualify,
/// the calculation is skipped (`false`). Otherwise the target ejects iff it
/// qualifies and its rate is below `mean - k * sigma` over the qualifying
/// hosts' rates, with `k = stdev_factor_milli / 1000`. `sigma` is the
/// population standard deviation. A zero deviation means every qualifying
/// host shares the same rate, so the target equals the mean and `rate <
/// mean` is false. A target that does not qualify itself never ejects, no
/// matter how bad its thin sample looks.
#[cfg(test)]
pub(crate) fn success_rate_is_outlier(
    counters: &[(u32, u32)],
    target: usize,
    min_requests: u32,
    min_hosts: u32,
    stdev_factor_milli: u32,
) -> bool {
    success_rate_outlier_indices(counters, min_requests, min_hosts, stdev_factor_milli)
        .contains(&target)
}

fn success_rate_outlier_indices(
    counters: &[(u32, u32)],
    min_requests: u32,
    min_hosts: u32,
    stdev_factor_milli: u32,
) -> Vec<usize> {
    let mut rates = Vec::with_capacity(counters.len());
    for (index, &(successes, failures)) in counters.iter().enumerate() {
        let total = successes.saturating_add(failures);
        if total >= min_requests.max(1) {
            rates.push((index, f64::from(successes) / f64::from(total.max(1))));
        }
    }
    if (rates.len() as u64) < u64::from(min_hosts.max(2)) {
        return Vec::new();
    }
    let mean = rates.iter().map(|(_, rate)| rate).sum::<f64>() / rates.len() as f64;
    let variance = rates
        .iter()
        .map(|(_, rate)| (rate - mean) * (rate - mean))
        .sum::<f64>()
        / rates.len() as f64;
    let threshold = mean - (f64::from(stdev_factor_milli) / 1000.0) * variance.sqrt();
    rates
        .into_iter()
        .filter_map(|(index, rate)| (rate < threshold).then_some(index))
        .collect()
}

/// Why an endpoint was ejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EjectionReason {
    /// The active health check failed.
    ActiveFailure,
    /// The endpoint answered with a server error.
    Http5xx,
    /// The endpoint did not answer in time.
    Timeout,
    /// The connection to the endpoint failed.
    ConnectError,
    /// The connection was reset.
    Reset,
    /// The endpoint was too slow.
    Latency,
    /// Too many of the recent requests failed.
    SuccessRate,
}
