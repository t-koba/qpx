//! Renewal scheduling policy: when a certificate is due, how failed attempts
//! back off, and the CA-directed ACME Renewal Information (RFC 9773) window.

use crate::AcmeRuntime;
use anyhow::{Result, anyhow};
use std::collections::{HashMap, HashSet};
use std::sync::MutexGuard;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;

// RFC 9773 section 4.3.2: Retry-After is both the minimum and maximum poll
// interval, so pathological values are clamped rather than trusted.
const ARI_POLL_FLOOR: Duration = Duration::from_secs(60);
const ARI_POLL_CEILING: Duration = Duration::from_secs(24 * 3600);
const ARI_ERROR_BACKOFF_INITIAL: Duration = Duration::from_secs(300);
const ARI_ERROR_BACKOFF_MAX: Duration = Duration::from_secs(6 * 3600);

/// Per-SNI renewal deferrals. One owner for the post-issuance reprieve and the
/// failure backoff keeps their deadlines, expiry and retention on one rule.
#[derive(Default)]
pub(crate) struct Deferrals {
    pub(crate) issuance: HashMap<String, SystemTime>,
    // The streak outlives the deadline: the next attempt backs off further.
    pub(crate) failure: HashMap<String, (SystemTime, u32)>,
}

impl Deferrals {
    pub(crate) fn next_deadline(&self) -> Option<SystemTime> {
        let failure = self.failure.values().map(|(until, _)| *until);
        self.issuance.values().copied().chain(failure).min()
    }

    // The manager pass owns expiry, including for SNIs no longer configured.
    pub(crate) fn sweep(&mut self, now: SystemTime) {
        self.issuance.retain(|_, deadline| *deadline > now);
    }

    pub(crate) fn retain_desired(&mut self, desired: &HashSet<String>) {
        self.failure.retain(|sni, _| desired.contains(sni));
    }

    pub(crate) fn issuance_active(&mut self, sni: &str, now: SystemTime) -> bool {
        let key = sni.to_ascii_lowercase();
        match self.issuance.get(&key) {
            Some(&deadline) if deadline > now => true,
            Some(_) => {
                self.issuance.remove(&key);
                false
            }
            None => false,
        }
    }

    pub(crate) fn record_issuance(&mut self, sni: &str, deadline: SystemTime) {
        self.issuance.insert(sni.to_ascii_lowercase(), deadline);
    }

    pub(crate) fn failure_active(&self, sni: &str, now: SystemTime) -> bool {
        self.failure
            .get(&sni.to_ascii_lowercase())
            .is_some_and(|(until, _)| *until > now)
    }

    pub(crate) fn record_failure(
        &mut self,
        sni: &str,
        now: SystemTime,
        initial: Duration,
        max: Duration,
    ) {
        let key = sni.to_ascii_lowercase();
        let streak = self
            .failure
            .get(&key)
            .map_or(1, |&(_, streak)| streak.saturating_add(1));
        let Some(until) = now.checked_add(failure_backoff_for_streak(initial, max, streak)) else {
            warn!(sni = %sni, "acme failure backoff exceeds the clock range");
            return;
        };
        self.failure.insert(key, (until, streak));
    }

    pub(crate) fn clear_failure(&mut self, sni: &str) {
        self.failure.remove(&sni.to_ascii_lowercase());
    }
}

/// Per-SNI renewal schedules fetched from the directory's `renewalInfo`
/// endpoint (RFC 9773). One owner for the CA-suggested window, the poll
/// deadline and the error backoff keeps renewal decisions on a single state.
#[derive(Default)]
pub(crate) struct AriSchedules {
    entries: HashMap<String, AriSchedule>,
    unsupported: bool,
}

#[derive(Clone, Copy)]
struct AriSchedule {
    renew_at: Option<SystemTime>,
    next_poll: SystemTime,
    failures: u32,
}

impl AriSchedules {
    pub(crate) fn renew_at(&self, sni: &str) -> Option<SystemTime> {
        self.entries
            .get(&sni.to_ascii_lowercase())
            .and_then(|schedule| schedule.renew_at)
    }

    pub(crate) fn poll_due(&self, sni: &str, now: SystemTime) -> bool {
        self.entries
            .get(&sni.to_ascii_lowercase())
            .is_none_or(|schedule| now >= schedule.next_poll)
    }

    pub(crate) fn record_window(
        &mut self,
        sni: &str,
        renew_at: SystemTime,
        retry_after: Duration,
        now: SystemTime,
    ) {
        let key = sni.to_ascii_lowercase();
        let failures = self
            .entries
            .get(&key)
            .map_or(0, |schedule| schedule.failures);
        self.entries.insert(
            key,
            AriSchedule {
                renew_at: Some(renew_at),
                next_poll: now + retry_after.clamp(ARI_POLL_FLOOR, ARI_POLL_CEILING),
                failures,
            },
        );
    }

    pub(crate) fn record_failure(&mut self, sni: &str, now: SystemTime) {
        let key = sni.to_ascii_lowercase();
        let previous = self.entries.get(&key).copied();
        let failures = previous.map_or(1, |schedule| schedule.failures.saturating_add(1));
        self.entries.insert(
            key,
            AriSchedule {
                renew_at: previous.and_then(|schedule| schedule.renew_at),
                next_poll: now
                    + failure_backoff_for_streak(
                        ARI_ERROR_BACKOFF_INITIAL,
                        ARI_ERROR_BACKOFF_MAX,
                        failures,
                    ),
                failures,
            },
        );
    }

    pub(crate) fn record_unsupported(&mut self) {
        self.unsupported = true;
        self.entries.clear();
    }

    pub(crate) fn is_unsupported(&self) -> bool {
        self.unsupported
    }

    pub(crate) fn clear(&mut self, sni: &str) {
        self.entries.remove(&sni.to_ascii_lowercase());
    }

    pub(crate) fn retain_desired(&mut self, desired: &HashSet<String>) {
        self.entries.retain(|sni, _| desired.contains(sni));
    }

    /// The next future instant with ARI work. A deadline that is already past
    /// is consumed by the current pass (a poll or a renewal attempt), and a
    /// suppressed renewal is paced by the deferral deadlines, so counting it
    /// here would only spin the manager.
    pub(crate) fn next_deadline(&self, now: SystemTime) -> Option<SystemTime> {
        self.entries
            .values()
            .flat_map(|schedule| {
                schedule
                    .renew_at
                    .into_iter()
                    .chain([schedule.next_poll])
                    .filter(|deadline| *deadline > now)
            })
            .min()
    }
}

pub(crate) fn deferrals(state: &AcmeRuntime) -> MutexGuard<'_, Deferrals> {
    state
        .deferrals
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn ari(state: &AcmeRuntime) -> MutexGuard<'_, AriSchedules> {
    state
        .ari
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn failure_backoff_for_streak(initial: Duration, max: Duration, streak: u32) -> Duration {
    let mut backoff = initial;
    for _ in 1..streak {
        if backoff >= max {
            break;
        }
        backoff = backoff.saturating_mul(2);
    }
    backoff.min(max)
}

pub(crate) fn renewal_point(
    not_before: SystemTime,
    not_after: SystemTime,
    renew_before_days: u64,
) -> Result<SystemTime> {
    let lifetime = not_after
        .duration_since(not_before)
        .map_err(|_| anyhow!("invalid cert validity: not_after precedes not_before"))?;
    let configured = Duration::from_secs(renew_before_days.saturating_mul(86_400));
    // A lead longer than the leaf's lifetime would put the renewal point at or
    // before issuance, so the hourly manager would reissue on every pass.
    // Keep the operator's lead as policy but bound it to the observed span.
    let lead = configured.min(lifetime / 2);
    if lead.is_zero() {
        return Err(anyhow!(
            "certificate lifetime too short to schedule renewal"
        ));
    }
    not_after
        .checked_sub(lead)
        .ok_or_else(|| anyhow!("invalid cert not_after (too early)"))
}

pub(crate) fn should_renew_at(
    not_before: SystemTime,
    not_after: SystemTime,
    renew_before_days: u64,
    ari_renew_at: Option<SystemTime>,
    now: SystemTime,
) -> Result<bool> {
    // A CA-suggested window is authoritative while it still leaves time before
    // expiry; otherwise the operator's lead schedule decides.
    if let Some(renew_at) = ari_renew_at.filter(|renew_at| *renew_at < not_after) {
        return Ok(now >= renew_at);
    }
    Ok(now >= renewal_point(not_before, not_after, renew_before_days)?)
}

/// The instant a suggested window asks for renewal: immediately once the
/// window has started, otherwise a stable point inside it derived from the
/// certificate identity, so a fleet renewing distinct certificates does not
/// wake at one instant. A window that is empty or reaches past expiry adds no
/// information and leaves the operator's lead schedule in charge.
pub(crate) fn ari_renewal_time(
    window_start: SystemTime,
    window_end: SystemTime,
    not_after: SystemTime,
    now: SystemTime,
    identity: &str,
) -> Option<SystemTime> {
    if window_end <= window_start || window_end >= not_after {
        return None;
    }
    if window_start <= now {
        return Some(now);
    }
    let span = window_end.duration_since(window_start).ok()?;
    // FNV-1a is stable across processes and hosts: every instance sharing a
    // certificate picks the same point instead of a fresh random one.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in identity.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let fraction = hash as f64 / (u64::MAX as f64 + 1.0);
    Some(window_start + span.mul_f64(fraction))
}

/// Converts a certificate timestamp to [`SystemTime`], rejecting instants
/// before the Unix epoch.
pub(crate) fn offset_to_system_time(unix_nanos: i128) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_nanos(u64::try_from(unix_nanos).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_timing_keeps_the_lead_within_the_observed_lifetime() {
        let issued = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for days in [90_u64, 6, 45, 64] {
            let lifetime = Duration::from_secs(days * 86_400);
            let expires = issued + lifetime;
            let point = renewal_point(issued, expires, 30).unwrap();
            assert!(point > issued, "{days}-day leaf renews at issuance");
            let expected_lead = Duration::from_secs(30 * 86_400).min(lifetime / 2);
            assert_eq!(expires.duration_since(point).unwrap(), expected_lead);
        }

        // A short-lived certificate is not due immediately after issuance.
        let issued = SystemTime::now() - Duration::from_secs(60);
        let expires = issued + Duration::from_secs(6 * 86_400);
        assert!(!should_renew_at(issued, expires, 30, None, SystemTime::now()).unwrap());
        assert!(!should_renew_at(issued, expires, 6, None, SystemTime::now()).unwrap());

        // Invalid validity spans fail closed.
        let issued = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(renewal_point(issued + Duration::from_secs(1), issued, 30).is_err());
        assert!(renewal_point(issued, issued, 30).is_err());
    }

    #[test]
    fn failure_backoff_for_streak_doubles_and_caps() {
        let initial = Duration::from_secs(3600);
        let max = Duration::from_secs(24 * 3600);
        assert_eq!(
            failure_backoff_for_streak(initial, max, 1),
            Duration::from_secs(3600)
        );
        assert_eq!(
            failure_backoff_for_streak(initial, max, 2),
            Duration::from_secs(2 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(initial, max, 3),
            Duration::from_secs(4 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(initial, max, 4),
            Duration::from_secs(8 * 3600)
        );
        assert_eq!(
            failure_backoff_for_streak(initial, max, 5),
            Duration::from_secs(16 * 3600)
        );
        assert_eq!(failure_backoff_for_streak(initial, max, 6), max);
        assert_eq!(failure_backoff_for_streak(initial, max, u32::MAX), max);
        // Custom bounds keep the same doubling shape with their own ceiling.
        let initial = Duration::from_secs(10);
        let max = Duration::from_secs(25);
        assert_eq!(failure_backoff_for_streak(initial, max, 1), initial);
        assert_eq!(
            failure_backoff_for_streak(initial, max, 2),
            Duration::from_secs(20)
        );
        assert_eq!(failure_backoff_for_streak(initial, max, 3), max);
        assert_eq!(failure_backoff_for_streak(initial, max, u32::MAX), max);
    }

    #[test]
    fn ari_window_selects_a_stable_point_inside_the_window() {
        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let end = start + Duration::from_secs(3600);
        let not_after = end + Duration::from_secs(86_400);
        let now = start - Duration::from_secs(60);
        let point = ari_renewal_time(start, end, not_after, now, "aki.serial").expect("window");
        assert!(point >= start && point < end, "{point:?}");
        assert_eq!(
            Some(point),
            ari_renewal_time(start, end, not_after, now, "aki.serial")
        );
        assert_ne!(
            Some(point),
            ari_renewal_time(start, end, not_after, now, "other.serial")
        );
    }

    #[test]
    fn ari_window_rules_prefer_now_and_ignore_unusable_windows() {
        let start = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let end = start + Duration::from_secs(3600);
        let not_after = end + Duration::from_secs(86_400);
        let now = start + Duration::from_secs(10);
        // A window that already started asks for renewal now.
        assert_eq!(
            Some(now),
            ari_renewal_time(start, end, not_after, now, "id")
        );
        // Empty and expiry-reaching windows add no information.
        assert_eq!(None, ari_renewal_time(start, start, not_after, now, "id"));
        assert_eq!(None, ari_renewal_time(start, end, end, now, "id"));
    }

    #[test]
    fn ari_window_overrides_the_fallback_only_before_expiry() {
        let not_before = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let not_after = not_before + Duration::from_secs(90 * 86_400);
        let now = not_before + Duration::from_secs(30 * 86_400);
        let day = Duration::from_secs(86_400);
        // The CA may ask for an early renewal...
        assert!(should_renew_at(not_before, not_after, 30, Some(now - day), now).unwrap());
        // ...or delay past the operator's lead...
        assert!(!should_renew_at(not_before, not_after, 30, Some(now + day), now).unwrap());
        // ...but a window reaching past expiry is ignored, so the fallback decides.
        let late = not_after - Duration::from_secs(12 * 3600);
        let near_expiry = not_after - Duration::from_secs(3600);
        assert!(!should_renew_at(not_before, not_after, 30, Some(near_expiry), late).unwrap());
        assert!(should_renew_at(not_before, not_after, 30, Some(not_after + day), late).unwrap());
        // Without ARI the operator's lead decides.
        assert!(should_renew_at(not_before, not_after, 30, None, now + 30 * day).unwrap());
    }

    #[test]
    fn ari_schedule_clamps_the_poll_hint() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let renew_at = now + Duration::from_secs(3600);
        let mut schedules = AriSchedules::default();
        schedules.record_window("Example.COM", renew_at, Duration::from_secs(1), now);
        assert_eq!(Some(renew_at), schedules.renew_at("example.com"));
        assert!(!schedules.poll_due("example.com", now + ARI_POLL_FLOOR - Duration::from_secs(1)));
        assert!(schedules.poll_due("example.com", now + ARI_POLL_FLOOR));
        schedules.record_window(
            "example.com",
            renew_at,
            Duration::from_secs(7 * 86_400),
            now,
        );
        assert!(schedules.poll_due("example.com", now + ARI_POLL_CEILING));
        assert!(!schedules.poll_due(
            "example.com",
            now + ARI_POLL_CEILING - Duration::from_secs(1)
        ));
    }

    #[test]
    fn ari_failure_backoff_grows_to_the_ceiling_and_keeps_the_window() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let renew_at = now + Duration::from_secs(3600);
        let mut schedules = AriSchedules::default();
        schedules.record_window("sni", renew_at, Duration::from_secs(120), now);
        schedules.record_failure("sni", now);
        assert_eq!(Some(renew_at), schedules.renew_at("sni"));
        assert!(!schedules.poll_due(
            "sni",
            now + ARI_ERROR_BACKOFF_INITIAL - Duration::from_secs(1)
        ));
        assert!(schedules.poll_due("sni", now + ARI_ERROR_BACKOFF_INITIAL));
        for _ in 0..40 {
            schedules.record_failure("sni", now);
        }
        assert!(schedules.poll_due("sni", now + ARI_ERROR_BACKOFF_MAX));
        assert!(!schedules.poll_due("sni", now + ARI_ERROR_BACKOFF_MAX - Duration::from_secs(1)));
    }

    #[test]
    fn ari_unsupported_stops_polling_and_retention_drops_retired_names() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut schedules = AriSchedules::default();
        schedules.record_window("a", now, Duration::from_secs(120), now);
        schedules.record_window("b", now, Duration::from_secs(120), now);
        schedules.retain_desired(&HashSet::from(["a".to_string()]));
        assert!(schedules.renew_at("b").is_none());
        schedules.record_unsupported();
        assert!(schedules.is_unsupported());
        assert!(schedules.renew_at("a").is_none());
    }
}
