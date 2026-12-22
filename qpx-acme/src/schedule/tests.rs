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
