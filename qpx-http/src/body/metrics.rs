//! Metric helpers recording body buffering, spooling, cleanup and mirror events.
use metrics::counter;

/// Records a body-buffering event with the bytes observed and bytes spooled to
/// disk, labelled by direction and reason.
pub fn buffering(direction: &'static str, reason: &'static str, bytes: usize, spooled: usize) {
    counter!(
        "qpx_body_buffering_events_total",
        "direction" => direction,
        "reason" => reason
    )
    .increment(1);
    counter!(
        "qpx_body_buffering_bytes_total",
        "direction" => direction,
        "reason" => reason
    )
    .increment(bytes as u64);
    if spooled > 0 {
        counter!(
            "qpx_body_spooled_bytes_total",
            "direction" => direction,
            "reason" => reason
        )
        .increment(spooled as u64);
    }
}

/// Records a body spooling failure labelled by direction, reason and error.
pub fn spool_error(direction: &'static str, reason: &'static str, error: &'static str) {
    counter!(
        "qpx_body_spool_errors_total",
        "direction" => direction,
        "reason" => reason,
        "error" => error
    )
    .increment(1);
}

/// Records that a spool file could not be removed.
///
/// `direction` is the side of the exchange the spooled body came from, and
/// `site` names the spool that owns the file. The site is emitted as the
/// `reason` label, which for this counter identifies the spool rather than a
/// body-observation cost: a cleanup failure is a property of the spool file,
/// not of the request that caused the body to be observed.
pub fn spool_cleanup_error(direction: &'static str, site: &'static str) {
    counter!(
        "qpx_body_spool_cleanup_errors_total",
        "direction" => direction,
        "reason" => site,
        "error" => "remove"
    )
    .increment(1);
}

/// Records a dropped body mirror labelled by mirror name and drop reason.
pub fn mirror_drop(mirror: &'static str, reason: &'static str) {
    counter!(
        "qpx_body_mirror_drops_total",
        "mirror" => mirror,
        "reason" => reason,
    )
    .increment(1);
}
