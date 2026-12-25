use metrics::{counter, gauge, histogram};
use std::time::Duration;

pub(super) fn inflight_opened() {
    gauge!("qpx_h3_origin_pool_inflight").increment(1.0);
}

pub(super) fn inflight_closed() {
    gauge!("qpx_h3_origin_pool_inflight").decrement(1.0);
}

pub(super) fn connection_opened() {
    gauge!("qpx_h3_origin_pool_connections", "state" => "open").increment(1.0);
}

pub(super) fn connections_closed(count: usize) {
    if count > 0 {
        gauge!("qpx_h3_origin_pool_connections", "state" => "open").decrement(count as f64);
    }
}

pub(super) fn wait(elapsed: Duration) {
    histogram!("qpx_h3_origin_pool_wait_seconds").record(elapsed.as_secs_f64());
}

pub(super) fn request_open(elapsed: Duration, outcome: &'static str) {
    histogram!("qpx_h3_origin_pool_request_open_seconds", "outcome" => outcome)
        .record(elapsed.as_secs_f64());
}

pub(super) fn saturation_rejection() {
    counter!("qpx_h3_origin_pool_saturation_rejections_total").increment(1);
}

pub(super) fn reuse() {
    counter!("qpx_h3_origin_pool_reuse_total").increment(1);
}

pub(super) fn eviction(reason: &'static str) {
    counter!("qpx_h3_origin_pool_evictions_total", "reason" => reason).increment(1);
}

pub(super) fn connection_error(reason: &'static str) {
    counter!("qpx_h3_origin_pool_connection_errors_total", "reason" => reason).increment(1);
}
