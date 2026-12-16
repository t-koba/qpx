use metrics::histogram;

pub(super) fn decision_service_response_body_bytes(scheme: &str, bytes: usize) {
    histogram!(
        "qpx_decision_service_response_body_bytes",
        "scheme" => scheme.to_owned(),
    )
    .record(bytes as f64);
}
