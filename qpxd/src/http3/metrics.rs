use metrics::counter;

pub(crate) fn h3_response_send_error(backend: &'static str, stage: &'static str) {
    counter!(
        "qpx_h3_response_send_errors_total",
        "backend" => backend,
        "stage" => stage,
        "reason" => "error",
    )
    .increment(1);
}
