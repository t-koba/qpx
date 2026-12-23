use metrics::counter;

pub(crate) fn h3_response_send_error(stage: &'static str) {
    counter!(
        "qpx_h3_response_send_errors_total",
        "stage" => stage,
        "reason" => "error",
    )
    .increment(1);
}
