#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
use super::*;

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn grpc_timeout_parser_and_formatter_round_trip_common_units() {
    assert_eq!(parse_grpc_timeout("500m"), Some(Duration::from_millis(500)));
    assert_eq!(parse_grpc_timeout("2S"), Some(Duration::from_secs(2)));
    assert_eq!(parse_grpc_timeout("1H"), Some(Duration::from_secs(3600)));
    assert_eq!(parse_grpc_timeout("123456789m"), None);
    assert_eq!(format_grpc_timeout(Duration::from_millis(500)), "500m");
    assert_eq!(format_grpc_timeout(Duration::ZERO), "1n");
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn format_grpc_timeout_keeps_exact_sub_millisecond_budget() {
    assert_eq!(format_grpc_timeout(Duration::from_micros(1500)), "1500u");
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn grpc_deadline_prefers_client_timeout_when_shorter() {
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};
    let started = Instant::now();
    let name = OrdinaryHeaderName::try_from("grpc-timeout").expect("grpc-timeout is ordinary");
    let mut headers = Headers::new();
    headers.insert(name.clone(), http::HeaderValue::from_static("250m"));
    assert_eq!(
        resolve_rpc_deadline(&headers, "grpc", Duration::from_secs(1), started).instant(),
        started + Duration::from_millis(250)
    );
    headers.insert(name, http::HeaderValue::from_static("10S"));
    assert_eq!(
        resolve_rpc_deadline(&headers, "grpc", Duration::from_secs(1), started).instant(),
        started + Duration::from_secs(1)
    );
}

#[cfg(any(feature = "http3-backend-h3", feature = "http3-backend-qpx"))]
#[test]
fn grpc_deadline_clamps_oversized_client_timeout_before_instant_add() {
    use qpx_core::http_message::{Headers, OrdinaryHeaderName};
    let started = Instant::now();
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from("grpc-timeout").expect("grpc-timeout is ordinary"),
        http::HeaderValue::from_static("99999999H"),
    );
    assert_eq!(
        resolve_rpc_deadline(&headers, "grpc", Duration::from_secs(1), started).instant(),
        started + Duration::from_secs(1)
    );
}
