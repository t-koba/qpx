use super::*;

#[test]
fn response_status_body_suppression_preserves_upgrade_exception() {
    assert!(response_status_has_no_body(StatusCode::CONTINUE, false));
    assert!(response_status_has_no_body(
        StatusCode::SWITCHING_PROTOCOLS,
        false
    ));
    assert!(response_status_has_no_body(StatusCode::CONTINUE, true));
    assert!(!response_status_has_no_body(
        StatusCode::SWITCHING_PROTOCOLS,
        true
    ));
    assert!(response_status_has_no_body(StatusCode::NO_CONTENT, true));
    assert!(response_status_has_no_body(StatusCode::RESET_CONTENT, true));
    assert!(response_status_has_no_body(StatusCode::NOT_MODIFIED, true));
    assert!(!response_status_has_no_body(StatusCode::OK, false));
}

#[test]
fn normalize_response_keeps_content_length_for_head() {
    let mut resp = http::Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "42")
        .header(TRANSFER_ENCODING, "chunked")
        .header(TRAILER, "x-trailer")
        .body("payload".to_string())
        .expect("response");
    let changed = normalize_response_for_request(&Method::HEAD, &mut resp);
    assert!(changed);
    assert_eq!(resp.body(), "");
    assert_eq!(resp.headers().get(CONTENT_LENGTH).unwrap(), "42");
    assert!(resp.headers().get(TRANSFER_ENCODING).is_none());
    assert!(resp.headers().get(TRAILER).is_none());
}

#[test]
fn normalize_response_keeps_content_length_for_304() {
    let mut resp = http::Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(CONTENT_LENGTH, "7")
        .header(TRANSFER_ENCODING, "chunked")
        .header(TRAILER, "x-trailer")
        .body("payload".to_string())
        .expect("response");
    let changed = normalize_response_for_request(&Method::GET, &mut resp);
    assert!(changed);
    assert_eq!(resp.body(), "");
    assert_eq!(resp.headers().get(CONTENT_LENGTH).unwrap(), "7");
    assert!(resp.headers().get(TRANSFER_ENCODING).is_none());
    assert!(resp.headers().get(TRAILER).is_none());
}

#[test]
fn normalize_response_drops_body_headers_for_204() {
    let mut resp = http::Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(CONTENT_LENGTH, "10")
        .body("payload".to_string())
        .expect("response");
    let changed = normalize_response_for_request(&Method::GET, &mut resp);
    assert!(changed);
    assert_eq!(resp.body(), "");
    assert!(resp.headers().get(CONTENT_LENGTH).is_none());
}

#[test]
fn normalize_response_drops_body_headers_for_205() {
    let mut resp = http::Response::builder()
        .status(StatusCode::RESET_CONTENT)
        .header(CONTENT_LENGTH, "10")
        .body("payload".to_string())
        .expect("response");
    let changed = normalize_response_for_request(&Method::GET, &mut resp);
    assert!(changed);
    assert_eq!(resp.body(), "");
    assert!(resp.headers().get(CONTENT_LENGTH).is_none());
}

#[test]
fn normalize_response_rejects_final_informational_status() {
    let mut resp = http::Response::builder()
        .status(StatusCode::EARLY_HINTS)
        .header(CONTENT_LENGTH, "10")
        .body("payload".to_string())
        .expect("response");
    let changed = normalize_response_for_request(&Method::GET, &mut resp);
    assert!(changed);
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.body(), "");
    assert!(resp.headers().get(CONTENT_LENGTH).is_none());
}

#[test]
fn normalize_response_can_preserve_switching_protocols_for_upgrade_paths() {
    let mut resp = http::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .body("".to_string())
        .expect("response");
    let changed = normalize_response_for_request_with_options(&Method::GET, &mut resp, true);
    assert!(!changed);
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
}

#[test]
fn normalize_upgrade_response_strips_transfer_encoding() {
    let mut resp = http::Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(TRANSFER_ENCODING, "chunked")
        .body(String::new())
        .expect("response");

    normalize_response_for_request_with_options(&Method::GET, &mut resp, true);

    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert!(!resp.headers().contains_key(TRANSFER_ENCODING));
}

#[test]
fn buffered_response_fields_count_each_status_and_repeated_value() {
    let mut fields = HeaderMap::new();
    fields.append("link", "<a>".parse().unwrap());
    fields.append("link", "<b>".parse().unwrap());
    // Two :status fields and two link fields, including field overhead.
    let mut budget = InterimHeadBudget(2 * 42 + 2 * 39);
    budget.charge_fields(&fields).unwrap();
    budget.charge_fields(&HeaderMap::new()).unwrap();
    assert!(budget.charge_bytes(1).is_err());
}
