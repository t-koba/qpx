use super::*;

#[test]
fn query_is_safe_idempotent_and_content_keyed() {
    let method = Method::QUERY;
    let semantics = method_semantics(&method);
    assert!(semantics.safe);
    assert!(semantics.idempotent);
    assert!(semantics.cache_key_includes_content);
}

#[test]
fn unknown_methods_fail_closed() {
    let method = Method::from_bytes(b"EXPERIMENT").expect("extension method");
    let semantics = method_semantics(&method);
    assert!(!semantics.safe);
    assert!(!semantics.idempotent);
    assert!(!semantics.cache_key_includes_content);
}

#[test]
fn webdav_registry_properties_are_available() {
    let propfind = Method::from_bytes(b"PROPFIND").expect("PROPFIND method");
    let proppatch = Method::from_bytes(b"PROPPATCH").expect("PROPPATCH method");
    assert!(method_semantics(&propfind).safe);
    assert!(method_semantics(&propfind).idempotent);
    assert!(!method_semantics(&proppatch).safe);
    assert!(method_semantics(&proppatch).idempotent);
}

#[test]
fn unsafe_request_precondition_policy_accepts_either_validator() {
    let mut headers = qpx_core::http_message::Headers::new();
    assert!(precondition_is_missing(&Method::PUT, &headers));
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_MATCH).unwrap(),
        "\"v1\"".parse().unwrap(),
    );
    assert!(!precondition_is_missing(&Method::PUT, &headers));
    headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_UNMODIFIED_SINCE)
            .unwrap(),
        "Sat, 11 Jul 2026 00:00:00 GMT".parse().unwrap(),
    );
    assert!(!precondition_is_missing(&Method::DELETE, &headers));
    headers = qpx_core::http_message::Headers::new();
    assert!(!precondition_is_missing(&Method::GET, &headers));
}
#[test]
fn invalid_conditional_headers_do_not_satisfy_precondition_guard() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_UNMODIFIED_SINCE)
            .unwrap(),
        "not-a-date".parse().unwrap(),
    );
    assert!(precondition_is_missing(&Method::PUT, &headers));

    headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_MATCH).unwrap(),
        "W/\"v1\"".parse().unwrap(),
    );
    assert!(precondition_is_missing(&Method::PUT, &headers));
}

#[test]
fn quoted_if_match_tag_may_contain_a_comma() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_MATCH).unwrap(),
        "\"a,b\"".parse().unwrap(),
    );
    assert!(!precondition_is_missing(&Method::PUT, &headers));
}

#[test]
fn unbalanced_quote_in_if_match_is_still_invalid() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_MATCH).unwrap(),
        "\"a,b".parse().unwrap(),
    );
    assert!(precondition_is_missing(&Method::PUT, &headers));
}

#[test]
fn duplicate_conditional_fields_do_not_mask_invalid_members() {
    let mut headers = qpx_core::http_message::Headers::new();
    let if_match =
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_MATCH).unwrap();
    headers.append(if_match.clone(), "\"a\"".parse().unwrap());
    headers.append(if_match, "garbage".parse().unwrap());
    assert!(precondition_is_missing(&Method::PUT, &headers));

    let mut headers = qpx_core::http_message::Headers::new();
    let if_unmodified_since =
        qpx_core::http_message::OrdinaryHeaderName::try_from(http::header::IF_UNMODIFIED_SINCE)
            .unwrap();
    headers.append(
        if_unmodified_since.clone(),
        "Sat, 11 Jul 2026 00:00:00 GMT".parse().unwrap(),
    );
    headers.append(if_unmodified_since, "garbage".parse().unwrap());
    assert!(precondition_is_missing(&Method::PUT, &headers));
}
