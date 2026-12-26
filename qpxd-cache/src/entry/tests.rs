use super::*;
use crate::types::CachedBody;

fn envelope_with_headers(headers: Vec<(String, String)>) -> CachedResponseEnvelope {
    CachedResponseEnvelope {
        status: 200,
        headers: crate::types::CachedHeaders::from_pairs(headers),
        body: CachedBody::default(),
        body_len: 0,
        stored_at_ms: 0,
        initial_age_secs: 0,
        response_delay_secs: 0,
        freshness_lifetime_secs: 60,
        vary_headers: Vec::new(),
        vary_values: Vec::new(),
        response_directives: Default::default(),
        date_is_origin: false,
        response_header_values: Default::default(),
    }
}

fn envelope_with_content_length(value: &str) -> CachedResponseEnvelope {
    envelope_with_headers(vec![("content-length".to_string(), value.to_string())])
}

#[test]
fn the_stored_length_is_the_owners_reading() {
    assert_eq!(
        envelope_with_content_length("42")
            .headers
            .declared_content_length(),
        Some(42)
    );
    assert_eq!(
        envelope_with_content_length("42, 42")
            .headers
            .declared_content_length(),
        Some(42)
    );
    assert_eq!(
        envelope_with_headers(vec![
            ("content-length".to_string(), "42".to_string()),
            ("Content-Length".to_string(), "42".to_string()),
        ])
        .headers
        .declared_content_length(),
        Some(42)
    );
}

#[test]
fn the_stored_length_refuses_a_signed_member() {
    assert_eq!(
        envelope_with_content_length("+42")
            .headers
            .declared_content_length(),
        None
    );
}

#[test]
fn the_stored_length_refuses_conflicting_members() {
    assert_eq!(
        envelope_with_content_length("42, 43")
            .headers
            .declared_content_length(),
        None
    );
}

#[test]
fn the_stored_length_of_an_empty_value_is_absent() {
    assert_eq!(
        envelope_with_content_length("")
            .headers
            .declared_content_length(),
        None
    );
}

#[test]
fn cached_range_does_not_replay_the_full_body_digest() {
    const FULL_DIGEST: &str = "sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:";
    let mut envelope = envelope_with_headers(vec![
        ("content-digest".to_owned(), FULL_DIGEST.to_owned()),
        ("repr-digest".to_owned(), FULL_DIGEST.to_owned()),
    ]);
    envelope.body_len = 3;
    let request = RequestDirectives {
        range: Some(ByteRangeSpec::From {
            start: 0,
            end: Some(0),
        }),
        ..Default::default()
    };
    let response = response_from_envelope_for_request_with_body(
        &Method::GET,
        &request,
        &envelope,
        0,
        "HIT",
        Body::from("a"),
        1,
    )
    .unwrap();
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert!(response.headers().get(&ord("content-digest")).is_none());
    assert_eq!(
        response.headers().get(&ord("repr-digest")).unwrap(),
        FULL_DIGEST
    );
}

#[test]
fn head_without_a_valid_declaration_omits_content_length() {
    for values in [vec![], vec!["+42"], vec!["42, 43"]] {
        let envelope = envelope_with_headers(
            values
                .iter()
                .map(|value| ("content-length".to_string(), (*value).to_string()))
                .collect(),
        );
        let head = response_from_envelope_for_request(
            &Method::HEAD,
            &RequestDirectives::default(),
            &envelope,
            0,
            "HIT",
        )
        .unwrap();
        let conditional = not_modified_from_envelope(&Method::HEAD, &envelope, 0, "HIT").unwrap();
        assert_eq!(conditional.status(), StatusCode::NOT_MODIFIED);
        for response in [head, conditional] {
            assert_eq!(
                response.headers().declared_content_length().unwrap(),
                None,
                "stored values {values:?} must not put a zero length on the wire"
            );
        }
    }
}

#[test]
fn a_response_without_the_field_declares_no_length() {
    assert_eq!(
        envelope_with_headers(Vec::new())
            .headers
            .declared_content_length(),
        None
    );
}
