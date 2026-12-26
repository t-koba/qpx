use super::*;

#[test]
fn parse_request_directives_max_stale_and_only_if_cached() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_static("only-if-cached, max-stale=30, min-fresh=5"),
    );
    let parsed = parse_request_directives(&headers);
    assert!(parsed.only_if_cached);
    assert_eq!(parsed.max_stale, Some(Some(30)));
    assert_eq!(parsed.min_fresh, Some(5));
}

#[test]
fn parse_request_directives_invalid_max_stale_is_ignored() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_static("max-stale=invalid"),
    );
    let parsed = parse_request_directives(&headers);
    assert_eq!(parsed.max_stale, None);
}

#[test]
fn pragma_requires_a_bare_no_cache_directive() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "pragma",
        http::HeaderValue::from_static(r#"x-no-cache, note="a,no-cache,b""#),
    );
    assert!(!parse_request_directives(&crate::tests::owned_headers(&headers)).no_cache);
    headers.append(
        "pragma",
        http::HeaderValue::from_bytes(b"note=\"\x80\", No-Cache").unwrap(),
    );
    assert!(parse_request_directives(&crate::tests::owned_headers(&headers)).no_cache);
}

#[test]
fn request_cache_control_keeps_directives_around_quoted_obs_text_extensions() {
    let mut headers = qpx_core::http_message::Headers::new();
    let cache_control =
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary");
    headers.insert(
        cache_control.clone(),
        http::HeaderValue::from_bytes(
            b"max-age=60, x-note=\"opaque,\x80,tail\", no-store, no-cache",
        )
        .expect("obs-text is permitted in a quoted field value"),
    );
    let parsed = parse_request_directives(&headers);
    assert_eq!(parsed.max_age, Some(60));
    assert!(parsed.no_store);
    assert!(parsed.no_cache);

    headers.insert(
        cache_control,
        http::HeaderValue::from_bytes(b"x-note=\"opaque\x80\"")
            .expect("obs-text is permitted in a quoted field value"),
    );
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("pragma").expect("ordinary"),
        http::HeaderValue::from_static("no-cache"),
    );
    assert!(!parse_request_directives(&headers).no_cache);

    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_bytes(b"max-age=\"\x80\", no-store")
            .expect("obs-text is permitted in a quoted field value"),
    );
    let parsed = parse_request_directives(&headers);
    assert_eq!(parsed.max_age, None);
    assert!(parsed.no_store);
}

#[test]
fn response_cache_control_keeps_directives_around_quoted_obs_text_extensions() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_bytes(
            b"max-age=60, x-note=\"opaque,\x80,tail\", no-store, no-transform",
        )
        .expect("obs-text is permitted in a quoted field value"),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert_eq!(parsed.max_age, Some(60));
    assert!(parsed.no_store);
    assert!(parsed.no_transform);

    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_bytes(b"max-age=\"\x80\", no-store")
            .expect("obs-text is permitted in a quoted field value"),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert!(parsed.invalid_freshness);
    assert_eq!(parsed.max_age, None);
    assert!(parsed.no_store);
}

#[test]
fn unmatched_cache_control_quotes_fail_closed_for_request_and_response() {
    let mut request_headers = qpx_core::http_message::Headers::new();
    request_headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_static("x-note=\"unfinished, no-store"),
    );
    let request = parse_request_directives(&request_headers);
    assert!(request.no_store);
    assert!(request.no_cache);

    let mut response_headers = http::HeaderMap::new();
    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("max-age=60, x-note=\"unfinished, no-store"),
    );
    response_headers.append(
        CACHE_CONTROL,
        http::HeaderValue::from_static("must-understand"),
    );
    let owned = crate::tests::owned_headers(&response_headers);
    let parsed = parse_response_directives(&owned);
    assert!(parsed.no_store);
    assert!(parsed.invalid_freshness);
    assert!(!parsed.must_understand);

    let response = crate::store::ResponseHead {
        status: http::StatusCode::OK,
        headers: &owned,
    };
    assert!(!crate::store::is_response_storable(
        &qpx_core::http_message::Headers::new(),
        &http::Method::GET,
        None,
        &response,
        &crate::tests::policy(),
        Some(60),
        &parsed,
    ));
}

#[test]
fn delta_seconds_requires_ascii_digits_and_preserves_overflow() {
    use crate::freshness::DeltaSeconds;

    assert_eq!(
        crate::freshness::parse_delta_seconds("5"),
        DeltaSeconds::Value(5)
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds("005"),
        DeltaSeconds::Value(5)
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds(" \t5\t "),
        DeltaSeconds::Value(5)
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds("\u{a0}5"),
        DeltaSeconds::Malformed
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds("+5"),
        DeltaSeconds::Malformed
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds("-5"),
        DeltaSeconds::Malformed
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds(""),
        DeltaSeconds::Malformed
    );
    assert_eq!(
        crate::freshness::parse_delta_seconds("18446744073709551616"),
        DeltaSeconds::Overflow
    );
}

#[test]
fn request_cache_control_numeric_directives_reject_signed_values() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_static("max-age=+5, min-fresh=+5, max-stale=+5"),
    );
    let parsed = parse_request_directives(&headers);
    assert_eq!(parsed.max_age, None);
    assert_eq!(parsed.min_fresh, None);
    assert_eq!(parsed.max_stale, None);

    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_static("max-age=\"5\", min-fresh=\"5\", max-stale=\"5\""),
    );
    let parsed = parse_request_directives(&headers);
    assert_eq!(parsed.max_age, Some(5));
    assert_eq!(parsed.min_fresh, Some(5));
    assert_eq!(parsed.max_stale, Some(Some(5)));
}

#[test]
fn response_cache_control_max_age_rejects_signed_values() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("max-age=+5"));
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert!(parsed.invalid_freshness);
    assert_eq!(parsed.max_age, None);
    assert_eq!(
        crate::freshness::freshness_lifetime_secs(&owned, &crate::tests::policy(), 0, &parsed,),
        Some(0)
    );

    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("max-age=\"5\""),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert!(!parsed.invalid_freshness);
    assert_eq!(parsed.max_age, Some(5));
    assert_eq!(
        crate::freshness::freshness_lifetime_secs(&owned, &crate::tests::policy(), 0, &parsed,),
        Some(5)
    );
}

#[test]
fn request_cache_control_numeric_directives_reject_malformed_quoting() {
    let mut headers = qpx_core::http_message::Headers::new();
    let name =
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary");
    for value in [
        "max-age=5\"",
        "max-age=\"5",
        "max-age=\"\"5\"\"",
        "max-age=\" 5 \"",
    ] {
        headers.insert(name.clone(), http::HeaderValue::from_static(value));
        let parsed = parse_request_directives(&headers);
        assert_eq!(
            parsed.max_age, None,
            "accepted malformed request directive: {value}"
        );
    }

    headers.insert(name, http::HeaderValue::from_static("max-age = \"5\""));
    assert_eq!(parse_request_directives(&headers).max_age, Some(5));
}

#[test]
fn response_cache_control_malformed_quoting_forces_revalidation() {
    let mut headers = http::HeaderMap::new();
    for value in [
        "max-age=5\"",
        "max-age=\"5",
        "max-age=\"\"5\"\"",
        "max-age=\" 5 \"",
    ] {
        headers.insert(CACHE_CONTROL, http::HeaderValue::from_static(value));
        let owned = crate::tests::owned_headers(&headers);
        let parsed = parse_response_directives(&owned);
        assert!(
            parsed.invalid_freshness,
            "accepted malformed response directive: {value}"
        );
        assert_eq!(
            parsed.max_age, None,
            "accepted malformed response directive: {value}"
        );
        assert_eq!(
            crate::freshness::freshness_lifetime_secs(&owned, &crate::tests::policy(), 0, &parsed),
            Some(0),
        );
    }

    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("max-age = \"5\""),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert!(!parsed.invalid_freshness);
    assert_eq!(parsed.max_age, Some(5));
}

#[test]
fn malformed_private_field_qualifier_prevents_shared_storage() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("private=\"\"authorization\"\", max-age=60"),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    let request_headers = qpx_core::http_message::Headers::new();
    let response = crate::store::ResponseHead {
        status: http::StatusCode::OK,
        headers: &owned,
    };

    assert!(parsed.private);
    assert!(parsed.private_fields.is_empty());
    assert!(!crate::store::is_response_storable(
        &request_headers,
        &http::Method::GET,
        None,
        &response,
        &crate::tests::policy(),
        Some(60),
        &parsed,
    ));
}

#[test]
fn malformed_response_field_name_qualifiers_fail_closed() {
    let mut headers = http::HeaderMap::new();
    for value in [
        "private=\"authorization",
        "private=authorization\"",
        "private=\"\"authorization\"\"",
        "private=\"authorization, Set Cookie\"",
        "private=\"authorization\\\"",
        "no-cache=\"authorization",
        "no-cache=authorization\"",
        "no-cache=\"\"authorization\"\"",
        "no-cache=\"authorization\\\"",
        "no-cache=\"authorization,,cookie\"",
    ] {
        headers.insert(CACHE_CONTROL, http::HeaderValue::from_static(value));
        let owned = crate::tests::owned_headers(&headers);
        let parsed = parse_response_directives(&owned);
        if value.starts_with("private") {
            assert!(
                parsed.private,
                "malformed private must fail closed: {value}"
            );
            assert!(
                parsed.private_fields.is_empty(),
                "partial private list: {value}"
            );
        } else {
            assert!(
                parsed.no_cache,
                "malformed no-cache must force validation: {value}"
            );
            assert!(
                parsed.no_cache_fields.is_empty(),
                "partial no-cache list: {value}"
            );
        }
    }
}

#[test]
fn unqualified_private_directive_dominates_qualified_field_list() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("private, private=\"authorization\", max-age=60"),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    let request_headers = qpx_core::http_message::Headers::new();
    let response = crate::store::ResponseHead {
        status: http::StatusCode::OK,
        headers: &owned,
    };

    assert!(parsed.private);
    assert_eq!(parsed.private_fields, vec!["authorization"]);
    assert!(!crate::store::is_response_storable(
        &request_headers,
        &http::Method::GET,
        None,
        &response,
        &crate::tests::policy(),
        Some(60),
        &parsed,
    ));
}

#[test]
fn valid_private_field_qualifier_remains_storable() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("private=\"authorization , set-cookie\", max-age=60"),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    let request_headers = qpx_core::http_message::Headers::new();
    let response = crate::store::ResponseHead {
        status: http::StatusCode::OK,
        headers: &owned,
    };

    assert!(!parsed.private);
    assert_eq!(parsed.private_fields, vec!["authorization", "set-cookie"]);
    assert_eq!(
        parsed.excluded_fields().collect::<Vec<_>>(),
        vec!["authorization", "set-cookie"]
    );
    assert!(crate::store::is_response_storable(
        &request_headers,
        &http::Method::GET,
        None,
        &response,
        &crate::tests::policy(),
        Some(60),
        &parsed,
    ));
}

#[test]
fn cache_control_field_exclusion_is_not_storable() {
    let request_headers = qpx_core::http_message::Headers::new();
    for (value, target_cdn) in [
        ("no-cache, private=\"cache-control\", max-age=60", false),
        ("no-cache, no-cache=\"cache-control\", max-age=60", false),
    ] {
        let mut headers = http::HeaderMap::new();
        headers.insert(CACHE_CONTROL, http::HeaderValue::from_str(value).unwrap());
        let owned = crate::tests::owned_headers(&headers);
        let parsed = crate::directives::parse_response_directives(&owned, target_cdn);
        assert!(parsed.no_cache, "{value}");
        assert!(
            parsed.excluded_fields().any(|name| name == "cache-control"),
            "{value}"
        );
        let response = crate::store::ResponseHead {
            status: http::StatusCode::OK,
            headers: &owned,
        };
        assert!(
            !crate::store::is_response_storable(
                &request_headers,
                &http::Method::GET,
                None,
                &response,
                &crate::tests::policy(),
                Some(60),
                &parsed,
            ),
            "{value} must not store without its governing Cache-Control field"
        );
    }

    // The targeted field that supplies the directives is equally load-bearing.
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "qpx-cache-control",
        http::HeaderValue::from_static(
            "must-revalidate, private=\"qpx-cache-control\", max-age=60",
        ),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = crate::directives::parse_response_directives(&owned, false);
    assert!(parsed.must_revalidate);
    let response = crate::store::ResponseHead {
        status: http::StatusCode::OK,
        headers: &owned,
    };
    assert!(!crate::store::is_response_storable(
        &request_headers,
        &http::Method::GET,
        None,
        &response,
        &crate::tests::policy(),
        Some(60),
        &parsed,
    ));
}

#[test]
fn parse_request_directives_supports_single_byte_range() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("range").expect("ordinary"),
        http::HeaderValue::from_static("bytes=3-7"),
    );
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("if-range").expect("ordinary"),
        http::HeaderValue::from_static("\"v1\""),
    );
    let parsed = parse_request_directives(&headers);
    assert!(parsed.range.is_some());
    assert!(parsed.if_range.is_some());
    assert!(!parsed.has_unsupported_conditionals);
}

#[test]
fn parse_request_directives_validates_if_range_entity_tags() {
    let name = qpx_core::http_message::OrdinaryHeaderName::try_from("if-range").expect("ordinary");
    let mut headers = qpx_core::http_message::Headers::new();
    for (value, valid) in [
        ("\"v1\"", true),
        ("W/\"v1\"", true),
        ("\"\"", true),
        ("W/not-an-tag", false),
        ("\"bad tag\"", false),
        ("\"unterminated", false),
    ] {
        headers.insert(name.clone(), http::HeaderValue::from_static(value));
        let parsed = parse_request_directives(&headers);
        assert_eq!(parsed.if_range.is_some(), valid, "{value:?}");
        assert_eq!(parsed.has_unsupported_conditionals, !valid, "{value:?}");
    }
}

#[test]
fn parse_request_directives_range_unit_is_case_insensitive() {
    let mut headers = qpx_core::http_message::Headers::new();
    let range = qpx_core::http_message::OrdinaryHeaderName::try_from("range").expect("ordinary");
    headers.insert(range.clone(), http::HeaderValue::from_static("bytes=3-7"));
    let lowercase = parse_request_directives(&headers).range;

    for value in ["Bytes=3-7", "BYTES=3-7"] {
        headers.insert(range.clone(), http::HeaderValue::from_static(value));
        let parsed = parse_request_directives(&headers);
        assert!(parsed.range.is_some());
        assert_eq!(parsed.range, lowercase);
        assert!(!parsed.has_unsupported_conditionals);
    }

    headers.insert(range, http::HeaderValue::from_static("items=3-7"));
    let parsed = parse_request_directives(&headers);
    assert!(parsed.range.is_none());
    assert!(parsed.has_unsupported_conditionals);
}

#[test]
fn parse_request_directives_no_cache_with_field_names() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary"),
        http::HeaderValue::from_static("no-cache=\"set-cookie,authorization\""),
    );
    let parsed = parse_request_directives(&headers);
    assert!(parsed.no_cache);
}

#[test]
fn parse_response_directives_private_with_field_names() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("private=\"authorization\", max-age=60"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(!parsed.private);
    assert_eq!(parsed.private_fields, vec!["authorization".to_string()]);
    assert_eq!(parsed.max_age, Some(60));
}

#[test]
fn parse_response_directives_no_cache_with_field_names() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("no-cache=\"set-cookie\""),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(!parsed.no_cache);
    assert_eq!(parsed.no_cache_fields, vec!["set-cookie".to_string()]);
}

#[test]
fn valued_must_revalidate_only_forbids_stale_reuse() {
    let parse = |value: &str| {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_str(value).expect("valid test header"),
        );
        parse_response_directives(&crate::tests::owned_headers(&headers))
    };
    let parsed = parse("must-revalidate=invalid");
    assert!(parsed.must_revalidate);
    assert!(parsed.forbids_stale_reuse());
    assert!(!parsed.must_revalidate_authorization_storage);

    let bare = parse("must-revalidate");
    assert!(bare.must_revalidate);
    assert!(bare.must_revalidate_authorization_storage);
}

#[test]
fn targeted_must_revalidate_remains_an_authorization_storage_permission() {
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("qpx-cache-control")
            .expect("ordinary"),
        http::HeaderValue::from_static("must-revalidate"),
    );
    let parsed = parse_response_directives(&headers);
    assert!(parsed.must_revalidate);
    assert!(parsed.must_revalidate_authorization_storage);
}

#[test]
fn parse_response_directives_must_understand() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=60, must-understand"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(parsed.must_understand);
    assert_eq!(parsed.max_age, Some(60));
}

#[test]
fn parse_response_directives_rfc5861_extensions() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("max-age=60, stale-while-revalidate=30, stale-if-error=120"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert_eq!(parsed.max_age, Some(60));
    assert_eq!(parsed.stale_while_revalidate, Some(30));
    assert_eq!(parsed.stale_if_error, Some(120));
}

#[test]
fn parse_response_directives_supports_immutable() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=60, immutable"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(parsed.immutable);
    assert_eq!(parsed.max_age, Some(60));
}

#[test]
fn qpx_targeted_cache_control_takes_precedence() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    headers.insert(
        "cdn-cache-control",
        http::HeaderValue::from_static("max-age=120"),
    );
    headers.insert(
        "qpx-cache-control",
        http::HeaderValue::from_static("max-age=600, immutable"),
    );

    let parsed =
        crate::directives::parse_response_directives(&crate::tests::owned_headers(&headers), true);
    assert_eq!(parsed.max_age, Some(600));
    assert!(parsed.immutable);
    assert!(!parsed.no_store);
}

#[test]
fn cdn_targeted_cache_control_takes_precedence_over_cache_control() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    headers.insert(
        "cdn-cache-control",
        http::HeaderValue::from_static("max-age=120"),
    );

    let parsed =
        crate::directives::parse_response_directives(&crate::tests::owned_headers(&headers), true);
    assert_eq!(parsed.max_age, Some(120));
    assert!(!parsed.no_store);
}

#[test]
fn invalid_targeted_cache_control_fails_closed() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("max-age=30"));
    headers.insert(
        "qpx-cache-control",
        http::HeaderValue::from_static("max-age=1.5"),
    );

    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(parsed.no_store);
    assert!(parsed.invalid_freshness);
}

#[test]
fn parse_response_directives_marks_invalid_or_duplicate_freshness_stale() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CACHE_CONTROL, http::HeaderValue::from_static("max-age=abc"));
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(parsed.invalid_freshness);

    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("max-age=60, max-age=30"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(parsed.invalid_freshness);
}

#[test]
fn parse_vary_star_is_uncacheable() {
    let mut headers = http::HeaderMap::new();
    headers.insert(VARY, http::HeaderValue::from_static("*"));
    assert!(matches!(
        parse_vary(&crate::tests::owned_headers(&headers)),
        VarySpec::Any
    ));
}

#[test]
fn cacheable_content_length_rejects_chunked_transfer() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CONTENT_LENGTH, http::HeaderValue::from_static("10"));
    headers.insert(TRANSFER_ENCODING, http::HeaderValue::from_static("chunked"));
    assert_eq!(
        cacheable_content_length(&crate::tests::owned_headers(&headers)),
        None
    );
}

#[test]
fn cacheable_content_length_rejects_inconsistent_values() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CONTENT_LENGTH, http::HeaderValue::from_static("10, 11"));
    assert_eq!(
        cacheable_content_length(&crate::tests::owned_headers(&headers)),
        None
    );
}

#[test]
fn cacheable_content_length_reads_a_list_of_equal_members() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CONTENT_LENGTH, http::HeaderValue::from_static("10, 10"));
    assert_eq!(
        cacheable_content_length(&crate::tests::owned_headers(&headers)),
        Some(10)
    );
}

#[test]
fn cacheable_content_length_rejects_a_signed_member() {
    let mut headers = http::HeaderMap::new();
    headers.insert(CONTENT_LENGTH, http::HeaderValue::from_static("+10"));
    assert_eq!(
        cacheable_content_length(&crate::tests::owned_headers(&headers)),
        None
    );
}

#[test]
fn quoted_pair_escaped_tchar_is_decoded_for_http_qualifiers() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static(r#"private="x-foo\!bar", max-age=60"#),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert!(!parsed.private);
    assert_eq!(parsed.private_fields, vec!["x-foo!bar"]);

    let request_headers = qpx_core::http_message::Headers::new();
    let response = crate::store::ResponseHead {
        status: http::StatusCode::OK,
        headers: &owned,
    };
    assert!(crate::store::is_response_storable(
        &request_headers,
        &http::Method::GET,
        None,
        &response,
        &crate::tests::policy(),
        Some(60),
        &parsed,
    ));

    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static(r#"no-cache="x-foo\!bar""#),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&headers));
    assert!(!parsed.no_cache);
    assert_eq!(parsed.no_cache_fields, vec!["x-foo!bar"]);
}

#[test]
fn targeted_cache_qualifiers_validate_decoded_structured_field_data() {
    let target = qpx_core::http_message::OrdinaryHeaderName::try_from("qpx-cache-control")
        .expect("ordinary");
    let mut headers = qpx_core::http_message::Headers::new();
    headers.insert(
        target.clone(),
        http::HeaderValue::from_static("private=\"authorization, set-cookie\""),
    );
    let parsed = parse_response_directives(&headers);
    assert!(!parsed.private);
    assert_eq!(parsed.private_fields, vec!["authorization", "set-cookie"]);

    headers.insert(
        target,
        http::HeaderValue::from_static("private=\"\\\"authorization\\\"\""),
    );
    let parsed = parse_response_directives(&headers);
    assert!(parsed.private);
    assert!(parsed.private_fields.is_empty());

    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("qpx-cache-control")
            .expect("ordinary"),
        http::HeaderValue::from_static("no-cache=\"authorization, set-cookie\""),
    );
    let parsed = parse_response_directives(&headers);
    assert!(!parsed.no_cache);
    assert_eq!(parsed.no_cache_fields, vec!["authorization", "set-cookie"]);

    headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("qpx-cache-control")
            .expect("ordinary"),
        http::HeaderValue::from_static("no-cache=\"\\\"authorization\\\"\""),
    );
    let parsed = parse_response_directives(&headers);
    assert!(parsed.no_cache);
    assert!(parsed.no_cache_fields.is_empty());
}

#[test]
fn non_ascii_whitespace_is_not_cache_control_ows() {
    let mut request_headers = qpx_core::http_message::Headers::new();
    let cache_control =
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary");
    request_headers.insert(
        cache_control,
        http::HeaderValue::from_bytes(b"max-age=\xc2\xa060")
            .expect("valid UTF-8 NBSP bytes are allowed as obs-text"),
    );
    assert_eq!(parse_request_directives(&request_headers).max_age, None);

    let mut response_headers = http::HeaderMap::new();
    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_bytes(b"max-age=60\xc2\xa0")
            .expect("valid UTF-8 NBSP bytes are allowed as obs-text"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert_eq!(parsed.max_age, None);
    assert!(parsed.invalid_freshness);

    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_bytes(b"private=\"\xc2\xa0authorization\"")
            .expect("valid UTF-8 NBSP bytes are allowed as obs-text"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(parsed.private);
    assert!(parsed.private_fields.is_empty());

    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_bytes(b"no-cache=\"authorization,\xc2\xa0set-cookie\"")
            .expect("valid UTF-8 NBSP bytes are allowed as obs-text"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(parsed.no_cache);
    assert!(parsed.no_cache_fields.is_empty());
}

#[test]
fn request_cache_control_numeric_directives_decode_quoted_pairs() {
    let mut headers = qpx_core::http_message::Headers::new();
    let name =
        qpx_core::http_message::OrdinaryHeaderName::try_from("cache-control").expect("ordinary");
    headers.insert(
        name.clone(),
        http::HeaderValue::from_static(r#"max-age="\5", min-fresh="\6", max-stale="\7""#),
    );
    let parsed = parse_request_directives(&headers);
    assert_eq!(parsed.max_age, Some(5));
    assert_eq!(parsed.min_fresh, Some(6));
    assert_eq!(parsed.max_stale, Some(Some(7)));

    for value in [r#"max-age="\+5""#, r#"max-age="5\""#, "max-age=\"\u{a0}5\""] {
        headers.insert(
            name.clone(),
            http::HeaderValue::from_bytes(value.as_bytes()).expect("valid field bytes"),
        );
        assert_eq!(
            parse_request_directives(&headers).max_age,
            None,
            "accepted invalid request directive: {value:?}"
        );
    }
}

#[test]
fn response_cache_control_numeric_directives_decode_quoted_pairs() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static(r#"max-age="\5", s-maxage="\6""#),
    );
    let owned = crate::tests::owned_headers(&headers);
    let parsed = parse_response_directives(&owned);
    assert_eq!(parsed.max_age, Some(5));
    assert_eq!(parsed.s_maxage, Some(6));
    assert!(!parsed.invalid_freshness);

    for value in [r#"max-age="\+5""#, r#"max-age="5\""#, "max-age=\"\u{a0}5\""] {
        headers.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_bytes(value.as_bytes()).expect("valid field bytes"),
        );
        let owned = crate::tests::owned_headers(&headers);
        let parsed = parse_response_directives(&owned);
        assert!(
            parsed.invalid_freshness,
            "accepted invalid response directive: {value:?}"
        );
        assert_eq!(parsed.max_age, None);
    }
}

#[test]
fn permission_granting_cache_control_directives_require_no_argument() {
    fn response_is_storable(
        headers: &http::HeaderMap,
        request_headers: &qpx_core::http_message::Headers,
    ) -> bool {
        let owned = crate::tests::owned_headers(headers);
        let directives = parse_response_directives(&owned);
        let response = crate::store::ResponseHead {
            status: http::StatusCode::OK,
            headers: &owned,
        };
        crate::store::is_response_storable(
            request_headers,
            &http::Method::GET,
            None,
            &response,
            &crate::tests::policy(),
            Some(60),
            &directives,
        )
    }

    let mut request_headers = qpx_core::http_message::Headers::new();
    request_headers.insert(
        qpx_core::http_message::OrdinaryHeaderName::try_from("authorization").expect("ordinary"),
        http::HeaderValue::from_static(""),
    );
    let mut response_headers = http::HeaderMap::new();
    response_headers.insert(VARY, http::HeaderValue::from_static("authorization"));
    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public=\"x\", max-age=60"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(!parsed.public);
    assert!(!response_is_storable(&response_headers, &request_headers));

    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=60"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(parsed.public);
    assert!(response_is_storable(&response_headers, &request_headers));

    request_headers = qpx_core::http_message::Headers::new();
    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("must-understand=bogus, no-store, max-age=60"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(!parsed.must_understand);
    assert!(parsed.no_store);
    assert!(!response_is_storable(&response_headers, &request_headers));

    response_headers.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("must-understand, no-store, max-age=60"),
    );
    let parsed = parse_response_directives(&crate::tests::owned_headers(&response_headers));
    assert!(parsed.must_understand);
    assert!(parsed.no_store);
    assert!(response_is_storable(&response_headers, &request_headers));
}
