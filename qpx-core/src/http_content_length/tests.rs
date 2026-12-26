use super::*;
use http::HeaderValue;

#[test]
fn content_length_vary_selection_is_opaque_and_generic_text_is_closed() {
    for values in [vec![], vec![""], vec!["05"], vec![" 42 ", "43"]] {
        let mut headers = HeaderMap::new();
        for value in &values {
            headers.append(CONTENT_LENGTH, HeaderValue::from_str(value).unwrap());
        }
        let view = HeaderView::new(&headers);
        let expected = if values.is_empty() {
            "\x00".to_owned()
        } else {
            format!(
                "\x01{}",
                values
                    .iter()
                    .map(|v| v.trim())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        for name in ["content-length", "Content-Length", "CoNtEnT-LeNgTh"] {
            assert_eq!(view.joined_text(name), HeaderTextSelection::Unrepresentable);
            let selector = view.vary_selector(name).unwrap();
            // Only the digest of the canonical text is retained: the same
            // canonical input through the constructor selects identically,
            // and the stored form is a 64-hex-digit digest, never the text.
            assert_eq!(selector, VarySelector::from(expected.clone()));
            assert_eq!(selector.0.len(), 64);
            assert!(selector.0.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(format!("{selector:?}"), "VarySelector([redacted])");
            // Serde carries only that digest and restores it verbatim.
            let wire = serde_json::to_string(&selector).unwrap();
            assert_eq!(
                serde_json::from_str::<VarySelector>(&wire).unwrap(),
                selector
            );
        }
    }
}

#[test]
fn header_view_joined_text_validates_names_and_distinguishes_absent_from_empty() {
    let mut headers = HeaderMap::new();
    headers.insert("x-value", HeaderValue::from_static(""));
    let view = HeaderView::new(&headers);
    for name in ["", "bad name", "x-value:", "é"] {
        assert_eq!(view.joined_text(name), HeaderTextSelection::Unrepresentable);
    }
    assert_eq!(view.joined_text("x-missing"), HeaderTextSelection::Absent);
    assert_eq!(
        view.joined_text("X-Value"),
        HeaderTextSelection::Present(String::new())
    );
}

#[test]
fn header_view_joined_text_preserves_order_and_trims_each_duplicate() {
    let mut headers = HeaderMap::new();
    for value in [" \tsecond ", "", " first\t", " a, b "] {
        headers.append("x-value", HeaderValue::from_static(value));
    }
    assert_eq!(
        HeaderView::new(&headers).joined_text("X-VALUE"),
        HeaderTextSelection::Present("second,,first,a, b".to_owned())
    );
}

#[test]
fn header_view_joined_text_rejects_any_non_textual_duplicate() {
    for invalid_position in 0..3 {
        let mut headers = HeaderMap::new();
        for position in 0..3 {
            headers.append(
                "x-value",
                if position == invalid_position {
                    HeaderValue::from_bytes(&[0x80]).unwrap()
                } else {
                    HeaderValue::from_static("ascii")
                },
            );
        }
        assert_eq!(
            HeaderView::new(&headers).joined_text("x-value"),
            HeaderTextSelection::Unrepresentable
        );
    }
}

#[test]
fn header_view_debug_redacts_values_including_context_headers_and_trailers() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("9384756102938475"));
    let view = HeaderView::new(&headers);
    let context = crate::rules::RuleMatchContext {
        headers: Some(view),
        rpc_trailers: Some(view),
        ..Default::default()
    };
    assert_eq!(format!("{view:?}"), "HeaderView { .. }");
    for rendered in [
        format!("{view:?}"),
        format!("{view:#?}"),
        format!("{context:?}"),
        format!("{context:#?}"),
    ] {
        assert!(!rendered.contains("9384756102938475"));
        assert!(!rendered.contains("content-length"));
    }
}

#[test]
fn header_view_predicates_require_text_but_accept_empty_text() {
    let mut headers = HeaderMap::new();
    headers.append("x-value", HeaderValue::from_bytes(&[0xff]).unwrap());
    let regex = regex::Regex::new("^$").unwrap();
    for actual in [None, Some("")] {
        if let Some(value) = actual {
            headers.append("x-value", HeaderValue::from_static(value));
        }
        let view = HeaderView::new(&headers);
        for predicate in [
            HeaderPredicate::Present,
            HeaderPredicate::Exact(""),
            HeaderPredicate::Regex(&regex),
        ] {
            for (name, expected) in [("X-Value", actual), ("x-missing", None)] {
                assert_eq!(view.matches(name, predicate), expected.is_some());
                assert_eq!(
                    view.trace(name, predicate),
                    HeaderDiagnostic {
                        actual: expected.map(str::to_owned),
                        matched: expected.is_some(),
                    }
                );
            }
        }
    }
}

#[test]
fn canonical_content_length_value_writes_one_decimal() {
    // The value a sender writes is one decimal, so the owner writes
    // the resolved length as that decimal and nothing else.
    assert_eq!(
        canonical_content_length_value(42).to_str().expect("text"),
        "42"
    );
    assert_eq!(
        canonical_content_length_value(0).to_str().expect("text"),
        "0"
    );
    assert_eq!(
        canonical_content_length_value(u64::MAX)
            .to_str()
            .expect("text"),
        "18446744073709551615"
    );
}

#[test]
fn canonicalize_content_length_replaces_equal_members_with_one_decimal() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("42, 42"));
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));

    canonicalize_content_length(&mut headers);

    let values: Vec<_> = headers.get_all(CONTENT_LENGTH).iter().collect();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0], "42");
}

#[test]
fn canonicalize_content_length_leaves_a_refused_declaration_unchanged() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("43"));

    canonicalize_content_length(&mut headers);

    let values: Vec<_> = headers.get_all(CONTENT_LENGTH).iter().collect();
    assert_eq!(values, ["42", "43"]);
}

#[test]
fn declared_content_length_reads_every_member_of_every_value() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("42, 42"));
    assert_eq!(declared_content_length(&headers), Ok(Some(42)));
}

#[test]
fn declared_content_length_in_named_values_reads_the_field_by_its_name() {
    assert_eq!(
        declared_content_length_in_named_values([
            ("Content-Type", "text/plain"),
            ("Content-Length", "42"),
            ("content-length", "42, 42"),
        ]),
        Ok(Some(42))
    );
}

#[test]
fn declared_content_length_in_named_values_ignores_the_other_fields() {
    assert_eq!(
        declared_content_length_in_named_values([("Content-Type", "text/plain")]),
        Ok(None)
    );
}

#[test]
fn declared_content_length_in_named_values_rejects_a_member_that_is_not_digits() {
    for values in [
        vec![("Content-Length", "+5")],
        vec![("Content-Length", "5, +5")],
        vec![("Content-Length", "")],
        vec![("Content-Length", "4,")],
        vec![("Content-Length", "4,,4")],
    ] {
        assert_eq!(
            declared_content_length_in_named_values(values),
            Err(ContentLengthError::InvalidValue)
        );
    }
}

#[test]
fn declared_content_length_in_named_values_reads_raw_bytes() {
    assert_eq!(
        declared_content_length_in_named_values([
            (&b"Content-Length"[..], &b"42"[..]),
            (&b"content-length"[..], &b"42"[..]),
        ]),
        Ok(Some(42))
    );
}

#[test]
fn declared_content_length_in_named_values_rejects_a_value_that_is_not_text() {
    assert_eq!(
        declared_content_length_in_named_values([(&b"Content-Length"[..], &[0xff][..])]),
        Err(ContentLengthError::InvalidHeader)
    );
}

#[test]
fn declared_content_length_in_named_values_rejects_conflicting_members() {
    assert_eq!(
        declared_content_length_in_named_values(
            [("Content-Length", "5"), ("content-length", "6"),]
        ),
        Err(ContentLengthError::Conflicting)
    );
}

#[test]
fn declared_content_length_in_named_values_reports_a_value_that_is_not_text_first() {
    // A value that cannot be read is the error even when an earlier
    // value names two different lengths: the value that is not text is
    // refused before the conflict is reported.
    assert_eq!(
        declared_content_length_in_named_values([
            (&b"Content-Length"[..], &b"5, 6"[..]),
            (&b"content-length"[..], &[0xff][..]),
        ]),
        Err(ContentLengthError::InvalidHeader)
    );
}

#[test]
fn declared_content_length_rejects_a_member_that_is_not_digits() {
    for value in ["+5", "-5", "5x", "", "4,", "4,,4"] {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static(value));
        assert_eq!(
            declared_content_length(&headers),
            Err(ContentLengthError::InvalidValue),
            "{value}"
        );
    }
}

#[test]
fn content_length_errors_do_not_echo_the_field_value() {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_static("http://synthetic-user:synthetic-pass@host/"),
    );
    let error = declared_content_length(&headers).expect_err("non-digit member");
    assert_eq!(error.to_string(), "invalid content-length value");
    assert!(!format!("{error:?}").contains("synthetic-"));
}

#[test]
fn declared_content_length_rejects_two_different_lengths() {
    let mut headers = HeaderMap::new();
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("4"));
    headers.append(CONTENT_LENGTH, HeaderValue::from_static("5"));
    assert_eq!(
        declared_content_length(&headers),
        Err(ContentLengthError::Conflicting)
    );

    let mut one_value = HeaderMap::new();
    one_value.insert(CONTENT_LENGTH, HeaderValue::from_static("4, 5"));
    assert_eq!(
        declared_content_length(&one_value),
        Err(ContentLengthError::Conflicting)
    );
}

#[test]
fn declared_content_length_rejects_a_value_that_is_not_text() {
    let mut headers = HeaderMap::new();
    headers.append(
        CONTENT_LENGTH,
        HeaderValue::from_bytes(b"\xff").expect("opaque value"),
    );
    assert_eq!(
        declared_content_length(&headers),
        Err(ContentLengthError::InvalidHeader)
    );
}
