use super::*;

#[test]
fn content_length_backstop_rejects_explicit_reads_even_alongside_owner_calls() {
    // One spelling per accepted key form: a path's last segment, a
    // case-insensitive literal, each field-name constructor, and each
    // wrapper the backstop looks through.
    for key in [
        "http::header::CONTENT_LENGTH",
        "&CONTENT_LENGTH",
        "(CONTENT_LENGTH)",
        r#""Content-Length""#,
        r#"http::HeaderName::from_lowercase(b"content-length")"#,
        r#"http::HeaderName::try_from("content-length")"#,
        r#"http::HeaderName::from_bytes(b"content-length").unwrap()"#,
        r#"http::HeaderName::from_static("content-length").expect("name")"#,
        r#"http::HeaderName::from_static("content-length").clone()"#,
        r#"CONTENT_LENGTH.to_owned()"#,
        r#"http::HeaderName::from_bytes(b"content-length")?"#,
    ] {
        let source =
            format!("fn reader() {{ let _ = declared_content_length(h); let _ = h.get({key}); }}");
        assert_eq!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                .unwrap()
                .len(),
            1,
            "{key}"
        );
    }
    // Every read entry point reaches the same key predicate.
    for read in ["h.get_all(CONTENT_LENGTH)", "h[CONTENT_LENGTH]"] {
        let source = format!("fn reader() {{ let _ = {read}; }}");
        assert_eq!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                .unwrap()
                .len(),
            1,
            "{read}"
        );
    }
    let owner_source = "fn reader() { let _ = h.get(CONTENT_LENGTH); }";
    assert!(
        content_length_direct_read_violations(
            "qpx-core/src/http_content_length/mod.rs",
            owner_source,
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        content_length_direct_read_violations(
            "qpx-core/src/http_content_length_extra.rs",
            owner_source
        )
        .unwrap()
        .len()
            == 1
    );
    assert!(content_length_direct_read_violations("qpx-http/src/codec.rs", "fn {").is_err());
}

#[test]
fn content_length_backstop_ignores_dynamic_and_unrelated_keys() {
    for key in [
        "name",
        "compute_header_name()",
        r#"http::HeaderName::from_static(runtime_str)"#,
        r#""content-type""#,
        r#"b"content-length-extra""#,
        r#"http::HeaderName::from_static("content-type").unwrap()"#,
    ] {
        let source = format!("fn reader() {{ let _ = h.get({key}); }}");
        assert!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                .unwrap()
                .is_empty(),
            "{key}"
        );
    }
}

#[test]
fn content_length_backstop_preserves_generic_boundaries_and_non_value_operations() {
    let source = r#"
            fn boundary() {
                h.contains_key(CONTENT_LENGTH);
                h.insert(CONTENT_LENGTH, value);
                h.remove(CONTENT_LENGTH);
                h.append(name, value);
                let _ = h.iter();
                let _ = h.get("content-type");
                let _ = h.get_all(CONTENT_TYPE);
                let _ = h["x-content-length"];
                let _ = declared_content_length(h);
                let _ = owned.declared_content_length();
                let _ = http::Response::from_parts(parts, body);
            }
        "#;
    assert!(
        content_length_direct_read_violations("qpx-http/src/codec.rs", source)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn content_length_backstop_uses_shared_test_predicate_not_module_spelling() {
    let source = r#"
            #[cfg(test)] mod arbitrary { fn helper() { h.get(CONTENT_LENGTH); } }
            #[cfg(all(test, feature = "http3"))]
            fn helper() { h.get_all("CONTENT-LENGTH"); }
            #[test] fn assertion() { h[CONTENT_LENGTH]; }
            impl Head {
                #[cfg(test)] fn helper() { h[CONTENT_LENGTH]; }
            }
            #[cfg(test)] impl Other { fn helper() { h[CONTENT_LENGTH]; } }
            trait HeadTrait {
                #[cfg(test)] fn helper() { h[CONTENT_LENGTH]; }
            }
            #[cfg(any(test, feature = "http3"))]
            mod enabled { fn production() { h.get(CONTENT_LENGTH); } }
            #[cfg(not(test))] fn production() { h.get_all("Content-Length"); }
        "#;
    assert_eq!(
        content_length_direct_read_violations("qpx-http/src/codec.rs", source)
            .unwrap()
            .len(),
        2
    );
    for path in ["qpx-http/src/tests.rs", "qpx-http/tests/framing.rs"] {
        assert!(
            content_length_direct_read_violations(path, source)
                .unwrap()
                .is_empty()
        );
    }
    assert!(
        content_length_direct_read_violations(
            "qpx-http/src/helper.rs",
            "#![cfg(all(test, feature = \"http3\"))]\nfn helper() { h[CONTENT_LENGTH]; }"
        )
        .unwrap()
        .is_empty()
    );
}
