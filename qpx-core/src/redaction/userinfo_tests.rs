use super::*;

#[test]
fn malformed_and_wrapped_uri_userinfo_is_redacted_without_rewriting_paths() {
    for (input, expected) in [
        ("1bad://synthetic-secret@host/a", "1bad://host/a"),
        ("bad scheme://synthetic-secret@host", "bad scheme://host"),
        (
            "ht?tp://synthetic-secret@host",
            "ht?tp://synthetic-secret@host",
        ),
        ("'ftp://synthetic-secret@host/a'", "'ftp://host/a'"),
        (" \"//synthetic-secret@host\" ", " \"//host\" "),
        (" \tftp://synthetic-secret@host/a ", " \tftp://host/a "),
        (
            "  synthetic-secret@host:21  ",
            "  synthetic-secret@host:21  ",
        ),
        ("/foo://user@host", "/foo://user@host"),
        (" '/foo://user@host' ", " '/foo://user@host' "),
        ("/foo?next=ftp://user@host", "/foo?next=ftp://user@host"),
    ] {
        assert_eq!(redact_uri_userinfo(input), expected);
    }
}

#[test]
fn malformed_host_is_not_treated_as_an_ordinary_origin_path() {
    assert_eq!(
        redact_authority_userinfo("/foo://synthetic-secret@host"),
        "<redacted>"
    );
    assert_eq!(
        redact_authority_userinfo("'1bad://synthetic-secret@host'"),
        "'1bad://host'"
    );
    assert_eq!(redact_authority_userinfo("[::1]:21"), "[::1]:21");
}

#[test]
fn userinfo_redaction_is_scheme_independent_and_preserves_target() {
    for prefix in ["ftp://", "http://", "https://", "custom+v1://", "//"] {
        for userinfo in [
            "synthetic-user:synthetic-pass@",
            "synthetic-user@",
            "first@synthetic-pass@",
        ] {
            let uri = format!("{prefix}{userinfo}[::1]:21/file?ok=1#ok=2");
            assert_eq!(
                redact_uri_query_keys(&uri, &[]),
                format!("{prefix}[::1]:21/file?ok=1#ok=2")
            );
        }
    }
    assert_eq!(
        redact_uri_userinfo("/path/user@host?email=a@b"),
        "/path/user@host?email=a@b"
    );
}
#[test]
fn opaque_schemes_and_relative_references_are_not_authorities() {
    for uri in [
        "mailto:alice@example.com",
        "urn:example:person@domain",
        "mailto:alice@example.com?next=ftp://user@host",
        "urn:example:ftp://user@host",
        "alice@example.com/path",
        "/path/user@host?email=a@b",
        "path?next=ftp://user@host",
        "path#ftp://user@host",
    ] {
        assert_eq!(redact_uri_userinfo(uri), uri);
        assert_eq!(redact_uri_query_keys(uri, &[]), uri);
        assert_eq!(redact_request_target("GET", uri, &[]), uri);
    }
}

#[test]
fn origin_form_double_slash_path_is_not_authority_userinfo() {
    let keys = vec!["token".to_string()];
    assert_eq!(
        redact_request_target("GET", "//team@2026/report?token=sample", &keys),
        "//team@2026/report?token=<redacted>"
    );
}

#[test]
fn credential_shaped_double_slash_target_redacts_userinfo() {
    let keys = vec!["token".to_string()];
    assert_eq!(
        redact_request_target(
            "GET",
            "//synthetic-user:synthetic-pass@host:bad/file?token=sample",
            &keys
        ),
        "//host:bad/file?token=<redacted>"
    );
}

#[test]
fn extended_connect_paths_preserve_at_data_and_redact_query_keys() {
    let keys = vec!["token".to_string()];
    assert_eq!(
        redact_request_target("CONNECT", "/chat/@alice?room=general&token=secret", &keys),
        "/chat/@alice?room=general&token=<redacted>"
    );
    assert_eq!(
        redact_request_target("CONNECT", "//chat/@alice?room=general", &[]),
        "//chat/@alice?room=general"
    );
    assert_eq!(
        redact_request_target(
            "CONNECT",
            "https://user:pass@host/chat/@alice?room=general",
            &[]
        ),
        "https://host/chat/@alice?room=general"
    );
    assert_eq!(
        redact_request_target(
            "CONNECT",
            "synthetic-user:synthetic-pass@host:443?token=secret",
            &keys,
        ),
        "host:443?token=<redacted>"
    );
    assert_eq!(
        redact_request_target(
            "CONNECT",
            "synthetic-user:synthetic-pass@host?return=/foo",
            &[],
        ),
        "host?return=/foo"
    );
    assert_eq!(
        redact_request_target(
            "CONNECT",
            "synthetic-user:synthetic-pass@host:443/path?token=secret",
            &keys,
        ),
        "host:443/path?token=<redacted>"
    );
}

#[test]
fn malformed_connect_scheme_like_prefix_is_redacted_as_authority() {
    assert_eq!(
        redact_request_target("CONNECT", "synthetic-user@host://suffix", &[]),
        "host://suffix"
    );
    let keys = vec!["token".to_string()];
    assert_eq!(
        redact_request_target(
            "CONNECT",
            "synthetic-user:synthetic-pass@host://suffix?token=synthetic-token",
            &keys,
        ),
        "host://suffix?token=<redacted>"
    );
}

#[test]
fn bare_authorities_require_authority_context() {
    for authority in [
        "synthetic-user:synthetic-pass@host:443",
        "synthetic-user@host:443",
        "first@synthetic-pass@host:443",
    ] {
        assert_eq!(redact_uri_userinfo(authority), authority);
        assert_eq!(redact_authority_userinfo(authority), "host:443");
        assert_eq!(redact_request_target("CONNECT", authority, &[]), "host:443");
    }
    assert_eq!(redact_authority_userinfo("[::1]:443"), "[::1]:443");
}
