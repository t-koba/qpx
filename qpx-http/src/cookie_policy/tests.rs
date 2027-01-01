use super::*;

#[test]
fn parses_cookie_header_without_owning_a_cookie_jar() {
    let cookies = parse_cookie_header("sid=abc; theme=dark").unwrap();
    assert_eq!(cookies[0].name, "sid");
    assert_eq!(cookies[1].value, "dark");
}

#[test]
fn rejects_non_ascii_whitespace_between_cookie_pairs() {
    assert!(parse_cookie_header("a=1;\u{00a0}b=2").is_err());
    assert!(parse_cookie_header("a=1;\u{2003}b=2").is_err());
    assert_eq!(parse_cookie_header("a=1;\tb=2").unwrap().len(), 2);
}

#[test]
fn set_cookie_round_trips_security_attributes() {
    let raw = "__Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax";
    assert_eq!(SetCookie::parse(raw).unwrap().serialize().unwrap(), raw);
}

#[test]
fn set_cookie_domain_strips_only_one_legacy_leading_dot() {
    let cookie = SetCookie::parse("sid=abc; Domain=.Example.COM").unwrap();
    assert_eq!(cookie.domain.as_deref(), Some("example.com"));
    assert_eq!(cookie.serialize().unwrap(), "sid=abc; Domain=example.com");

    for domain in [
        "..example.com",
        "example..com",
        "-example.com",
        "example-.com",
        "example.com.",
    ] {
        assert!(
            SetCookie::parse(&format!("sid=abc; Domain={domain}")).is_err(),
            "accepted malformed Domain={domain}"
        );
    }

    let mut cookie = SetCookie::parse("sid=abc; Domain=example.com").unwrap();
    cookie.domain = Some("..example.com".to_string());
    assert!(cookie.serialize().is_err());
}

#[test]
fn rejects_unsafe_cookie_prefix_configuration() {
    assert!(SetCookie::parse("__Host-session=abc; Path=/").is_err());
    assert!(SetCookie::parse("sid=abc; SameSite=None").is_err());
    assert!(SetCookie::parse("sid=abc; Partitioned").is_err());
}

#[test]
fn set_cookie_preserves_partitioned_and_extension_attributes() {
    let raw = "sid=abc; Secure; Partitioned; Priority=High; SameParty";
    let cookie = SetCookie::parse(raw).expect("modern Set-Cookie");
    assert!(cookie.partitioned);
    assert_eq!(cookie.extensions.len(), 2);
    assert_eq!(cookie.serialize().expect("serialized cookie"), raw);
}

#[test]
fn rejects_invalid_extension_attributes() {
    assert!(SetCookie::parse("sid=abc; Bad=one\r\ntwo").is_err());
}

#[test]
fn response_policy_hardens_every_set_cookie_field() {
    let mut headers = HeaderMap::new();
    headers.ordinary_append(
        OrdinaryHeaderName::try_from(SET_COOKIE).expect("ordinary"),
        HeaderValue::from_static("a=1"),
    );
    headers.ordinary_append(
        OrdinaryHeaderName::try_from(SET_COOKIE).expect("ordinary"),
        HeaderValue::from_static("b=\"2\"; Priority=High"),
    );
    CookieSecurityPolicy {
        require_secure: true,
        require_http_only: true,
        same_site: Some(SameSite::Lax),
        require_partitioned: false,
        max_field_bytes: 4096,
    }
    .apply_response(&mut headers, true)
    .expect("cookie hardening");
    let values = headers
        .ordinary_values(&OrdinaryHeaderName::try_from(SET_COOKIE).expect("ordinary"))
        .map(|value| value.to_str().expect("Set-Cookie"))
        .collect::<Vec<_>>();
    assert_eq!(
        values,
        [
            "a=1; Secure; HttpOnly; SameSite=Lax",
            "b=\"2\"; Secure; HttpOnly; SameSite=Lax; Priority=High"
        ]
    );
}

#[test]
fn response_policy_fails_closed_on_insecure_origin() {
    let mut headers = HeaderMap::new();
    headers.insert(SET_COOKIE, HeaderValue::from_static("a=1"));
    let error = CookieSecurityPolicy {
        require_secure: true,
        require_http_only: false,
        same_site: None,
        require_partitioned: false,
        max_field_bytes: 4096,
    }
    .apply_response(&mut headers, false)
    .expect_err("insecure origin must fail");
    assert!(error.to_string().contains("insecure origin"));
}

#[test]
fn response_policy_allows_insecure_response_without_cookies() {
    let mut headers = HeaderMap::new();
    CookieSecurityPolicy {
        require_secure: true,
        require_http_only: true,
        same_site: Some(SameSite::Strict),
        require_partitioned: false,
        max_field_bytes: 4096,
    }
    .apply_response(&mut headers, false)
    .expect("a response without Set-Cookie must not require TLS");
}
