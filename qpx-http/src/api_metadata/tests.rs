use super::*;

// Exercise the reverse terminal mutation order through the same APIs for
// both containers, including fields whose duplicate/Vary rules differ.
fn terminal_effects(headers: &mut impl OrdinaryHeaderMut, origin: Option<&str>) {
    use crate::cookie_policy::{CookieSecurityPolicy, SameSite};
    use qpx_core::browser_policy::{
        BrowserResponsePolicy, BrowserResponsePolicyConfig, FetchMetadataPolicy,
        FetchMetadataPolicyConfig, FetchSite,
    };
    use qpx_core::cors::{CorsPolicy, CorsRequest};
    let metadata = ApiMetadata {
        deprecation: Some(UNIX_EPOCH),
        sunset: Some(UNIX_EPOCH + std::time::Duration::from_secs(86400)),
        links: vec![LinkValue::new("/docs", "deprecation").unwrap()],
    }
    .prepare()
    .unwrap();
    metadata.apply(headers);
    headers.ordinary_insert(
        OrdinaryHeaderName::try_from("strict-transport-security").unwrap(),
        HeaderValue::from_static("max-age=60"),
    );
    let cors = CorsPolicy::compile(&qpx_core::config::CorsConfig {
        allowed_origins: vec!["https://app.example".into()],
        allowed_methods: vec!["GET".into()],
        allow_credentials: true,
        allowed_headers: vec![],
        expose_headers: vec![],
        max_age_seconds: None,
        allow_private_network: false,
    })
    .unwrap();
    let mut request = qpx_core::http_message::Request::new(());
    if let Some(origin) = origin {
        request.headers_mut().insert(
            OrdinaryHeaderName::try_from("origin").unwrap(),
            HeaderValue::from_str(origin).unwrap(),
        );
    }
    let request = CorsRequest::parse(request.method(), request.headers()).unwrap();
    cors.apply_actual_response(request.as_ref(), headers);
    CookieSecurityPolicy {
        require_secure: true,
        require_http_only: true,
        same_site: Some(SameSite::Lax),
        require_partitioned: false,
        max_field_bytes: 4096,
    }
    .apply_response(headers, true)
    .unwrap();
    FetchMetadataPolicy::compile(&FetchMetadataPolicyConfig {
        allowed_sites: vec![FetchSite::SameOrigin],
        allowed_modes: vec![],
        allowed_destinations: vec![],
        allow_missing: true,
        require_user_activation_for_navigation: true,
    })
    .unwrap()
    .apply_response_vary(headers);
    BrowserResponsePolicy::compile(&BrowserResponsePolicyConfig {
        referrer_policy: Some("same-origin".into()),
        x_content_type_options: Some("nosniff".into()),
        ..Default::default()
    })
    .unwrap()
    .apply(headers);
}

#[test]
fn terminal_metadata_has_identical_map_and_owner_effects() {
    use qpx_core::http_message::Response;
    for origin in [
        None,
        Some("https://app.example"),
        Some("https://denied.example"),
    ] {
        for vary in ["ORIGIN, Cookie", "*", "Sec-Fetch-Site"] {
            let mut raw = http::Response::new(());
            for (name, value) in [
                ("link", "</first>; rel=alternate"),
                ("link", "</second>; rel=next"),
                ("set-cookie", "first=1; Path=/"),
                ("set-cookie", "second=2; HttpOnly"),
                ("vary", "Accept-Encoding"),
                ("vary", vary),
                ("referrer-policy", "origin"),
                ("referrer-policy", "unsafe-url"),
                ("access-control-allow-origin", "upstream"),
                ("deprecation", "upstream"),
                ("deprecation", "duplicate"),
                ("content-length", "0"),
            ] {
                raw.headers_mut()
                    .append(name, HeaderValue::from_str(value).unwrap());
            }
            let mut opaque = HeaderValue::from_bytes(b"opaque\xff").unwrap();
            opaque.set_sensitive(true);
            raw.headers_mut().append("x-opaque", opaque);
            let mut owner = Response::from_http(raw.clone());
            terminal_effects(raw.headers_mut(), origin);
            terminal_effects(owner.headers_mut(), origin);
            let exported = owner.into_http_for_codec().unwrap();
            assert_eq!(raw.headers(), exported.headers());
            // HeaderMap equality alone does not prove occurrence order or sensitivity.
            for name in raw.headers().keys() {
                let snapshot = |map: &HeaderMap| {
                    map.get_all(name)
                        .iter()
                        .map(|v| (v.as_bytes().to_vec(), v.is_sensitive()))
                        .collect::<Vec<_>>()
                };
                assert_eq!(
                    snapshot(raw.headers()),
                    snapshot(exported.headers()),
                    "{name}"
                );
            }
            assert_eq!(
                raw.headers()
                    .get_all("link")
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect::<Vec<_>>(),
                [
                    "</first>; rel=alternate",
                    "</second>; rel=next",
                    "</docs>; rel=\"deprecation\""
                ]
            );
            assert_eq!(
                raw.headers()
                    .get_all("set-cookie")
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect::<Vec<_>>(),
                [
                    "first=1; Path=/; Secure; HttpOnly; SameSite=Lax",
                    "second=2; Secure; HttpOnly; SameSite=Lax"
                ]
            );
            assert_eq!(raw.headers()["referrer-policy"], "same-origin");
            assert_eq!(raw.headers()["x-content-type-options"], "nosniff");
            assert_eq!(raw.headers()["content-length"], "0");
            assert_eq!(
                raw.headers().contains_key("access-control-allow-origin"),
                origin == Some("https://app.example")
            );
            let members =
                qpx_core::http_token::header_value_members(raw.headers(), &http::header::VARY)
                    .collect::<Vec<_>>();
            assert_eq!(members[0], "Accept-Encoding");
            for dimension in [
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-dest",
                "sec-fetch-user",
            ] {
                assert_eq!(
                    members
                        .iter()
                        .filter(|v| v.eq_ignore_ascii_case(dimension))
                        .count(),
                    1
                );
            }
            if vary == "*" {
                assert!(members.contains(&"*"));
            }
        }
    }
}

#[test]
fn ordinary_metadata_effects_do_not_touch_framing_distinctions() {
    use qpx_core::http_content_length::declared_content_length;
    use qpx_core::http_message::Response;
    for declarations in [vec![], vec!["0"], vec!["invalid"], vec!["1", "2"]] {
        let mut raw = http::Response::new(());
        for value in declarations {
            raw.headers_mut()
                .append("content-length", HeaderValue::from_str(value).unwrap());
        }
        let before = declared_content_length(raw.headers());
        let mut owner = Response::from_http(raw.clone());
        terminal_effects(raw.headers_mut(), None);
        terminal_effects(owner.headers_mut(), None);
        assert_eq!(declared_content_length(raw.headers()), before);
        assert_eq!(owner.headers().declared_content_length(), before);
    }
}

#[test]
fn cookie_errors_leave_both_containers_unchanged() {
    use crate::cookie_policy::CookieSecurityPolicy;
    use qpx_core::http_message::Response;
    let policy = CookieSecurityPolicy {
        require_secure: true,
        require_http_only: false,
        same_site: None,
        require_partitioned: false,
        max_field_bytes: 16,
    };
    for (value, secure) in [
        (HeaderValue::from_static("a=1"), false),
        (HeaderValue::from_static("a=too-long-for-the-limit"), true),
        (HeaderValue::from_bytes(b"a=\xff").unwrap(), true),
    ] {
        let mut raw = http::Response::new(());
        raw.headers_mut()
            .append("set-cookie", HeaderValue::from_static("first=1"));
        raw.headers_mut().append("set-cookie", value);
        let before = raw.headers().clone();
        let mut owner = Response::from_http(raw.clone());
        let raw_error = policy
            .apply_response(raw.headers_mut(), secure)
            .unwrap_err()
            .to_string();
        let owner_error = policy
            .apply_response(owner.headers_mut(), secure)
            .unwrap_err()
            .to_string();
        assert_eq!(raw_error, owner_error);
        assert_eq!(raw.headers(), &before);
        assert_eq!(owner.into_http_for_codec().unwrap().headers(), &before);
    }
}

#[test]
fn emits_deprecation_sunset_and_documentation_link() {
    let deprecation = UNIX_EPOCH + std::time::Duration::from_secs(1_688_169_599);
    let sunset = UNIX_EPOCH + std::time::Duration::from_secs(1_719_791_999);
    let metadata = ApiMetadata {
        deprecation: Some(deprecation),
        sunset: Some(sunset),
        links: vec![
            LinkValue::new("https://developer.example.com/deprecation", "deprecation")
                .expect("link")
                .with_media_type("text/html")
                .expect("media type"),
        ],
    };
    let mut headers = HeaderMap::new();
    metadata.apply(&mut headers).expect("metadata");
    assert_eq!(headers.get("deprecation").expect("field"), "@1688169599");
    assert_eq!(
        headers.get("sunset").expect("field"),
        "Sun, 30 Jun 2024 23:59:59 GMT"
    );
    assert_eq!(
        headers.get("link").expect("field"),
        "<https://developer.example.com/deprecation>; rel=\"deprecation\"; type=\"text/html\""
    );
}

#[test]
fn rejects_sunset_before_deprecation() {
    let metadata = ApiMetadata {
        deprecation: Some(UNIX_EPOCH + std::time::Duration::from_secs(2)),
        sunset: Some(UNIX_EPOCH + std::time::Duration::from_secs(1)),
        links: Vec::new(),
    };
    assert_eq!(
        metadata.apply(&mut HeaderMap::new()),
        Err(ApiMetadataError::SunsetBeforeDeprecation)
    );
}

#[test]
fn accepts_uri_extension_relation_type() {
    let link = LinkValue::new("/v2", "https://rels.example/Successor").expect("URI relation");
    assert_eq!(
        link.serialize().expect("serialize"),
        "</v2>; rel=\"https://rels.example/Successor\""
    );
}

#[test]
fn rejects_malformed_uri_relation_type() {
    assert_eq!(
        LinkValue::new("/v2", "https://").err(),
        Some(ApiMetadataError::InvalidLinkRelation)
    );
    assert!(!valid_relation_type("not a uri: just words"));
    assert!(!valid_relation_type(":"));
}

#[test]
fn rejects_malformed_percent_escapes_in_uri_relation_type() {
    for relation in [
        "https://rels.example/a%",
        "https://rels.example/a%G1",
        "https://rels.example/a%2",
    ] {
        assert_eq!(
            LinkValue::new("/v2", relation).err(),
            Some(ApiMetadataError::InvalidLinkRelation),
            "relation: {relation}"
        );
    }
    let link = LinkValue::new("/v2", "https://rels.example/a%25").expect("valid escape");
    assert_eq!(
        link.serialize().expect("serialize"),
        "</v2>; rel=\"https://rels.example/a%25\""
    );
}

#[test]
fn rejects_invalid_relation_list_separators() {
    for relation in ["next\tprev", "next\nprev", "   ", " next", "next "] {
        assert_eq!(
            LinkValue::new("/v2", relation).err(),
            Some(ApiMetadataError::InvalidLinkRelation),
            "relation: {relation:?}"
        );
    }
}

#[test]
fn prepares_valid_multi_relation_link_bytes() {
    let metadata = ApiMetadata {
        links: vec![
            LinkValue::new("/v2", "next https://rels.example/a%25").expect("valid relation list"),
        ],
        ..Default::default()
    };
    let prepared = metadata.prepare().expect("prepare");
    assert_eq!(prepared.links.len(), 1);
    assert_eq!(
        std::str::from_utf8(prepared.links[0].as_bytes()).expect("link bytes"),
        "</v2>; rel=\"next https://rels.example/a%25\""
    );
}

#[test]
fn prepares_multi_space_relation_list_verbatim() {
    let metadata = ApiMetadata {
        links: vec![LinkValue::new("/v2", "next  prev").expect("valid relation list")],
        ..Default::default()
    };
    let prepared = metadata.prepare().expect("prepare");
    assert_eq!(prepared.links.len(), 1);
    assert_eq!(
        std::str::from_utf8(prepared.links[0].as_bytes()).expect("link bytes"),
        "</v2>; rel=\"next  prev\""
    );
}

#[test]
fn rejects_non_ascii_link_target() {
    assert_eq!(
        LinkValue::new("/v2/rel\u{00e9}", "next").err(),
        Some(ApiMetadataError::InvalidLinkTarget)
    );
}

#[test]
fn rejects_non_ascii_uri_relation_type() {
    assert_eq!(
        LinkValue::new("/v2", "https://example.com/rel\u{00e9}").err(),
        Some(ApiMetadataError::InvalidLinkRelation)
    );
}

#[test]
fn rejects_control_character_uri_relation_type() {
    assert_eq!(
        LinkValue::new("/v2", "https://example.com/\u{007f}").err(),
        Some(ApiMetadataError::InvalidLinkRelation)
    );
}

#[test]
fn keeps_token_relation_type_behavior() {
    let link = LinkValue::new("/v2", "deprecation").expect("token relation");
    assert_eq!(
        link.serialize().expect("serialize"),
        "</v2>; rel=\"deprecation\""
    );
}
