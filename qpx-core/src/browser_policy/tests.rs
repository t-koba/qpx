use super::*;

#[test]
fn fetch_metadata_parser_is_strict_and_policy_is_deterministic() {
    let mut headers = crate::http_message::Headers::new();
    headers.insert(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_SITE).unwrap(),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_MODE).unwrap(),
        HeaderValue::from_static("navigate"),
    );
    headers.insert(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_DEST).unwrap(),
        HeaderValue::from_static("document"),
    );
    headers.insert(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_USER).unwrap(),
        HeaderValue::from_static("?1"),
    );
    let request = FetchMetadataRequest::parse(&headers)
        .expect("valid Fetch Metadata")
        .expect("metadata present");
    assert_eq!(request.site(), Some(FetchSite::SameOrigin));
    assert_eq!(request.mode(), Some(FetchMode::Navigate));
    assert_eq!(request.destination(), Some(FetchDestination::Document));
    assert!(request.user_activation());
    for value in ["json", "text", "video", "webidentity"] {
        assert!(value.parse::<FetchDestination>().is_ok());
    }

    let policy = FetchMetadataPolicy::compile(&FetchMetadataPolicyConfig {
        allowed_sites: vec![FetchSite::SameOrigin],
        allowed_modes: vec![FetchMode::Navigate],
        allowed_destinations: vec![FetchDestination::Document],
        allow_missing: false,
        require_user_activation_for_navigation: true,
    })
    .expect("valid policy");
    let mut response_headers = HeaderMap::new();
    response_headers.insert("vary", HeaderValue::from_static("accept-encoding"));
    policy.apply_response_vary(&mut response_headers);
    assert_eq!(
        response_headers["vary"],
        "accept-encoding, sec-fetch-site, sec-fetch-mode, sec-fetch-dest, sec-fetch-user"
    );

    headers.insert(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_SITE).unwrap(),
        HeaderValue::from_static("cross-site"),
    );
    let request = FetchMetadataRequest::parse(&headers)
        .expect("valid Fetch Metadata")
        .expect("metadata present");
    assert_eq!(policy.evaluate(Some(&request)), FetchMetadataDecision::Site);

    headers.append(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_SITE).unwrap(),
        HeaderValue::from_static("same-origin"),
    );
    assert!(matches!(
        FetchMetadataRequest::parse(&headers),
        Err(BrowserPolicyError::Duplicate { .. })
    ));
    headers.remove(&crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_SITE).unwrap());

    headers.insert(
        crate::http_message::OrdinaryHeaderName::try_from(SEC_FETCH_USER).unwrap(),
        HeaderValue::from_static("?0"),
    );
    assert_eq!(
        FetchMetadataRequest::parse(&headers),
        Err(invalid(SEC_FETCH_USER, "only ?1 is valid"))
    );
}

#[test]
fn fetch_metadata_rejects_non_ordinary_field_names() {
    let headers = crate::http_message::Headers::new();
    assert_eq!(
        parse_single_header(&headers, "content-length"),
        Err(invalid(
            "content-length",
            "field name is not an ordinary header"
        ))
    );
    assert_eq!(
        parse_single_header(&headers, "not a field name"),
        Err(invalid(
            "not a field name",
            "field name is not an ordinary header"
        ))
    );
}

#[test]
fn csp_rejects_duplicates_and_canonicalizes_sources() {
    let policy = ContentSecurityPolicy::parse(
        "default-src 'self'; script-src 'unsafe-inline' 'nonce-AbC+/=' https://cdn.example",
    )
    .expect("valid CSP");
    assert_eq!(
        policy.as_str(),
        "default-src 'self'; script-src 'unsafe-inline' 'nonce-AbC+/=' https://cdn.example"
    );
    assert!(ContentSecurityPolicy::parse("default-src 'self'; default-src *").is_err());
    assert!(ContentSecurityPolicy::parse("script-src 'unknown-keyword'").is_err());
}

#[test]
fn csp_skips_empty_directive_segments() {
    let policy = ContentSecurityPolicy::parse("default-src 'self'; object-src 'none';")
        .expect("trailing separator is allowed");
    assert_eq!(policy.as_str(), "default-src 'self'; object-src 'none'");
    assert!(ContentSecurityPolicy::parse("; ;").is_err());
}

#[test]
fn csp_accepts_host_source_with_root_path() {
    let value = "img-src https://static.example.test/";
    let policy = ContentSecurityPolicy::parse(value).expect("valid root-path CSP");
    assert_eq!(policy.as_str(), value);
}

#[test]
fn browser_response_policy_removes_upstream_values_and_applies_all_fields() {
    let config = BrowserResponsePolicyConfig {
        content_security_policy: Some("default-src 'self'".to_string()),
        content_security_policy_report_only: Some("default-src 'none'".to_string()),
        referrer_policy: Some("strict-origin-when-cross-origin".to_string()),
        permissions_policy: Some(
            "geolocation=(self \"https://maps.example\"), camera=()".to_string(),
        ),
        permissions_policy_report_only: Some("camera=()".to_string()),
        cross_origin_opener_policy: Some("same-origin; report-to=\"coop\"".to_string()),
        cross_origin_opener_policy_report_only: Some("same-origin".to_string()),
        cross_origin_embedder_policy: Some("require-corp; report-to=\"coep\"".to_string()),
        cross_origin_embedder_policy_report_only: Some("credentialless".to_string()),
        cross_origin_resource_policy: Some("same-origin".to_string()),
        x_content_type_options: Some("nosniff".to_string()),
        origin_agent_cluster: Some("?1".to_string()),
        clear_site_data: Some("\"cache\", \"storage\"".to_string()),
        reporting_endpoints: Some("default=\"https://reports.example/csp\"".to_string()),
        timing_allow_origin: Some("https://app.example, https://admin.example".to_string()),
        accept_ch: Some("Sec-CH-UA, Sec-CH-UA-Mobile".to_string()),
        critical_ch: Some("Sec-CH-UA-Mobile".to_string()),
    };
    let policy = BrowserResponsePolicy::compile(&config).expect("valid browser response policy");
    let mut headers = HeaderMap::new();
    for name in MANAGED_RESPONSE_HEADERS {
        headers.insert(name, HeaderValue::from_static("upstream"));
    }
    headers.insert("x-unmanaged", HeaderValue::from_static("preserve"));
    policy.apply(&mut headers);
    assert_eq!(headers[CONTENT_SECURITY_POLICY], "default-src 'self'");
    assert_eq!(
        headers[CONTENT_SECURITY_POLICY_REPORT_ONLY],
        "default-src 'none'"
    );
    assert_eq!(
        headers[PERMISSIONS_POLICY],
        "geolocation=(self \"https://maps.example\"), camera=()"
    );
    assert_eq!(headers[PERMISSIONS_POLICY_REPORT_ONLY], "camera=()");
    assert_eq!(
        headers[CROSS_ORIGIN_OPENER_POLICY],
        "same-origin; report-to=\"coop\""
    );
    assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[ACCEPT_CH], "sec-ch-ua, sec-ch-ua-mobile");
    assert_eq!(headers["x-unmanaged"], "preserve");
}

#[test]
fn structured_and_origin_policies_reject_ambiguous_values() {
    assert!(ClearSiteData::parse("\"*\", \"cache\"").is_err());
    assert!(ReportingEndpoints::parse("default=\"https://reports.example/a#fragment\"").is_err());
    assert_eq!(
        ReportingEndpoints::parse("default=\"/reports\"")
            .expect("origin-relative reporting endpoint")
            .as_str(),
        "default=\"/reports\""
    );
    assert!(TimingAllowOrigin::parse("* https://app.example").is_err());
    assert!(TimingAllowOrigin::parse("https://app.example https://admin.example").is_err());
    assert_eq!(
        TimingAllowOrigin::parse("https://app.example, https://admin.example")
            .expect("comma list parses")
            .as_str(),
        "https://app.example, https://admin.example"
    );
    assert_eq!(
        TimingAllowOrigin::parse("https://app.example")
            .expect("single origin parses")
            .as_str(),
        "https://app.example"
    );
    assert_eq!(
        TimingAllowOrigin::parse("null")
            .expect("null parses")
            .as_str(),
        "null"
    );
    assert_eq!(
        TimingAllowOrigin::parse("*")
            .expect("wildcard parses")
            .as_str(),
        "*"
    );
    assert!(TimingAllowOrigin::parse("https://app.example,").is_err());
    assert!(TimingAllowOrigin::parse("*, https://app.example").is_err());
    assert!(TimingAllowOrigin::parse("https://app.example, https://app.example").is_err());
    assert!(PermissionsPolicy::parse("geolocation=(self none)").is_err());
    assert!(PermissionsPolicy::parse("geolocation=(\"https://*.example.com\")").is_ok());
    assert!(AcceptClientHints::parse("Sec-CH-UA, sec-ch-ua").is_err());
}

#[test]
fn permissions_policy_accepts_bare_member_allowlists() {
    for (input, canonical) in [
        ("camera=*", "camera=(*)"),
        ("camera=(*)", "camera=(*)"),
        ("camera=self", "camera=(self)"),
        ("camera=(self)", "camera=(self)"),
        (
            "camera=\"https://camera.example\"",
            "camera=(\"https://camera.example\")",
        ),
    ] {
        let policy = PermissionsPolicy::parse(input).expect("bare member parses");
        assert_eq!(policy.as_str(), canonical, "canonical form for {input:?}");
    }
    assert!(PermissionsPolicy::parse("camera=").is_err());
    assert!(PermissionsPolicy::parse("camera=* self").is_err());
    assert!(PermissionsPolicy::parse("camera=(self").is_err());
}

#[test]
fn critical_client_hints_must_be_accepted() {
    let config = BrowserResponsePolicyConfig {
        critical_ch: Some("Sec-CH-UA".to_string()),
        ..Default::default()
    };
    let error = BrowserResponsePolicy::compile(&config).expect_err("invalid combination");
    assert!(matches!(error, BrowserPolicyError::Inconsistent { .. }));
}

#[test]
fn individual_apply_methods_are_authoritative() {
    let policy = ReferrerPolicy::parse("origin").expect("valid policy");
    let mut headers = HeaderMap::new();
    headers.append(REFERRER_POLICY, HeaderValue::from_static("unsafe-url"));
    headers.append(REFERRER_POLICY, HeaderValue::from_static("origin"));
    policy.apply(&mut headers);
    assert_eq!(headers.get_all(REFERRER_POLICY).iter().count(), 1);
    assert_eq!(headers[REFERRER_POLICY], "origin");
}

#[cfg(test)]
mod report_to_name_tests {
    use super::*;

    #[test]
    fn coop_and_coep_report_to_names_reporting_endpoints() {
        let endpoints = ReportingEndpoints::parse("default=\"/reports\"").expect("valid endpoints");
        assert_eq!(endpoints.as_str(), "default=\"/reports\"");
        let coop = CrossOriginOpenerPolicy::parse("same-origin; report-to=\"default\"")
            .expect("named coop endpoint");
        assert_eq!(coop.report_to(), Some("default"));
        let coep = CrossOriginEmbedderPolicy::parse("require-corp; report-to=\"default\"")
            .expect("named coep endpoint");
        assert_eq!(coep.report_to(), Some("default"));
        let mut headers = HeaderMap::new();
        coop.apply(&mut headers);
        coep.apply(&mut headers);
        assert_eq!(
            headers[CROSS_ORIGIN_OPENER_POLICY],
            "same-origin; report-to=\"default\""
        );
        assert_eq!(
            headers[CROSS_ORIGIN_EMBEDDER_POLICY],
            "require-corp; report-to=\"default\""
        );
    }

    #[test]
    fn coop_and_coep_report_to_rejects_url_values() {
        // A URL is not an endpoint name and would never match a
        // Reporting-Endpoints dictionary key.
        assert!(
            CrossOriginOpenerPolicy::parse(
                "same-origin; report-to=\"https://reports.example/coop\""
            )
            .is_err()
        );
        assert!(
            CrossOriginEmbedderPolicy::parse(
                "require-corp; report-to=\"https://reports.example/coep\""
            )
            .is_err()
        );
        assert!(CrossOriginOpenerPolicy::parse("same-origin; report-to=default").is_err());
        assert!(CrossOriginOpenerPolicy::parse("same-origin; report-to=\"Default\"").is_err());
    }

    #[test]
    fn report_only_policies_share_endpoint_name_semantics() {
        let policy = BrowserResponsePolicy::compile(&BrowserResponsePolicyConfig {
            cross_origin_opener_policy_report_only: Some(
                "same-origin; report-to=\"default\"".to_string(),
            ),
            cross_origin_embedder_policy_report_only: Some(
                "credentialless; report-to=\"default\"".to_string(),
            ),
            ..Default::default()
        })
        .expect("report-only policy compiles");
        let mut headers = HeaderMap::new();
        policy.apply(&mut headers);
        assert_eq!(
            headers[CROSS_ORIGIN_OPENER_POLICY_REPORT_ONLY],
            "same-origin; report-to=\"default\""
        );
        assert_eq!(
            headers[CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_ONLY],
            "credentialless; report-to=\"default\""
        );
    }
}

#[cfg(test)]
mod fetch_metadata_vary_tests {
    use super::*;

    fn vary_policy() -> FetchMetadataPolicy {
        FetchMetadataPolicy::compile(&FetchMetadataPolicyConfig {
            allowed_sites: vec![FetchSite::SameOrigin],
            allowed_modes: vec![],
            allowed_destinations: vec![],
            allow_missing: true,
            require_user_activation_for_navigation: false,
        })
        .expect("valid policy")
    }

    fn vary_lines(headers: &HeaderMap) -> Vec<String> {
        headers
            .get_all("vary")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect()
    }

    #[test]
    fn augmentation_preserves_later_upstream_lines() {
        let mut headers = HeaderMap::new();
        headers.append("vary", HeaderValue::from_static("Accept-Encoding"));
        headers.append("vary", HeaderValue::from_static("Cookie"));
        vary_policy().apply_response_vary(&mut headers);
        assert_eq!(
            vary_lines(&headers),
            vec![
                "Accept-Encoding, Cookie, sec-fetch-site, sec-fetch-mode, sec-fetch-dest"
                    .to_string()
            ]
        );
    }

    #[test]
    fn augmentation_preserves_wildcard_in_either_position() {
        for lines in [vec!["Accept-Encoding", "*"], vec!["*", "Cookie"]] {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append("vary", HeaderValue::from_static(line));
            }
            vary_policy().apply_response_vary(&mut headers);
            let merged = vary_lines(&headers).join(", ");
            assert!(
                merged.split(',').any(|item| item.trim() == "*"),
                "wildcard must survive in {merged:?}"
            );
            for token in ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"] {
                assert!(merged.contains(token), "missing {token} in {merged:?}");
            }
        }
    }

    #[test]
    fn augmentation_is_idempotent_and_deduplicates_later_lines() {
        let mut headers = HeaderMap::new();
        headers.append("vary", HeaderValue::from_static("Accept-Encoding"));
        headers.append("vary", HeaderValue::from_static("sec-fetch-site"));
        let policy = vary_policy();
        policy.apply_response_vary(&mut headers);
        let first = vary_lines(&headers);
        policy.apply_response_vary(&mut headers);
        assert_eq!(vary_lines(&headers), first);
        assert_eq!(
            first,
            vec!["Accept-Encoding, sec-fetch-site, sec-fetch-mode, sec-fetch-dest".to_string()]
        );
    }
}

#[cfg(test)]
mod accept_ch_reset_tests {
    use super::*;

    #[test]
    fn empty_accept_ch_compiles_and_emits_present_empty_field() {
        let policy = BrowserResponsePolicy::compile(&BrowserResponsePolicyConfig {
            accept_ch: Some(String::new()),
            ..Default::default()
        })
        .expect("empty accept_ch compiles");
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_CH, HeaderValue::from_static("sec-ch-ua"));
        policy.apply(&mut headers);
        let value = headers.get(ACCEPT_CH).expect("empty field is present");
        assert_eq!(value.to_str().expect("ascii value"), "");
    }

    #[test]
    fn omitted_accept_ch_emits_no_field() {
        let policy = BrowserResponsePolicy::compile(&BrowserResponsePolicyConfig {
            ..Default::default()
        })
        .expect("minimal policy compiles");
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_CH, HeaderValue::from_static("sec-ch-ua"));
        policy.apply(&mut headers);
        assert!(!headers.contains_key(ACCEPT_CH));
    }

    #[test]
    fn nonempty_critical_ch_with_empty_accept_ch_is_rejected() {
        let config = BrowserResponsePolicyConfig {
            accept_ch: Some(String::new()),
            critical_ch: Some("Sec-CH-UA".to_string()),
            ..Default::default()
        };
        let error = BrowserResponsePolicy::compile(&config).expect_err("invalid combination");
        assert!(matches!(error, BrowserPolicyError::Inconsistent { .. }));
    }

    #[test]
    fn malformed_nonempty_lists_stay_rejected() {
        assert!(AcceptClientHints::parse("Sec-CH-UA,, Sec-CH-DPR").is_err());
        assert!(AcceptClientHints::parse("Sec-CH-UA, Sec-CH-UA").is_err());
    }
}
