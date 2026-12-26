use crate::forward::h3::connect::parse::*;

#[cfg(feature = "http3")]
#[test]
fn connect_udp_head_accepts_capsule_parameters_but_rejects_repeated_fields() {
    let req = qpx_core::http_message::Request::from_http(
        ::http::Request::builder()
            .method(::http::Method::CONNECT)
            .uri("https://proxy.example/.well-known/masque/udp/example.com/443/")
            .header("capsule-protocol", "?1;foo=bar")
            .body(())
            .expect("request"),
    );
    validate_h3_connect_pseudo_headers(
        &req,
        req.headers(),
        "proxy.example",
        443,
        H3ConnectProtocol::ConnectUdp,
    )
    .expect("Boolean true with unknown parameter");

    let mut headers = req.headers().clone();
    headers.append(
        qpx_core::http_message::OrdinaryHeaderName::try_from("capsule-protocol")
            .expect("ordinary field"),
        ::http::HeaderValue::from_static("?1"),
    );
    assert!(
        validate_h3_connect_pseudo_headers(
            &req,
            &headers,
            "proxy.example",
            443,
            H3ConnectProtocol::ConnectUdp,
        )
        .is_err()
    );
}

#[cfg(feature = "http3")]
#[test]
fn connect_tcp_capsule_protocol_is_optional_but_validated_when_present() {
    let request = |capsule: Option<&'static str>| {
        let mut builder = ::http::Request::builder()
            .method(::http::Method::CONNECT)
            .uri("https://proxy.example/.well-known/masque/tcp/example.com/443/");
        if let Some(value) = capsule {
            builder = builder.header("capsule-protocol", value);
        }
        qpx_core::http_message::Request::from_http(builder.body(()).expect("request"))
    };
    for capsule in [None, Some("?1")] {
        let req = request(capsule);
        validate_h3_connect_pseudo_headers(
            &req,
            req.headers(),
            "proxy.example",
            443,
            H3ConnectProtocol::ConnectTcp,
        )
        .expect("optional or valid Capsule-Protocol");
    }
    let req = request(Some("?0"));
    assert!(
        validate_h3_connect_pseudo_headers(
            &req,
            req.headers(),
            "proxy.example",
            443,
            H3ConnectProtocol::ConnectTcp,
        )
        .is_err()
    );
}

#[cfg(feature = "http3")]
#[test]
fn connect_udp_with_many_tiny_headers_is_refused_at_count_ceiling() {
    let mut builder = ::http::Request::builder()
        .method(::http::Method::CONNECT)
        .uri("https://proxy.example/.well-known/masque/udp/example.com/443/")
        .header("capsule-protocol", "?1");
    for i in 0..200 {
        builder = builder.header(format!("x-tiny-{i:04}"), "b");
    }
    let req = qpx_core::http_message::Request::from_http(builder.body(()).expect("request"));
    assert!(
        validate_h3_connect_pseudo_headers(
            &req,
            req.headers(),
            "proxy.example",
            443,
            H3ConnectProtocol::ConnectUdp,
        )
        .is_err(),
        "many-tiny-header CONNECT-UDP must be refused at the count ceiling",
    );
}

#[test]
fn connect_udp_path_template_requires_https_scheme() {
    let uri: ::http::Uri = "http://proxy.example/.well-known/masque/udp/example.com/443/"
        .parse()
        .expect("uri");
    assert!(validate_connect_udp_scheme(&uri, None).is_err());

    let uri: ::http::Uri = "https://proxy.example/.well-known/masque/udp/example.com/443/"
        .parse()
        .expect("uri");
    validate_connect_udp_scheme(&uri, None).expect("https default template");
}

#[test]
fn connect_udp_absolute_template_scheme_must_match() {
    let uri: ::http::Uri = "http://proxy.example/masque/example.com/443"
        .parse()
        .expect("uri");
    assert!(
        validate_connect_udp_scheme(
            &uri,
            Some("https://proxy.example/masque/{target_host}/{target_port}")
        )
        .is_err()
    );
}
#[cfg(feature = "http3")]
#[test]
fn extended_connect_upstream_parser_preserves_url_and_authority_rules() {
    let request_uri: ::http::Uri = "https://r.test/path".parse().expect("uri");
    for (upstream, expected_host, expected_port) in [
        (Some("h3://u.test:8443/path"), "u.test", 8443),
        (Some("h3://[::1]"), "::1", 443),
        (Some("https://u.test/path"), "u.test", 443),
        (Some("u.test:9443"), "u.test", 9443),
    ] {
        let (host, port) =
            parse_extended_connect_upstream(&request_uri, upstream).expect("valid upstream");
        assert_eq!(host, expected_host);
        assert_eq!(port, expected_port);
    }
    assert_eq!(
        parse_extended_connect_upstream(&request_uri, None).unwrap(),
        ("r.test".into(), 443)
    );
    assert!(parse_extended_connect_upstream(&request_uri, Some("ftp://u.test")).is_err());
    let relative_uri: ::http::Uri = "/path".parse().expect("relative uri");
    assert!(parse_extended_connect_upstream(&relative_uri, None).is_err());
}

fn udp_uri(path_and_query: &str) -> ::http::Uri {
    format!("https://proxy.example{path_and_query}")
        .parse()
        .expect("uri")
}

fn udp_uri_with_authority(scheme: &str, authority: &str, path_and_query: &str) -> ::http::Uri {
    ::http::Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .expect("uri")
}

#[test]
fn connect_udp_target_from_well_known_path() {
    let (host, port) =
        parse_connect_udp_target(&udp_uri("/.well-known/masque/udp/192.0.2.6/443/"), None)
            .expect("valid");
    assert_eq!(host, "192.0.2.6");
    assert_eq!(port, 443);

    let (host, port) = parse_connect_udp_target(
        &udp_uri("/.well-known/masque/udp/2001%3Adb8%3A%3A42/8443/"),
        None,
    )
    .expect("valid");
    assert_eq!(host, "2001:db8::42");
    assert_eq!(port, 8443);

    let (host, port) =
        parse_connect_udp_target(&udp_uri("/.well-known/masque/udp/[::1]/443/"), None)
            .expect("valid");
    assert_eq!(host, "::1");
    assert_eq!(port, 443);

    // The default template path structure is exact: no repeated slashes,
    // no suffix, and no query component.
    assert!(
        parse_connect_udp_target(&udp_uri("//.well-known/masque/udp/192.0.2.6/443/"), None)
            .is_err()
    );
    assert!(
        parse_connect_udp_target(
            &udp_uri("/.well-known/masque/udp/192.0.2.6/443/extra"),
            None
        )
        .is_err()
    );
    assert!(
        parse_connect_udp_target(
            &udp_uri("/.well-known/masque/udp/192.0.2.6/443/?h=example.com"),
            None
        )
        .is_err()
    );
}

#[test]
fn connect_udp_target_from_query_forms() {
    let (host, port) =
        parse_connect_udp_target(&udp_uri("/masque?h=example.com&p=8443"), None).expect("valid");
    assert_eq!(host, "example.com");
    assert_eq!(port, 8443);

    let (host, port) = parse_connect_udp_target(
        &udp_uri("/masque?target_host=example.com&target_port=8443"),
        None,
    )
    .expect("valid");
    assert_eq!(host, "example.com");
    assert_eq!(port, 8443);

    // A repeated target parameter is ambiguous and refused.
    assert!(
        parse_connect_udp_target(&udp_uri("/masque?h=a.example&h=b.example&p=8443"), None).is_err()
    );
}

#[test]
fn connect_udp_target_rejects_invalid_host_syntax() {
    assert!(parse_connect_udp_target(&udp_uri("/masque?h=bad%20host&p=8443"), None).is_err());
    assert!(
        parse_connect_udp_target(
            &udp_uri("/.well-known/masque/udp/user%40example.com/443/"),
            None
        )
        .is_err()
    );
}

#[test]
fn connect_udp_target_from_absolute_template_enforces_scheme_and_authority() {
    let template = "https://proxy.example/masque/udp/{target_host}/{target_port}";

    let (host, port) = parse_connect_udp_target(
        &udp_uri_with_authority("https", "proxy.example:443", "/masque/udp/example.com/8443"),
        Some(template),
    )
    .expect("valid");
    assert_eq!(host, "example.com");
    assert_eq!(port, 8443);

    assert!(
        parse_connect_udp_target(
            &udp_uri_with_authority("http", "proxy.example", "/masque/udp/example.com/8443"),
            Some(template),
        )
        .is_err()
    );
    assert!(
        parse_connect_udp_target(
            &udp_uri_with_authority(
                "https",
                "other-proxy.example",
                "/masque/udp/example.com/8443",
            ),
            Some(template),
        )
        .is_err()
    );
}

#[test]
fn connect_udp_target_from_template_requires_exact_path_structure() {
    let template = "https://proxy.example/masque/udp/{target_host}/{target_port}/";

    assert!(
        parse_connect_udp_target(&udp_uri("//masque//udp/example.com/8443/"), Some(template))
            .is_err()
    );
    assert!(
        parse_connect_udp_target(&udp_uri("/masque/udp/example.com/8443"), Some(template)).is_err()
    );
}

#[test]
fn connect_udp_target_from_template_enforces_literal_query() {
    let template = "https://proxy.example/masque?mode=udp&h={target_host}&p={target_port}";

    let (host, port) = parse_connect_udp_target(
        &udp_uri("/masque?mode=udp&h=example.com&p=8443"),
        Some(template),
    )
    .expect("valid");
    assert_eq!(host, "example.com");
    assert_eq!(port, 8443);

    assert!(
        parse_connect_udp_target(
            &udp_uri("/masque?mode=tcp&h=example.com&p=8443"),
            Some(template)
        )
        .is_err()
    );
    assert!(
        parse_connect_udp_target(
            &udp_uri("/masque?mode=udp&h=example.com&p=8443&extra=1"),
            Some(template)
        )
        .is_err()
    );
}

#[test]
fn connect_udp_target_from_template_supports_rfc6570_operators() {
    let template =
        "https://proxy.example/masque{/target_host}{;target_port}{?target_host,target_port}";

    let (host, port) = parse_connect_udp_target(
        &udp_uri("/masque/example.com;target_port=8443?target_host=example.com&target_port=8443"),
        Some(template),
    )
    .expect("valid");
    assert_eq!(host, "example.com");
    assert_eq!(port, 8443);
}
