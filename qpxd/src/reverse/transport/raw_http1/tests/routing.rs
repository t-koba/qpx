use super::*;

#[test]
fn raw_response_via_uses_upstream_version_and_matches_full_dispatch() {
    // Raw downstream is always HTTP/1.1; the received-protocol must still
    // reflect the parsed upstream version (H1.1 vs H1.0 fixtures).
    for (upstream_version, expected_via) in
        [(Version::HTTP_11, "1.1 qpx"), (Version::HTTP_10, "1.0 qpx")]
    {
        let parsed = [
            httparse::Header {
                name: "Content-Length",
                value: b"0",
            },
            httparse::Header {
                name: "Via",
                value: b"1.0 first",
            },
            httparse::Header {
                name: "Via",
                value: b"1.1 second",
            },
        ];
        let mut raw = crate::upstream::raw_http1::RawHttp1ResponseHead::from_parsed(
            &parsed,
            &Method::GET,
            StatusCode::OK,
            upstream_version,
        )
        .expect("upstream raw head");
        raw.finalize("qpx");
        let materialized = raw.materialized_headers().expect("materialized head");
        let fast_via: Vec<_> = materialized
            .get_all("via")
            .iter()
            .map(|value| value.to_str().expect("Via value").to_owned())
            .collect();
        assert_eq!(
            fast_via,
            [
                "1.0 first".to_owned(),
                "1.1 second".to_owned(),
                expected_via.to_owned()
            ],
            "raw fast path must use upstream {upstream_version:?}"
        );

        // Full dispatch reference finalizes with the parsed upstream
        // version, matching the fixed raw fast-path fallback.
        let mut full = Response::builder()
            .version(upstream_version)
            .header(http::header::VIA, "1.0 first")
            .header(http::header::VIA, "1.1 second")
            .body(Body::from("ok"))
            .expect("upstream response");
        let full_version = full.version();
        crate::http::protocol::l7::finalize_response_in_place(
            &Method::GET,
            full_version,
            "qpx",
            &mut full,
            false,
        );
        let full_via: Vec<_> = full
            .headers()
            .get_all(http::header::VIA)
            .iter()
            .map(|value| value.to_str().expect("Via value").to_owned())
            .collect();
        assert_eq!(
            fast_via, full_via,
            "raw fast and full dispatch must agree for upstream {upstream_version:?}"
        );
    }
}

#[tokio::test]
async fn raw_routes_validate_host_before_selection_and_cache_reuse() {
    for target in [
        "{type: upstream, upstreams: [origin]}",
        "{type: local_response, response: {status: 200, body: ok}}",
    ] {
        let config: qpx_core::config::Config = serde_yaml::from_str(&format!(
            "upstreams:\n- name: origin\n  url: http://127.0.0.1:1\nedges:\n- kind: reverse\n  name: test\n  listen: 127.0.0.1:0\n  routes:\n  - match: {{}}\n    target: {target}\n"
        ))
        .expect("config");
        let edge = config.reverse_edges().next().expect("edge").clone();
        let runtime = crate::runtime::Runtime::new(config).expect("runtime");
        let reverse = ReloadableReverse::new(edge, runtime, Arc::from("test")).expect("reverse");
        let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 4242).into(), 18080);
        for method in ["GET", "HEAD"] {
            let mut cache = RawHttp1ConnectionCache::default();
            let head =
                |host| format!("{method} /bench HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
            let invalid = [
                "example.test:65536",
                "example.test:",
                "example.test:abc",
                "user@example.test",
            ];
            // Rejected heads never populate either authority or prepared state.
            for host in invalid {
                let raw = head(host);
                for _ in 0..2 {
                    assert!(prepare_test_head(&reverse, &conn, &raw, &mut cache).is_none());
                    assert!(cache.cached_prefix_len(&reverse, &raw).is_none());
                    assert!(cache.authority.is_none());
                    assert!(cache.serialized.is_none());
                }
            }
            for host in ["example.test", "example.test:80", "[::1]", "[::1]:80"] {
                let raw = head(host);
                let prepared = prepare_test_head(&reverse, &conn, &raw, &mut cache)
                    .expect("valid Host must prepare");
                if target.contains("local_response") {
                    assert!(matches!(
                        prepared.target,
                        PreparedRawHttp1Target::LocalResponse
                    ));
                } else {
                    assert!(matches!(
                        prepared.target,
                        PreparedRawHttp1Target::Origin { .. }
                    ));
                }
                let first = std::ptr::from_ref(prepared);
                assert_eq!(cache.cached_prefix_len(&reverse, &raw), Some(raw.len()));
                let reused = prepare_test_head(&reverse, &conn, &raw, &mut cache)
                    .expect("reuse validated head");
                assert_eq!(first, std::ptr::from_ref(reused));
                // A changed Host cannot inherit the validated prefix or replace it.
                for invalid_host in invalid {
                    let bad = head(invalid_host);
                    for _ in 0..2 {
                        assert!(cache.cached_prefix_len(&reverse, &bad).is_none());
                        assert!(prepare_test_head(&reverse, &conn, &bad, &mut cache).is_none());
                    }
                    assert_eq!(cache.authority.as_ref().expect("valid authority").raw, host);
                    assert_eq!(cache.cached_prefix_len(&reverse, &raw), Some(raw.len()));
                    assert_eq!(
                        first,
                        std::ptr::from_ref(
                            prepare_test_head(&reverse, &conn, &raw, &mut cache)
                                .expect("valid cache survives rejected Host")
                        )
                    );
                }
            }
        }
    }
}

#[test]
fn connection_cache_reuses_validated_target_and_authority() {
    let mut cache = RawHttp1ConnectionCache::default();
    let headers = [httparse::Header {
        name: "Host",
        value: b"Bench.Local:8080",
    }];

    cache.update_target("/bench?q=1").expect("target");
    cache.update_authority(&headers).expect("authority");
    cache.update_target("/bench?q=1").expect("cached target");
    cache.update_authority(&headers).expect("cached authority");

    let (path, query) = cache
        .target
        .as_ref()
        .expect("target cache")
        .path_and_query();
    assert_eq!(path, "/bench");
    assert_eq!(query, Some("q=1"));
    let authority = cache.authority.as_ref().expect("authority cache");
    assert_eq!(authority.authority.as_str(), "Bench.Local:8080");
    assert_eq!(authority.normalized_host, "bench.local");
}

#[test]
fn connection_cache_rejects_non_origin_target_and_duplicate_host() {
    let mut cache = RawHttp1ConnectionCache::default();
    assert!(cache.update_target("http://example.test/path").is_none());
    let headers = [
        httparse::Header {
            name: "Host",
            value: b"one.example",
        },
        httparse::Header {
            name: "Host",
            value: b"two.example",
        },
    ];
    assert!(cache.update_authority(&headers).is_none());
}

#[tokio::test]
async fn parsed_fallback_owner_finalization_matches_standard_response() {
    let make = || {
        Response::builder()
            .version(Version::HTTP_10)
            .status(StatusCode::OK)
            .header("date", "Thu, 01 Jan 1970 00:00:00 GMT")
            .header("connection", "x-private")
            .header("x-private", "remove")
            .header("via", "1.0 upstream")
            .header("x-duplicate", "first")
            .header("x-duplicate", "second")
            .body(Body::from("fallback body"))
            .expect("response")
    };
    let mut standard = make();
    let mut owned = OwnerResponse::from_http(make());
    let upstream_version = owned.version();
    crate::http::protocol::l7::finalize_response_in_place(
        &Method::GET,
        upstream_version,
        "qpx",
        &mut standard,
        false,
    );
    crate::http::protocol::l7::finalize_response_with_headers_in_place(
        &Method::GET,
        upstream_version,
        "qpx",
        &mut owned,
        None,
        false,
    );

    let standard = standard;
    let owned = owned.into_http_for_library();
    assert_eq!(standard.status(), owned.status());
    assert_eq!(standard.version(), owned.version());
    let standard_fields: Vec<_> = standard
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
        .collect();
    let owned_fields: Vec<_> = owned
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes(), value.is_sensitive()))
        .collect();
    assert_eq!(standard_fields, owned_fields);
    assert_eq!(
        owned
            .headers()
            .get_all("via")
            .iter()
            .map(|value| value.to_str().expect("Via"))
            .collect::<Vec<_>>(),
        ["1.0 upstream", "1.0 qpx"]
    );
    assert!(!owned.headers().contains_key("x-private"));
    let (_, standard_body) = standard.into_parts();
    let (_, owned_body) = owned.into_parts();
    assert_eq!(
        qpx_http::body::to_bytes(standard_body)
            .await
            .expect("standard body"),
        qpx_http::body::to_bytes(owned_body)
            .await
            .expect("owned body")
    );
}
