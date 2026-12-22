use super::*;
use qpx_core::http_message::OrdinaryHeaderMut;

/// Wait for a background cache writeback to publish the hot entry.
///
/// The writeback runs in a detached task that streams the mirrored body
/// into the disk backend and commits a redb index (the fixture's commit
/// lock has a 1.5s timeout per attempt). Under the all-features parallel
/// test load the whole pipeline can take longer than a short fixed poll,
/// so bound the wait by wall-clock time instead of a tight iteration count.
/// Returning `None` after the deadline keeps the fail-closed expectation.
async fn wait_for_published_raw_cache_hit(fast: &CacheHitFastPath) -> Option<OwnerResponse<Body>> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if let Some(response) = try_raw_cache_hit_response(fast) {
            return Some(response);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[test]
fn raw_cache_hit_headers_reject_authorization_case_insensitively() {
    let host = httparse::Header {
        name: "Host",
        value: b"bench.local",
    };
    assert!(raw_cache_hit_headers_eligible(&[host]));
    for name in ["Authorization", "authorization"] {
        let headers = [
            host,
            httparse::Header {
                name,
                value: b"Bearer x",
            },
        ];
        assert!(
            !raw_cache_hit_headers_eligible(&headers),
            "{name} must use the generic lookup chain"
        );
    }
}

#[test]
fn raw_request_reads_the_declared_content_length_through_the_owner() {
    // A comma list of equal members is one length, so a request that
    // declares a body length is one that may carry a body.
    let declared_body = [httparse::Header {
        name: "Content-Length",
        value: b"16, 16",
    }];
    assert!(request_has_body_or_expect(&declared_body));

    // A declared length of zero is no body.
    let declared_no_body = [httparse::Header {
        name: "Content-Length",
        value: b"0, 0",
    }];
    assert!(!request_has_body_or_expect(&declared_no_body));

    // No declaration at all is no body.
    assert!(!request_has_body_or_expect(&[]));
}

#[test]
fn raw_request_finds_the_declared_length_whatever_the_field_name_says() {
    // The owner matches the field's name case-insensitively, so a
    // request that spells it in lower case declares the same length.
    let declared_body = [httparse::Header {
        name: "content-length",
        value: b"16",
    }];
    assert!(request_has_body_or_expect(&declared_body));
}

#[test]
fn raw_request_treats_a_signed_content_length_as_may_carry_a_body() {
    // The owner's grammar has no signed member, so the declaration names
    // no length and the request is treated as one that may carry a body.
    let signed = [httparse::Header {
        name: "Content-Length",
        value: b"+0",
    }];
    assert!(request_has_body_or_expect(&signed));
}

#[test]
fn raw_request_treats_conflicting_content_lengths_as_may_carry_a_body() {
    let conflicting = [httparse::Header {
        name: "Content-Length",
        value: b"0, 5",
    }];
    assert!(request_has_body_or_expect(&conflicting));
}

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

#[test]
fn serialized_raw_request_rewrites_host_and_strips_connection_fields() {
    let headers = [
        httparse::Header {
            name: "Host",
            value: b"public.example",
        },
        httparse::Header {
            name: "Connection",
            value: b"x-private",
        },
        httparse::Header {
            name: "X-Private",
            value: b"secret",
        },
        httparse::Header {
            name: "Proxy-Authenticate",
            value: b"Basic realm=upstream",
        },
        httparse::Header {
            name: "Proxy-Authentication-Info",
            value: b"nextnonce=nonce",
        },
        httparse::Header {
            name: "Proxy-Authorization",
            value: b"Basic dXNlcjpwYXNz",
        },
        httparse::Header {
            name: "X-End-To-End",
            value: b"kept",
        },
    ];
    let serialized =
        serialize_upstream_request_head("GET", "/path", &headers, "127.0.0.1:80", "qpx")
            .expect("serialized request");
    let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");

    assert!(text.starts_with("GET /path HTTP/1.1\r\n"));
    assert!(text.contains("X-End-To-End: kept\r\n"));
    assert!(text.contains("Host: 127.0.0.1:80\r\n"));
    assert!(text.contains("Via: 1.1 qpx\r\n"));
    assert!(!text.contains("X-Private"));
    assert!(!text.contains("Connection"));
    assert!(!text.contains("Proxy-Authenticate"));
    assert!(!text.contains("Proxy-Authentication-Info"));
    assert!(!text.contains("Proxy-Authorization"));
}

/// The content-length field lines of a serialized request head.
///
/// The field's name is matched case-insensitively, as HTTP requires,
/// and the carriage return of the line ending is not part of the
/// value.
fn content_length_lines(head: &str) -> Vec<String> {
    head.lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        .map(str::to_string)
        .collect()
}

#[test]
fn serialized_raw_request_writes_one_canonical_content_length_line() {
    // RFC 9110 section 8.6: a sender writes one decimal value, so a comma
    // list or a repeated field leaves as one line with the resolved
    // decimal, an already-canonical value passes through, and a request
    // that carried no field carries none on the wire. The line stays where
    // the first line that carried the field was.
    for (case, headers, expected, adjacent) in [
        (
            "comma list",
            &[
                httparse::Header {
                    name: "Content-Length",
                    value: b"42, 42",
                },
                httparse::Header {
                    name: "X-After",
                    value: b"kept",
                },
            ][..],
            &["Content-Length: 42"][..],
            Some("Content-Length: 42\r\nX-After: kept\r\n"),
        ),
        (
            "two values",
            &[
                httparse::Header {
                    name: "Content-Length",
                    value: b"42",
                },
                httparse::Header {
                    name: "Content-Length",
                    value: b"42",
                },
            ][..],
            &["Content-Length: 42"][..],
            None,
        ),
        (
            "single canonical",
            &[httparse::Header {
                name: "Content-Length",
                value: b"42",
            }][..],
            &["Content-Length: 42"][..],
            None,
        ),
        (
            "absent",
            &[httparse::Header {
                name: "X-After",
                value: b"kept",
            }][..],
            &[][..],
            None,
        ),
    ] {
        let serialized =
            serialize_upstream_request_head("GET", "/path", headers, "127.0.0.1:80", "qpx")
                .expect("serialized request");
        let text = std::str::from_utf8(serialized.as_ref()).expect("UTF-8 request");
        assert_eq!(content_length_lines(text), expected, "{case}");
        if let Some(adjacent) = adjacent {
            assert!(text.contains(adjacent), "{case}");
        }
    }
}

fn prepare_test_head<'a>(
    reverse: &ReloadableReverse,
    conn: &ReverseConnInfo,
    raw_head: &[u8],
    cache: &'a mut RawHttp1ConnectionCache,
) -> Option<&'a PreparedRawHttp1Request> {
    let mut headers = [httparse::EMPTY_HEADER; 4];
    let mut parsed = httparse::Request::new(&mut headers);
    assert!(parsed.parse(raw_head).expect("parse head").is_complete());
    prepare_raw_http1_request(
        reverse,
        conn,
        RawHttp1RequestView {
            raw_head,
            method: parsed.method.expect("method"),
            target: parsed.path.expect("target"),
            version: parsed.version.expect("version"),
            headers: parsed.headers,
        },
        cache,
    )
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

#[test]
fn in_memory_response_fast_path_takes_only_a_trailerless_frame() {
    let mut response =
        OwnerResponse::from_http(Response::new(Body::from(Bytes::from_static(b"body"))));
    let body = take_in_memory_body(&[], &mut response).expect("single body frame");
    assert_eq!(body, Bytes::from_static(b"body"));
    assert!(take_in_memory_body(&[], &mut response).is_none());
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

#[test]
fn raw_cache_hit_headers_eligibility_rejects_directives_and_ranges() {
    let eligible = [httparse::Header {
        name: "Host",
        value: b"bench.local",
    }];
    assert!(raw_cache_hit_headers_eligible(&eligible));
    for name in [
        "If-None-Match",
        "if-match",
        "IF-MATCH",
        "iF-nOnE-mAtCh",
        "IF-MODIFIED-SINCE",
        "iF-uNmOdIfIeD-sInCe",
        "If-Range",
        "iF-rAnGe",
        "Range",
        "rAnGe",
        "Cache-Control",
        "cAcHe-CoNtRoL",
        "pragma",
        "PRAGMA",
    ] {
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"bench.local",
            },
            httparse::Header { name, value: b"1" },
        ];
        assert!(
            !raw_cache_hit_headers_eligible(&headers),
            "{name} must disqualify the fast path"
        );
    }
}

fn build_cache_hit_reverse_fixture(
    upstream_addr: std::net::SocketAddr,
    cache_dir: &std::path::Path,
) -> crate::reverse::ReloadableReverse {
    use qpx_core::config::{
        CacheBackendConfig, CachePolicyConfig, Config, ReverseEdgeConfig, ReverseRouteConfig,
        ReverseRouteTargetConfig, UpstreamConfig,
    };

    let route = ReverseRouteConfig {
        name: Some("route".to_string()),
        r#match: Default::default(),
        target: ReverseRouteTargetConfig::Upstream {
            upstreams: vec!["upstream".to_string()],
            lb: "round_robin".to_string(),
        },
        mirrors: Vec::new(),
        headers: None,
        timeout_ms: None,
        health_check: None,
        cache: Some(CachePolicyConfig {
            enabled: true,
            backend: "disk".to_string(),
            namespace: Some("ns".to_string()),
            default_ttl_secs: Some(600),
            max_object_bytes: 1024 * 1024,
            allow_set_cookie_store: false,
            allow_authorization_without_vary_store: false,
            target_cdn_cache_control: false,
            enable_cache_groups: false,
            enable_partial_responses: false,
        }),
        capture: None,
        rate_limit: None,
        path_rewrite: None,
        upstream_trust_profile: None,
        upstream_trust: None,
        lifecycle: None,
        affinity: None,
        policy_context: None,
        http: None,
        http_guard_profile: None,
        destination_resolution: None,
        resilience: None,
        http_modules: Vec::new(),
        streaming: None,
        grpc: None,
        sse: None,
        streaming_requirement: None,
    };
    let reverse_cfg = ReverseEdgeConfig {
        name: "test".to_string(),
        listen: "127.0.0.1:0".to_string(),
        tls: None,
        http3: None,
        xdp: None,
        enforce_sni_host_match: false,
        sni_host_exceptions: Vec::new(),
        policy_context: None,
        connection_filter: Vec::new(),
        destination_resolution: None,
        streaming: None,
        grpc: None,
        sse: None,
        routes: vec![route],
        tls_passthrough_routes: Vec::new(),
    };
    let upstream_cfg = UpstreamConfig {
        name: "upstream".to_string(),
        url: format!("http://{upstream_addr}"),
        tls_trust_profile: None,
        tls_trust: None,
        discovery: None,
        resilience: None,
    };
    let config = Config {
        edges: vec![qpx_core::config::EdgeConfig::Reverse(reverse_cfg.clone())],
        upstreams: vec![upstream_cfg],
        caches: vec![CacheBackendConfig {
            writer_mode: Default::default(),
            commit_lock_stripes: 64,
            name: "disk".to_string(),
            kind: "disk".to_string(),
            endpoint: String::new(),
            path: Some(cache_dir.to_string_lossy().to_string()),
            max_bytes: Some(64 * 1024 * 1024),
            sweep_interval_secs: 60,
            timeout_ms: 1500,
            writer_lease_ttl_ms: 5_000,
            allow_local_only_remote_coordination: false,
            max_object_bytes: 1024 * 1024,
            auth_header_env: None,
        }],
        ..Config::default()
    };
    let runtime = crate::runtime::Runtime::new(config).expect("runtime");
    crate::reverse::ReloadableReverse::new(
        reverse_cfg,
        runtime,
        Arc::<str>::from("reverse_upstreams_unhealthy"),
    )
    .expect("reloadable reverse")
}

fn prepared_raw_request<'a>(
    reverse: &'a crate::reverse::ReloadableReverse,
    conn: &'a ReverseConnInfo,
    connection_cache: &'a mut RawHttp1ConnectionCache,
) -> &'a PreparedRawHttp1Request {
    let headers = [httparse::Header {
        name: "Host",
        value: b"bench.local",
    }];
    let raw_head: &[u8] = b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\n\r\n";
    let view = RawHttp1RequestView {
        raw_head,
        method: "GET",
        target: "/bench-1",
        version: 1,
        headers: &headers,
    };
    prepare_raw_http1_request(reverse, conn, view, connection_cache).expect("prepared raw request")
}

async fn dispatch_prepared(
    prepared: &PreparedRawHttp1Request,
    reverse: &crate::reverse::ReloadableReverse,
    conn: &ReverseConnInfo,
    session: &mut crate::upstream::origin::PreparedPlainHttp1Session,
    pending_timeout: &mut ReusablePendingTimeout<'_>,
) -> PreparedRawHttp1Response {
    dispatch_prepared_raw_http1_request(prepared, reverse, conn, session, pending_timeout, None)
        .await
        .expect("dispatch")
}

/// Differential test: the fast path must serve exactly what the generic
/// chain would serve for the same cached entry.
#[tokio::test]
async fn raw_cache_hit_fast_path_matches_generic_lookup_responses() {
    const BODY: &str = "fast-path-payload";
    let upstream_addr = crate::test_util::spawn_static_http_server(
        "200 OK",
        vec![
            ("ETag", "\"v1\"".to_string()),
            ("X-Duplicate", "one".to_string()),
            ("X-Duplicate", "two".to_string()),
            ("Cache-Control", "max-age=600".to_string()),
            ("CDN-Cache-Control", "no-store".to_string()),
        ],
        BODY.to_string(),
        4,
    )
    .await;
    let cache_dir = tempfile::tempdir().expect("cache dir");
    // On macOS /var is a symlink to /private/var and the disk backend
    // refuses symlinked path components, so resolve the real path first.
    let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
    let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);

    let conn = ReverseConnInfo::plain(std::net::SocketAddr::from(([127, 0, 0, 1], 4242)), 18080);
    let mut connection_cache = RawHttp1ConnectionCache::default();
    let prepared = prepared_raw_request(&reverse, &conn, &mut connection_cache);
    assert!(
        prepared.cache_hit.is_some(),
        "a pure cache route with an unconditional GET must qualify for the fast path"
    );

    let pending_timer = tokio::time::sleep(std::time::Duration::ZERO);
    tokio::pin!(pending_timer);
    let mut pending_timeout = ReusablePendingTimeout::new(pending_timer.as_mut());
    let mut session = crate::upstream::origin::PreparedPlainHttp1Session::default();

    // First dispatch is a MISS served by the generic chain; it also stores
    // the response in the background. The miss response body streams
    // through the relay, so it arrives as a generic response.
    let miss = dispatch_prepared(
        prepared,
        &reverse,
        &conn,
        &mut session,
        &mut pending_timeout,
    )
    .await;
    let (miss_status, miss_body) = match miss {
        PreparedRawHttp1Response::InMemory(response) => (
            response.status(),
            Bytes::copy_from_slice(response.body().as_ref()),
        ),
        PreparedRawHttp1Response::Generic(_, response) => {
            let status = response.status();
            let (_, body) = response.into_head_and_body();
            let body = qpx_http::body::to_bytes(body).await.expect("miss body");
            (status, body)
        }
        PreparedRawHttp1Response::Direct(_) => {
            panic!("cache MISS must not take the direct relay path")
        }
    };
    assert_eq!(miss_status, StatusCode::OK);
    assert_eq!(miss_body.as_ref(), BODY.as_bytes());

    // Wait for the background writeback to publish the hot entry.
    let fast = prepared.cache_hit.as_ref().expect("fast path data");
    let hit_response = wait_for_published_raw_cache_hit(fast)
        .await
        .expect("background writeback never published the hot entry");
    let (hit_status, hit_headers, hit_body) = {
        let (parts, body) = hit_response.into_http_for_library().into_parts();
        let body = qpx_http::body::to_bytes(body).await.expect("hit body");
        (parts.status, parts.headers, body)
    };

    // Reference: the generic lookup on the same key.
    let snapshot_request = qpx_core::http_message::Request::from_http(
        http::Request::builder()
            .method(http::Method::GET)
            .uri("/bench-1")
            .header(
                http::header::HOST,
                http::HeaderValue::from_static("bench.local"),
            )
            .body(())
            .expect("snapshot request"),
    );
    let reference_policy = qpx_core::config::CachePolicyConfig {
        enabled: true,
        backend: "disk".to_string(),
        namespace: Some("ns".to_string()),
        default_ttl_secs: Some(600),
        max_object_bytes: 1024 * 1024,
        allow_set_cookie_store: false,
        allow_authorization_without_vary_store: false,
        target_cdn_cache_control: false,
        enable_cache_groups: false,
        enable_partial_responses: false,
    };
    let reference = qpxd_cache::lookup(
        &snapshot_request,
        &fast.key,
        &reference_policy,
        &prepared.state.cache.backends,
        &prepared.state.cache.background_revalidations,
    )
    .await
    .expect("reference lookup");

    let (ref_status, ref_headers, ref_body) = match reference {
        qpxd_cache::LookupOutcome::Hit(response) => {
            let (parts, body) = response.into_http_for_library().into_parts();
            let body = qpx_http::body::to_bytes(body)
                .await
                .expect("reference body");
            (parts.status, parts.headers, body)
        }
        outcome => panic!("generic lookup did not HIT: {outcome:?}"),
    };

    let in_memory = prepared
        .try_serving_cache_hit()
        .expect("hot InMemory response");
    let PreparedRawHttp1Response::InMemory(response) = in_memory else {
        panic!("hot single-frame response should serialize InMemory");
    };
    assert_eq!(response.status(), hit_status);
    assert_eq!(response.body(), &hit_body);
    let headers = response.headers();
    assert_eq!(
        headers.declared_content_length().expect("declaration"),
        Some(BODY.len() as u64)
    );
    assert_eq!(
        headers
            .ordinary_values(&"x-duplicate".try_into().expect("ordinary name"))
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["one", "two"]
    );
    assert_eq!(hit_status, ref_status);
    assert_eq!(hit_body.as_ref(), ref_body.as_ref());
    assert_eq!(
        hit_headers.get(http::header::ETAG),
        ref_headers.get(http::header::ETAG),
        "etag must match between fast path and generic lookup"
    );
    assert_eq!(
        hit_headers.get(http::header::CONTENT_LENGTH),
        ref_headers.get(http::header::CONTENT_LENGTH)
    );
    assert!(
        hit_headers
            .get(http::header::CACHE_STATUS)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("qpx; hit"))
    );
    assert_eq!(hit_headers["cdn-cache-control"], "no-store");
    assert_eq!(ref_headers["cdn-cache-control"], "no-store");
    assert!(hit_headers.contains_key(http::header::AGE));
    assert_eq!(hit_body.as_ref(), BODY.as_bytes());

    // A warm cache entry still has to apply the generic chain's request
    // preconditions and cache directives regardless of field-name casing.
    for (header_name, header_value, expected_status, expected_body) in [
        (
            "IF-NONE-MATCH",
            "\"v1\"",
            StatusCode::NOT_MODIFIED,
            Some(&b""[..]),
        ),
        (
            "iF-mAtCh",
            "\"missing\"",
            StatusCode::PRECONDITION_FAILED,
            None,
        ),
        (
            "cAcHe-CoNtRoL",
            "no-cache",
            StatusCode::OK,
            Some(BODY.as_bytes()),
        ),
    ] {
        let raw_head = format!(
            "GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\n{header_name}: {header_value}\r\n\r\n"
        );
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"bench.local",
            },
            httparse::Header {
                name: header_name,
                value: header_value.as_bytes(),
            },
        ];
        let view = RawHttp1RequestView {
            raw_head: raw_head.as_bytes(),
            method: "GET",
            target: "/bench-1",
            version: 1,
            headers: &headers,
        };
        let mut connection_cache = RawHttp1ConnectionCache::default();
        let prepared = prepare_raw_http1_request(&reverse, &conn, view, &mut connection_cache)
            .expect("prepared warm-cache request");
        assert!(
            prepared.cache_hit.is_none(),
            "{header_name} must use the generic lookup chain"
        );
        let mut conditional_session = crate::upstream::origin::PreparedPlainHttp1Session::default();
        let response = dispatch_prepared(
            prepared,
            &reverse,
            &conn,
            &mut conditional_session,
            &mut pending_timeout,
        )
        .await;
        let (status, body) = match response {
            PreparedRawHttp1Response::Generic(_, response) => {
                let status = response.status();
                let (_, body) = response.into_head_and_body();
                (
                    status,
                    qpx_http::body::to_bytes(body)
                        .await
                        .expect("generic response body"),
                )
            }
            PreparedRawHttp1Response::InMemory { .. } => {
                panic!("{header_name} must not use the raw cache-hit fast path")
            }
            PreparedRawHttp1Response::Direct(_) => {
                panic!("cache request must not use the direct relay path")
            }
        };
        assert_eq!(status, expected_status, "{header_name}: {header_value}");
        if let Some(expected_body) = expected_body {
            assert_eq!(
                body.as_ref(),
                expected_body,
                "{header_name}: {header_value}"
            );
        }
    }

    // Credentials must use the full lookup chain even for a warm Vary-less entry.
    let headers = [
        httparse::Header {
            name: "Host",
            value: b"bench.local",
        },
        httparse::Header {
            name: "Authorization",
            value: b"Bearer x",
        },
    ];
    let view = RawHttp1RequestView {
        raw_head: b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\nAuthorization: Bearer x\r\n\r\n",
        method: "GET",
        target: "/bench-1",
        version: 1,
        headers: &headers,
    };
    let prepared = prepare_raw_http1_request(&reverse, &conn, view, &mut connection_cache)
        .expect("prepared authenticated request");
    assert!(
        prepared.cache_hit.is_none(),
        "Authorization must use the generic lookup chain"
    );
}

/// The cache-hit promotion must carry the owner head into the static
/// writer: a declared Content-Length has to reach the wire through the
/// owner, not be dropped when the body is moved into the fast path.
#[tokio::test]
async fn cache_hit_in_memory_response_writes_declared_content_length() {
    use tokio::io::AsyncReadExt;

    const BODY: &str = "fast-path-payload";
    let upstream_addr = crate::test_util::spawn_static_http_server(
        "200 OK",
        vec![("Cache-Control", "max-age=600".to_string())],
        BODY.to_string(),
        2,
    )
    .await;
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
    let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);
    let conn = ReverseConnInfo::plain(([127, 0, 0, 1], 4242).into(), 18080);
    let mut connection_cache = RawHttp1ConnectionCache::default();
    let prepared = prepared_raw_request(&reverse, &conn, &mut connection_cache);

    // Populate the cache through the generic miss path.
    let pending_timer = tokio::time::sleep(std::time::Duration::ZERO);
    tokio::pin!(pending_timer);
    let mut pending_timeout = ReusablePendingTimeout::new(pending_timer.as_mut());
    let mut session = crate::upstream::origin::PreparedPlainHttp1Session::default();
    let miss = dispatch_prepared(
        prepared,
        &reverse,
        &conn,
        &mut session,
        &mut pending_timeout,
    )
    .await;
    // The miss body is the primary side of the cache writeback tee. Drain
    // it so the mirrored writeback is fully fed before we wait for the hot
    // entry; dropping the primary closes its sender and can abort the
    // mirror under load, leaving the entry unpublished.
    match miss {
        PreparedRawHttp1Response::InMemory(_) => {}
        PreparedRawHttp1Response::Generic(_, response) => {
            let (_, body) = response.into_head_and_body();
            let _ = qpx_http::body::to_bytes(body).await.expect("miss body");
        }
        PreparedRawHttp1Response::Direct(_) => {
            panic!("cache MISS must not take the direct relay path")
        }
    }
    let fast = prepared.cache_hit.as_ref().expect("fast path data");
    assert!(
        wait_for_published_raw_cache_hit(fast).await.is_some(),
        "background writeback never published the hot entry"
    );

    let PreparedRawHttp1Response::InMemory(response) =
        prepared.try_serving_cache_hit().expect("hot in-memory hit")
    else {
        panic!("hot cache hit must take the in-memory fast path");
    };
    assert_eq!(
        response
            .headers()
            .declared_content_length()
            .expect("declaration"),
        Some(BODY.len() as u64)
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("listener address");
    let (client, accepted) =
        tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
    let mut client = client.expect("connect");
    let (mut server, _) = accepted.expect("accept");
    let mut head_buf = bytes::BytesMut::new();
    let keep_alive = crate::http::codec::h1::send_static_http1_response(
        &mut server,
        &http::Method::GET,
        response,
        true,
        tokio::time::Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("serialize in-memory response");
    assert!(keep_alive);

    drop(server);
    let mut wire = Vec::new();
    client.read_to_end(&mut wire).await.expect("read wire");
    let wire = String::from_utf8(wire).expect("ASCII wire");
    assert_eq!(
        content_length_lines(&wire),
        vec![format!("content-length: {}", BODY.len())]
    );
    assert!(wire.ends_with(BODY));
}

/// Conditional and HEAD requests must keep using the generic chain.
#[tokio::test]
async fn raw_cache_hit_fast_path_skips_conditional_and_head_requests() {
    let upstream_addr = crate::test_util::spawn_static_http_server(
        "200 OK",
        vec![("Cache-Control", "max-age=600".to_string())],
        "payload".to_string(),
        1,
    )
    .await;
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cache_path = std::fs::canonicalize(cache_dir.path()).expect("canonicalize cache dir");
    let reverse = build_cache_hit_reverse_fixture(upstream_addr, &cache_path);
    let conn = ReverseConnInfo::plain(std::net::SocketAddr::from(([127, 0, 0, 1], 4242)), 18080);

    // A conditional GET disqualifies the fast path at prepare time.
    let conditional_head = [
        httparse::Header {
            name: "Host",
            value: b"bench.local",
        },
        httparse::Header {
            name: "If-None-Match",
            value: b"\"x\"",
        },
    ];
    let conditional_raw: &[u8] =
        b"GET /bench-1 HTTP/1.1\r\nHost: bench.local\r\nIf-None-Match: \"x\"\r\n\r\n";
    let conditional_view = RawHttp1RequestView {
        raw_head: conditional_raw,
        method: "GET",
        target: "/bench-1",
        version: 1,
        headers: &conditional_head,
    };
    let mut conditional_cache = RawHttp1ConnectionCache::default();
    let prepared =
        prepare_raw_http1_request(&reverse, &conn, conditional_view, &mut conditional_cache)
            .expect("prepared conditional request");
    assert!(
        prepared.cache_hit.is_none(),
        "conditional requests must not take the fast path"
    );

    // HEAD requests are also out of scope for the fast path.
    let head_view_headers = [httparse::Header {
        name: "Host",
        value: b"bench.local",
    }];
    let head_raw: &[u8] = b"HEAD /bench-1 HTTP/1.1\r\nHost: bench.local\r\n\r\n";
    let head_view = RawHttp1RequestView {
        raw_head: head_raw,
        method: "HEAD",
        target: "/bench-1",
        version: 1,
        headers: &head_view_headers,
    };
    let mut head_cache = RawHttp1ConnectionCache::default();
    let prepared = prepare_raw_http1_request(&reverse, &conn, head_view, &mut head_cache)
        .expect("prepared head request");
    assert!(
        prepared.cache_hit.is_none(),
        "HEAD requests must not take the fast path"
    );
}
