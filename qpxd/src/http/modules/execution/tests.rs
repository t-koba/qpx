use super::session::ModuleRequestAuthority;
use http::header::HOST;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_http::body::Body;

#[cfg(test)]
#[test]
fn module_uri_authority_equivalence() {
    for (original, host, default_scheme, equivalent, different) in [
        (
            "http://Example.test/old",
            "Example.test",
            None,
            "http://example.TEST:80/new?q=1",
            "http://example.test:81/new",
        ),
        (
            "https://Example.test:443/old",
            "Example.test",
            None,
            "https://example.test/new",
            "https://example.test:80/new",
        ),
        (
            "/old",
            "Example.test:443",
            Some("https"),
            "https://example.TEST/new",
            "https://example.test:80/new",
        ),
        (
            "http://[::1]/old",
            "[::1]",
            None,
            "http://[::1]:80/new",
            "http://[::1]:81/new",
        ),
    ] {
        let request = OwnerRequest::from_http(
            http::Request::builder()
                .uri(original)
                .header(HOST, host)
                .body(Body::empty())
                .unwrap(),
        );
        let authority = ModuleRequestAuthority::from_request(&request, default_scheme);
        for accepted in [original, equivalent, "/new?query=1"] {
            authority
                .check(&accepted.parse().unwrap(), "test", "request_headers")
                .unwrap();
        }
        for rejected in [
            different,
            "http://other.test/new",
            "http://user@example.test/new",
            "http://example.test:99999/new",
        ] {
            assert!(
                authority
                    .check(&rejected.parse().unwrap(), "test", "upstream_request")
                    .is_err(),
                "{original} -> {rejected}"
            );
        }
    }
}

#[cfg(test)]
#[test]
fn module_uri_authority_uses_candidate_scheme_default_port() {
    let request = OwnerRequest::from_http(
        http::Request::builder()
            .uri("http://example.test/old")
            .header(HOST, "example.test")
            .body(Body::empty())
            .unwrap(),
    );
    let authority = ModuleRequestAuthority::from_request(&request, None);
    assert!(
        authority
            .check(
                &"https://example.test/new".parse().unwrap(),
                "test",
                "request_headers"
            )
            .is_err()
    );
    assert!(
        authority
            .check(
                &"https://example.test:80/new".parse().unwrap(),
                "test",
                "request_headers"
            )
            .is_ok()
    );

    let explicit_request = OwnerRequest::from_http(
        http::Request::builder()
            .uri("http://example.test:8080/old")
            .header(HOST, "example.test:8080")
            .body(Body::empty())
            .unwrap(),
    );
    let explicit_authority = ModuleRequestAuthority::from_request(&explicit_request, None);
    assert!(
        explicit_authority
            .check(
                &"https://example.test:8080/new".parse().unwrap(),
                "test",
                "request_headers"
            )
            .is_ok()
    );
}
