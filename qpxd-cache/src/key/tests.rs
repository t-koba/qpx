use super::*;
use qpx_core::http_message::OrdinaryHeaderName;

fn owner_request(method: Method, uri: &str, host: Option<&str>) -> OwnerRequest<()> {
    let mut req = OwnerRequest::new(());
    *req.method_mut() = method;
    *req.uri_mut() = uri.parse().expect("uri");
    if let Some(host) = host {
        req.headers_mut().insert(
            OrdinaryHeaderName::try_from("host").expect("host"),
            host.parse().expect("host value"),
        );
    }
    req
}

fn owner_request_with_extra_host(
    method: Method,
    uri: &str,
    first_host: &str,
    extra_host: &str,
) -> OwnerRequest<()> {
    let mut req = owner_request(method, uri, Some(first_host));
    req.headers_mut().append(
        OrdinaryHeaderName::try_from("host").expect("host"),
        extra_host.parse().expect("host value"),
    );
    req
}

#[test]
fn query_content_digest_selects_variant_without_fragmenting_primary_index() {
    let request = owner_request(Method::QUERY, "https://example.com/search", None);
    let key = CacheRequestKey::for_lookup(&request, "https")
        .unwrap()
        .unwrap();
    let first = key.with_content_digest("sha-256:first");
    let second = key.with_content_digest("sha-256:second");
    assert_eq!(first.primary_hash(), second.primary_hash());
    assert_ne!(first.content_digest, second.content_digest);
}

#[test]
fn repeated_request_key_reuses_normalized_components_without_cross_host_aliasing() {
    let first_request = owner_request(Method::GET, "/asset", Some("Example.COM:80"));
    let first = CacheRequestKey::for_lookup(&first_request, "http")
        .unwrap()
        .unwrap();
    let second = CacheRequestKey::for_lookup(&first_request, "http")
        .unwrap()
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&first.method, &second.method));
    assert!(std::sync::Arc::ptr_eq(&first.scheme, &second.scheme));
    assert!(std::sync::Arc::ptr_eq(&first.authority, &second.authority));
    assert!(std::sync::Arc::ptr_eq(
        &first.path_and_query,
        &second.path_and_query
    ));
    assert!(std::sync::Arc::ptr_eq(
        &first.primary_hash_arc(),
        &second.primary_hash_arc()
    ));
    assert!(std::sync::Arc::ptr_eq(
        &first.primary_index_storage_key_arc(),
        &second.primary_index_storage_key_arc()
    ));
    assert!(std::sync::Arc::ptr_eq(
        &first.primary_index_storage_key_arc(),
        &first
            .with_content_digest("sha-256:body")
            .primary_index_storage_key_arc()
    ));
    assert!(!std::sync::Arc::ptr_eq(
        &first.primary_index_storage_key_arc(),
        &first
            .with_method_group("HEAD")
            .primary_index_storage_key_arc()
    ));

    let other_host = owner_request(Method::GET, "/asset", Some("other.example"));
    let other = CacheRequestKey::for_lookup(&other_host, "http")
        .unwrap()
        .unwrap();
    assert_eq!(other.authority.as_ref(), "other.example");
    assert_ne!(first.authority, other.authority);
}

#[test]
fn primary_cache_key_is_scoped_to_request_host() {
    // The cache lookup key must be derived from each request's own
    // authority, never from connection state, so one origin's entry cannot
    // be served on a coalesced connection to another origin.
    let first = owner_request(Method::GET, "/asset", Some("first.example"));
    let second = owner_request(Method::GET, "/asset", Some("second.example"));
    let first_key = CacheRequestKey::for_lookup(&first, "http")
        .unwrap()
        .unwrap();
    let second_key = CacheRequestKey::for_lookup(&second, "http")
        .unwrap()
        .unwrap();
    assert_ne!(
        first_key.primary_hash(),
        second_key.primary_hash(),
        "same path on two hosts must not share a cache entry"
    );
}

#[test]
fn ipv6_authority_normalization_preserves_uri_and_host_semantics() {
    let absolute_request = owner_request(
        Method::GET,
        "https://[2001:db8::1]:443/absolute?q=1",
        Some("other.example"),
    );
    let absolute = CacheRequestKey::for_target(&absolute_request, "http")
        .unwrap()
        .unwrap();
    assert_eq!(absolute.scheme.as_ref(), "https");
    assert_eq!(absolute.authority.as_ref(), "[2001:db8::1]");
    assert_eq!(absolute.path_and_query.as_ref(), "/absolute?q=1");
    let absolute_url = absolute.absolute_url().unwrap();
    assert_eq!(absolute_url.as_str(), "https://[2001:db8::1]/absolute?q=1");
    assert_eq!(absolute_url.port(), None);
    assert_eq!(
        normalize_url_authority(&absolute_url).as_deref(),
        Some("[2001:db8::1]")
    );
    assert_eq!(absolute_url.path(), "/absolute");
    assert_eq!(absolute_url.query(), Some("q=1"));

    let host_fallback_request = owner_request_with_extra_host(
        Method::GET,
        "/host-fallback",
        "[2001:db8::1]:443",
        "other.example",
    );
    let host_fallback = CacheRequestKey::for_target(&host_fallback_request, "https")
        .unwrap()
        .unwrap();
    assert_eq!(host_fallback.authority.as_ref(), "[2001:db8::1]");
    assert_eq!(host_fallback.path_and_query.as_ref(), "/host-fallback");
    assert_eq!(
        host_fallback.absolute_url().unwrap().as_str(),
        "https://[2001:db8::1]/host-fallback"
    );

    assert_eq!(
        normalize_authority("[2001:db8::1]:8443", "https").as_deref(),
        Some("[2001:db8::1]:8443")
    );
    assert_eq!(
        normalize_url_authority(&Url::parse("https://[2001:db8::1]:8443/").unwrap()).as_deref(),
        Some("[2001:db8::1]:8443")
    );
    assert_eq!(
        normalize_authority("Example.COM:80", "http").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        normalize_authority("192.0.2.1:8080", "http").as_deref(),
        Some("192.0.2.1:8080")
    );
}
