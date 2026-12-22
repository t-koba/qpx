use crate::http::protocol::base_fields::*;
use http::Request;
use qpx_core::http_message::Request as OwnedRequest;

fn import(req: Request<()>) -> OwnedRequest<()> {
    OwnedRequest::from_http(req)
}

#[test]
fn extract_base_request_fields_splits_path_and_query() {
    let req = Request::builder()
        .uri("https://example.com/foo/bar?a=1&b=2")
        .body(())
        .expect("request");

    let fields = extract_base_request_fields(
        &import(req),
        BaseRequestContext {
            peer_ip: Some("127.0.0.1".parse().expect("ip")),
            ..Default::default()
        },
    );

    assert_eq!(fields.path(), Some("/foo/bar"));
    assert_eq!(fields.query(), Some("a=1&b=2"));
    assert_eq!(fields.request_uri(), "https://example.com/foo/bar?a=1&b=2");
    assert_eq!(fields.host(), Some("example.com"));

    let ctx = fields.rule_match_context();
    assert_eq!(ctx.path, Some("/foo/bar"));
    assert_eq!(ctx.query, Some("a=1&b=2"));
    assert_eq!(ctx.authority, Some("example.com"));
    assert_eq!(ctx.scheme, Some("https"));
}

#[test]
fn origin_form_request_uri_borrows_path_and_query() {
    let req = Request::builder()
        .uri("/foo/bar?a=1&b=2")
        .body(())
        .expect("request");

    let fields = extract_base_request_fields(&import(req), BaseRequestContext::default());

    assert!(fields.request_uri.get().is_none());
    assert_eq!(fields.request_uri(), "/foo/bar?a=1&b=2");
}

#[test]
fn lowercase_host_does_not_require_normalized_storage() {
    let req = Request::builder()
        .uri("/")
        .header(http::header::HOST, "example.com:8080")
        .body(())
        .expect("request");

    let fields = extract_base_request_fields(&import(req), BaseRequestContext::default());

    assert_eq!(fields.host(), Some("example.com"));
    assert!(fields.normalized_host.is_none());
    assert_eq!(fields.dst_port, Some(8080));
}

#[test]
fn uppercase_host_is_normalized_once() {
    let req = Request::builder()
        .uri("/")
        .header(http::header::HOST, "EXAMPLE.COM")
        .body(())
        .expect("request");

    let fields = extract_base_request_fields(&import(req), BaseRequestContext::default());

    assert_eq!(fields.host(), Some("example.com"));
    assert_eq!(fields.normalized_host.as_deref(), Some("example.com"));
}

#[test]
fn uri_service_name_port_is_not_treated_as_the_default_numeric_port() {
    let req = Request::builder()
        .uri("http://example.com:http/resource")
        .body(())
        .expect("request");

    let fields = extract_base_request_fields(&import(req), BaseRequestContext::default());

    assert_eq!(fields.host(), Some("example.com:http"));
    assert_eq!(fields.dst_port, None);
}

#[test]
fn extraction_rejects_explicit_invalid_port_at_validation() {
    let req = Request::builder()
        .version(http::Version::HTTP_11)
        .uri("/")
        .header(http::header::HOST, "example.com:http")
        .body(())
        .expect("request");
    let owned = import(req);
    let err = qpx_http::protocol::semantics::validate_incoming_request_with_metadata(&owned)
        .expect_err("explicit invalid port must fail validation");
    assert_eq!(
        err,
        qpx_http::protocol::semantics::RequestValidationError::InvalidHostHeader
    );
}

#[test]
fn extraction_without_preflight_metadata_keeps_invalid_header() {
    let req = Request::builder()
        .version(http::Version::HTTP_11)
        .uri("/")
        .header(http::header::HOST, "example.com:http")
        .body(())
        .expect("request");
    let fields = extract_base_request_fields(&import(req), BaseRequestContext::default());

    assert!(matches!(
        fields.authority,
        Some(BaseAuthority::InvalidHeader(_))
    ));
    assert_eq!(fields.host(), Some("example.com:http"));
    assert_eq!(fields.dst_port, None);
}

#[test]
fn extraction_without_preflight_metadata_keeps_invalid_port() {
    let req = Request::builder()
        .version(http::Version::HTTP_11)
        .uri("http://example.com:http/")
        .body(())
        .expect("request");
    let fields = extract_base_request_fields(&import(req), BaseRequestContext::default());

    assert!(matches!(
        fields.authority,
        Some(BaseAuthority::InvalidPort(_))
    ));
    assert_eq!(fields.dst_port, None);
}
