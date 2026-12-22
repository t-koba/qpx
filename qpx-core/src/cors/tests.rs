use http::HeaderMap;

use super::*;

fn config() -> CorsConfig {
    CorsConfig {
        allowed_origins: vec!["https://app.example".to_owned()],
        allowed_methods: vec!["GET".to_owned(), "PUT".to_owned()],
        allowed_headers: vec!["content-type".to_owned(), "x-request-id".to_owned()],
        expose_headers: vec!["etag".to_owned()],
        allow_credentials: true,
        max_age_seconds: Some(600),
        allow_private_network: true,
    }
}

#[test]
fn compile_rejects_noncanonical_and_credentialed_wildcard_origins() {
    let mut invalid = config();
    invalid.allowed_origins = vec!["https://APP.example/".to_owned()];
    assert!(matches!(
        CorsPolicy::compile(&invalid),
        Err(CorsConfigError::InvalidOrigin(_))
    ));

    invalid.allowed_origins = vec!["*".to_owned()];
    assert!(matches!(
        CorsPolicy::compile(&invalid),
        Err(CorsConfigError::CredentialedWildcard { .. })
    ));

    invalid.allowed_origins = vec!["https://app.example".to_owned()];
    invalid.expose_headers = vec!["set-cookie".to_owned()];
    assert!(matches!(
        CorsPolicy::compile(&invalid),
        Err(CorsConfigError::ForbiddenExposeHeader(value)) if value == "set-cookie"
    ));
}

#[test]
fn preflight_validates_and_emits_fetch_fields() {
    let policy = CorsPolicy::compile(&config()).expect("policy");
    let mut request_headers = Headers::new();
    request_headers.insert(
        OrdinaryHeaderName::try_from(ORIGIN).expect("ordinary"),
        HeaderValue::from_static("https://app.example"),
    );
    request_headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_METHOD).expect("ordinary"),
        HeaderValue::from_static("PUT"),
    );
    request_headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_HEADERS).expect("ordinary"),
        HeaderValue::from_static("Content-Type, X-Request-Id"),
    );
    request_headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_PRIVATE_NETWORK).expect("ordinary"),
        HeaderValue::from_static("true"),
    );
    let request = CorsRequest::parse(&Method::OPTIONS, &request_headers)
        .expect("valid request")
        .expect("CORS request");
    let mut response = HeaderMap::new();
    policy
        .apply_preflight_response(&request, &mut response)
        .expect("allowed");
    assert_eq!(response[ALLOW_ORIGIN], "https://app.example");
    assert_eq!(response[ALLOW_CREDENTIALS], "true");
    assert_eq!(response[ALLOW_METHODS], "GET, PUT");
    assert_eq!(response[ALLOW_HEADERS], "content-type, x-request-id");
    assert_eq!(response[MAX_AGE], "600");
    assert_eq!(response[ALLOW_PRIVATE_NETWORK], "true");
    assert!(response.get_all(VARY).iter().any(|value| value == "Origin"));
}

#[test]
fn actual_response_is_authoritative_and_origin_specific() {
    let policy = CorsPolicy::compile(&config()).expect("policy");
    let mut request_headers = Headers::new();
    request_headers.insert(
        OrdinaryHeaderName::try_from(ORIGIN).expect("ordinary"),
        HeaderValue::from_static("https://app.example"),
    );
    let request = CorsRequest::parse(&Method::GET, &request_headers)
        .expect("valid request")
        .expect("CORS request");
    let mut response = HeaderMap::new();
    response.insert(
        ALLOW_ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    policy.apply_actual_response(Some(&request), &mut response);
    assert_eq!(response[ALLOW_ORIGIN], "https://app.example");
    assert_eq!(response[ALLOW_CREDENTIALS], "true");
    assert_eq!(response[EXPOSE_HEADERS], "etag");
}

#[test]
fn wildcard_headers_do_not_authorize_authorization() {
    let mut wildcard = config();
    wildcard.allow_credentials = false;
    wildcard.allowed_headers = vec!["*".to_owned()];
    let policy = CorsPolicy::compile(&wildcard).expect("policy");
    let mut request_headers = Headers::new();
    request_headers.insert(
        OrdinaryHeaderName::try_from(ORIGIN).expect("ordinary"),
        HeaderValue::from_static("https://app.example"),
    );
    request_headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_METHOD).expect("ordinary"),
        HeaderValue::from_static("PUT"),
    );
    request_headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_HEADERS).expect("ordinary"),
        HeaderValue::from_static("authorization"),
    );
    let request = CorsRequest::parse(&Method::OPTIONS, &request_headers)
        .expect("valid request")
        .expect("CORS request");
    assert_eq!(
        policy.apply_preflight_response(&request, &mut HeaderMap::new()),
        Err(CorsRejection::Header)
    );
}

#[test]
fn request_headers_skip_empty_list_members() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_HEADERS).expect("ordinary"),
        HeaderValue::from_static("X-Request-Id, , Content-Type"),
    );
    assert_eq!(
        parse_request_headers(&headers).expect("request headers"),
        vec![
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("content-type"),
        ]
    );
}

#[test]
fn request_headers_reject_only_empty_list_members() {
    let mut headers = Headers::new();
    headers.insert(
        OrdinaryHeaderName::try_from(REQUEST_HEADERS).expect("ordinary"),
        HeaderValue::from_static(" , "),
    );
    assert_eq!(
        parse_request_headers(&headers),
        Err(CorsRequestError::InvalidHeaders)
    );
}

#[test]
fn request_headers_absent_field_is_empty() {
    let headers = Headers::new();
    assert_eq!(
        parse_request_headers(&headers).expect("request headers"),
        Vec::<HeaderName>::new()
    );
}
