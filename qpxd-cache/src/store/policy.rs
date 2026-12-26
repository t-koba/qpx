use super::*;

/// RFC 6585 §§3-6: 428, 429, 431 and 511 MUST NOT be stored by a cache,
/// independently of freshness or any cache directive.
pub(super) fn status_forbids_storage(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::PRECONDITION_REQUIRED
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            | StatusCode::NETWORK_AUTHENTICATION_REQUIRED
    )
}

pub(super) fn response_storage_key(
    request_method: &Method,
    response_headers: &OwnedHeaders,
    key: &CacheRequestKey,
) -> Option<CacheRequestKey> {
    match *request_method {
        Method::GET | Method::HEAD | Method::QUERY => Some(key.clone()),
        Method::POST | Method::PATCH if content_location_matches_target(response_headers, key) => {
            Some(key.with_method_group("GET"))
        }
        _ => None,
    }
}

/// The field that supplies this response's cache directives must itself be
/// stored: later lookups reparse stored headers, so excluding that field
/// would silently drop bare `no-cache`, revalidation, and stale-use rules.
pub(super) fn governing_cache_control_field_is_excluded(
    response_headers: &OwnedHeaders,
    directives: &ResponseDirectives,
    policy: &CachePolicyConfig,
) -> bool {
    let governing = if response_headers.contains_key(&ord("qpx-cache-control")) {
        "qpx-cache-control"
    } else if policy.target_cdn_cache_control
        && response_headers.contains_key(&ord("cdn-cache-control"))
    {
        "cdn-cache-control"
    } else {
        "cache-control"
    };
    directives
        .excluded_fields()
        .any(|name| name.eq_ignore_ascii_case(governing))
}

pub(super) fn content_range_is_excluded(directives: &ResponseDirectives) -> bool {
    directives
        .excluded_fields()
        .any(|name| name.eq_ignore_ascii_case("content-range"))
}

pub(super) fn has_explicit_freshness(
    response_headers: &OwnedHeaders,
    directives: &ResponseDirectives,
) -> bool {
    directives.s_maxage.is_some()
        || directives.max_age.is_some()
        || response_headers.contains_key(&ord(EXPIRES.as_str()))
}

pub(super) fn cache_vary_values(
    request_headers: OwnedHeaderView<'_>,
    vary_headers: &[String],
    content_digest: Option<&str>,
) -> Option<Vec<(String, VarySelector)>> {
    let mut values = vary_values_from_request_headers(request_headers, vary_headers)?;
    if let Some(digest) = content_digest {
        values.push(("@query-content".to_string(), digest.to_string().into()));
    }
    Some(values)
}

pub(super) fn refreshed_vary_values(
    request_headers: OwnedHeaderView<'_>,
    vary_headers: &[String],
    previous: &[(String, VarySelector)],
) -> Option<Vec<(String, VarySelector)>> {
    let mut values = vary_values_from_request_headers(request_headers, vary_headers)?;
    if let Some(query_content) = previous.iter().find(|(name, _)| name == "@query-content") {
        values.push(query_content.clone());
    }
    Some(values)
}

pub(super) fn content_location_matches_target(
    response_headers: &OwnedHeaders,
    key: &CacheRequestKey,
) -> bool {
    let Some(raw) = response_headers
        .get(&ord(CONTENT_LOCATION.as_str()))
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    let Some(base) = key.absolute_url() else {
        return false;
    };
    let Ok(resolved) = base.join(raw) else {
        return false;
    };
    if resolved.fragment().is_some() {
        return false;
    }
    let Some(authority) = super::super::key::normalize_url_authority(&resolved) else {
        return false;
    };
    resolved.scheme().eq_ignore_ascii_case(key.scheme.as_ref())
        && authority.as_str() == key.authority.as_ref()
        && resolved.path() == base.path()
        && resolved.query() == base.query()
}

pub(super) fn cache_understands_status_storage_requirements(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK
            | StatusCode::CREATED
            | StatusCode::ACCEPTED
            | StatusCode::NON_AUTHORITATIVE_INFORMATION
            | StatusCode::NO_CONTENT
            | StatusCode::RESET_CONTENT
            | StatusCode::MULTI_STATUS
            | StatusCode::ALREADY_REPORTED
            | StatusCode::MULTIPLE_CHOICES
            | StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
            | StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::PAYMENT_REQUIRED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_ACCEPTABLE
            | StatusCode::PROXY_AUTHENTICATION_REQUIRED
            | StatusCode::REQUEST_TIMEOUT
            | StatusCode::CONFLICT
            | StatusCode::GONE
            | StatusCode::LENGTH_REQUIRED
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::URI_TOO_LONG
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::RANGE_NOT_SATISFIABLE
            | StatusCode::EXPECTATION_FAILED
            | StatusCode::MISDIRECTED_REQUEST
            | StatusCode::UNPROCESSABLE_ENTITY
            | StatusCode::LOCKED
            | StatusCode::FAILED_DEPENDENCY
            | StatusCode::UPGRADE_REQUIRED
            | StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::NOT_IMPLEMENTED
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
            | StatusCode::HTTP_VERSION_NOT_SUPPORTED
            | StatusCode::VARIANT_ALSO_NEGOTIATES
            | StatusCode::INSUFFICIENT_STORAGE
            | StatusCode::LOOP_DETECTED
            | StatusCode::NOT_EXTENDED
    )
}
