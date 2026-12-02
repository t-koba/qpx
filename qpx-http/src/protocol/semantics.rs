use super::finalization::{FinalizationHeaders, FinalizeResponse};
use crate::structured_fields::{BareItem, parse_item};
use http::header::{
    CONNECTION, CONTENT_LENGTH, DATE, EXPECT, HOST, TRAILER, TRANSFER_ENCODING, VIA,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};
use qpx_core::http_message::{
    Headers, InvalidOrdinaryHeaderName, OrdinaryHeaderMut, OrdinaryHeaderName,
    Request as OwnerRequest,
};
use std::cell::RefCell;
use std::fmt;
use std::time::SystemTime;

static WELL_KNOWN_HOP_HEADERS: [HeaderName; 8] = [
    HeaderName::from_static("proxy-connection"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authentication-info"),
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
];

pub fn validate_http_status_class(status: StatusCode, context: &str) -> anyhow::Result<StatusCode> {
    let code = status.as_u16();
    if !(100..=599).contains(&code) {
        return Err(anyhow::anyhow!("{context} status is out of range: {code}"));
    }
    Ok(status)
}

/// Add a Date field, optionally replacing malformed or repeated occurrences.
///
/// Forwarding uses `replace_invalid = false` to preserve origin fields while
/// adding only a missing Date. Cache storage uses `true` so cached metadata and
/// downstream output share a valid receipt-time Date when the origin field is
/// absent or unusable. The replacement is lazy and only computed when needed.
pub fn ensure_date_header(
    headers: &mut impl OrdinaryHeaderMut,
    replacement: impl FnOnce() -> Result<HeaderValue, http::header::InvalidHeaderValue>,
    replace_invalid: bool,
) -> Result<(), http::header::InvalidHeaderValue> {
    static DATE_FIELD: std::sync::LazyLock<OrdinaryHeaderName> = std::sync::LazyLock::new(|| {
        OrdinaryHeaderName::try_from(DATE).expect("Date is an ordinary field")
    });

    let needs_replacement = {
        let mut values = headers.ordinary_values(&DATE_FIELD);
        match values.next() {
            None => true,
            Some(_) if !replace_invalid => false,
            Some(first) => {
                values.next().is_some()
                    || first
                        .to_str()
                        .ok()
                        .is_none_or(|value| httpdate::parse_http_date(value).is_err())
            }
        }
    };
    if needs_replacement {
        headers.ordinary_insert(DATE_FIELD.clone(), replacement()?);
    }
    Ok(())
}

/// Receipt-time Date fallback carried across response hop-by-hop sanitation.
///
/// A cache attaches this to a live response so the finalizer can restore the
/// same Date after removing a connection-nominated Date field.
#[derive(Clone, Debug)]
pub struct ReceiptDateHeader(pub HeaderValue);

/// Format a timestamp as a valid HTTP Date field value.
pub fn http_date_header_value_at(
    time: SystemTime,
) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
    HeaderValue::from_str(&httpdate::fmt_http_date(time))
}

/// Whether Capsule-Protocol negotiates capsules (RFC 9297 section 3.4).
///
/// Exactly one field occurrence must parse as a Boolean true Structured Field
/// Item. Unknown parameters are ignored; absent, false, non-Boolean, malformed,
/// and repeated fields are treated as absent.
pub fn capsule_protocol_enabled(headers: &HeaderMap) -> bool {
    capsule_protocol_values_enabled(headers.get_all("capsule-protocol").iter())
}

pub fn request_capsule_protocol_enabled(headers: &Headers) -> bool {
    let name = OrdinaryHeaderName::try_from("capsule-protocol").expect("ordinary");
    capsule_protocol_values_enabled(headers.get_all(&name))
}

fn capsule_protocol_values_enabled<'a>(mut values: impl Iterator<Item = &'a HeaderValue>) -> bool {
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    parse_item(value.as_bytes()).is_ok_and(|item| matches!(item.bare_item, BareItem::Boolean(true)))
}

/// Iterate valid header names nominated by all parseable `Connection` field values.
pub fn connection_nominated_header_names(
    headers: &impl OrdinaryHeaderMut,
) -> impl Iterator<Item = HeaderName> + '_ {
    static NAME: std::sync::LazyLock<OrdinaryHeaderName> =
        std::sync::LazyLock::new(|| OrdinaryHeaderName::try_from(CONNECTION).expect("ordinary"));
    qpx_core::http_token::value_members(headers.ordinary_values(&NAME))
        .filter(|token| !token.is_empty())
        .filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
}

pub fn sanitize_hop_by_hop_headers(headers: &mut impl FinalizationHeaders, preserve_upgrade: bool) {
    let connection = OrdinaryHeaderName::try_from(CONNECTION).expect("ordinary");
    let upgrade = OrdinaryHeaderName::try_from("upgrade").expect("ordinary");
    let connection_present = headers.ordinary_values(&connection).next().is_some();
    let upgrade_present = headers.ordinary_values(&upgrade).next().is_some();
    let mut well_known_present = 0_u8;
    for (index, name) in WELL_KNOWN_HOP_HEADERS.iter().enumerate() {
        let name = OrdinaryHeaderName::try_from(name.clone()).expect("ordinary");
        if headers.ordinary_values(&name).next().is_some() {
            well_known_present |= 1 << index;
        }
    }
    if !connection_present && !upgrade_present && well_known_present == 0 {
        return;
    }
    let mut keep_upgrade = false;
    let mut extension_headers = Vec::new();

    if connection_present {
        for name in connection_nominated_header_names(headers) {
            let token = name.as_str();
            if token.eq_ignore_ascii_case("upgrade") {
                keep_upgrade |= preserve_upgrade;
            } else if !is_well_known_hop_token(token) {
                extension_headers.push(name);
            }
        }
    }

    for name in extension_headers {
        if name == CONTENT_LENGTH {
            headers.remove_content_length();
        } else {
            headers.ordinary_remove(&OrdinaryHeaderName::try_from(name).expect("ordinary"));
        }
    }

    for (index, header) in WELL_KNOWN_HOP_HEADERS.iter().enumerate() {
        if well_known_present & (1 << index) != 0 {
            headers
                .ordinary_remove(&OrdinaryHeaderName::try_from(header.clone()).expect("ordinary"));
        }
    }

    if preserve_upgrade && keep_upgrade {
        headers.ordinary_insert(connection.clone(), HeaderValue::from_static("upgrade"));
    } else {
        if connection_present {
            headers.ordinary_remove(&connection);
        }
        if upgrade_present {
            headers.ordinary_remove(&upgrade);
        }
    }
}

/// Consume request hop fields without projecting its encapsulated map.
pub fn sanitize_request_hop_by_hop_headers(headers: &mut Headers, preserve_upgrade: bool) {
    let connection = OrdinaryHeaderName::try_from(CONNECTION).expect("ordinary field");
    let mut keep_upgrade = false;
    let names: Vec<_> = headers
        .get_all(&connection)
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .filter_map(|token| HeaderName::from_bytes(token.as_bytes()).ok())
        .filter(|name| {
            if name == "upgrade" {
                keep_upgrade |= preserve_upgrade;
                false
            } else {
                !is_well_known_hop_token(name.as_str())
            }
        })
        .collect();
    for name in names {
        if name == CONTENT_LENGTH {
            headers.remove_content_length();
        } else if let Ok(name) = OrdinaryHeaderName::try_from(name) {
            headers.remove(&name);
        }
    }
    for name in &WELL_KNOWN_HOP_HEADERS {
        headers.remove(&OrdinaryHeaderName::try_from(name.clone()).expect("ordinary field"));
    }
    if preserve_upgrade && keep_upgrade {
        headers.insert(connection, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(&connection);
        headers.remove(&OrdinaryHeaderName::try_from("upgrade").expect("ordinary field"));
    }
}

fn is_well_known_hop_token(token: &str) -> bool {
    token.eq_ignore_ascii_case("connection")
        || token.eq_ignore_ascii_case("keep-alive")
        || token.eq_ignore_ascii_case("proxy-authenticate")
        || token.eq_ignore_ascii_case("proxy-authentication-info")
        || token.eq_ignore_ascii_case("proxy-authorization")
        || token.eq_ignore_ascii_case("proxy-connection")
        || token.eq_ignore_ascii_case("te")
        || token.eq_ignore_ascii_case("trailer")
        || token.eq_ignore_ascii_case("transfer-encoding")
}

pub fn append_via_for_version(
    headers: &mut impl OrdinaryHeaderMut,
    version: Version,
    proxy_name: &str,
) {
    if let Some(value) = via_header_value(version, proxy_name) {
        headers.ordinary_append(OrdinaryHeaderName::try_from(VIA).expect("ordinary"), value);
    }
}

pub fn via_header_value(version: Version, proxy_name: &str) -> Option<HeaderValue> {
    CACHED_VIA_VALUES.with_borrow_mut(|cached| {
        if let Some(index) = cached
            .iter()
            .position(|entry| entry.version == version && entry.proxy_name == proxy_name)
        {
            let value = cached[index].value.clone();
            let last = cached.len() - 1;
            if index != last {
                cached.swap(index, last);
            }
            return Some(value);
        }
        let value =
            HeaderValue::from_str(&format!("{} {}", via_version_token(version), proxy_name))
                .ok()?;
        if cached.len() == MAX_CACHED_VIA_VALUES {
            cached.remove(0);
        }
        cached.push(CachedViaValue {
            version,
            proxy_name: proxy_name.to_string(),
            value: value.clone(),
        });
        Some(value)
    })
}

const MAX_CACHED_VIA_VALUES: usize = 16;

struct CachedViaValue {
    version: Version,
    proxy_name: String,
    value: HeaderValue,
}

thread_local! {
    static CACHED_VIA_VALUES: RefCell<Vec<CachedViaValue>> = const {
        RefCell::new(Vec::new())
    };
}

pub fn sync_host_header_from_absolute_target(
    headers: &mut Headers,
    target: &http::Uri,
) -> Result<(), InvalidOrdinaryHeaderName> {
    if let Some(authority) = target.authority()
        && let Ok(value) = HeaderValue::from_str(authority.as_str())
    {
        let host = OrdinaryHeaderName::try_from(HOST.clone())?;
        headers.insert(host, value);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestValidationError {
    MultipleHostHeaders,
    EmptyHostHeader,
    InvalidHostHeader,
    MissingHost,
    MissingConnectAuthority,
    InvalidConnectTarget,
    InvalidRequestTarget,
    HostAuthorityMismatch,
    InvalidContentLength,
    BothTransferEncodingAndContentLength,
    InvalidTransferEncoding,
    UpgradeWithContentLength,
    InvalidH2H3ConnectionHeader,
    InvalidH2H3TeHeader,
    InvalidExpectHeader,
    InvalidTrailerField,
}

impl fmt::Display for RequestValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MultipleHostHeaders => "multiple Host headers are not allowed",
            Self::EmptyHostHeader => "Host header must not be empty",
            Self::InvalidHostHeader => "invalid Host header",
            Self::MissingHost => "missing Host/authority",
            Self::MissingConnectAuthority => "CONNECT requires authority-form target",
            Self::InvalidConnectTarget => "invalid CONNECT authority-form target",
            Self::InvalidRequestTarget => "invalid request target form",
            Self::HostAuthorityMismatch => "Host header does not match request authority",
            Self::InvalidContentLength => "invalid Content-Length",
            Self::BothTransferEncodingAndContentLength => {
                "request must not contain both Transfer-Encoding and Content-Length"
            }
            Self::InvalidTransferEncoding => "invalid Transfer-Encoding",
            Self::UpgradeWithContentLength => {
                "request must not contain both Upgrade and Content-Length"
            }
            Self::InvalidH2H3ConnectionHeader => {
                "HTTP/2 and HTTP/3 requests must not contain connection-specific headers"
            }
            Self::InvalidH2H3TeHeader => "HTTP/2 and HTTP/3 requests may only use TE: trailers",
            Self::InvalidExpectHeader => "invalid Expect header",
            Self::InvalidTrailerField => "invalid trailer field",
        };
        f.write_str(message)
    }
}

impl RequestValidationError {
    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::InvalidExpectHeader => StatusCode::EXPECTATION_FAILED,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIncomingRequest {
    authority: Option<http::uri::Authority>,
}

impl ValidatedIncomingRequest {
    pub fn authority(&self) -> Option<&http::uri::Authority> {
        self.authority.as_ref()
    }

    pub fn into_authority(self) -> Option<http::uri::Authority> {
        self.authority
    }
}

pub fn validate_incoming_request<B>(req: &OwnerRequest<B>) -> Result<(), RequestValidationError> {
    validate_incoming_request_with_metadata(req).map(|_| ())
}

/// Returns true when an ordinary HTTP/2 retrieval request is valid without
/// parsing any field values or rebuilding its already parsed URI authority.
///
/// This is deliberately a sufficient, not exhaustive, predicate. Requests
/// outside this narrow shape must use [`validate_incoming_request_with_metadata`].
#[inline]
pub fn is_intrinsically_valid_common_h2_request<B>(req: &OwnerRequest<B>) -> bool {
    if req.version() != Version::HTTP_2 || !matches!(*req.method(), Method::GET | Method::HEAD) {
        return false;
    }
    if req.headers().contains_content_length()
        || req.headers().iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "host"
                    | "transfer-encoding"
                    | "expect"
                    | "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "upgrade"
                    | "te"
            )
        })
    {
        return false;
    }
    let Some(authority) = req.uri().authority() else {
        return false;
    };
    req.uri().scheme().is_some()
        && !authority.host().is_empty()
        && !authority.as_str().contains('@')
        && !(super::address::has_explicit_port(authority.as_str())
            && authority.port_u16().is_none())
        && req.uri().path().starts_with('/')
}

/// Validate and resolve request authority without applying application policy (for
/// example, Expect handling). Host names are compared case-insensitively and
/// omitted ports use the scheme default, as in full request validation.
///
/// HTTP(S) requires an authority or Host. Every supplied value must be nonempty
/// and valid, and Host must agree with the URI authority when both are present.
/// The URI authority takes precedence; otherwise the validated Host is returned.
pub fn resolve_request_authority(
    headers: &Headers,
    authority: Option<&http::uri::Authority>,
    scheme: Option<&str>,
) -> Result<Option<http::uri::Authority>, RequestValidationError> {
    let host = parse_host_header(headers)?;
    let authority = authority
        .map(|authority| {
            authority_parts_from_uri(authority).ok_or(RequestValidationError::InvalidRequestTarget)
        })
        .transpose()?;
    if let (Some(host), Some(authority)) = (host.as_ref(), authority.as_ref())
        && !authority_parts_equivalent(host, authority, scheme)
    {
        return Err(RequestValidationError::HostAuthorityMismatch);
    }
    let resolved = authority.or(host).map(|parts| parts.authority);
    if resolved.is_none() && matches!(scheme, Some("http" | "https")) {
        return Err(RequestValidationError::MissingHost);
    }
    Ok(resolved)
}

/// Parse a single Host authority using the same validation as incoming requests.
/// Surrounding whitespace is trimmed; empty or invalid authorities are rejected.
pub fn parse_host_authority(input: &str) -> Option<http::uri::Authority> {
    parse_authority_parts(input).map(|parts| parts.authority)
}

fn parse_host_header(headers: &Headers) -> Result<Option<AuthorityParts>, RequestValidationError> {
    let host_name = OrdinaryHeaderName::try_from(HOST).expect("Host is ordinary");
    let mut host_values = headers.get_all(&host_name);
    let host_value = host_values.next();
    if host_values.next().is_some() {
        return Err(RequestValidationError::MultipleHostHeaders);
    }
    if let Some(value) = host_value {
        let raw = value
            .to_str()
            .map_err(|_| RequestValidationError::InvalidHostHeader)?
            .trim();
        if raw.is_empty() {
            return Err(RequestValidationError::EmptyHostHeader);
        }
        Ok(Some(
            parse_authority_parts(raw).ok_or(RequestValidationError::InvalidHostHeader)?,
        ))
    } else {
        Ok(None)
    }
}

pub fn validate_incoming_request_with_metadata<B>(
    req: &OwnerRequest<B>,
) -> Result<ValidatedIncomingRequest, RequestValidationError> {
    validate_request_body_length_headers(req.version(), req.headers())?;
    validate_expect_header(req.headers())?;
    validate_h2_h3_request_headers(req.version(), req.headers())?;
    let is_h2_extended_connect = req.version() == Version::HTTP_2
        && req.method() == Method::CONNECT
        && req.extensions().get::<h2::ext::Protocol>().is_some();

    let host = parse_host_header(req.headers())?;

    let uri_authority = req.uri().authority();
    let mut parsed_uri_authority = None;
    if req.method() == Method::CONNECT {
        let Some(authority) = uri_authority else {
            return Err(RequestValidationError::MissingConnectAuthority);
        };
        let connect_authority = authority_parts_from_uri(authority)
            .ok_or(RequestValidationError::InvalidConnectTarget)?;
        let valid_connect_target = if is_h2_extended_connect {
            req.uri().scheme().is_some() && req.uri().path_and_query().is_some()
        } else {
            connect_authority.port.is_some()
                && req.uri().scheme().is_none()
                && req.uri().path_and_query().is_none()
        };
        if !valid_connect_target {
            return Err(RequestValidationError::InvalidConnectTarget);
        }
        parsed_uri_authority = Some(connect_authority);
    } else {
        if req.uri().scheme().is_none() && uri_authority.is_some() {
            return Err(RequestValidationError::InvalidRequestTarget);
        }
        if let Some(authority) = uri_authority {
            parsed_uri_authority = Some(
                authority_parts_from_uri(authority)
                    .ok_or(RequestValidationError::InvalidRequestTarget)?,
            );
        }
        let path = req.uri().path();
        if path == "*" && req.method() != Method::OPTIONS {
            return Err(RequestValidationError::InvalidRequestTarget);
        }
        if req.uri().scheme().is_none()
            && uri_authority.is_none()
            && path != "*"
            && !path.starts_with('/')
        {
            return Err(RequestValidationError::InvalidRequestTarget);
        }
    }

    if req.version() == Version::HTTP_11 && host.is_none() {
        return Err(RequestValidationError::MissingHost);
    }
    if host.is_none()
        && uri_authority.is_none()
        && req.version() != Version::HTTP_10
        && req.version() != Version::HTTP_09
    {
        return Err(RequestValidationError::MissingHost);
    }

    // RFC 9112 Section 3.2.2: for HTTP/1 absolute-form, the target URI
    // authority replaces Host; do not reject a request based on the ignored Host value.
    let http1_absolute_form = matches!(req.version(), Version::HTTP_10 | Version::HTTP_11)
        && req.method() != Method::CONNECT
        && req.uri().scheme().is_some()
        && uri_authority.is_some();
    if !http1_absolute_form
        && let (Some(host), Some(authority)) = (host.as_ref(), parsed_uri_authority.as_ref())
        && !authority_parts_equivalent(host, authority, req.uri().scheme_str())
    {
        return Err(RequestValidationError::HostAuthorityMismatch);
    }

    Ok(ValidatedIncomingRequest {
        authority: parsed_uri_authority.or(host).map(|parts| parts.authority),
    })
}

pub fn validate_request_trailers(trailers: &HeaderMap) -> Result<(), RequestValidationError> {
    // RFC 9110 Section 6.5.1: only fields explicitly defined as safe-in-trailers are allowed.
    // As an intermediary, we at least reject known-framing/routing/auth/content-format fields.
    // (Header values are already validated by HeaderMap construction.)
    if trailers.keys().any(is_prohibited_trailer_name) {
        return Err(RequestValidationError::InvalidTrailerField);
    }
    Ok(())
}

pub fn sanitize_response_trailers(trailers: &mut HeaderMap) -> usize {
    let mut removed = Vec::new();
    for name in trailers.keys() {
        if is_prohibited_trailer_name(name) {
            removed.push(name.clone());
        }
    }
    for name in removed.iter() {
        trailers.remove(name);
    }
    removed.len()
}

/// Whether a trailer field name is prohibited by the shared HTTP trailer policy.
///
/// The `HeaderName` input is already lowercase, so this is the narrow owner-side
/// predicate reused by request validation and response sanitization.
pub fn is_prohibited_trailer_name(name: &HeaderName) -> bool {
    is_prohibited_trailer_field(name.as_str())
}

fn is_prohibited_trailer_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if is_hop_by_hop_header_name(lower.as_str()) {
        return true;
    }
    matches!(
        lower.as_str(),
        // Message framing / routing
        "content-length"
            | "host"
            // Authentication
            | "authorization"
            | "www-authenticate"
            | "authentication-info"
            | "cookie"
            | "set-cookie"
            // Request modifiers / response controls
            | "expect"
            | "range"
            | "if-match"
            | "if-none-match"
            | "if-modified-since"
            | "if-unmodified-since"
            | "if-range"
            | "max-forwards"
            | "cache-control"
            | "expires"
            | "pragma"
            | "age"
            // Content format / interpretation
            | "content-type"
            | "content-encoding"
            | "content-language"
            | "content-location"
            | "content-range"
    )
}

#[cfg(all(
    feature = "http3",
    feature = "http3-backend-h3",
    not(feature = "http3-backend-qpx")
))]
pub fn validate_h2_h3_connect_headers(headers: &Headers) -> Result<(), RequestValidationError> {
    validate_request_body_length_headers(Version::HTTP_3, headers)?;
    validate_h2_h3_request_headers(Version::HTTP_3, headers)
}

pub fn validate_h2_h3_request_headers(
    version: Version,
    headers: &Headers,
) -> Result<(), RequestValidationError> {
    if version != Version::HTTP_2 && version != Version::HTTP_3 {
        return Ok(());
    }

    if headers.iter().any(|(name, _)| {
        matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "keep-alive" | "upgrade" | "transfer-encoding"
        )
    }) {
        return Err(RequestValidationError::InvalidH2H3ConnectionHeader);
    }

    let te_name = OrdinaryHeaderName::try_from("te").expect("TE is ordinary");
    for value in headers.get_all(&te_name) {
        let raw = value
            .to_str()
            .map_err(|_| RequestValidationError::InvalidH2H3TeHeader)?;
        let mut saw_token = false;
        for token in raw.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            saw_token = true;
            if !token.eq_ignore_ascii_case("trailers") {
                return Err(RequestValidationError::InvalidH2H3TeHeader);
            }
        }
        if !saw_token {
            return Err(RequestValidationError::InvalidH2H3TeHeader);
        }
    }

    Ok(())
}

/// Whether the response status prevents an HTTP message body.
///
/// `allow_switching_protocols` preserves the existing upgrade behavior for a
/// `101 Switching Protocols` response. Request-method and CONNECT rules are
/// intentionally left to the caller.
pub fn response_status_has_no_body(status: StatusCode, allow_switching_protocols: bool) -> bool {
    (status.is_informational()
        && !(allow_switching_protocols && status == StatusCode::SWITCHING_PROTOCOLS))
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::RESET_CONTENT
        || status == StatusCode::NOT_MODIFIED
}

/// Whether HTTP forbids a Content-Length field for this response status.
///
/// This is narrower than [`response_status_has_no_body`]: HEAD and 304 may
/// carry the corresponding representation length, while 1xx and 204 may not.
pub fn response_status_forbids_content_length(status: StatusCode) -> bool {
    status.is_informational() || status == StatusCode::NO_CONTENT
}

pub fn normalize_response_for_request<R: FinalizeResponse>(
    request_method: &Method,
    response: &mut R,
) -> bool {
    normalize_response_for_request_with_options(request_method, response, false)
}

pub fn normalize_response_for_request_with_options<R: FinalizeResponse>(
    request_method: &Method,
    response: &mut R,
    allow_switching_protocols: bool,
) -> bool {
    let status = response.status();
    if status.is_informational() && response_status_has_no_body(status, allow_switching_protocols) {
        *response.status_mut() = StatusCode::BAD_GATEWAY;
        *response.body_mut() = R::Body::default();
        strip_message_body_headers(response.headers_mut());
        return true;
    }
    let no_body = request_method == Method::HEAD
        || response_status_has_no_body(status, allow_switching_protocols)
        || (request_method == Method::CONNECT && status.is_success());
    let content_length_forbidden = response_status_forbids_content_length(status);
    if no_body {
        *response.body_mut() = R::Body::default();
        if (request_method == Method::HEAD || status == StatusCode::NOT_MODIFIED)
            && !content_length_forbidden
        {
            // HEAD and 304 responses may carry the length of the corresponding
            // representation even though this message has no body.
            strip_message_body_framing_headers(response.headers_mut());
        } else {
            strip_message_body_headers(response.headers_mut());
        }
    } else if content_length_forbidden {
        // A permitted 101 upgrade still cannot carry message framing headers.
        strip_message_body_headers(response.headers_mut());
    }
    no_body
}

pub fn strip_message_body_headers(headers: &mut impl FinalizationHeaders) {
    headers.remove_content_length();
    strip_message_body_framing_headers(headers);
}

pub fn strip_message_body_framing_headers(headers: &mut impl OrdinaryHeaderMut) {
    headers.ordinary_remove(&OrdinaryHeaderName::try_from(TRANSFER_ENCODING).expect("ordinary"));
    headers.ordinary_remove(&OrdinaryHeaderName::try_from(TRAILER).expect("ordinary"));
}

pub fn sanitize_interim_response_headers(headers: &mut HeaderMap) {
    sanitize_hop_by_hop_headers(headers, false);
    strip_message_body_headers(headers);
}

pub fn is_hop_by_hop_header_name(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "proxy-authentication-info"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn via_version_token(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2",
        Version::HTTP_3 => "3",
        _ => "1.1",
    }
}

fn authority_parts_equivalent(
    host: &AuthorityParts,
    auth: &AuthorityParts,
    scheme: Option<&str>,
) -> bool {
    if !host.host().eq_ignore_ascii_case(auth.host()) {
        return false;
    }
    if host.port == auth.port {
        return true;
    }
    let default_port = scheme.and_then(default_port_for_scheme);
    match (host.port, auth.port, default_port) {
        (Some(left), None, Some(default)) if left == default => true,
        (None, Some(right), Some(default)) if right == default => true,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthorityParts {
    authority: http::uri::Authority,
    port: Option<u16>,
}

impl AuthorityParts {
    fn host(&self) -> &str {
        self.authority.host()
    }
}

fn parse_authority_parts(input: &str) -> Option<AuthorityParts> {
    let input = input.trim();
    if input.is_empty() || input.contains('@') {
        return None;
    }
    let authority = input.parse::<http::uri::Authority>().ok()?;
    if authority.host().is_empty() {
        return None;
    }
    let port = authority.port_u16();
    // `port_u16` reports an explicit invalid port the same way as an omitted
    // one; an explicit port must parse to be a validated authority.
    if super::address::has_explicit_port(input) && port.is_none() {
        return None;
    }
    Some(AuthorityParts { authority, port })
}

fn authority_parts_from_uri(authority: &http::uri::Authority) -> Option<AuthorityParts> {
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return None;
    }
    let port = authority.port_u16();
    if super::address::has_explicit_port(authority.as_str()) && port.is_none() {
        return None;
    }
    Some(AuthorityParts {
        authority: authority.clone(),
        port,
    })
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        "ws" => Some(80),
        "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

fn validate_request_body_length_headers(
    version: Version,
    headers: &Headers,
) -> Result<(), RequestValidationError> {
    let transfer_encoding =
        OrdinaryHeaderName::try_from(TRANSFER_ENCODING).expect("Transfer-Encoding is ordinary");
    let parsed_content_length = headers
        .declared_content_length()
        .map_err(|_| RequestValidationError::InvalidContentLength)?;

    if parsed_content_length.is_some() && headers.contains_key(&transfer_encoding) {
        return Err(RequestValidationError::BothTransferEncodingAndContentLength);
    }

    // H1-only framing rules (RFC 9112 section 6.1; CVE-2026-58055 edge mitigation).
    // H2/H3 keep their existing connection-header/TE validation below, and H2
    // extended CONNECT / WebTransport never carry a plain Upgrade header.
    if version != Version::HTTP_2 && version != Version::HTTP_3 {
        if headers.contains_key(&transfer_encoding) {
            let mut codings: Vec<String> = Vec::new();
            for value in headers.get_all(&transfer_encoding) {
                let raw = value
                    .to_str()
                    .map_err(|_| RequestValidationError::InvalidTransferEncoding)?;
                for token in raw.split(',') {
                    let token = token.trim();
                    if token.is_empty() {
                        continue;
                    }
                    codings.push(token.to_ascii_lowercase());
                }
            }
            // RFC 9112 section 6.1 requires "chunked" to be the final coding and
            // forbids applying it more than once. A proxy that forwards a head
            // applying it twice (or ignoring trailing codings) creates a CL/TE
            // desync with the next hop, so reject both cases with 400.
            let chunked_codings = codings.iter().filter(|coding| *coding == "chunked").count();
            match codings.last() {
                Some(last) if last == "chunked" && chunked_codings == 1 => {}
                _ => return Err(RequestValidationError::InvalidTransferEncoding),
            }
        }
        if parsed_content_length.is_some()
            && headers.contains_key(
                &OrdinaryHeaderName::try_from("upgrade").expect("Upgrade is ordinary"),
            )
        {
            return Err(RequestValidationError::UpgradeWithContentLength);
        }
    }
    Ok(())
}

pub fn validate_expect_header(headers: &Headers) -> Result<(), RequestValidationError> {
    let expect_name = OrdinaryHeaderName::try_from(EXPECT).expect("Expect is ordinary");
    let mut saw_expect = false;
    for value in headers.get_all(&expect_name) {
        let raw = value
            .to_str()
            .map_err(|_| RequestValidationError::InvalidExpectHeader)?;
        for token in raw.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            saw_expect = true;
            if !token.eq_ignore_ascii_case("100-continue") {
                return Err(RequestValidationError::InvalidExpectHeader);
            }
        }
    }
    if headers.contains_key(&expect_name) && !saw_expect {
        return Err(RequestValidationError::InvalidExpectHeader);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
