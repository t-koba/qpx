//! HTTP request validation, response normalization, and header/field semantics.
mod hop_by_hop;
pub use hop_by_hop::*;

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

pub(super) static WELL_KNOWN_HOP_HEADERS: [HeaderName; 8] = [
    HeaderName::from_static("proxy-connection"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authentication-info"),
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
];

/// Aggregate allowance for 1xx heads retained until the final response.
/// Streamed heads need no reservation; the final head has its own limit.
pub struct InterimHeadBudget(pub usize);

impl InterimHeadBudget {
    /// Account for a complete HTTP/1 head, including its status line.
    pub fn charge_bytes(&mut self, bytes: usize) -> anyhow::Result<()> {
        self.0 = self.0.checked_sub(bytes).ok_or_else(|| {
            anyhow::anyhow!("buffered informational responses exceed header limit")
        })?;
        Ok(())
    }

    /// HTTP/2 and HTTP/3 use decoded field section sizes, including :status
    /// and 32 bytes per field (RFC 9113 §6.5.2 and RFC 9114 §4.2.2).
    pub fn charge_fields(&mut self, headers: &HeaderMap) -> anyhow::Result<()> {
        const OVERHEAD: usize = 32;
        self.charge_bytes(OVERHEAD + b":status".len() + 3)?;
        for (name, value) in headers {
            self.charge_bytes(OVERHEAD + name.as_str().len() + value.as_bytes().len())?;
        }
        Ok(())
    }
}

/// Validates that `status` is an HTTP status code in the 100..=599 range,
/// naming `context` in the error when it is not.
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
/// absent or unusable. The replacement is lazy and only computed when needed;
/// invalid field names and replacement values are returned as errors.
pub fn ensure_date_header(
    headers: &mut impl OrdinaryHeaderMut,
    replacement: impl FnOnce() -> Result<HeaderValue, http::header::InvalidHeaderValue>,
    replace_invalid: bool,
) -> anyhow::Result<()> {
    let date_field = OrdinaryHeaderName::try_from(DATE)?;
    let needs_replacement = {
        let mut values = headers.ordinary_values(&date_field);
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
        headers.ordinary_insert(date_field, replacement()?);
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

/// Whether an owner-side request enables Capsule-Protocol (RFC 9297 §3.4).
///
/// Applies the same rules as [`capsule_protocol_enabled`]: exactly one field
/// occurrence parsing as the Structured Field Boolean `true`.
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

/// Replaces the `Host` field with the authority of an absolute-form request
/// target, when the target carries one that encodes as a field value.
///
/// Fails only when `Host` cannot be addressed as an ordinary field name.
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
/// Reasons an incoming request or trailer set fails HTTP validation.
pub enum RequestValidationError {
    /// More than one `Host` field was received.
    MultipleHostHeaders,
    /// The `Host` field is empty after trimming whitespace.
    EmptyHostHeader,
    /// The `Host` field is not a valid authority.
    InvalidHostHeader,
    /// The request carries neither a URI authority nor a `Host` field where HTTP requires one.
    MissingHost,
    /// A CONNECT request has no authority-form target.
    MissingConnectAuthority,
    /// A CONNECT target is not valid authority-form (or extended CONNECT form).
    InvalidConnectTarget,
    /// The request target has a form forbidden for the method or version.
    InvalidRequestTarget,
    /// The `Host` field disagrees with the request URI authority.
    HostAuthorityMismatch,
    /// A `Content-Length` field is malformed or has conflicting values.
    InvalidContentLength,
    /// The request contains both `Transfer-Encoding` and `Content-Length`.
    BothTransferEncodingAndContentLength,
    /// `Transfer-Encoding` is not a valid HTTP/1 coding list ending in a single `chunked`.
    InvalidTransferEncoding,
    /// An HTTP/1 request combines `Upgrade` with `Content-Length`.
    UpgradeWithContentLength,
    /// An HTTP/2 or HTTP/3 request contains a connection-specific field.
    InvalidH2H3ConnectionHeader,
    /// An HTTP/2 or HTTP/3 `TE` field contains anything other than `trailers`.
    InvalidH2H3TeHeader,
    /// The `Expect` field is empty or contains a token other than `100-continue`.
    InvalidExpectHeader,
    /// A trailer field name is prohibited in trailers.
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
    /// Returns the response status for this failure: 417 for a bad `Expect`
    /// field, 400 otherwise.
    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::InvalidExpectHeader => StatusCode::EXPECTATION_FAILED,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// An incoming request that passed validation, carrying its resolved authority.
pub struct ValidatedIncomingRequest {
    authority: Option<http::uri::Authority>,
}

impl ValidatedIncomingRequest {
    /// Returns the resolved request authority, if any.
    pub fn authority(&self) -> Option<&http::uri::Authority> {
        self.authority.as_ref()
    }

    /// Consumes the validated request and returns the resolved authority.
    pub fn into_authority(self) -> Option<http::uri::Authority> {
        self.authority
    }
}

/// Validates an incoming request and discards the resolved authority.
///
/// Equivalent to [`validate_incoming_request_with_metadata`] followed by
/// dropping its result.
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

/// Validates an incoming request and returns its resolved authority.
///
/// Rejects malformed framing (Content-Length, Transfer-Encoding, Upgrade),
/// invalid `Expect`, connection-specific or misplaced `TE` fields in
/// HTTP/2–HTTP/3, invalid request targets, and missing or conflicting
/// `Host`/authority. For HTTP/1 absolute-form requests the target authority
/// replaces `Host`.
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

/// Rejects trailers containing any field name prohibited in trailers
/// (hop-by-hop, framing, routing, authentication, request modifiers and
/// content metadata fields).
pub fn validate_request_trailers(trailers: &HeaderMap) -> Result<(), RequestValidationError> {
    // RFC 9110 Section 6.5.1: only fields explicitly defined as safe-in-trailers are allowed.
    // As an intermediary, we at least reject known-framing/routing/auth/content-format fields.
    // (Header values are already validated by HeaderMap construction.)
    if trailers.keys().any(is_prohibited_trailer_name) {
        return Err(RequestValidationError::InvalidTrailerField);
    }
    Ok(())
}

/// Removes prohibited field names from response trailers and returns the
/// number of field lines removed.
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

/// RFC 9113 §8.2.3 and RFC 9114 §4.2.1: delimit field lines, even empty ones.
pub fn join_cookie_fields(headers: &mut HeaderMap) -> Result<(), http::header::InvalidHeaderValue> {
    use http::header::COOKIE;
    let mut values = headers.get_all(COOKIE).iter();
    let (Some(first), Some(second)) = (values.next(), values.next()) else {
        return Ok(());
    };
    let mut bytes = first.as_bytes().to_vec();
    let mut sensitive = first.is_sensitive();
    for value in std::iter::once(second).chain(values) {
        bytes.extend_from_slice(b"; ");
        bytes.extend_from_slice(value.as_bytes());
        sensitive |= value.is_sensitive();
    }
    let mut merged = HeaderValue::from_maybe_shared(bytes::Bytes::from(bytes))?;
    merged.set_sensitive(sensitive);
    headers.insert(COOKIE, merged);
    Ok(())
}

/// Whether a trailer field name is prohibited by the shared HTTP trailer policy.
///
/// The `HeaderName` input is already lowercase, so this is the narrow owner-side
/// predicate reused by request validation and response sanitization.
pub fn is_prohibited_trailer_name(name: &HeaderName) -> bool {
    if is_hop_by_hop_header_name(name.as_str()) {
        return true;
    }
    matches!(
        name.as_str(),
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

/// Applies RFC 9113 §8.2.2 and RFC 9114 §4.2 constraints for HTTP/2 and
/// HTTP/3: rejects connection-specific fields and any `TE` value other than
/// `trailers`. Other protocol versions are accepted unchanged.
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

/// Outgoing HTTP/3 framing. Only Body counts DATA against the declared
/// length; a HEAD or 304 length describes a different response (RFC 9110 §8.6).
pub enum H3ResponseFraming {
    /// The response streams DATA subject to the declared Content-Length, if any.
    Body(Option<u64>),
    /// The response sends no DATA but may advertise the representation length
    /// (HEAD and 304 responses).
    NoBody(Option<u64>),
    /// A successful CONNECT response tunnelling unbounded DATA.
    Tunnel,
}

/// Apply the same framing to the proxy's streaming plan and the wire head.
pub fn prepare_h3_response_framing(
    method: &Method,
    status: StatusCode,
    headers: &mut HeaderMap,
) -> H3ResponseFraming {
    // RFC 9114 §4.4: every successful CONNECT carries unbounded tunnel DATA.
    if method == Method::CONNECT && status.is_success() {
        strip_message_body_headers(headers);
        return H3ResponseFraming::Tunnel;
    }
    if response_status_forbids_content_length(status) || status == StatusCode::RESET_CONTENT {
        strip_message_body_headers(headers);
        return H3ResponseFraming::NoBody(None);
    }
    let length = match qpx_core::http_content_length::declared_content_length(headers) {
        Ok(Some(length)) => {
            headers.insert(
                CONTENT_LENGTH,
                qpx_core::http_content_length::canonical_content_length_value(length),
            );
            Some(length)
        }
        Ok(None) => None,
        Err(_) => {
            headers.remove(CONTENT_LENGTH);
            None
        }
    };
    if method == Method::HEAD || status == StatusCode::NOT_MODIFIED {
        strip_message_body_framing_headers(headers);
        H3ResponseFraming::NoBody(length)
    } else {
        H3ResponseFraming::Body(length)
    }
}

/// Normalizes a response for the request method and status, clearing bodies
/// and body-framing fields that HTTP forbids, and returns whether the response
/// has no body.
///
/// Informational responses (including 101 Switching Protocols) are replaced
/// with 502 Bad Gateway. Equivalent to
/// [`normalize_response_for_request_with_options`] with
/// `allow_switching_protocols = false`.
pub fn normalize_response_for_request<R: FinalizeResponse>(
    request_method: &Method,
    response: &mut R,
) -> bool {
    normalize_response_for_request_with_options(request_method, response, false)
}

/// Normalizes a response with an explicit `allow_switching_protocols` policy.
///
/// Informational responses that cannot carry a body (every 1xx other than an
/// allowed 101) are replaced with 502 Bad Gateway and reported as bodyless.
/// HEAD, 204/205/304, and successful CONNECT responses lose their body;
/// HEAD and 304 keep `Content-Length` while losing framing fields, while
/// bodyless statuses that forbid `Content-Length` lose all body headers.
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

/// Removes `Content-Length`, `Transfer-Encoding` and `Trailer` fields.
pub fn strip_message_body_headers(headers: &mut impl FinalizationHeaders) {
    headers.remove_content_length();
    strip_message_body_framing_headers(headers);
}

/// Removes `Transfer-Encoding` and `Trailer` fields.
pub fn strip_message_body_framing_headers(headers: &mut impl OrdinaryHeaderMut) {
    headers.ordinary_remove(&OrdinaryHeaderName::try_from(TRANSFER_ENCODING).expect("ordinary"));
    headers.ordinary_remove(&OrdinaryHeaderName::try_from(TRAILER).expect("ordinary"));
}

/// Sanitizes headers of a buffered 1xx interim response: removes hop-by-hop
/// fields without preserving `Upgrade`, then strips message body headers.
pub fn sanitize_interim_response_headers(headers: &mut HeaderMap) {
    sanitize_hop_by_hop_headers(headers, false);
    strip_message_body_headers(headers);
}

/// Whether `name` is a well-known hop-by-hop field name, including
/// `Connection`, `Upgrade` and `Trailer`.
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
    // extended CONNECT never carries a plain Upgrade header.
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

/// Validates the `Expect` field: rejects non-ASCII values and every token
/// other than `100-continue`, including a present field with no tokens.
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
