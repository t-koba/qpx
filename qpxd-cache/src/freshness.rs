use super::types::{
    ByteRangeSpec, CachedResponseEnvelope, IfRangeCondition, RequestDirectives, ResponseDirectives,
};
use http::header::{AGE, DATE, EXPIRES};
use hyper::StatusCode;
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::{Headers as OwnedHeaders, OrdinaryHeaderName};

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}

pub fn current_age_secs(envelope: &CachedResponseEnvelope, now_ms: u64) -> u64 {
    let resident_ms = now_ms.saturating_sub(envelope.stored_at_ms);
    envelope.initial_age_secs.saturating_add(resident_ms / 1000)
}

/// A delta-seconds token classified per RFC 9111 §1.2.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaSeconds {
    /// A well-formed decimal that fits in `u64`.
    Value(u64),
    /// Well-formed decimal digits too large for `u64`; must saturate.
    Overflow,
    /// Not a delta-seconds value; each caller keeps its own absence policy.
    Malformed,
}

/// Shared owner for delta-seconds parsing, used by both `Age` and the
/// `Cache-Control` numeric directives. RFC 9111 §1.2.2 defines the grammar as
/// `1*DIGIT`; trim only HTTP OWS around the field value and keep malformed
/// tokens distinct from overflowing digit-only values for conservative callers.
pub fn parse_delta_seconds(value: &str) -> DeltaSeconds {
    let value = value.trim_matches(|ch| matches!(ch, ' ' | '\t'));
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return DeltaSeconds::Malformed;
    }
    match value.parse::<u64>() {
        Ok(seconds) => DeltaSeconds::Value(seconds),
        Err(_) => DeltaSeconds::Overflow,
    }
}

/// `Age` policy: invalid or overflowing delta-seconds must not imply youth.
fn parse_age_delta_seconds(value: &str) -> u64 {
    match parse_delta_seconds(value) {
        DeltaSeconds::Value(seconds) => seconds,
        DeltaSeconds::Overflow | DeltaSeconds::Malformed => u64::MAX,
    }
}

pub fn initial_age_secs(
    headers: &OwnedHeaders,
    response_time_ms: u64,
    response_delay_secs: u64,
) -> u64 {
    let age_value = headers
        .get(&ord(AGE.as_str()))
        .map(|v| v.to_str().map(parse_age_delta_seconds).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let apparent_age = headers
        .get(&ord(DATE.as_str()))
        .and_then(|v| v.to_str().ok())
        .and_then(parse_http_date_secs)
        .map(|date_secs| (response_time_ms / 1000).saturating_sub(date_secs))
        .unwrap_or(0);
    let corrected_age_value = age_value.saturating_add(response_delay_secs);
    apparent_age.max(corrected_age_value)
}

pub fn freshness_lifetime_secs(
    headers: &OwnedHeaders,
    policy: &CachePolicyConfig,
    now_ms: u64,
    directives: &ResponseDirectives,
) -> Option<u64> {
    if directives.invalid_freshness {
        return Some(0);
    }
    if let Some(ttl) = directives.s_maxage {
        return Some(ttl);
    }
    if let Some(ttl) = directives.max_age {
        return Some(ttl);
    }
    if let Some(expires) = headers.get(&ord(EXPIRES.as_str())) {
        let Some(expires_secs) = expires.to_str().ok().and_then(parse_http_date_secs) else {
            // RFC 9111: invalid Expires must be treated as already expired (stale), not a
            // reason to fall back to heuristic/default freshness.
            return Some(0);
        };
        let date_secs = headers
            .get(&ord(DATE.as_str()))
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date_secs)
            .unwrap_or(now_ms / 1000);
        if expires_secs > date_secs {
            return Some(expires_secs - date_secs);
        }
        return Some(0);
    }
    policy.default_ttl_secs
}

/// RFC 9110 §13.2.1: preconditions are ignored unless the response without
/// them would be 2xx or 412. A cached 404, for example, must keep its own
/// status and body instead of becoming a synthetic 304 or 412.
fn preconditions_apply(envelope: &CachedResponseEnvelope) -> bool {
    (200..300).contains(&envelope.status) || envelope.status == 412
}

pub fn conditional_not_modified(
    req: &RequestDirectives,
    envelope: &CachedResponseEnvelope,
) -> bool {
    if !req.has_conditional || !preconditions_apply(envelope) {
        return false;
    }

    if !req.if_none_match.is_empty() {
        if req.if_none_match.iter().any(|tag| tag == b"*") {
            return true;
        }
        if let Some(etag) = envelope.etag()
            && req
                .if_none_match
                .iter()
                .any(|candidate| weak_etag_eq(candidate, etag.as_bytes()))
        {
            return true;
        }
        // RFC 9110: If-None-Match takes precedence over If-Modified-Since.
        return false;
    }

    if let (Some(if_modified_since), Some(last_modified)) = (
        req.if_modified_since,
        envelope.last_modified().and_then(parse_http_date_secs),
    ) && last_modified <= if_modified_since
    {
        return true;
    }

    false
}

pub fn precondition_failed(req: &RequestDirectives, envelope: &CachedResponseEnvelope) -> bool {
    if !preconditions_apply(envelope) {
        return false;
    }
    // RFC 9110 §13.1.4: If-Match takes precedence over If-Unmodified-Since.
    if !req.if_match.is_empty() {
        return !if_match_succeeds(req, envelope);
    }

    if let (Some(if_unmodified_since), Some(last_modified)) = (
        req.if_unmodified_since,
        envelope.last_modified().and_then(parse_http_date_secs),
    ) && last_modified > if_unmodified_since
    {
        return true;
    }

    false
}

pub fn active_range<'a>(
    req: &'a RequestDirectives,
    envelope: &CachedResponseEnvelope,
) -> Option<&'a ByteRangeSpec> {
    // RFC 9110 §14.2: a Range header must be ignored unless the response
    // without it would be 200 OK. This guard also keeps the body consistent:
    // callers slice the body only when they see an active range.
    if envelope.status != StatusCode::OK.as_u16() {
        return None;
    }
    let range = req.range.as_ref()?;
    if let Some(if_range) = req.if_range.as_ref()
        && !if_range_matches(if_range, envelope)
    {
        return None;
    }
    Some(range)
}

fn if_match_succeeds(req: &RequestDirectives, envelope: &CachedResponseEnvelope) -> bool {
    if req.if_match.iter().any(|tag| tag == b"*") {
        return true;
    }
    let Some(etag) = envelope.etag() else {
        return false;
    };
    req.if_match
        .iter()
        .any(|candidate| strong_etag_eq(candidate, etag.as_bytes()))
}

fn weak_etag_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    fn normalize(tag: &[u8]) -> &[u8] {
        let tag = tag.trim_ascii();
        tag.strip_prefix(b"W/").unwrap_or(tag)
    }
    normalize(lhs) == normalize(rhs)
}

fn strong_etag_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    let lhs = lhs.trim_ascii();
    let rhs = rhs.trim_ascii();
    !lhs.starts_with(b"W/") && !rhs.starts_with(b"W/") && lhs == rhs
}

pub(crate) enum Validation {
    Refresh,
    ReplayOnly,
    Conflict,
}

// Conditional success (RFC 9110 §13.1) permits replay. Updating the
// stored response additionally requires identification per RFC 9111 §4.3.4.
pub(crate) fn validation(
    state: &crate::types::RevalidationState,
    headers: &OwnedHeaders,
) -> Validation {
    let (stored_tag, stored_date) = state.validators();
    let mut tags = headers.get_all(&ord("etag"));
    let tag = tags.next().map(|v| v.as_bytes().trim_ascii());
    if tags.next().is_some() || tag.is_some_and(|v| !crate::directives::valid_entity_tag(v)) {
        return Validation::Conflict;
    }
    if let Some(old) = stored_tag {
        // If-None-Match takes precedence and always compares weakly.
        return match tag {
            None => Validation::ReplayOnly,
            Some(new) if !weak_etag_eq(new, old.as_bytes()) => Validation::Conflict,
            Some(new) if new.starts_with(b"W/") || strong_etag_eq(new, old.as_bytes()) => {
                Validation::Refresh
            }
            Some(_) => Validation::ReplayOnly,
        };
    }
    let parse = |v: &http::HeaderValue| httpdate::parse_http_date(v.to_str().ok()?).ok();
    let Some(old) = stored_date.and_then(parse) else {
        // RFC 9110 §15.4.5: an unconditional fetch cannot validate a body.
        return Validation::Conflict;
    };
    let mut dates = headers.get_all(&ord("last-modified"));
    let Some(value) = dates.next() else {
        return Validation::ReplayOnly;
    };
    match parse(value) {
        Some(date) if dates.next().is_none() && date <= old => {
            if date == old && tag.is_none() {
                Validation::Refresh
            } else {
                Validation::ReplayOnly
            }
        }
        _ => Validation::Conflict,
    }
}

fn if_range_matches(condition: &IfRangeCondition, envelope: &CachedResponseEnvelope) -> bool {
    match condition {
        IfRangeCondition::Etag(expected) => envelope
            .etag()
            .is_some_and(|etag| strong_etag_eq(expected, etag.as_bytes())),
        // RFC 9110 §§13.1.5, 8.8.2.2: an If-Range date matches only on
        // exact equality (unlike If-Unmodified-Since's <= test), and only
        // when Last-Modified is strong. Require a valid origin Date strictly
        // after Last-Modified; a cache-generated receipt Date measures age
        // but is not evidence of validator strength.
        IfRangeCondition::Date(expected) => {
            if !envelope.date_is_origin {
                return false;
            }
            let last_modified = envelope.last_modified().and_then(parse_http_date_secs);
            let date = envelope.date().and_then(parse_http_date_secs);
            match (last_modified, date) {
                (Some(last_modified), Some(date)) => {
                    last_modified == *expected && date > last_modified
                }
                _ => false,
            }
        }
    }
}

pub fn parse_http_date_secs(value: &str) -> Option<u64> {
    httpdate::parse_http_date(value)
        .ok()
        .and_then(|dt| dt.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|dur| dur.as_secs())
}
