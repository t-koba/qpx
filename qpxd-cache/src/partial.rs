//! Opt-in exact-match caching of complete origin 206 partial responses.
//!
//! A stored 206 is a private range-specific variant: the origin `Vary` list
//! stays unchanged and the wire headers replay unchanged, while the variant
//! key carries two synthetic selectors (`@range`, `@if-range`) derived from
//! the canonical parsed request Range/If-Range. Lookup serves a 206 only to
//! a GET whose canonical selectors both match; full-body or other-range
//! requests never reuse it, ranges are never combined, and full-200 range
//! slicing is unchanged.
use super::entry::resolve_range;
use super::types::{ByteRangeSpec, CachedResponseEnvelope, IfRangeCondition, RequestDirectives};
use qpx_core::http_content_length::VarySelector;
use qpx_core::http_message::Headers as OwnedHeaders;
use qpx_core::http_message::OrdinaryHeaderName;

fn ord(name: &str) -> Option<OrdinaryHeaderName> {
    OrdinaryHeaderName::try_from(name).ok()
}

/// Private synthetic selector names. They never appear in origin `Vary` and
/// are never replayed as response fields; they only diversify the variant key.
pub(crate) const PARTIAL_RANGE_SELECTOR: &str = "@range";
pub(crate) const PARTIAL_IF_RANGE_SELECTOR: &str = "@if-range";

/// Canonical text for a parsed single `bytes` Range.
pub(crate) fn canonical_range_text(spec: &ByteRangeSpec) -> String {
    match spec {
        ByteRangeSpec::From { start, end } => match end {
            Some(end) => format!("bytes={start}-{end}"),
            None => format!("bytes={start}-"),
        },
        ByteRangeSpec::Suffix { len } => format!("bytes=-{len}"),
    }
}

fn canonical_if_range_text(condition: &IfRangeCondition) -> String {
    match condition {
        // Map each octet to one code point without lossy UTF-8 decoding.
        IfRangeCondition::Etag(tag) => {
            let mut key = String::from("etag:");
            key.extend(tag.iter().copied().map(char::from));
            key
        }
        IfRangeCondition::Date(secs) => format!("date:{secs}"),
    }
}

pub(crate) fn range_selector(spec: &ByteRangeSpec) -> VarySelector {
    VarySelector::from(format!("\x01{}", canonical_range_text(spec)))
}

pub(crate) fn if_range_selector(condition: &Option<IfRangeCondition>) -> VarySelector {
    match condition {
        None => VarySelector::from("\x00".to_string()),
        Some(condition) => {
            VarySelector::from(format!("\x01{}", canonical_if_range_text(condition)))
        }
    }
}

/// Whether an envelope is a stored partial (carries the private selectors).
pub(crate) fn is_partial_envelope(envelope: &CachedResponseEnvelope) -> bool {
    envelope
        .vary_values
        .iter()
        .any(|(name, _)| name == PARTIAL_RANGE_SELECTOR)
}

/// Stored synthetic pair for a request, or `None` when the request has no
/// supported single-range (including malformed conditionals or weak If-Range).
pub(crate) fn request_partial_selectors(
    req: &RequestDirectives,
) -> Option<(VarySelector, VarySelector)> {
    if req.has_unsupported_conditionals
        || matches!(
            &req.if_range,
            Some(IfRangeCondition::Etag(tag)) if tag.starts_with(b"W/")
        )
    {
        // If-Range uses strong comparison; a weak entity-tag cannot validate a
        // partial response and must never identify a reusable 206.
        return None;
    }
    let range = req.range.as_ref()?;
    Some((range_selector(range), if_range_selector(&req.if_range)))
}

/// Exact-match gate for a stored partial: both canonical selectors must equal.
pub(crate) fn request_matches_partial(
    req: &RequestDirectives,
    envelope: &CachedResponseEnvelope,
) -> bool {
    let Some(stored_range) = envelope
        .vary_values
        .iter()
        .find(|(name, _)| name == PARTIAL_RANGE_SELECTOR)
        .map(|(_, value)| value)
    else {
        return false;
    };
    let Some(stored_if_range) = envelope
        .vary_values
        .iter()
        .find(|(name, _)| name == PARTIAL_IF_RANGE_SELECTOR)
        .map(|(_, value)| value)
    else {
        return false;
    };
    let Some((range, if_range)) = request_partial_selectors(req) else {
        return false;
    };
    range == *stored_range && if_range == *stored_if_range
}

/// Parse `Content-Range: bytes first-last/complete-length` with numeric
/// complete length. Unknown totals (`*`), malformed syntax, or an interval
/// outside the complete length all return `None`.
fn parse_decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(crate) fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let value = value.trim_matches(|ch| matches!(ch, ' ' | '\t'));
    value
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bytes "))?;
    let rest = &value[6..];
    let (range_part, complete_part) = rest.split_once('/')?;
    let (first_str, last_str) = range_part.split_once('-')?;
    let first = parse_decimal(first_str)?;
    let last = parse_decimal(last_str)?;
    let complete = parse_decimal(complete_part)?;
    if complete == 0 || first > last || last >= complete {
        return None;
    }
    Some((first, last, complete))
}

// Multipart range bodies use per-part Content-Range fields and are never one
// complete single-range payload, even if an invalid top-level field is present.
fn content_type_allows_single_range(headers: &OwnedHeaders) -> bool {
    let Some(name) = ord("content-type") else {
        return false;
    };
    let mut values = headers.get_all(&name);
    let Some(value) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let media_type = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_matches(|ch| matches!(ch, ' ' | '\t'));
    if media_type.is_empty() {
        return false;
    }
    let Some((kind, subtype)) = media_type.split_once('/') else {
        return false;
    };
    if kind.is_empty()
        || subtype.is_empty()
        || subtype.contains('/')
        || http::HeaderName::from_bytes(kind.as_bytes()).is_err()
        || http::HeaderName::from_bytes(subtype.as_bytes()).is_err()
    {
        return false;
    }
    !media_type.eq_ignore_ascii_case("multipart/byteranges")
}

fn single_content_range(headers: &OwnedHeaders) -> Option<String> {
    let name = ord("content-range")?;
    let mut values = headers.get_all(&name);
    let first = values.next()?.to_str().ok()?.to_string();
    if values.next().is_some() {
        return None;
    }
    Some(first)
}

/// Validate a complete origin 206 for exact-match storage. Returns the
/// interval length and synthetic selectors when the request Range resolves
/// against the declared complete length to exactly the `Content-Range`
/// interval and any declared `Content-Length` matches; writeback checks the
/// streamed body against that interval before publishing metadata.
pub(crate) struct ValidatedPartial {
    pub(crate) interval_len: u64,
    pub(crate) range_selector: VarySelector,
    pub(crate) if_range_selector: VarySelector,
}

pub(crate) fn validate_partial_store(
    req: &RequestDirectives,
    cache_headers: &OwnedHeaders,
) -> Option<ValidatedPartial> {
    let (range_selector, if_range_selector) = request_partial_selectors(req)?;
    if !content_type_allows_single_range(cache_headers) {
        return None;
    }
    let range = req.range.as_ref()?;
    let raw = single_content_range(cache_headers)?;
    let (first, last, complete) = parse_content_range(&raw)?;
    let (resolved_start, resolved_end) = resolve_range(range, complete)?;
    if resolved_start != first || resolved_end != last {
        return None;
    }
    let interval_len = last.checked_sub(first)?.checked_add(1)?;
    let declared = cache_headers.declared_content_length().ok()?;
    if declared.is_some_and(|declared| declared != interval_len) {
        return None;
    }
    Some(ValidatedPartial {
        interval_len,
        range_selector,
        if_range_selector,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_range_parsing_is_strict() {
        assert_eq!(parse_content_range("bytes 0-99/200"), Some((0, 99, 200)));
        assert_eq!(parse_content_range("Bytes 0-99/200"), Some((0, 99, 200)));
        assert_eq!(parse_content_range("bytes 0-99/*"), None);
        assert_eq!(parse_content_range("bytes 0-100/100"), None);
        assert_eq!(parse_content_range("bytes 5-4/200"), None);
        assert_eq!(parse_content_range("bytes */200"), None);
        assert_eq!(parse_content_range("items 0-99/200"), None);
        assert_eq!(parse_content_range("bytes +0-99/200"), None);
        assert_eq!(parse_content_range("bytes 0-99/+200"), None);
        assert_eq!(parse_content_range("bytes 0 -99/200"), None);
        assert_eq!(parse_content_range("bytes 0-99 /200"), None);
        assert_eq!(parse_content_range("bytes 0-99/ 200"), None);
    }

    #[test]
    fn canonical_range_distinguishes_shapes() {
        let closed = ByteRangeSpec::From {
            start: 0,
            end: Some(99),
        };
        let open = ByteRangeSpec::From {
            start: 0,
            end: None,
        };
        let suffix = ByteRangeSpec::Suffix { len: 50 };
        assert_ne!(canonical_range_text(&closed), canonical_range_text(&open));
        assert_ne!(canonical_range_text(&closed), canonical_range_text(&suffix));
    }
}
