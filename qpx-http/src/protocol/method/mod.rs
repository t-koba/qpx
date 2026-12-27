//! Registry-backed HTTP method semantics and RFC 6585 precondition helpers.
use http::Method;
use qpx_core::http_message::{Headers, OrdinaryHeaderName};

/// Registry-backed HTTP method properties used by intermediary decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodSemantics {
    /// Whether the method is defined as safe (read-only) by HTTP semantics.
    pub safe: bool,
    /// Whether repeating the method has the same effect as a single request.
    pub idempotent: bool,
    /// Whether a cache key must incorporate the request content and its
    /// representation metadata.
    pub cache_key_includes_content: bool,
}

impl MethodSemantics {
    const fn new(safe: bool, idempotent: bool) -> Self {
        Self {
            safe,
            idempotent,
            cache_key_includes_content: false,
        }
    }

    const QUERY: Self = Self {
        safe: true,
        idempotent: true,
        cache_key_includes_content: true,
    };
}

/// Returns the IANA-registered semantics for a method.
///
/// Unknown extension methods deliberately default to unsafe and
/// non-idempotent. A proxy must not retry, use 0-RTT, or skip cache
/// invalidation without an explicit registry entry.
pub fn method_semantics(method: &Method) -> MethodSemantics {
    if *method == Method::QUERY {
        return MethodSemantics::QUERY;
    }
    match method.as_str() {
        "GET" | "HEAD" | "OPTIONS" | "PRI" | "PROPFIND" | "REPORT" | "SEARCH" | "TRACE" => {
            MethodSemantics::new(true, true)
        }
        "ACL" | "BASELINE-CONTROL" | "BIND" | "CHECKIN" | "CHECKOUT" | "COPY" | "DELETE"
        | "LABEL" | "LINK" | "MERGE" | "MKACTIVITY" | "MKCALENDAR" | "MKCOL" | "MKREDIRECTREF"
        | "MKWORKSPACE" | "MOVE" | "ORDERPATCH" | "PROPPATCH" | "PUT" | "REBIND" | "UNCHECKOUT"
        | "UNBIND" | "UNLINK" | "UNLOCK" | "UPDATE" | "UPDATEREDIRECTREF" | "VERSION-CONTROL" => {
            MethodSemantics::new(false, true)
        }
        "CONNECT" | "LOCK" | "PATCH" | "POST" => MethodSemantics::new(false, false),
        _ => MethodSemantics::new(false, false),
    }
}

/// Returns whether a route-level RFC 6585 precondition policy must reject the request.
pub fn precondition_is_missing(method: &Method, headers: &Headers) -> bool {
    !method_semantics(method).safe
        && !has_valid_if_match(headers)
        && !has_valid_if_unmodified_since(headers)
}

fn has_valid_if_match(headers: &Headers) -> bool {
    let name = OrdinaryHeaderName::try_from(http::header::IF_MATCH).expect("ordinary header");
    let mut present = false;
    let mut valid = true;
    for value in headers.get_all(&name) {
        present = true;
        valid &= is_valid_if_match(value.as_bytes());
    }
    present && valid
}

fn is_valid_if_match(value: &[u8]) -> bool {
    if value == b"*" {
        return true;
    }
    if value.is_empty() {
        return false;
    }
    // A comma is a list separator only between entity tags; etagc includes
    // 0x2C, so it may appear inside a quoted opaque tag (RFC 9110 8.8.3).
    let mut start = 0;
    let mut in_quotes = false;
    for (index, byte) in value.iter().enumerate() {
        match byte {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                if !is_valid_entity_tag(trim_ows(&value[start..index])) {
                    return false;
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    !in_quotes && is_valid_entity_tag(trim_ows(&value[start..]))
}

fn is_valid_entity_tag(tag: &[u8]) -> bool {
    let Some(inner) = tag
        .strip_prefix(b"\"")
        .and_then(|tag| tag.strip_suffix(b"\""))
    else {
        return false;
    };
    inner
        .iter()
        .all(|byte| *byte == 0x21 || (0x23..=0x7e).contains(byte) || *byte >= 0x80)
}

fn has_valid_if_unmodified_since(headers: &Headers) -> bool {
    let name =
        OrdinaryHeaderName::try_from(http::header::IF_UNMODIFIED_SINCE).expect("ordinary header");
    let mut present = false;
    let mut valid = true;
    for value in headers.get_all(&name) {
        present = true;
        valid &= value
            .to_str()
            .ok()
            .and_then(|date| httpdate::parse_http_date(date).ok())
            .is_some();
    }
    present && valid
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
    {
        value = &value[..value.len() - 1];
    }
    value
}

#[cfg(test)]
mod tests;
