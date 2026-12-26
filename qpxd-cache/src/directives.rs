use super::freshness::{DeltaSeconds, parse_delta_seconds, parse_http_date_secs};
use super::types::{ByteRangeSpec, IfRangeCondition, RequestDirectives, ResponseDirectives};
use http::HeaderName;
use http::header::CACHE_CONTROL;
use qpx_core::http_message::{Headers as OwnedHeaders, OrdinaryHeaderName};
use qpx_http::structured_fields::{BareItem, ListEntry, parse_ordinary_dictionary_fields};

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}

const QPX_CACHE_CONTROL: HeaderName = HeaderName::from_static("qpx-cache-control");
pub(crate) const CDN_CACHE_CONTROL: HeaderName = HeaderName::from_static("cdn-cache-control");

pub fn parse_request_directives(headers: &OwnedHeaders) -> RequestDirectives {
    if !headers.iter().any(|(name, _)| {
        matches!(
            name.as_str(),
            "cache-control"
                | "pragma"
                | "range"
                | "if-range"
                | "if-match"
                | "if-none-match"
                | "if-modified-since"
                | "if-unmodified-since"
        )
    }) {
        return RequestDirectives::default();
    }
    let range = parse_single_range_header(headers);
    let if_range = parse_if_range_header(headers);
    let mut directives = RequestDirectives {
        has_conditional: headers.contains_key(&ord("if-none-match"))
            || headers.contains_key(&ord("if-modified-since")),
        if_match: parse_entity_tag_list(headers, "if-match"),
        if_none_match: parse_entity_tag_list(headers, "if-none-match"),
        if_modified_since: headers
            .get(&ord("if-modified-since"))
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date_secs),
        if_unmodified_since: headers
            .get(&ord("if-unmodified-since"))
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date_secs),
        has_unsupported_conditionals: headers.contains_key(&ord("range")) && range.is_none()
            || headers.contains_key(&ord("if-range")) && if_range.is_none(),
        if_range,
        range,
        ..RequestDirectives::default()
    };

    let mut saw_cache_control = false;
    let mut malformed_cache_control = false;
    for value in headers.get_all(&ord("cache-control")) {
        saw_cache_control = true;
        let (tokens, unterminated_quote) = split_cache_control_tokens(value.as_bytes());
        malformed_cache_control |= unterminated_quote;
        for token in tokens {
            let Some((directive, value)) = parse_cache_control_directive(token) else {
                continue;
            };
            if directive == "no-store" {
                directives.no_store = true;
            } else if directive == "no-cache" {
                directives.no_cache = true;
            } else if directive == "only-if-cached" {
                directives.only_if_cached = true;
            } else if directive == "max-age" {
                if let Some(value) = value.and_then(|value| std::str::from_utf8(value).ok()) {
                    directives.max_age = parse_u64_directive(value);
                }
            } else if directive == "min-fresh" {
                if let Some(value) = value.and_then(|value| std::str::from_utf8(value).ok()) {
                    directives.min_fresh = parse_u64_directive(value);
                }
            } else if directive == "max-stale" {
                match value {
                    Some(value) => {
                        if let Some(parsed) = std::str::from_utf8(value)
                            .ok()
                            .and_then(parse_u64_directive)
                        {
                            directives.max_stale = Some(Some(parsed));
                        }
                    }
                    None => directives.max_stale = Some(None),
                }
            }
        }
    }

    if malformed_cache_control {
        directives.no_store = true;
        directives.no_cache = true;
    }

    if !saw_cache_control {
        for value in headers.get_all(&ord("pragma")) {
            if let Ok(v) = value.to_str()
                && v.to_ascii_lowercase().contains("no-cache")
            {
                directives.no_cache = true;
            }
        }
    }
    directives
}

// RFC 9110 §8.8.3: opaque tags can contain commas and obs-text.
fn parse_entity_tag_list(headers: &OwnedHeaders, name: &str) -> Vec<Vec<u8>> {
    let mut tags = Vec::new();
    for value in headers.get_all(&ord(name)) {
        let mut quoted = false;
        for token in value.as_bytes().split(|&byte| {
            if byte == b'"' {
                quoted = !quoted;
            }
            byte == b',' && !quoted
        }) {
            let tag = token.trim_ascii();
            if !tag.is_empty() {
                tags.push(tag.to_vec());
            }
        }
    }
    tags
}

pub fn parse_response_directives(
    headers: &OwnedHeaders,
    target_cdn_cache_control: bool,
) -> ResponseDirectives {
    const TARGETS: [HeaderName; 2] = [QPX_CACHE_CONTROL, CDN_CACHE_CONTROL];
    for name in &TARGETS[..1 + usize::from(target_cdn_cache_control)] {
        if headers.contains_key(&ord(name.as_str())) {
            return parse_targeted_response_directives(headers, name).unwrap_or_else(|()| {
                ResponseDirectives {
                    no_store: true,
                    invalid_freshness: true,
                    ..ResponseDirectives::default()
                }
            });
        }
    }
    parse_cache_control_response_directives(headers)
}

fn parse_targeted_response_directives(
    headers: &OwnedHeaders,
    name: &HeaderName,
) -> Result<ResponseDirectives, ()> {
    let dictionary = parse_ordinary_dictionary_fields(headers, &ord(name.as_str()))
        .map_err(|_| ())?
        .ok_or(())?;
    if dictionary.is_empty() {
        return Err(());
    }

    let mut out = ResponseDirectives::default();
    for (name, entry) in dictionary {
        let ListEntry::Item(item) = entry else {
            return Err(());
        };
        let directive = name.as_str();
        let value = &item.bare_item;
        match directive {
            "no-store" => out.no_store = require_true(value).ok_or(())?,
            "no-cache" => match value {
                BareItem::Boolean(true) => out.no_cache = true,
                BareItem::String(fields) => match parse_cache_field_name_list(fields.as_str()) {
                    Some(parsed) if !parsed.is_empty() => out.no_cache_fields.extend(parsed),
                    _ => out.no_cache = true,
                },
                _ => return Err(()),
            },
            "must-understand" => out.must_understand = require_true(value).ok_or(())?,
            "private" => match value {
                BareItem::Boolean(true) => out.private = true,
                BareItem::String(fields) => match parse_cache_field_name_list(fields.as_str()) {
                    Some(parsed) if !parsed.is_empty() => out.private_fields.extend(parsed),
                    _ => out.private = true,
                },
                _ => return Err(()),
            },
            "public" => out.public = require_true(value).ok_or(())?,
            "must-revalidate" => {
                let valid = require_true(value).ok_or(())?;
                out.must_revalidate = valid;
                out.must_revalidate_authorization_storage = valid;
            }
            "proxy-revalidate" => out.proxy_revalidate = require_true(value).ok_or(())?,
            "immutable" => out.immutable = require_true(value).ok_or(())?,
            "max-age" => out.max_age = Some(require_non_negative_integer(value).ok_or(())?),
            "s-maxage" => out.s_maxage = Some(require_non_negative_integer(value).ok_or(())?),
            "stale-while-revalidate" => {
                out.stale_while_revalidate = Some(require_non_negative_integer(value).ok_or(())?);
            }
            "stale-if-error" => {
                out.stale_if_error = Some(require_non_negative_integer(value).ok_or(())?);
            }
            _ => {}
        }
    }
    Ok(out)
}

fn require_true(value: &BareItem) -> Option<bool> {
    matches!(value, BareItem::Boolean(true)).then_some(true)
}

fn require_non_negative_integer(value: &BareItem) -> Option<u64> {
    let BareItem::Integer(value) = value else {
        return None;
    };
    u64::try_from(i64::from(*value)).ok()
}

/// Parses the standard `Cache-Control` response header only (never the
/// cache-namespaced targeting headers); shared by caching and by modules
/// that must honor origin directives such as `no-transform`.
pub fn parse_cache_control_response_directives(
    headers: &impl qpx_core::http_message::OrdinaryHeaderMut,
) -> ResponseDirectives {
    let mut out = ResponseDirectives::default();
    let mut saw_max_age = false;
    let mut saw_s_maxage = false;
    let mut malformed_cache_control = false;
    for value in headers.ordinary_values(&ord(CACHE_CONTROL.as_str())) {
        let (tokens, unterminated_quote) = split_cache_control_tokens(value.as_bytes());
        malformed_cache_control |= unterminated_quote;
        for token in tokens {
            let Some((directive, value)) = parse_cache_control_directive(token) else {
                continue;
            };
            if directive == "no-store" {
                out.no_store = true;
            } else if directive == "no-cache" {
                match value {
                    None => out.no_cache = true,
                    Some(value) => match parse_cache_control_field_name_list(value) {
                        Some(fields) if !fields.is_empty() => out.no_cache_fields.extend(fields),
                        _ => out.no_cache = true,
                    },
                }
            } else if directive == "must-understand" && value.is_none() {
                // A malformed argument must not authorize the no-store exception.
                out.must_understand = true;
            } else if directive == "private" {
                match value {
                    None => out.private = true,
                    Some(value) => match parse_cache_control_field_name_list(value) {
                        Some(fields) if !fields.is_empty() => out.private_fields.extend(fields),
                        _ => out.private = true,
                    },
                }
            } else if directive == "public" && value.is_none() {
                out.public = true;
            } else if directive == "must-revalidate" {
                out.must_revalidate = true;
                if value.is_none() {
                    out.must_revalidate_authorization_storage = true;
                }
            } else if directive == "proxy-revalidate" {
                out.proxy_revalidate = true;
            } else if directive == "immutable" {
                out.immutable = true;
            } else if directive == "no-transform" {
                // Bare or valued: any presence forbids transformation.
                out.no_transform = true;
            } else if directive == "max-age" {
                if saw_max_age {
                    out.invalid_freshness = true;
                }
                saw_max_age = true;
                match value
                    .and_then(|value| std::str::from_utf8(value).ok())
                    .and_then(parse_u64_directive)
                {
                    Some(parsed) => out.max_age = Some(parsed),
                    None => out.invalid_freshness = true,
                }
            } else if directive == "s-maxage" {
                if saw_s_maxage {
                    out.invalid_freshness = true;
                }
                saw_s_maxage = true;
                match value
                    .and_then(|value| std::str::from_utf8(value).ok())
                    .and_then(parse_u64_directive)
                {
                    Some(parsed) => out.s_maxage = Some(parsed),
                    None => out.invalid_freshness = true,
                }
            } else if directive == "stale-while-revalidate" {
                if let Some(value) = value.and_then(|value| std::str::from_utf8(value).ok()) {
                    out.stale_while_revalidate = parse_u64_directive(value);
                }
            } else if directive == "stale-if-error"
                && let Some(value) = value.and_then(|value| std::str::from_utf8(value).ok())
            {
                out.stale_if_error = parse_u64_directive(value);
            }
        }
    }
    if malformed_cache_control {
        // An unmatched quote can hide later storage directives. Do not let a
        // parsed `must-understand` authorize the no-store exception on an
        // invalid Cache-Control field.
        out.no_store = true;
        out.must_understand = false;
        out.invalid_freshness = true;
    }
    out
}

/// Split list members on commas outside quoted strings while keeping values as
/// bytes: an unknown extension may contain obs-text inside a valid string.
/// Returns whether a quote remained open at the end of the field value.
fn split_cache_control_tokens(value: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;

    for (index, byte) in value.iter().copied().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
            continue;
        }

        match byte {
            b'"' => in_quotes = true,
            b',' => {
                let token = trim_cache_control_ows(&value[start..index]);
                if !token.is_empty() {
                    out.push(token);
                }
                start = index + 1;
            }
            _ => {}
        }
    }

    let unterminated_quote = in_quotes;
    let token = trim_cache_control_ows(&value[start..]);
    if !token.is_empty() {
        out.push(token);
    }
    (out, unterminated_quote)
}

fn trim_cache_control_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

fn parse_cache_control_directive(token: &[u8]) -> Option<(String, Option<&[u8]>)> {
    let token = trim_cache_control_ows(token);
    if token.is_empty() {
        return None;
    }
    let (name, value) = match token.iter().position(|byte| *byte == b'=') {
        Some(equals) => (
            trim_cache_control_ows(&token[..equals]),
            Some(trim_cache_control_ows(&token[equals + 1..])),
        ),
        None => (token, None),
    };
    if name.is_empty()
        || !name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
    {
        return None;
    }
    let name = name
        .iter()
        .map(|byte| byte.to_ascii_lowercase() as char)
        .collect();
    Some((name, value))
}

/// Maps a `Cache-Control` numeric directive through the shared delta-seconds
/// owner: a well-formed overflowing value saturates to `u64::MAX`, while a
/// malformed value stays absent so each caller keeps its existing
/// invalid/absence policy (RFC 9111 §1.2.2).
fn parse_u64_directive(value: &str) -> Option<u64> {
    let value = trim_http_ows(value);
    let parsed = if value.starts_with('"') {
        // RFC 9111 recipients ought to accept quoted-string arguments; decode
        // their quoted-pairs once before enforcing the delta-seconds grammar.
        let decoded = decode_cache_control_quoted_string(value.as_bytes())?;
        if decoded.is_empty() || !decoded.iter().all(u8::is_ascii_digit) {
            return None;
        }
        parse_delta_seconds(std::str::from_utf8(&decoded).ok()?)
    } else {
        if value.contains('"') {
            return None;
        }
        parse_delta_seconds(value)
    };
    match parsed {
        DeltaSeconds::Value(seconds) => Some(seconds),
        DeltaSeconds::Overflow => Some(u64::MAX),
        DeltaSeconds::Malformed => None,
    }
}

/// Trim HTTP OWS (SP/HTAB) without accepting Unicode whitespace.
fn trim_http_ows(value: &str) -> &str {
    value.trim_matches(|ch| matches!(ch, ' ' | '\t'))
}

/// Decode ordinary Cache-Control quoted-string syntax before validating its fields.
fn parse_cache_control_field_name_list(value: &[u8]) -> Option<Vec<String>> {
    let value = trim_cache_control_ows(value);
    if value.first() == Some(&b'"') || value.last() == Some(&b'"') {
        let fields = decode_cache_control_quoted_string(value)?;
        return parse_cache_field_name_list(std::str::from_utf8(&fields).ok()?);
    }
    parse_cache_field_name_list(std::str::from_utf8(value).ok()?)
}

fn decode_cache_control_quoted_string(value: &[u8]) -> Option<Vec<u8>> {
    let value = value.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                let escaped = bytes.next()?;
                if !matches!(escaped, b'\t' | b' ' | 0x21..=0x7e | 0x80..=0xff) {
                    return None;
                }
                decoded.push(escaped);
            }
            b'\t' | b' ' | b'!' | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff => {
                decoded.push(byte);
            }
            _ => return None,
        }
    }
    Some(decoded)
}

/// Validate an already-decoded comma-separated field-name list without interpreting quotes.
fn parse_cache_field_name_list(value: &str) -> Option<Vec<String>> {
    let fields = trim_http_ows(value);
    if fields.is_empty() {
        return Some(Vec::new());
    }

    fields
        .split(',')
        .map(|field| {
            let field = trim_http_ows(field);
            if field.is_empty() {
                return None;
            }
            HeaderName::from_bytes(field.as_bytes())
                .ok()
                .map(|name| name.as_str().to_string())
        })
        .collect()
}

fn parse_single_range_header(headers: &OwnedHeaders) -> Option<ByteRangeSpec> {
    let mut values = headers.get_all(&ord("range"));
    let raw = values.next()?.to_str().ok()?;
    // Multiple field lines combine as a range list; this cache only supports
    // one byte range and must not silently use the first member.
    if values.next().is_some() {
        return None;
    }
    parse_range_header(raw)
}

fn parse_range_header(raw: &str) -> Option<ByteRangeSpec> {
    let value = trim_http_ows(raw);
    let ranges = value
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("bytes="))
        .map(|_| &value[6..])?;
    if ranges.contains(',') {
        return None;
    }
    let (start, end) = ranges.split_once('-')?;
    let start = trim_http_ows(start);
    let end = trim_http_ows(end);
    if start.is_empty() {
        let len = parse_decimal_u64(end)?;
        return (len > 0).then_some(ByteRangeSpec::Suffix { len });
    }
    let start = parse_decimal_u64(start)?;
    if end.is_empty() {
        return Some(ByteRangeSpec::From { start, end: None });
    }
    let end = parse_decimal_u64(end)?;
    (end >= start).then_some(ByteRangeSpec::From {
        start,
        end: Some(end),
    })
}

fn parse_decimal_u64(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(crate) fn valid_entity_tag(value: &[u8]) -> bool {
    let bytes = value.strip_prefix(b"W/").unwrap_or(value);
    bytes.len() >= 2
        && bytes.first() == Some(&b'"')
        && bytes.last() == Some(&b'"')
        && bytes[1..bytes.len() - 1]
            .iter()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x7e | 0x80..=0xff))
}

fn parse_if_range_header(headers: &OwnedHeaders) -> Option<IfRangeCondition> {
    let mut values = headers.get_all(&ord("if-range"));
    let raw = values.next()?.as_bytes().trim_ascii();
    if raw.is_empty() || values.next().is_some() {
        return None;
    }
    if valid_entity_tag(raw) {
        return Some(IfRangeCondition::Etag(raw.to_vec()));
    }
    parse_http_date_secs(std::str::from_utf8(raw).ok()?).map(IfRangeCondition::Date)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_directives_for_cache_control(value: &str) -> ResponseDirectives {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_str(value).expect("valid test header"),
        );
        parse_cache_control_response_directives(&headers)
    }

    #[test]
    fn empty_cache_control_field_values_fail_closed() {
        // `private =` / `private=""` must act as bare whole-message `private`.
        for raw in ["private =", "private=\"\"", "private=\" \""] {
            let parsed = response_directives_for_cache_control(raw);
            assert!(parsed.private, "bare private for {raw:?}");
            assert!(parsed.private_fields.is_empty(), "no fields for {raw:?}");
        }
        // `no-cache =` / `no-cache=""` must force revalidation.
        for raw in ["no-cache =", "no-cache=\"\"", "no-cache=\" \""] {
            let parsed = response_directives_for_cache_control(raw);
            assert!(parsed.no_cache, "bare no-cache for {raw:?}");
            assert!(parsed.no_cache_fields.is_empty(), "no fields for {raw:?}");
        }
    }

    #[test]
    fn no_transform_is_preserved_as_response_directive() {
        for raw in [
            "no-transform",
            "No-Transform",
            "public, no-transform, max-age=60",
            "no-transform=\"x\"",
        ] {
            let parsed = response_directives_for_cache_control(raw);
            assert!(parsed.no_transform, "no-transform for {raw:?}");
        }
        let parsed = response_directives_for_cache_control("public, max-age=60");
        assert!(!parsed.no_transform, "no directive means transformable");
    }

    #[test]
    fn ows_field_values_still_yield_field_lists() {
        let parsed = response_directives_for_cache_control("no-cache =\"authorization\"");
        assert!(!parsed.no_cache);
        assert_eq!(parsed.no_cache_fields, vec!["authorization".to_string()]);
        let parsed = response_directives_for_cache_control("private = \"cookie\"");
        assert!(!parsed.private);
        assert_eq!(parsed.private_fields, vec!["cookie".to_string()]);
    }
}
