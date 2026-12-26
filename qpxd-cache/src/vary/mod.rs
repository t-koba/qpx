use qpx_core::http_content_length::VarySelector;
use qpx_core::http_message::OwnedHeaderView;
use qpx_core::http_message::{Headers as OwnedHeaders, OrdinaryHeaderName};

use super::types::{CachedResponseEnvelope, VarySpec};

pub fn parse_vary(headers: &OwnedHeaders) -> VarySpec {
    let mut fields = Vec::new();
    for value in headers.get_all(&ord(http::header::VARY.as_str())) {
        let Ok(v) = value.to_str() else {
            // Fail-closed: an unrepresentable Vary value cannot be negotiated
            // safely, so the response is not shareable.
            return VarySpec::Any;
        };
        for token in v.split(',') {
            let field = token.trim().to_ascii_lowercase();
            if field.is_empty() {
                continue;
            }
            if field == "*" {
                return VarySpec::Any;
            }
            if http::HeaderName::from_bytes(field.as_bytes()).is_err() {
                // Malformed Vary makes the entry unsafe to cache across requests.
                return VarySpec::Any;
            }
            if !fields.iter().any(|f| f == &field) {
                fields.push(field);
            }
        }
    }
    VarySpec::Fields(fields)
}

pub fn vary_values_from_request_headers(
    request_headers: OwnedHeaderView<'_>,
    vary_headers: &[String],
) -> Option<Vec<(String, VarySelector)>> {
    let mut out = Vec::with_capacity(vary_headers.len());
    for name in vary_headers {
        let value = request_header_values(request_headers, name.as_str())?;
        out.push((name.clone(), value));
    }
    Some(out)
}

/// Encoded selector value for a `Vary` field name.
///
/// Returns `None` for an invalid field name or when the selector cannot be represented with
/// `HeaderValue::to_str` (e.g. obs-text). Callers treat `None` as
/// fail-closed: no store and no hit.
///
/// The encoding distinguishes absence from any present value (including
/// present-empty), per RFC 9111 section 4.1: the canonical text is `\x00` for
/// absence and `\x01` followed by the comma-joined trimmed values for presence,
/// immediately reduced to a SHA-256 digest by `VarySelector` construction. Only
/// that digest is ever retained or persisted, so a varied-on credential field
/// never writes its literal value into cache metadata.
pub fn request_header_values(headers: OwnedHeaderView<'_>, name: &str) -> Option<VarySelector> {
    headers.vary_selector(name)
}

pub fn matches_vary(
    request_headers: OwnedHeaderView<'_>,
    content_digest: Option<&str>,
    envelope: &CachedResponseEnvelope,
) -> bool {
    envelope.vary_values.iter().all(|(name, value)| {
        if name == "@query-content" {
            return content_digest
                .is_some_and(|digest| VarySelector::from(digest.to_owned()) == *value);
        }
        // Private partial selectors never match as ordinary headers; the
        // partial exact-match gate checks them from parsed Range/If-Range.
        if name == super::partial::PARTIAL_RANGE_SELECTOR
            || name == super::partial::PARTIAL_IF_RANGE_SELECTOR
        {
            return true;
        }
        match request_header_values(request_headers, name.as_str()) {
            Some(current) => current == *value,
            None => false,
        }
    })
}

// A published response owns its keys for its entire lifetime. Finalizers can
// therefore address the observed representation without CAS support from the
// storage server (in particular, the HTTP backend only promises PUT/DELETE).
// The index, not the representation, is replaced by subsequent writebacks.
pub(crate) fn representation_storage_key(variant_key: &str) -> String {
    format!("{variant_key}:generation:{}", uuid::Uuid::new_v4().simple())
}
pub(crate) fn is_generation(key: &str) -> bool {
    key.contains(":generation:")
}

pub(crate) fn variant_identity(key: &str) -> &str {
    key.split_once(":generation:")
        .map_or(key, |(variant, _)| variant)
}

pub fn variant_storage_key(primary: &str, vary_values: &[(String, VarySelector)]) -> String {
    if vary_values.is_empty() {
        return format!("obj:{}:default", primary);
    }
    let hash = super::hash::hex_lower(&VarySelector::variant_digest(vary_values));
    format!("obj:{}:{}", primary, hash)
}

pub fn index_storage_key(primary: &str) -> String {
    format!("idx:{}", primary)
}

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}
#[cfg(test)]
mod tests;
