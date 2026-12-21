//! Small matching primitives shared by the workspace's text-pattern users.
//!
//! These helpers operate on the strings exactly as supplied. Callers own
//! trimming, normalization, and the interpretation of glob or regex syntax.

use globset::{Glob, GlobSet, GlobSetBuilder};

/// Whether a text pattern contains no glob metacharacters.
pub fn is_exact_pattern(item: &str) -> bool {
    !item.contains('*')
        && !item.contains('?')
        && !item.contains('[')
        && !item.contains(']')
        && !item.contains('{')
        && !item.contains('}')
}

/// Whether `host` is a proper DNS subdomain of `suffix`.
///
/// Both arguments must already have the normalization required by their
/// caller. The suffix itself is not considered a match.
pub fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    if host.len() <= suffix.len() || !host.ends_with(suffix) {
        return false;
    }
    let boundary = host.len() - suffix.len();
    host.as_bytes().get(boundary.wrapping_sub(1)).copied() == Some(b'.')
}

/// Extract a `re:` or `regex:` expression using ASCII-case-insensitive prefix
/// recognition while preserving the expression's original case.
///
/// Prefix recognition starts at the beginning of `item`; leading whitespace
/// is left to the caller. The expression body is trimmed but otherwise
/// unchanged, so regex operators such as `\\D`, `\\S`, and Unicode property
/// names retain their meaning. The caller decides the regex matching flags.
pub fn extract_case_insensitive_regex_pattern(item: &str) -> Option<&str> {
    strip_regex_prefix(item)
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
}

fn strip_regex_prefix(item: &str) -> Option<&str> {
    let bytes = item.as_bytes();
    if bytes.len() >= 3
        && bytes[0].eq_ignore_ascii_case(&b'r')
        && bytes[1].eq_ignore_ascii_case(&b'e')
        && bytes[2] == b':'
    {
        return item.get(3..);
    }
    if bytes.len() >= 6
        && bytes[0].eq_ignore_ascii_case(&b'r')
        && bytes[1].eq_ignore_ascii_case(&b'e')
        && bytes[2].eq_ignore_ascii_case(&b'g')
        && bytes[3].eq_ignore_ascii_case(&b'e')
        && bytes[4].eq_ignore_ascii_case(&b'x')
        && bytes[5] == b':'
    {
        return item.get(6..);
    }
    None
}

/// Build a glob set from `items`, or `None` when there is nothing to match.
pub fn build_globset(items: &[String]) -> Result<Option<GlobSet>, globset::Error> {
    if items.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for item in items {
        builder.add(Glob::new(item)?);
    }
    Ok(Some(builder.build()?))
}
