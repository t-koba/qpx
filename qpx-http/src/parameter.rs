//! Parameter value handling shared by field-value parsers (RFC 9110 §5.6.6).

use qpx_core::http_token::is_http_token;

/// Decode a parameter value: a quoted-string with backslash escapes removed,
/// or a bare token. Returns `None` when the value is neither.
pub(crate) fn decode_value(value: &str) -> Option<String> {
    let Some(quoted) = value.strip_prefix('"') else {
        return is_http_token(value).then(|| value.to_string());
    };
    let quoted = quoted.strip_suffix('"')?;
    let mut output = String::new();
    let mut escaped = false;
    for character in quoted.chars() {
        if escaped {
            output.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' || character.is_control() {
            return None;
        } else {
            output.push(character);
        }
    }
    (!escaped).then_some(output)
}

/// Split a field value on `separator` outside quoted strings. Returns `None`
/// when a quoted string is left unterminated or ends in an escape.
pub(crate) fn split_quoted(value: &str, separator: char) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && character == '\\' {
            escaped = true;
        } else if character == '"' {
            quoted = !quoted;
        } else if character == separator && !quoted {
            parts.push(&value[start..index]);
            start = index + character.len_utf8();
        }
    }
    if quoted || escaped {
        return None;
    }
    parts.push(&value[start..]);
    Some(parts)
}
