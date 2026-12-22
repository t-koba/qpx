use percent_encoding::percent_decode_str;

/// Compiles a simple JSON object path such as `$.token.secret`.
pub fn compile_json_redaction_path(path: &str) -> Result<Vec<String>, String> {
    let trimmed = path.trim();
    let Some(rest) = trimmed.strip_prefix("$.") else {
        return Err("must start with $. followed by one or more object keys".to_string());
    };
    if rest.is_empty() {
        return Err("must include at least one object key after $.".to_string());
    }
    let mut parts = Vec::new();
    for part in rest.split('.') {
        if part.is_empty() {
            return Err("must not contain empty path segments".to_string());
        }
        if part.trim() != part {
            return Err("path segments must not contain surrounding whitespace".to_string());
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

/// Removes URI userinfo without parsing or normalizing an untrusted URI.
/// Applies only to hierarchical `scheme://` and network-path `//` URIs.
/// Opaque scheme payloads and relative paths are not authorities.
fn redact_uri_userinfo(uri: &str) -> String {
    // Header values may wrap a URI in quotes/whitespace. Preserve the wrapper,
    // but do not let it hide the authority. Scheme validation belongs to the
    // protocol parser, not this best-effort sanitizer of even rejected inputs.
    let value = uri.trim_start_matches(|c: char| c.is_whitespace() || c == '\'' || c == '"');
    let offset = uri.len() - value.len();
    let start = if value.starts_with("//") {
        offset + 2
    } else if let Some((prefix, _)) = value.split_once("://") {
        if prefix.contains(['/', ':', '?', '#']) {
            // A path, query, fragment or opaque payload can contain ://.
            return uri.to_string();
        } else {
            offset + prefix.len() + 3
        }
    } else {
        return uri.to_string();
    };
    strip_authority_userinfo(uri, start)
}

fn strip_authority_userinfo(uri: &str, start: usize) -> String {
    let end = uri[start..]
        .find(['/', '?', '#'])
        .map_or(uri.len(), |end| start + end);
    match uri[start..end].rfind('@') {
        Some(at) => format!("{}{}", &uri[..start], &uri[start + at + 1..]),
        None => uri.to_string(),
    }
}

/// Sanitizes a value known to be an authority (Host or CONNECT target).
/// Malformed syntax with an ambiguous '@' outside the authority fails closed.
pub fn redact_authority_userinfo(authority: &str) -> String {
    let redacted = redact_uri_userinfo(authority);
    let value = redacted.trim_start_matches(|c: char| c.is_whitespace() || c == '\'' || c == '"');
    let redacted = strip_authority_userinfo(&redacted, redacted.len() - value.len());
    if redacted.contains('@') {
        "<redacted>".to_string()
    } else {
        redacted
    }
}

/// Redacts a request target using its HTTP method to distinguish CONNECT's
/// authority form from generic URI references, then applies configured keys.
pub fn redact_request_target(method: &str, target: &str, query_keys: &[String]) -> String {
    if target.starts_with('/') {
        // A leading `//` is normally origin-form path data, not a URI
        // network-path authority. Keep bare '@' path data intact, but do not
        // let credential-shaped `user:pass@host` text reach logs.
        if !has_credential_shaped_prefix(target) {
            return redact_query_fragment_keys(target, query_keys);
        }
        return redact_uri_query_keys(target, query_keys);
    }
    if method != "CONNECT" {
        return redact_uri_query_keys(target, query_keys);
    }

    let target_before_suffix = target.split(['?', '#']).next().unwrap_or(target);
    let has_hierarchical_scheme = target_before_suffix
        .split_once("://")
        .is_some_and(|(prefix, _)| is_valid_uri_scheme(prefix));
    if has_hierarchical_scheme {
        redact_uri_query_keys(target, query_keys)
    } else {
        // Traditional CONNECT uses authority-form. Malformed suffixes do not
        // turn its authority userinfo into ordinary URI data.
        redact_query_fragment_keys(&redact_authority_userinfo(target), query_keys)
    }
}

fn has_credential_shaped_prefix(target: &str) -> bool {
    let Some(rest) = target.strip_prefix("//") else {
        return false;
    };
    let segment = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    segment
        .rfind('@')
        .is_some_and(|at| segment[..at].contains(':'))
}

fn is_valid_uri_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

/// Redacts URI userinfo unconditionally, and configured query/fragment keys.
pub fn redact_uri_query_keys(uri: &str, query_keys: &[String]) -> String {
    let uri = redact_uri_userinfo(uri);
    redact_query_fragment_keys(&uri, query_keys)
}

fn redact_query_fragment_keys(uri: &str, query_keys: &[String]) -> String {
    let (before_fragment, fragment) = uri
        .split_once('#')
        .map(|(head, fragment)| (head, Some(fragment)))
        .unwrap_or((uri, None));
    let (path, query) = before_fragment
        .split_once('?')
        .map(|(path, query)| (path, Some(query)))
        .unwrap_or((before_fragment, None));

    if query.is_none() && fragment.is_none() {
        return uri.to_string();
    };

    let mut out = String::with_capacity(uri.len());
    out.push_str(path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(redact_uri_pairs(query, query_keys).as_str());
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(redact_uri_pairs(fragment, query_keys).as_str());
    }
    out
}

fn redact_uri_pairs(value: &str, query_keys: &[String]) -> String {
    value
        .split('&')
        .map(|pair| {
            let key = pair.split_once('=').map(|(key, _)| key).unwrap_or(pair);
            let decoded_key = percent_decode_str(key).decode_utf8_lossy();
            if query_keys
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(decoded_key.as_ref()))
            {
                format!("{key}=<redacted>")
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod userinfo_tests;
