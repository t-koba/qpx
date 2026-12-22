use super::*;

/// One Permissions-Policy allowlist value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionAllowlistValue {
    /// The current document origin.
    SelfOrigin,
    /// The embedding document's origin.
    Src,
    /// A serialized HTTP(S) origin or a subdomain wildcard pattern.
    Origin(String),
}

/// A Permissions-Policy feature allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionAllowlist {
    /// Every origin.
    Any,
    /// No origin.
    None,
    /// One or more explicit values.
    Values(Vec<PermissionAllowlistValue>),
}

/// One parsed Permissions-Policy directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionsDirective {
    feature: String,
    allowlist: PermissionAllowlist,
}

impl PermissionsDirective {
    /// Returns the feature name.
    pub fn feature(&self) -> &str {
        &self.feature
    }
}

/// A parsed Permissions-Policy field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionsPolicy {
    directives: Vec<PermissionsDirective>,
    serialized: String,
}

impl PermissionsPolicy {
    /// Parses Permissions-Policy directives separated by commas.
    pub fn parse(value: &str) -> Result<Self> {
        let mut directives = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in split_top_level(value, ',')? {
            let raw = raw.trim();
            let (feature, raw_allowlist) = raw
                .split_once('=')
                .ok_or_else(|| invalid(PERMISSIONS_POLICY, "directive must contain '='"))?;
            let feature = feature.trim();
            if !is_ascii_token(feature)
                || !feature
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphabetic())
            {
                return Err(invalid(PERMISSIONS_POLICY, "feature name is not a token"));
            }
            let feature = feature.to_ascii_lowercase();
            if !seen.insert(feature.clone()) {
                return Err(BrowserPolicyError::Duplicate {
                    field: PERMISSIONS_POLICY,
                    value: feature,
                });
            }
            let raw_allowlist = raw_allowlist.trim();
            let allowlist = if raw_allowlist.starts_with('(') {
                if !raw_allowlist.ends_with(')') {
                    return Err(invalid(
                        PERMISSIONS_POLICY,
                        "allowlist must be enclosed in parentheses",
                    ));
                }
                let contents = raw_allowlist[1..raw_allowlist.len() - 1].trim();
                parse_permission_allowlist(contents)?
            } else {
                // Bare member form (`*`, `self`, or a quoted origin):
                // canonicalized to the parenthesized form on serialize.
                parse_permission_allowlist_bare_member(raw_allowlist)?
            };
            directives.push(PermissionsDirective { feature, allowlist });
        }
        if directives.is_empty() {
            return Err(invalid(PERMISSIONS_POLICY, "policy must not be empty"));
        }
        let serialized = directives
            .iter()
            .map(serialize_permissions_directive)
            .collect::<Vec<_>>()
            .join(", ");
        Ok(Self {
            directives,
            serialized,
        })
    }

    /// Returns parsed Permissions-Policy directives.
    pub fn directives(&self) -> &[PermissionsDirective] {
        &self.directives
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Replaces upstream Permissions-Policy and applies this policy.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, PERMISSIONS_POLICY);
        insert_header(headers, PERMISSIONS_POLICY, self.as_str());
    }
}

fn split_top_level(value: &str, separator: char) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0u32;
    let mut quoted = false;
    for (index, character) in value.char_indices() {
        match character {
            '"' => quoted = !quoted,
            '(' if !quoted => depth = depth.saturating_add(1),
            ')' if !quoted => {
                if depth == 0 {
                    return Err(invalid(PERMISSIONS_POLICY, "unbalanced parentheses"));
                }
                depth -= 1;
            }
            _ => {}
        }
        if character == separator && depth == 0 && !quoted {
            parts.push(value[start..index].to_string());
            start = index + character.len_utf8();
        }
    }
    if quoted || depth != 0 {
        return Err(invalid(
            PERMISSIONS_POLICY,
            "unbalanced quoted string or parentheses",
        ));
    }
    parts.push(value[start..].to_string());
    Ok(parts)
}

/// Parses a bare allowlist member: exactly one value (`*`, `self`,
/// `src`, `none`, or a quoted origin). Inner lists keep their own path.
fn parse_permission_allowlist_bare_member(value: &str) -> Result<PermissionAllowlist> {
    if value.is_empty() {
        return Err(invalid(PERMISSIONS_POLICY, "allowlist must not be empty"));
    }
    if value.split_ascii_whitespace().count() != 1 {
        return Err(invalid(
            PERMISSIONS_POLICY,
            "bare allowlist must be a single value",
        ));
    }
    parse_permission_allowlist(value)
}

fn parse_permission_allowlist(value: &str) -> Result<PermissionAllowlist> {
    if value.is_empty() || value == "none" {
        return Ok(PermissionAllowlist::None);
    }
    if value == "*" {
        return Ok(PermissionAllowlist::Any);
    }
    let mut values = Vec::new();
    for token in value.split_ascii_whitespace() {
        let parsed = if token == "self" {
            PermissionAllowlistValue::SelfOrigin
        } else if token == "src" {
            PermissionAllowlistValue::Src
        } else if token == "none" {
            return Err(invalid(
                PERMISSIONS_POLICY,
                "none cannot be combined with other values",
            ));
        } else if token.starts_with('"') && token.ends_with('"') && token.len() > 2 {
            let origin = parse_permission_origin(&token[1..token.len() - 1])?;
            if origin == "null" {
                return Err(invalid(
                    PERMISSIONS_POLICY,
                    "opaque null origin is not an allowlist origin",
                ));
            }
            PermissionAllowlistValue::Origin(origin)
        } else {
            return Err(invalid(PERMISSIONS_POLICY, "allowlist value is malformed"));
        };
        if values.contains(&parsed) {
            return Err(BrowserPolicyError::Duplicate {
                field: PERMISSIONS_POLICY,
                value: token.to_string(),
            });
        }
        values.push(parsed);
    }
    if values.is_empty() {
        Ok(PermissionAllowlist::None)
    } else {
        Ok(PermissionAllowlist::Values(values))
    }
}

fn parse_permission_origin(value: &str) -> Result<String> {
    if let Some(rest) = value
        .strip_prefix("https://*.")
        .or_else(|| value.strip_prefix("http://*."))
    {
        if rest.is_empty()
            || rest.contains('/')
            || rest.contains(':')
            || rest.contains('?')
            || rest.contains('#')
            || !rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            || rest.starts_with('.')
            || rest.ends_with('.')
            || rest.contains("..")
        {
            return Err(invalid(
                PERMISSIONS_POLICY,
                "subdomain wildcard origin is malformed",
            ));
        }
        let scheme = if value.starts_with("https://") {
            "https://*."
        } else {
            "http://*."
        };
        return Ok(format!("{scheme}{rest}"));
    }
    parse_origin(value, PERMISSIONS_POLICY).and_then(|origin| {
        if origin == "null" {
            Err(invalid(
                PERMISSIONS_POLICY,
                "opaque null origin is not an allowlist origin",
            ))
        } else {
            Ok(origin)
        }
    })
}

fn serialize_permissions_directive(directive: &PermissionsDirective) -> String {
    let allowlist = match &directive.allowlist {
        PermissionAllowlist::Any => "*".to_string(),
        PermissionAllowlist::None => String::new(),
        PermissionAllowlist::Values(values) => values
            .iter()
            .map(|value| match value {
                PermissionAllowlistValue::SelfOrigin => "self".to_string(),
                PermissionAllowlistValue::Src => "src".to_string(),
                PermissionAllowlistValue::Origin(origin) => format!("\"{origin}\""),
            })
            .collect::<Vec<_>>()
            .join(" "),
    };
    format!("{}=({allowlist})", directive.feature)
}
