//! Server/intermediary Cookie and Set-Cookie parsing and response-policy hardening aligned with RFC 10025.
use anyhow::{Result, anyhow};
#[cfg(test)]
use http::HeaderMap;
use http::header::{HeaderValue, SET_COOKIE};
use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// RFC 10025 `SameSite` response-attribute values.
pub enum SameSite {
    /// Send the cookie only for same-site requests.
    Strict,
    /// Send the cookie for same-site requests and top-level cross-site navigations.
    Lax,
    /// Send the cookie for all requests; requires `Secure`.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// A `name=value` pair parsed from a `Cookie` request field.
pub struct CookiePair {
    /// Cookie name.
    pub name: String,
    /// Cookie value with surrounding double quotes removed.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed `Set-Cookie` response field.
pub struct SetCookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value without surrounding quotes.
    pub value: String,
    /// Whether the original cookie value was enclosed in double quotes.
    pub quoted: bool,
    /// Raw `Expires` attribute value, validated as an HTTP date.
    pub expires: Option<String>,
    /// `Max-Age` lifetime in seconds.
    pub max_age: Option<i64>,
    /// Normalized `Domain` attribute (lowercase, leading dot removed).
    pub domain: Option<String>,
    /// `Path` attribute; validated to begin with `/`.
    pub path: Option<String>,
    /// Whether the `Secure` attribute is set.
    pub secure: bool,
    /// Whether the `HttpOnly` attribute is set.
    pub http_only: bool,
    /// `SameSite` attribute, if present.
    pub same_site: Option<SameSite>,
    /// Whether the `Partitioned` attribute is set.
    pub partitioned: bool,
    /// Unrecognized extension attributes, preserved for round-tripping.
    pub extensions: Vec<CookieAttribute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// An unrecognized `Set-Cookie` attribute preserved verbatim.
pub struct CookieAttribute {
    /// Attribute name.
    pub name: String,
    /// Optional attribute value.
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Policy applied to `Set-Cookie` fields before forwarding.
pub struct CookieSecurityPolicy {
    /// Add `Secure` to every cookie; requires a secure transport.
    pub require_secure: bool,
    /// Add `HttpOnly` to every cookie.
    pub require_http_only: bool,
    /// When set, replaces each cookie's `SameSite` attribute.
    pub same_site: Option<SameSite>,
    /// Add `Partitioned` (and `Secure`) to every cookie; requires a secure transport.
    pub require_partitioned: bool,
    /// Maximum accepted length in bytes of one `Set-Cookie` field value.
    pub max_field_bytes: usize,
}

impl CookieSecurityPolicy {
    /// Rewrites every `Set-Cookie` field according to this policy, preserving
    /// field order.
    ///
    /// Fails when a Secure or Partitioned requirement is applied on an insecure
    /// transport, when a field exceeds `max_field_bytes`, or when any field
    /// fails parsing or re-serialization.
    pub fn apply_response(
        &self,
        headers: &mut impl OrdinaryHeaderMut,
        secure_transport: bool,
    ) -> Result<()> {
        let set_cookie = OrdinaryHeaderName::try_from(SET_COOKIE)
            .map_err(|_| anyhow!("Set-Cookie is not an ordinary field name"))?;
        if headers.ordinary_values(&set_cookie).next().is_none() {
            return Ok(());
        }
        if (self.require_secure || self.require_partitioned) && !secure_transport {
            return Err(anyhow!(
                "secure Set-Cookie policy cannot be applied on an insecure origin"
            ));
        }
        let values = headers
            .ordinary_values(&set_cookie)
            .map(|value| {
                if value.as_bytes().len() > self.max_field_bytes {
                    return Err(anyhow!("Set-Cookie field exceeds configured limit"));
                }
                let raw = value
                    .to_str()
                    .map_err(|_| anyhow!("Set-Cookie field is not ASCII"))?;
                let mut cookie = SetCookie::parse(raw)?;
                cookie.secure |= self.require_secure || self.require_partitioned;
                cookie.http_only |= self.require_http_only;
                if let Some(same_site) = self.same_site {
                    cookie.same_site = Some(same_site);
                }
                cookie.partitioned |= self.require_partitioned;
                HeaderValue::from_str(&cookie.serialize()?)
                    .map_err(|_| anyhow!("serialized Set-Cookie field is invalid"))
            })
            .collect::<Result<Vec<_>>>()?;
        if values.is_empty() {
            return Ok(());
        }
        headers.ordinary_remove(&set_cookie);
        for value in values {
            headers.ordinary_append(set_cookie.clone(), value);
        }
        Ok(())
    }
}

impl SetCookie {
    /// Parses a `Set-Cookie` field value.
    ///
    /// Rejects duplicate attributes, malformed `Expires`, `Max-Age`, `Domain`,
    /// `Path` and `SameSite` values, invalid extension attributes, and cookies
    /// that violate the prefix or `Secure` rules checked by [`Self::validate`].
    pub fn parse(value: &str) -> Result<Self> {
        let mut parts = value.split(';');
        let pair_source = parts.next().unwrap_or_default().trim();
        let quoted = pair_source
            .split_once('=')
            .is_some_and(|(_, value)| value.starts_with('"') && value.ends_with('"'));
        let pair = parse_cookie_pair(pair_source)?;
        let mut cookie = Self {
            name: pair.name,
            value: pair.value,
            quoted,
            expires: None,
            max_age: None,
            domain: None,
            path: None,
            secure: false,
            http_only: false,
            same_site: None,
            partitioned: false,
            extensions: Vec::new(),
        };
        let mut seen = HashSet::new();
        for attribute in parts {
            let (name, value) = attribute
                .trim()
                .split_once('=')
                .map_or((attribute.trim(), None), |(name, value)| {
                    (name.trim(), Some(value.trim()))
                });
            let normalized = name.to_ascii_lowercase();
            if !seen.insert(normalized.clone()) {
                return Err(anyhow!("duplicate Set-Cookie attribute: {name}"));
            }
            match normalized.as_str() {
                "expires" => {
                    let value = require_attribute_value(name, value)?;
                    httpdate::parse_http_date(value)
                        .map_err(|_| anyhow!("invalid Expires attribute"))?;
                    cookie.expires = Some(value.to_string());
                }
                "max-age" => {
                    cookie.max_age = Some(require_attribute_value(name, value)?.parse()?);
                }
                "domain" => {
                    let domain = require_attribute_value(name, value)?;
                    cookie.domain = Some(normalize_cookie_domain(domain)?);
                }
                "path" => {
                    let path = require_attribute_value(name, value)?;
                    if !path.starts_with('/') || path.chars().any(char::is_control) {
                        return Err(anyhow!("invalid Path attribute"));
                    }
                    cookie.path = Some(path.to_string());
                }
                "secure" if value.is_none() => cookie.secure = true,
                "httponly" if value.is_none() => cookie.http_only = true,
                "samesite" => {
                    cookie.same_site = Some(
                        match require_attribute_value(name, value)?
                            .to_ascii_lowercase()
                            .as_str()
                        {
                            "strict" => SameSite::Strict,
                            "lax" => SameSite::Lax,
                            "none" => SameSite::None,
                            _ => return Err(anyhow!("invalid SameSite attribute")),
                        },
                    );
                }
                "partitioned" if value.is_none() => cookie.partitioned = true,
                _ => {
                    validate_extension_attribute(name, value)?;
                    cookie.extensions.push(CookieAttribute {
                        name: name.to_string(),
                        value: value.map(str::to_string),
                    });
                }
            }
        }
        cookie.validate()?;
        Ok(cookie)
    }

    /// Checks cookie name and value syntax, extension attributes, the
    /// `__Secure-` and `__Host-` prefix rules, and `Secure` requirements for
    /// `SameSite=None` and `Partitioned`.
    pub fn validate(&self) -> Result<()> {
        validate_cookie_name(&self.name)?;
        validate_cookie_value(&self.value)?;
        if let Some(domain) = self.domain.as_deref() {
            validate_cookie_domain(domain)?;
        }
        if self.name.starts_with("__Secure-") && !self.secure {
            return Err(anyhow!("__Secure- cookies require Secure"));
        }
        if self.name.starts_with("__Host-")
            && (!self.secure || self.domain.is_some() || self.path.as_deref() != Some("/"))
        {
            return Err(anyhow!(
                "__Host- cookies require Secure, Path=/, and no Domain"
            ));
        }
        if self.same_site == Some(SameSite::None) && !self.secure {
            return Err(anyhow!("SameSite=None cookies require Secure"));
        }
        if self.partitioned && !self.secure {
            return Err(anyhow!("Partitioned cookies require Secure"));
        }
        for extension in &self.extensions {
            validate_extension_attribute(&extension.name, extension.value.as_deref())?;
        }
        Ok(())
    }

    /// Serializes the cookie back into a `Set-Cookie` field value after
    /// validating it and its `Expires` attribute.
    pub fn serialize(&self) -> Result<String> {
        self.validate()?;
        let value = if self.quoted {
            format!("\"{}\"", self.value)
        } else {
            self.value.clone()
        };
        let mut output = format!("{}={}", self.name, value);
        if let Some(expires) = &self.expires {
            httpdate::parse_http_date(expires).map_err(|_| anyhow!("invalid Expires attribute"))?;
            output.push_str("; Expires=");
            output.push_str(expires);
        }
        if let Some(max_age) = self.max_age {
            output.push_str(&format!("; Max-Age={max_age}"));
        }
        if let Some(domain) = &self.domain {
            output.push_str("; Domain=");
            output.push_str(domain);
        }
        if let Some(path) = &self.path {
            output.push_str("; Path=");
            output.push_str(path);
        }
        if self.secure {
            output.push_str("; Secure");
        }
        if self.http_only {
            output.push_str("; HttpOnly");
        }
        if let Some(same_site) = self.same_site {
            output.push_str("; SameSite=");
            output.push_str(match same_site {
                SameSite::Strict => "Strict",
                SameSite::Lax => "Lax",
                SameSite::None => "None",
            });
        }
        if self.partitioned {
            output.push_str("; Partitioned");
        }
        for extension in &self.extensions {
            output.push_str("; ");
            output.push_str(&extension.name);
            if let Some(value) = extension.value.as_deref() {
                output.push('=');
                output.push_str(value);
            }
        }
        Ok(output)
    }
}

// RFC 1034 domain-name limits used by RFC 10025's subdomain grammar.
const MAX_DOMAIN_NAME_BYTES: usize = 253;
const MAX_DOMAIN_LABEL_BYTES: usize = 63;

fn normalize_cookie_domain(value: &str) -> Result<String> {
    // RFC 10025's user-agent processing ignores one legacy leading dot.
    let domain = value
        .strip_prefix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    validate_cookie_domain(&domain)?;
    Ok(domain)
}

fn validate_cookie_domain(domain: &str) -> Result<()> {
    let valid = !domain.is_empty()
        && domain.len() <= MAX_DOMAIN_NAME_BYTES
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= MAX_DOMAIN_LABEL_BYTES
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        });
    if !valid {
        return Err(anyhow!("invalid Domain attribute"));
    }
    Ok(())
}

fn validate_extension_attribute(name: &str, value: Option<&str>) -> Result<()> {
    if name.is_empty()
        || name
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'=' | b';'))
    {
        return Err(anyhow!("invalid Set-Cookie extension attribute name"));
    }
    if value.is_some_and(|value| {
        value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b';')
    }) {
        return Err(anyhow!("invalid Set-Cookie extension attribute value"));
    }
    Ok(())
}

/// Parses a `Cookie` request field into pairs; an empty field yields no
/// pairs.
///
/// Rejects pairs without `=`, invalid names, and invalid values.
pub fn parse_cookie_header(value: &str) -> Result<Vec<CookiePair>> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(';')
        .map(|pair| parse_cookie_pair(pair.trim_matches([' ', '\t'])))
        .collect()
}

fn parse_cookie_pair(value: &str) -> Result<CookiePair> {
    let (name, value) = value
        .split_once('=')
        .ok_or_else(|| anyhow!("cookie-pair is missing '='"))?;
    validate_cookie_name(name)?;
    let value = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value);
    validate_cookie_value(value)?;
    Ok(CookiePair {
        name: name.to_string(),
        value: value.to_string(),
    })
}

fn validate_cookie_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.bytes().any(|byte| {
            byte <= 0x20
                || byte >= 0x7f
                || matches!(
                    byte,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
    {
        return Err(anyhow!("invalid cookie name"));
    }
    Ok(())
}

fn validate_cookie_value(value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|byte| !matches!(byte, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
    {
        return Err(anyhow!("invalid cookie value"));
    }
    Ok(())
}

fn require_attribute_value<'a>(name: &str, value: Option<&'a str>) -> Result<&'a str> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("Set-Cookie attribute {name} requires a value"))
}

#[cfg(test)]
mod tests;
