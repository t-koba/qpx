use super::*;

/// A CSP directive name.  Unknown extension names are preserved after token validation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CspDirectiveName {
    /// A standard CSP directive name.
    Standard(String),
    /// An extension directive name with a valid token spelling.
    Extension(String),
}

impl CspDirectiveName {
    fn parse(value: &str) -> Result<Self> {
        if !is_ascii_token(value)
            || !value
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic())
        {
            return Err(invalid(
                CONTENT_SECURITY_POLICY,
                "directive name is not a token",
            ));
        }
        let value = value.to_ascii_lowercase();
        let standard = matches!(
            value.as_str(),
            "base-uri"
                | "child-src"
                | "connect-src"
                | "default-src"
                | "fenced-frame-src"
                | "font-src"
                | "form-action"
                | "frame-ancestors"
                | "frame-src"
                | "img-src"
                | "manifest-src"
                | "media-src"
                | "object-src"
                | "plugin-types"
                | "prefetch-src"
                | "report-to"
                | "report-uri"
                | "require-sri-for"
                | "require-trusted-types-for"
                | "sandbox"
                | "script-src"
                | "script-src-attr"
                | "script-src-elem"
                | "style-src"
                | "style-src-attr"
                | "style-src-elem"
                | "trusted-types"
                | "upgrade-insecure-requests"
                | "worker-src"
                | "navigate-to"
                | "webrtc"
                | "block-all-mixed-content"
        );
        Ok(if standard {
            Self::Standard(value)
        } else {
            Self::Extension(value)
        })
    }

    /// Returns the canonical lower-case directive name.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Standard(value) | Self::Extension(value) => value,
        }
    }
}

/// A validated CSP source expression or directive value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CspValue {
    /// A quoted CSP keyword such as `'self'`.
    Keyword(String),
    /// A quoted nonce source.
    Nonce(String),
    /// A quoted hash source.
    Hash {
        /// Hash algorithm name.
        algorithm: CspHashAlgorithm,
        /// Base64-encoded digest.
        value: String,
    },
    /// A scheme source such as `https:`.
    Scheme(String),
    /// A host source such as `https://cdn.example`.
    Host(String),
    /// A validated CSP token used by directive-specific grammars.
    Token(String),
}

/// CSP hash algorithm names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CspHashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl fmt::Display for CspHashAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        })
    }
}

impl CspValue {
    fn parse(value: &str) -> Result<Self> {
        if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(invalid(
                CONTENT_SECURITY_POLICY,
                "directive value is empty or contains controls",
            ));
        }
        if value.starts_with('\'') {
            if !value.ends_with('\'') || value.len() < 2 || value[1..value.len() - 1].contains('\'')
            {
                return Err(invalid(
                    CONTENT_SECURITY_POLICY,
                    "quoted source expression is malformed",
                ));
            }
            let inner = &value[1..value.len() - 1];
            if let Some(nonce) = inner.strip_prefix("nonce-") {
                if !is_csp_base64(nonce) {
                    return Err(invalid(
                        CONTENT_SECURITY_POLICY,
                        "nonce source is not base64-like",
                    ));
                }
                return Ok(Self::Nonce(nonce.to_string()));
            }
            if matches!(
                inner,
                "none"
                    | "self"
                    | "unsafe-inline"
                    | "unsafe-eval"
                    | "unsafe-hashes"
                    | "strict-dynamic"
                    | "report-sample"
                    | "wasm-unsafe-eval"
                    | "unsafe-allow-redirects"
                    | "trusted-types-eval"
                    | "report-sha256"
                    | "report-sha384"
                    | "report-sha512"
                    | "unsafe-webtransport-hashes"
            ) {
                return Ok(Self::Keyword(inner.to_string()));
            }
            if let Some((algorithm, digest)) = inner.split_once('-') {
                let algorithm = match algorithm {
                    "sha256" => CspHashAlgorithm::Sha256,
                    "sha384" => CspHashAlgorithm::Sha384,
                    "sha512" => CspHashAlgorithm::Sha512,
                    _ => {
                        return Err(invalid(CONTENT_SECURITY_POLICY, "unknown hash algorithm"));
                    }
                };
                if !is_csp_base64(digest) {
                    return Err(invalid(
                        CONTENT_SECURITY_POLICY,
                        "hash source is not base64-like",
                    ));
                }
                return Ok(Self::Hash {
                    algorithm,
                    value: digest.to_string(),
                });
            }
            return Err(invalid(CONTENT_SECURITY_POLICY, "unknown quoted keyword"));
        }
        if value == "*" {
            return Ok(Self::Host(value.to_string()));
        }
        if value.ends_with(':') && is_csp_scheme(value.trim_end_matches(':')) {
            return Ok(Self::Scheme(value.to_ascii_lowercase()));
        }
        if is_csp_host_expression(value) {
            return Ok(Self::Host(value.to_string()));
        }
        if !crate::http_token::is_http_token(value) || value.contains('\'') {
            return Err(invalid(
                CONTENT_SECURITY_POLICY,
                "directive value is not a token",
            ));
        }
        Ok(Self::Token(value.to_string()))
    }

    fn serialize(&self) -> String {
        match self {
            Self::Keyword(value) => format!("'{value}'"),
            Self::Nonce(value) => format!("'nonce-{value}'"),
            Self::Hash { algorithm, value } => format!("'{algorithm}-{value}'"),
            Self::Scheme(value) | Self::Host(value) | Self::Token(value) => value.clone(),
        }
    }
}

/// One parsed CSP directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspDirective {
    name: CspDirectiveName,
    values: Vec<CspValue>,
}

impl CspDirective {
    /// Returns the directive name.
    pub fn name(&self) -> &CspDirectiveName {
        &self.name
    }

    /// Returns validated directive values.
    pub fn values(&self) -> &[CspValue] {
        &self.values
    }
}

/// A parsed and validated Content-Security-Policy value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentSecurityPolicy {
    directives: Vec<CspDirective>,
    serialized: String,
}

impl ContentSecurityPolicy {
    /// Parses a CSP field value and rejects duplicate directives and malformed sources.
    pub fn parse(value: &str) -> Result<Self> {
        let mut directives = Vec::new();
        let mut seen = BTreeSet::new();
        for raw_directive in value.split(';') {
            let raw_directive = raw_directive.trim();
            if raw_directive.is_empty() {
                // The serialized-policy parser ignores empty segments, so a
                // trailing semicolon is not a malformed directive.
                continue;
            }
            let mut parts = raw_directive.split_ascii_whitespace();
            let name = CspDirectiveName::parse(
                parts
                    .next()
                    .ok_or_else(|| invalid(CONTENT_SECURITY_POLICY, "directive has no name"))?,
            )?;
            if !seen.insert(name.as_str().to_string()) {
                return Err(BrowserPolicyError::Duplicate {
                    field: CONTENT_SECURITY_POLICY,
                    value: name.as_str().to_string(),
                });
            }
            let values = parts.map(CspValue::parse).collect::<Result<Vec<_>>>()?;
            directives.push(CspDirective { name, values });
        }
        if directives.is_empty() {
            return Err(invalid(CONTENT_SECURITY_POLICY, "policy must not be empty"));
        }
        let serialized = directives
            .iter()
            .map(|directive| {
                let mut value = directive.name.as_str().to_string();
                for item in &directive.values {
                    value.push(' ');
                    value.push_str(item.serialize().as_str());
                }
                value
            })
            .collect::<Vec<_>>()
            .join("; ");
        Ok(Self {
            directives,
            serialized,
        })
    }

    /// Returns parsed CSP directives.
    pub fn directives(&self) -> &[CspDirective] {
        &self.directives
    }

    /// Returns the canonical field value.
    pub fn as_str(&self) -> &str {
        &self.serialized
    }

    /// Replaces upstream CSP and applies this policy as `Content-Security-Policy`.
    pub fn apply(&self, headers: &mut HeaderMap) {
        remove_header(headers, CONTENT_SECURITY_POLICY);
        insert_header(headers, CONTENT_SECURITY_POLICY, self.as_str());
    }
}
