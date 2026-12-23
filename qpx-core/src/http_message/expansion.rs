use super::*;

/// The finite encodings supported by configured selected-field expansion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderExpansionEncoding {
    /// Percent encode every non-alphanumeric byte (not form-urlencoding).
    UrlQuery,
    /// Like UrlQuery, including encoding slashes and punctuation.
    PathSegment,
    /// Reject ASCII controls and validate as a HeaderValue, preserving text.
    Header,
    /// Accept an IP address or the existing ASCII hostname grammar.
    Host,
}

/// Declarative input only: literals or named fields with a finite encoding.
///
/// There is no placeholder parser, request context, callback or raw modifier.
/// The caller retains responsibility for its configured template grammar.
#[derive(Clone)]
pub enum HeaderExpansionSegment {
    /// Caller-provided template text, copied verbatim.
    Literal(String),
    /// Select the first occurrence and apply the chosen encoding inside the owner.
    Field {
        /// Selected field, including a literal Content-Length name.
        name: HeaderName,
        /// Encoding and validation to apply to the selected text.
        encoding: HeaderExpansionEncoding,
    },
}

impl fmt::Debug for HeaderExpansionSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderExpansionSegment")
            .finish_non_exhaustive()
    }
}

/// A configured expansion executed inside the header owner.
///
/// Only the complete output string escapes. Selection uses HeaderMap's first
/// occurrence: absent or nontextual first values substitute empty text, without
/// seeking later duplicates. This also applies to literal Content-Length text,
/// including padded, invalid and conflicting declarations; it never resolves a
/// numeric length. Empty substitutions still undergo the selected validation
/// (so Host rejects them). Literals are copied verbatim, not encoded/validated.
/// Debug and errors never include selected values or contextual literals.
///
/// This is a configured effect, not a general Content-Length text accessor:
/// ```compile_fail,E0308
/// use qpx_core::http_message::Headers;
/// let _ = Headers::new().get(&http::header::CONTENT_LENGTH);
/// ```
/// ```compile_fail,E0599
/// use qpx_core::http_message::Headers;
/// let _ = Headers::new().content_length_text();
/// ```
/// ```compile_fail,E0616
/// use qpx_core::http_message::HeaderExpansionPlan;
/// let plan = HeaderExpansionPlan::new([]);
/// let _ = plan.segments;
/// ```
#[derive(Clone)]
pub struct HeaderExpansionPlan {
    segments: Vec<HeaderExpansionSegment>,
}

impl fmt::Debug for HeaderExpansionPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderExpansionPlan")
            .finish_non_exhaustive()
    }
}

/// Static expansion diagnostics, with no selected field names or values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeaderExpansionError {
    /// The selected text contained an ASCII control character.
    #[error("template header value contains a control character")]
    HeaderControlCharacter,
    /// HeaderValue validation rejected the selected text.
    #[error("invalid template header value")]
    InvalidHeaderValue,
    /// Host expansion selected empty text, including absent/nontextual fields.
    #[error("template host value must not be empty")]
    EmptyHost,
    /// A non-IP host contained controls or authority/path delimiters.
    #[error("template host value contains invalid characters")]
    InvalidHostCharacters,
    /// A non-IP host failed the ASCII hostname label grammar.
    #[error("template host value is not a valid host name")]
    InvalidHostName,
}

impl HeaderExpansionPlan {
    /// Build a configured effect from literals and selected-field encodings.
    pub fn new(segments: impl IntoIterator<Item = HeaderExpansionSegment>) -> Self {
        Self {
            segments: segments.into_iter().collect(),
        }
    }

    /// Render the whole plan, or return a value-free validation error.
    pub fn render(&self, headers: &Headers) -> Result<String, HeaderExpansionError> {
        use HeaderExpansionEncoding as Encoding;
        use HeaderExpansionError as Error;
        use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

        let mut out = String::new();
        for segment in &self.segments {
            let (name, encoding) = match segment {
                HeaderExpansionSegment::Literal(literal) => {
                    out.push_str(literal);
                    continue;
                }
                HeaderExpansionSegment::Field { name, encoding } => (name, encoding),
            };
            let value = headers
                .inner
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            match encoding {
                Encoding::UrlQuery | Encoding::PathSegment => {
                    out.extend(utf8_percent_encode(value, NON_ALPHANUMERIC));
                }
                Encoding::Header => {
                    if value.bytes().any(|byte| byte.is_ascii_control()) {
                        return Err(Error::HeaderControlCharacter);
                    }
                    HeaderValue::from_str(value).map_err(|_| Error::InvalidHeaderValue)?;
                    out.push_str(value);
                }
                Encoding::Host => {
                    validate_expansion_host(value)?;
                    out.push_str(value);
                }
            }
        }
        Ok(out)
    }
}

fn validate_expansion_host(value: &str) -> Result<(), HeaderExpansionError> {
    use HeaderExpansionError as Error;
    if value.is_empty() {
        return Err(Error::EmptyHost);
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if value.bytes().any(|byte| byte.is_ascii_control())
        || value.contains(['/', '?', '#', '@', ':'])
    {
        return Err(Error::InvalidHostCharacters);
    }
    for label in value.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(Error::InvalidHostName);
        }
    }
    Ok(())
}
