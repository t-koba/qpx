//! RFC 6266 Content-Disposition field codec.

use http::HeaderValue;
use qpx_core::http_token::is_http_token;
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed RFC 6266 `Content-Disposition` field value.
pub struct ContentDisposition {
    /// Disposition type in lowercase.
    pub disposition: String,
    /// Lowercased parameters; extended (`*`) values are decoded and UTF-8
    /// charset parameters keep their `*` suffix.
    pub parameters: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
/// Reasons `Content-Disposition` parsing or serialization fails.
pub enum ContentDispositionError {
    #[error("Content-Disposition is not visible ASCII")]
    /// Field value is not visible ASCII.
    InvalidBytes,
    #[error("Content-Disposition disposition type is invalid")]
    /// Disposition type is missing or not an HTTP token.
    InvalidDisposition,
    #[error("Content-Disposition parameter is malformed")]
    /// A parameter is malformed, has an invalid name, or fails quoting.
    InvalidParameter,
    #[error("Content-Disposition contains a duplicate parameter: {0}")]
    /// The same parameter name occurs more than once.
    DuplicateParameter(String),
    #[error("Content-Disposition extended parameter uses an unsupported charset")]
    /// An extended parameter uses a charset other than UTF-8.
    UnsupportedCharset,
    #[error("Content-Disposition extended parameter is malformed")]
    /// An extended parameter lacks a charset/language/value or its
    /// percent-encoded payload is invalid UTF-8.
    InvalidExtendedValue,
}

impl ContentDisposition {
    /// Parses a `Content-Disposition` field, decoding RFC 5987 extended
    /// parameters.
    ///
    /// Rejects non-ASCII values, malformed parameters, duplicate names,
    /// unsupported extended charsets, and invalid percent-encoded values.
    pub fn parse(value: &HeaderValue) -> Result<Self, ContentDispositionError> {
        let source = value
            .to_str()
            .map_err(|_| ContentDispositionError::InvalidBytes)?;
        let parts = crate::parameter::split_quoted(source, ';')
            .ok_or(ContentDispositionError::InvalidParameter)?;
        let disposition = parts
            .first()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| is_http_token(value))
            .ok_or(ContentDispositionError::InvalidDisposition)?;
        let mut parameters = BTreeMap::new();
        for part in parts.iter().skip(1) {
            let (name, raw_value) = part
                .split_once('=')
                .ok_or(ContentDispositionError::InvalidParameter)?;
            let name = name.trim().to_ascii_lowercase();
            if !is_http_token(&name) {
                return Err(ContentDispositionError::InvalidParameter);
            }
            let decoded = if name.ends_with('*') {
                decode_extended(raw_value.trim())?
            } else {
                crate::parameter::decode_value(raw_value.trim())
                    .ok_or(ContentDispositionError::InvalidParameter)?
            };
            if parameters.insert(name.clone(), decoded).is_some() {
                return Err(ContentDispositionError::DuplicateParameter(name));
            }
        }
        Ok(Self {
            disposition,
            parameters,
        })
    }

    /// Returns the preferred filename, preferring decoded `filename*` over
    /// `filename`.
    pub fn filename(&self) -> Option<&str> {
        self.parameters
            .get("filename*")
            .or_else(|| self.parameters.get("filename"))
            .map(String::as_str)
    }

    /// Serializes the disposition and parameters, rejecting a non-token
    /// disposition, invalid or duplicate parameter names, and `*`-suffixed
    /// parameter names.
    pub fn to_header_value(&self) -> Result<HeaderValue, ContentDispositionError> {
        if !is_http_token(&self.disposition) {
            return Err(ContentDispositionError::InvalidDisposition);
        }
        let mut output = self.disposition.to_ascii_lowercase();
        let mut seen = HashSet::new();
        for (name, value) in &self.parameters {
            if !is_http_token(name) || name.ends_with('*') {
                return Err(ContentDispositionError::InvalidParameter);
            }
            let normalized = name.to_ascii_lowercase();
            if !seen.insert(normalized.clone()) {
                return Err(ContentDispositionError::DuplicateParameter(normalized));
            }
            output.push_str("; ");
            output.push_str(name);
            output.push_str("=\"");
            for character in value.chars() {
                if matches!(character, '\\' | '"') {
                    output.push('\\');
                }
                output.push(character);
            }
            output.push('"');
        }
        HeaderValue::from_str(&output).map_err(|_| ContentDispositionError::InvalidBytes)
    }
}

fn decode_extended(value: &str) -> Result<String, ContentDispositionError> {
    let value =
        crate::parameter::decode_value(value).ok_or(ContentDispositionError::InvalidParameter)?;
    let mut parts = value.splitn(3, '\'');
    let charset = parts.next().unwrap_or_default();
    let _language = parts
        .next()
        .ok_or(ContentDispositionError::InvalidExtendedValue)?;
    let encoded = parts
        .next()
        .ok_or(ContentDispositionError::InvalidExtendedValue)?;
    if !charset.eq_ignore_ascii_case("utf-8") {
        return Err(ContentDispositionError::UnsupportedCharset);
    }
    let bytes = percent_decode(encoded)?;
    String::from_utf8(bytes).map_err(|_| ContentDispositionError::InvalidExtendedValue)
}

fn percent_decode(value: &str) -> Result<Vec<u8>, ContentDispositionError> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(ContentDispositionError::InvalidExtendedValue);
            }
            let high = hex(bytes[index + 1])?;
            let low = hex(bytes[index + 2])?;
            output.push((high << 4) | low);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    Ok(output)
}

fn hex(value: u8) -> Result<u8, ContentDispositionError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(ContentDispositionError::InvalidExtendedValue),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_filename_takes_precedence() {
        let parsed = ContentDisposition::parse(&HeaderValue::from_static(
            "attachment; filename=report.txt; filename*=UTF-8''r%C3%A9sum%C3%A9.txt",
        ))
        .unwrap();
        assert_eq!(parsed.filename(), Some("résumé.txt"));
    }

    #[test]
    fn serializer_rejects_case_insensitive_duplicate_parameters() {
        let disposition = ContentDisposition {
            disposition: "attachment".into(),
            parameters: BTreeMap::from([
                ("Filename".into(), "a.txt".into()),
                ("filename".into(), "b.txt".into()),
            ]),
        };

        assert!(matches!(
            disposition.to_header_value(),
            Err(ContentDispositionError::DuplicateParameter(name)) if name == "filename"
        ));
    }

    #[test]
    fn duplicate_parameter_is_rejected() {
        assert!(matches!(
            ContentDisposition::parse(&HeaderValue::from_static(
                "attachment; filename=a; filename=b"
            )),
            Err(ContentDispositionError::DuplicateParameter(_))
        ));
    }
}
