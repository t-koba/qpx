//! HTTP API lifecycle metadata for RFC 8594 and RFC 9745.

use crate::structured_fields::{Date, Integer, ItemSerializer};
use http::HeaderMap;
use http::HeaderValue;
use http::header::{HeaderName, LINK};
use qpx_core::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

static DEPRECATION: HeaderName = HeaderName::from_static("deprecation");
static SUNSET: HeaderName = HeaderName::from_static("sunset");

#[derive(Debug, Clone, PartialEq, Eq)]
/// One RFC 8288 `Link` value carrying a target URI-reference, relation types
/// and an optional media type.
pub struct LinkValue {
    target: String,
    relation: String,
    media_type: Option<String>,
}

impl LinkValue {
    /// Creates a link value from a target and RFC 8288 relation-type list,
    /// validating both.
    pub fn new(
        target: impl Into<String>,
        relation: impl Into<String>,
    ) -> Result<Self, ApiMetadataError> {
        let value = Self {
            target: target.into(),
            relation: relation.into(),
            media_type: None,
        };
        value.validate()?;
        Ok(value)
    }

    /// Sets the optional `type` target attribute, validating it.
    pub fn with_media_type(
        mut self,
        media_type: impl Into<String>,
    ) -> Result<Self, ApiMetadataError> {
        self.media_type = Some(media_type.into());
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), ApiMetadataError> {
        if self.target.is_empty() || !self.target.bytes().all(is_uri_char) {
            return Err(ApiMetadataError::InvalidLinkTarget);
        }
        if !valid_relation_list(&self.relation) {
            return Err(ApiMetadataError::InvalidLinkRelation);
        }
        if let Some(media_type) = self.media_type.as_deref()
            && (media_type.is_empty() || media_type.bytes().any(|byte| byte < 0x20 || byte == 0x7f))
        {
            return Err(ApiMetadataError::InvalidMediaType);
        }
        Ok(())
    }

    fn serialize(&self) -> Result<String, ApiMetadataError> {
        self.validate()?;
        let mut value = format!("<{}>; rel=\"{}\"", self.target, quote(&self.relation));
        if let Some(media_type) = self.media_type.as_deref() {
            value.push_str("; type=\"");
            value.push_str(&quote(media_type));
            value.push('"');
        }
        Ok(value)
    }
}

#[derive(Debug, Clone, Default)]
/// Deprecation, Sunset and Link metadata emitted as response fields.
pub struct ApiMetadata {
    /// Deprecation time emitted as an RFC 9745 Structured Field Date.
    pub deprecation: Option<SystemTime>,
    /// Sunset time emitted as an RFC 8594 HTTP-date.
    pub sunset: Option<SystemTime>,
    /// Link values emitted as RFC 8288 `Link` fields.
    pub links: Vec<LinkValue>,
}

/// Pre-serialized lifecycle fields for request-independent route metadata.
#[derive(Debug, Clone, Default)]
pub struct PreparedApiMetadata {
    deprecation: Option<HeaderValue>,
    sunset: Option<HeaderValue>,
    links: Vec<HeaderValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
/// Reasons API lifecycle metadata cannot be built or applied.
pub enum ApiMetadataError {
    #[error("API lifecycle date is outside the RFC 9651 integer range")]
    /// A timestamp lies outside the RFC 9651 integer range.
    DateRange,
    #[error("Sunset must not be earlier than Deprecation")]
    /// Sunset is earlier than Deprecation.
    SunsetBeforeDeprecation,
    #[error("Link target is invalid")]
    /// Link target is empty or contains characters outside RFC 3986 URI characters.
    InvalidLinkTarget,
    #[error("Link relation type is invalid")]
    /// Link relation list is empty or contains invalid relation types.
    InvalidLinkRelation,
    #[error("Link media type is invalid")]
    /// Link media type is empty or contains control characters.
    InvalidMediaType,
    #[error("API metadata cannot be represented as an HTTP field value")]
    /// A serialized field cannot be represented as an HTTP field value.
    InvalidHeaderValue,
    #[error("Deprecation is not an RFC 9651 Date item")]
    /// A `Deprecation` field is not an RFC 9651 Date item.
    InvalidDeprecation,
}

impl ApiMetadata {
    /// Validates and pre-serializes the metadata fields.
    ///
    /// Rejects Sunset earlier than Deprecation and values that cannot be
    /// encoded as RFC 9651 dates or HTTP field values.
    pub fn prepare(&self) -> Result<PreparedApiMetadata, ApiMetadataError> {
        if let (Some(deprecation), Some(sunset)) = (self.deprecation, self.sunset)
            && sunset < deprecation
        {
            return Err(ApiMetadataError::SunsetBeforeDeprecation);
        }
        let deprecation = self
            .deprecation
            .map(|deprecation| {
                let seconds = unix_seconds(deprecation)?;
                let integer =
                    Integer::try_from(seconds).map_err(|_| ApiMetadataError::DateRange)?;
                let value = ItemSerializer::new()
                    .bare_item(Date::from_unix_seconds(integer))
                    .finish();
                HeaderValue::from_str(&value).map_err(|_| ApiMetadataError::InvalidHeaderValue)
            })
            .transpose()?;
        let sunset = self
            .sunset
            .map(|sunset| {
                HeaderValue::from_str(&httpdate::fmt_http_date(sunset))
                    .map_err(|_| ApiMetadataError::InvalidHeaderValue)
            })
            .transpose()?;
        let links = self
            .links
            .iter()
            .map(|link| {
                HeaderValue::from_str(&link.serialize()?)
                    .map_err(|_| ApiMetadataError::InvalidHeaderValue)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PreparedApiMetadata {
            deprecation,
            sunset,
            links,
        })
    }

    /// Prepares the metadata and inserts the fields into `headers`.
    pub fn apply(&self, headers: &mut HeaderMap) -> Result<(), ApiMetadataError> {
        self.prepare()?.apply(headers);
        Ok(())
    }
}

impl PreparedApiMetadata {
    /// Returns the number of field lines emitted by [`Self::apply`].
    pub fn field_line_count(&self) -> usize {
        usize::from(self.deprecation.is_some())
            + usize::from(self.sunset.is_some())
            + self.links.len()
    }

    /// Inserts the pre-serialized fields into `headers`, replacing `Deprecation`
    /// and `Sunset` and appending each `Link` value.
    pub fn apply(&self, headers: &mut impl OrdinaryHeaderMut) {
        headers.ordinary_reserve(self.field_line_count());
        if let Some(value) = self.deprecation.as_ref()
            && let Ok(name) = OrdinaryHeaderName::try_from(DEPRECATION.clone())
        {
            headers.ordinary_insert(name, value.clone());
        }
        if let Some(value) = self.sunset.as_ref()
            && let Ok(name) = OrdinaryHeaderName::try_from(SUNSET.clone())
        {
            headers.ordinary_insert(name, value.clone());
        }
        if let Ok(name) = OrdinaryHeaderName::try_from(LINK) {
            for value in &self.links {
                headers.ordinary_append(name.clone(), value.clone());
            }
        }
    }
}

fn unix_seconds(value: SystemTime) -> Result<i64, ApiMetadataError> {
    match value.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).map_err(|_| ApiMetadataError::DateRange),
        Err(error) => i64::try_from(error.duration().as_secs())
            .map(|seconds| -seconds)
            .map_err(|_| ApiMetadataError::DateRange),
    }
}

/// RFC 8288 `relation-types = relation-type *( 1*SP relation-type )`.
/// `1*SP` is one or more SP, so consecutive spaces are valid separators.
/// Checking the whole list keeps other whitespace out of the verbatim
/// serialization and rejects an all-whitespace value.
fn valid_relation_list(value: &str) -> bool {
    if value.is_empty() || value.starts_with(' ') || value.ends_with(' ') {
        return false;
    }
    if value
        .bytes()
        .any(|byte| byte != b' ' && byte.is_ascii_whitespace())
    {
        return false;
    }
    value
        .split(' ')
        .filter(|member| !member.is_empty())
        .all(valid_relation_type)
}

fn valid_relation_type(value: &str) -> bool {
    let token = !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'.' | b'+' | b'-' | b'^' | b'_'
                )
        });
    if token {
        return true;
    }

    // RFC 8288 extension relations are RFC 3986 URIs. `Url` also accepts IRIs
    // and values it silently normalizes, but this module emits the input
    // verbatim, so only accept ASCII URI characters here.
    value.bytes().all(is_uri_char)
        && has_valid_percent_escapes(value)
        && url::Url::parse(value).is_ok()
}

/// `Url::parse` tolerates a bare `%` and malformed triplets. The serializer
/// emits the relation verbatim, so reject anything that is not RFC 3986
/// `pct-encoded` syntax.
fn has_valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len()
            || !bytes[index + 1].is_ascii_hexdigit()
            || !bytes[index + 2].is_ascii_hexdigit()
        {
            return false;
        }
        index += 3;
    }
    true
}

/// RFC 3986 `unreserved / reserved / pct-encoded` characters, excluding
/// delimiters that would change the Link header syntax.
fn is_uri_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

fn quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests;
