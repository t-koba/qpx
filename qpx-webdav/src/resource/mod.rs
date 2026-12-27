use anyhow::{Result, anyhow};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::sync::Arc;

/// Canonical, root-relative WebDAV resource identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceId(Arc<str>);

impl ResourceId {
    /// Parses a root-relative request path into a canonical identifier,
    /// dropping any query or fragment and percent-decoding the path.
    ///
    /// Fails on invalid UTF-8, path traversal, or forbidden characters.
    pub fn parse(path: &str) -> Result<Self> {
        let (path, _) = path.split_once(['?', '#']).unwrap_or((path, ""));
        // Only raw delimiters separate a URI path from query or fragment.
        // After decoding, `?` and `#` are ordinary literal path data: an href
        // produced by `as_uri_path` must resolve to the same resource.
        let path = percent_decode_str(path)
            .decode_utf8()
            .map_err(|_| anyhow!("WebDAV resource path is not valid UTF-8"))?;
        Self::from_literal(&path)
    }

    /// Build an identifier from literal path data, without URL decoding or
    /// delimiter interpretation. Used for on-disk names and other assembled
    /// canonical paths that are not URL path components.
    pub(crate) fn from_literal(path: &str) -> Result<Self> {
        let mut canonical = String::with_capacity(path.len().saturating_add(1));
        canonical.push('/');
        let mut has_segment = false;
        for segment in path.split('/') {
            match segment {
                "" | "." => {}
                ".." => return Err(anyhow!("WebDAV resource path traversal is forbidden")),
                value
                    if value.contains('\\')
                        || value.contains('\0')
                        || value.chars().any(char::is_control) =>
                {
                    return Err(anyhow!(
                        "WebDAV resource path contains a forbidden character"
                    ));
                }
                value => {
                    if has_segment {
                        canonical.push('/');
                    }
                    canonical.push_str(value);
                    has_segment = true;
                }
            }
        }
        Ok(Self(canonical.into()))
    }

    /// Validate the representation emitted by Serialize, not a URL path.
    /// Percent sequences are literal here: decoding again would change valid
    /// identifiers such as `/%2e`, originally parsed from `/%252e`.
    pub(crate) fn from_canonical(path: &str) -> Result<Self> {
        let relative = path
            .strip_prefix('/')
            .ok_or_else(|| anyhow!("WebDAV resource path must be root-relative"))?;
        if !relative.is_empty()
            && relative
                .split('/')
                .any(|segment| matches!(segment, "" | "." | ".."))
        {
            return Err(anyhow!("WebDAV resource path is not canonical"));
        }
        if path.contains('\\') || path.chars().any(char::is_control) {
            return Err(anyhow!(
                "WebDAV resource path contains a forbidden character"
            ));
        }
        Ok(Self(Arc::from(path)))
    }

    /// Returns the identifier of the WebDAV root collection (`/`).
    pub fn root() -> Self {
        Self(Arc::from("/"))
    }

    /// Returns the canonical root-relative path.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// URI-path form for DAV hrefs: literal `%` and other reserved bytes are
    /// encoded, while segment separators and unreserved characters stay as-is.
    pub(crate) fn as_uri_path(&self) -> String {
        const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
            .remove(b'-')
            .remove(b'.')
            .remove(b'_')
            .remove(b'~');

        let mut path = String::with_capacity(self.0.len());
        for (index, segment) in self.0.split('/').enumerate() {
            if index > 0 {
                path.push('/');
            }
            path.extend(utf8_percent_encode(segment, SEGMENT));
        }
        path
    }

    pub(crate) fn is_same_resource(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self == other
    }

    /// Returns true when `other` names this resource or a descendant of it.
    ///
    /// Both identifiers are already canonical root-relative paths, so a
    /// segment-boundary prefix check is sufficient (`/a` contains `/a/b` but
    /// not `/ab`; the root contains every resource).
    pub(crate) fn is_ancestor_or_same(&self, other: &Self) -> bool {
        self == other
            || self.is_root()
            || other
                .as_str()
                .strip_prefix(self.as_str())
                .is_some_and(|suffix| suffix.starts_with('/'))
    }

    /// Returns true when this identifier names the root collection.
    pub fn is_root(&self) -> bool {
        self.0.as_ref() == "/"
    }

    /// Iterates over the non-empty path segments, without the leading slash.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|segment| !segment.is_empty())
    }

    /// Returns the parent collection, or `None` for the root identifier.
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        let (parent, _) = self.0.rsplit_once('/')?;
        Some(if parent.is_empty() {
            Self::root()
        } else {
            Self(Arc::from(parent))
        })
    }
}

impl Serialize for ResourceId {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ResourceId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_canonical(&value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests;
