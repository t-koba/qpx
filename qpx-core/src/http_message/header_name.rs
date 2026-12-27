use super::*;

/// A validated ordinary field name, excluding the owner-managed Content-Length.
///
/// Validation is case-insensitive. There is no unchecked constructor.
///
/// ```
/// use qpx_core::http_message::OrdinaryHeaderName;
/// assert!(OrdinaryHeaderName::try_from("X-Trace").is_ok());
/// assert!("X-Trace".parse::<OrdinaryHeaderName>().is_ok());
/// assert!(OrdinaryHeaderName::try_from("Content-Length").is_err());
/// assert!("Content-Length".parse::<OrdinaryHeaderName>().is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrdinaryHeaderName(pub(super) HeaderName);

/// An invalid field name, or an attempt to access Content-Length as an ordinary field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("expected a valid field name other than Content-Length")]
pub struct InvalidOrdinaryHeaderName;

impl TryFrom<HeaderName> for OrdinaryHeaderName {
    type Error = InvalidOrdinaryHeaderName;

    fn try_from(name: HeaderName) -> Result<Self, Self::Error> {
        if name == CONTENT_LENGTH {
            Err(InvalidOrdinaryHeaderName)
        } else {
            Ok(Self(name))
        }
    }
}

impl core::str::FromStr for OrdinaryHeaderName {
    type Err = InvalidOrdinaryHeaderName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| InvalidOrdinaryHeaderName)?
            .try_into()
    }
}

impl TryFrom<&str> for OrdinaryHeaderName {
    type Error = InvalidOrdinaryHeaderName;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl OrdinaryHeaderName {
    /// Constructs a name from a statically valid ordinary field literal.
    ///
    /// The literal is validated by `HeaderName::from_static`, and Content-Length is
    /// rejected in const evaluation, so fixed protocol fields can be named once at
    /// compile time instead of converting (and expecting) at every use.
    ///
    /// ```
    /// use qpx_core::http_message::OrdinaryHeaderName;
    /// let name = OrdinaryHeaderName::from_static("x-trace");
    /// assert_eq!(name.as_str(), "x-trace");
    /// ```
    ///
    /// ```compile_fail
    /// use qpx_core::http_message::OrdinaryHeaderName;
    /// const NAME: OrdinaryHeaderName = OrdinaryHeaderName::from_static("Content-Length");
    /// ```
    pub const fn from_static(name: &'static str) -> Self {
        assert!(
            name.len() != "content-length".len() || !name.eq_ignore_ascii_case("content-length"),
            "Content-Length is not an ordinary field name"
        );
        Self(HeaderName::from_static(name))
    }

    /// The normalized field name, never Content-Length.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Ordinary-field effects shared by standard boundary heads and owned heads.
///
/// All names exclude Content-Length. Reads borrow occurrences in order,
/// retaining bytes and sensitivity; no map or message parts escape.
///
/// ```compile_fail
/// use qpx_core::http_message::{Headers, OrdinaryHeaderMut};
/// OrdinaryHeaderMut::ordinary_remove(&mut Headers::new(), &http::header::CONTENT_LENGTH);
/// ```
pub trait OrdinaryHeaderMut {
    /// Borrow every occurrence of an ordinary field in order.
    fn ordinary_values<'a>(
        &'a self,
        name: &OrdinaryHeaderName,
    ) -> impl Iterator<Item = &'a HeaderValue>;
    /// Replace all occurrences with one value.
    fn ordinary_insert(&mut self, name: OrdinaryHeaderName, value: HeaderValue);
    /// Append an occurrence without replacing earlier values.
    fn ordinary_append(&mut self, name: OrdinaryHeaderName, value: HeaderValue);
    /// Remove every occurrence of an ordinary field.
    fn ordinary_remove(&mut self, name: &OrdinaryHeaderName);
    /// Reserve room for additional field lines, as for `HeaderMap::reserve`.
    fn ordinary_reserve(&mut self, additional: usize);
}
