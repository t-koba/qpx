//! Owned HTTP messages for in-domain processing.
//!
//! [`Headers`](crate::http_message::Headers) keeps Content-Length behind its typed declaration API. Ordinary
//! fields retain `http`'s bytes, sensitivity and per-name occurrence order; they
//! can only be accessed with a name that cannot denote Content-Length.
//!
//! Import a decoded message once with `from_http`, move the carrier through
//! policy/body stages, and export it with `into_http_for_codec` only at an actual
//! serializer boundary. In particular, an upstream preparation facade is not a
//! serializer boundary. Export validates and canonicalizes the declaration; it
//! does not choose transfer coding or implement method/status body policy.
//! Responses may also cross a genuine library hook with
//! [`Response::into_http_for_library`](crate::http_message::Response::into_http_for_library), a lossless transfer without framing checks.
//!
//! This is the ownership primitive, not a claim that all workspace HTTP paths
//! have migrated. Existing raw-H1 and interim head owners remain independent.
//! [`HeaderTransferPatch`](crate::http_message::HeaderTransferPatch) and
//! [`HeaderExpansionPlan`](crate::http_message::HeaderExpansionPlan) provide closed configured
//! effects for future callers; they do not migrate the live pipeline or serialize
//! request previews.

use crate::http_content_length::{
    ContentLengthError, HeaderDiagnostic, HeaderPredicate, HeaderTextSelection, HeaderView,
    VarySelector, canonical_content_length_value,
};
use http::header::{CONTENT_LENGTH, COOKIE, HeaderName, HeaderValue};
use http::{Extensions, HeaderMap, Method, StatusCode, Uri, Version};
use std::fmt;

mod cache_fields;
mod expansion;
mod header_name;
mod headers;
mod message;
mod transfer;

pub use cache_fields::*;
pub use expansion::*;
pub use header_name::*;
pub use headers::*;
pub use message::*;
pub use transfer::*;

impl OrdinaryHeaderMut for HeaderMap {
    fn ordinary_values<'a>(
        &'a self,
        name: &OrdinaryHeaderName,
    ) -> impl Iterator<Item = &'a HeaderValue> {
        self.get_all(&name.0).iter()
    }
    fn ordinary_insert(&mut self, name: OrdinaryHeaderName, value: HeaderValue) {
        self.insert(name.0, value);
    }
    fn ordinary_append(&mut self, name: OrdinaryHeaderName, value: HeaderValue) {
        self.append(name.0, value);
    }
    fn ordinary_remove(&mut self, name: &OrdinaryHeaderName) {
        self.remove(&name.0);
    }
    fn ordinary_reserve(&mut self, additional: usize) {
        self.reserve(additional);
    }
}

impl<'a> OwnedHeaderView<'a> {
    /// Whether a textual value for `name` matches. Request policy views join
    /// multiple H2/H3 Cookie fields as the legacy decoder did.
    pub fn matches(&self, name: &str, predicate: HeaderPredicate<'_>) -> bool {
        self.cookie_diagnostic(name, predicate).map_or_else(
            || self.inner.matches(name, predicate),
            |result| result.matched,
        )
    }

    fn cookie_diagnostic(
        &self,
        name: &str,
        predicate: HeaderPredicate<'_>,
    ) -> Option<HeaderDiagnostic> {
        let (headers, version) = self.request?;
        if !name.eq_ignore_ascii_case("cookie")
            || !matches!(version, Version::HTTP_2 | Version::HTTP_3)
        {
            return None;
        }
        let mut values = headers.get_all(COOKIE).iter();
        let first = values.next()?;
        let second = values.next()?;
        let mut joined = first.as_bytes().to_vec();
        for value in std::iter::once(second).chain(values) {
            if version == Version::HTTP_3 || !joined.is_empty() {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(value.as_bytes());
        }
        // H2 omits an empty merged field; H3 retains its separators. Preserve
        // opaque bytes instead of skipping a non-textual occurrence.
        let actual = if version == Version::HTTP_2 && joined.is_empty() {
            None
        } else {
            HeaderValue::from_bytes(&joined)
                .ok()
                .and_then(|v| v.to_str().ok().map(str::to_owned))
        };
        let matched = actual.as_deref().is_some_and(|value| match predicate {
            HeaderPredicate::Present => true,
            HeaderPredicate::Exact(expected) => value == expected,
            HeaderPredicate::Regex(regex) => regex.is_match(value),
        });
        Some(HeaderDiagnostic { actual, matched })
    }

    /// Reports the predicate result without exposing Content-Length text.
    ///
    /// For Content-Length (matched case-insensitively), `actual` is always
    /// `None` and `matched` is the wrapped predicate result. Ordinary fields
    /// delegate unchanged: the first matching textual value, else the first
    /// textual value, except Cookie in a request policy view.
    pub fn trace(&self, name: &str, predicate: HeaderPredicate<'_>) -> HeaderDiagnostic {
        if name.eq_ignore_ascii_case("content-length") {
            HeaderDiagnostic {
                actual: None,
                matched: self.inner.matches(name, predicate),
            }
        } else {
            self.cookie_diagnostic(name, predicate)
                .unwrap_or_else(|| self.inner.trace(name, predicate))
        }
    }

    /// Selects a validated, case-insensitive name as trimmed, comma-joined text.
    ///
    /// Content-Length stays unrepresentable here; use [`Self::vary_selector`].
    pub fn joined_text(&self, name: &str) -> HeaderTextSelection {
        self.inner.joined_text(name)
    }

    /// Select literal Vary equivalence without exposing Content-Length text.
    pub fn vary_selector(&self, name: &str) -> Option<VarySelector> {
        self.inner.vary_selector(name)
    }
}

// Textual entries keep their historical JSON representation.

// Transitional raw-map callers and Headers share the same replacement operation.
// true means invalid replacement; absent/nontextual first values are skipped.
pub(crate) fn replace_header_regex(
    headers: &mut HeaderMap,
    name: &HeaderName,
    pattern: &regex::Regex,
    replacement: &str,
) -> bool {
    let Some(original) = headers.get(name) else {
        return false;
    };
    let Some(value) = original.to_str().ok() else {
        return false;
    };
    let sensitive = original.is_sensitive();
    let replaced = pattern.replace_all(value, replacement);
    match HeaderValue::from_str(replaced.as_ref()) {
        Ok(mut value) => {
            value.set_sensitive(sensitive);
            headers.insert(name.clone(), value);
            false
        }
        Err(_) => true,
    }
}

impl<B> Request<B> {
    /// Construct a GET request for `/`, with HTTP/1.1 and no headers.
    pub fn new(body: B) -> Self {
        Self::from_http(http::Request::new(body))
    }

    /// Import once at decoded codec/library ingress, moving headers and body.
    pub fn from_http(request: http::Request<B>) -> Self {
        let (parts, body) = request.into_parts();
        Self {
            method: parts.method,
            uri: parts.uri,
            version: parts.version,
            headers: Headers {
                inner: parts.headers,
            },
            extensions: parts.extensions,
            body,
        }
    }

    /// Export only to an actual codec/library serializer, validating framing.
    ///
    /// Invalid and conflicting declarations are refused, not silently removed.
    /// Method/body/transfer-coding policy belongs to the caller's protocol stage.
    pub fn into_http_for_codec(self) -> Result<http::Request<B>, ContentLengthError> {
        let headers = self.headers.into_codec_headers()?;
        let mut request = http::Request::new(self.body);
        *request.method_mut() = self.method;
        *request.uri_mut() = self.uri;
        *request.version_mut() = self.version;
        *request.headers_mut() = headers;
        *request.extensions_mut() = self.extensions;
        Ok(request)
    }

    /// The request method.
    pub fn method(&self) -> &Method {
        &self.method
    }
    /// Change the request method.
    pub fn method_mut(&mut self) -> &mut Method {
        &mut self.method
    }
    /// The target URI.
    pub fn uri(&self) -> &Uri {
        &self.uri
    }
    /// Change the target URI.
    pub fn uri_mut(&mut self) -> &mut Uri {
        &mut self.uri
    }
    /// The HTTP version.
    pub fn version(&self) -> Version {
        self.version
    }
    /// Change the HTTP version.
    pub fn version_mut(&mut self) -> &mut Version {
        &mut self.version
    }

    /// Transform the body without cloning or exporting its owned head.
    pub fn map_body<T>(self, f: impl FnOnce(B) -> T) -> Request<T> {
        Request {
            method: self.method,
            uri: self.uri,
            version: self.version,
            headers: self.headers,
            extensions: self.extensions,
            body: f(self.body),
        }
    }

    /// Separate body processing from head processing without exposing raw parts.
    /// Reattach with `head.map_body(|()| body)` after processing (including async work).
    pub fn into_head_and_body(self) -> (Request<()>, B) {
        let Self {
            method,
            uri,
            version,
            headers,
            extensions,
            body,
        } = self;
        (
            Request {
                method,
                uri,
                version,
                headers,
                extensions,
                body: (),
            },
            body,
        )
    }
}

impl<B> Response<B> {
    /// Construct a 200 OK response, with HTTP/1.1 and no headers.
    pub fn new(body: B) -> Self {
        Self::from_http(http::Response::new(body))
    }

    /// Import once at decoded codec/library ingress, moving headers and body.
    pub fn from_http(response: http::Response<B>) -> Self {
        let (parts, body) = response.into_parts();
        Self {
            status: parts.status,
            version: parts.version,
            headers: Headers {
                inner: parts.headers,
            },
            extensions: parts.extensions,
            body,
        }
    }

    /// Export only to an actual codec/library serializer, validating framing.
    ///
    /// This does not infer a body size or apply HEAD/no-body status policy.
    pub fn into_http_for_codec(self) -> Result<http::Response<B>, ContentLengthError> {
        let headers = self.headers.into_codec_headers()?;
        let mut response = http::Response::new(self.body);
        *response.status_mut() = self.status;
        *response.version_mut() = self.version;
        *response.headers_mut() = headers;
        *response.extensions_mut() = self.extensions;
        Ok(response)
    }

    /// Transfer to a genuine library consumer that requires `http::Response`.
    ///
    /// Unlike [`Self::into_http_for_codec`], this moves the complete message
    /// without validating, filtering or canonicalizing Content-Length. Field
    /// bytes, duplicate order and sensitivity, status, version, extensions and
    /// the body are unchanged, including malformed or conflicting declarations.
    /// Use this only across an actual library hook, importing its result with
    /// [`Self::from_http`]; it is not an in-domain processing or serializer API.
    pub fn into_http_for_library(self) -> http::Response<B> {
        let mut response = http::Response::new(self.body);
        *response.status_mut() = self.status;
        *response.version_mut() = self.version;
        *response.headers_mut() = self.headers.inner;
        *response.extensions_mut() = self.extensions;
        response
    }

    /// The response status.
    pub fn status(&self) -> StatusCode {
        self.status
    }
    /// Change the response status.
    pub fn status_mut(&mut self) -> &mut StatusCode {
        &mut self.status
    }
    /// The HTTP version.
    pub fn version(&self) -> Version {
        self.version
    }
    /// Change the HTTP version.
    pub fn version_mut(&mut self) -> &mut Version {
        &mut self.version
    }

    /// Transform the body without cloning or exporting its owned head.
    pub fn map_body<T>(self, f: impl FnOnce(B) -> T) -> Response<T> {
        Response {
            status: self.status,
            version: self.version,
            headers: self.headers,
            extensions: self.extensions,
            body: f(self.body),
        }
    }

    /// Separate body processing from head processing without exposing raw parts.
    pub fn into_head_and_body(self) -> (Response<()>, B) {
        let Self {
            status,
            version,
            headers,
            extensions,
            body,
        } = self;
        (
            Response {
                status,
                version,
                headers,
                extensions,
                body: (),
            },
            body,
        )
    }
}

// The shared message accessors do not expose the standard HTTP carrier or parts.
macro_rules! message_accessors {
    ($message:ident) => {
        impl<B> $message<B> {
            /// The owned header set.
            pub fn headers(&self) -> &Headers {
                &self.headers
            }
            /// Mutate headers through the owner API.
            pub fn headers_mut(&mut self) -> &mut Headers {
                &mut self.headers
            }
            /// Message extensions, moved intact at codec boundaries.
            pub fn extensions(&self) -> &Extensions {
                &self.extensions
            }
            /// Mutate message extensions.
            pub fn extensions_mut(&mut self) -> &mut Extensions {
                &mut self.extensions
            }
            /// The body, untouched by header processing.
            pub fn body(&self) -> &B {
                &self.body
            }
            /// Mutate the body without exporting its head.
            pub fn body_mut(&mut self) -> &mut B {
                &mut self.body
            }
        }
    };
}
message_accessors!(Request);
message_accessors!(Response);

#[cfg(test)]
mod tests {
    use super::replace_header_regex;
    use http::HeaderMap;
    use http::header::{HeaderName, HeaderValue};

    #[test]
    fn regex_replacement_preserves_sensitivity() {
        let name = HeaderName::from_static("x-trace");
        let mut headers = HeaderMap::new();
        let mut original = HeaderValue::from_static("secret=old");
        original.set_sensitive(true);
        headers.append(name.clone(), original);

        let pattern = regex::Regex::new("old").unwrap();
        assert!(!replace_header_regex(&mut headers, &name, &pattern, "new"));
        let value = headers.get(&name).unwrap();
        assert_eq!(value.as_bytes(), b"secret=new");
        assert!(value.is_sensitive());
    }
}
