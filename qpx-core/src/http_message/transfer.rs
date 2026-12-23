use super::*;

/// How a captured field is applied to its destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderTransferMode {
    /// Keep existing occurrences, adding the captured first value last.
    Append,
    /// Replace every existing occurrence with the captured first value.
    Replace,
}

/// An opaque selected-field copy for configured header pass/copy operations.
///
/// Capture uses only the first occurrence, even if it is nontextual or an
/// invalid Content-Length. Apply preserves its exact bytes and sensitivity;
/// an absent source is a no-op, including in replace mode. No numeric length
/// is read and no selected value is returned. Debug hides both names and values.
///
/// An owner-backed source can only be copied under the same field name, so
/// Content-Length cannot be renamed to an ordinary readable field:
/// ```compile_fail,E0061
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::{CONTENT_LENGTH, HeaderName};
/// let source = Headers::new();
/// let other = HeaderName::from_static("x-readable");
/// let _ = HeaderTransferPatch::from_headers(&source, CONTENT_LENGTH, other);
/// ```
/// A standard response source supports the configured response-to-request copy
/// operation, including an explicit rename; it does not expose its value:
/// ```
/// use qpx_core::http_message::{HeaderTransferPatch, HeaderTransferMode, Headers};
/// use http::header::{CONTENT_LENGTH, COOKIE, HeaderName, HeaderValue};
/// let mut source = http::Response::new(());
/// source.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from_static(" 007 "));
/// let destination_name = HeaderName::from_static("content-length");
/// let patch = HeaderTransferPatch::from_response(&source, CONTENT_LENGTH, destination_name);
/// let mut destination = Headers::new();
/// patch.apply(&mut destination, HeaderTransferMode::Replace);
/// assert_eq!(destination, qpx_core::http_message::Request::from_http({
///     let mut request = http::Request::new(());
///     request.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from_static(" 007 "));
///     request
/// }).headers().clone());
/// ```
/// This capability does not expose maps or values:
/// ```compile_fail,E0616
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// let patch = HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH);
/// let _ = patch.value;
/// ```
/// ```compile_fail,E0599
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// let patch = HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH);
/// let _ = patch.get();
/// ```
/// ```compile_fail,E0599
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// let patch = HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH);
/// let _ = patch.iter();
/// ```
/// ```compile_fail,E0599
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// let patch = HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH);
/// let _ = patch.into_header_map();
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// fn raw<T: AsRef<http::HeaderMap>>(_: &T) {}
/// raw(&HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH));
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// fn raw<T: std::ops::Deref<Target = http::HeaderMap>>(_: &T) {}
/// raw(&HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH));
/// ```
/// ```compile_fail,E0277
/// use qpx_core::http_message::{HeaderTransferPatch, Headers};
/// use http::header::CONTENT_LENGTH;
/// let patch = HeaderTransferPatch::from_headers(&Headers::new(), CONTENT_LENGTH);
/// let _ = serde_json::to_string(&patch);
/// ```
/// Standard response transfer accepts a message, not a raw header map:
/// ```compile_fail,E0308
/// use qpx_core::http_message::HeaderTransferPatch;
/// use http::header::CONTENT_LENGTH;
/// use http::HeaderMap;
/// let _ = HeaderTransferPatch::from_response(&HeaderMap::new(), CONTENT_LENGTH, CONTENT_LENGTH);
/// ```
#[derive(Clone)]
pub struct HeaderTransferPatch {
    destination: HeaderName,
    value: Option<HeaderValue>,
}

impl fmt::Debug for HeaderTransferPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderTransferPatch")
            .finish_non_exhaustive()
    }
}

impl HeaderTransferPatch {
    /// Capture the first occurrence from an owned head without exposing it.
    pub fn from_headers(source: &Headers, name: HeaderName) -> Self {
        Self {
            value: source.inner.get(&name).cloned(),
            destination: name,
        }
    }

    /// Capture the first occurrence of an owned response for a named destination.
    /// Literal bytes and sensitivity stay opaque, including Content-Length.
    pub fn from_owned_response<B>(
        source: &Response<B>,
        name: HeaderName,
        destination: HeaderName,
    ) -> Self {
        Self {
            value: source.headers.inner.get(&name).cloned(),
            destination,
        }
    }

    /// A caller-supplied literal replacement, never a read of stored framing text.
    pub fn literal(destination: HeaderName, value: HeaderValue) -> Self {
        Self {
            destination,
            value: Some(value),
        }
    }

    /// Apply at a standard library response boundary without exposing its fields.
    pub fn apply_to_http_response<B>(
        self,
        response: &mut http::Response<B>,
        mode: HeaderTransferMode,
    ) {
        if let Some(value) = self.value {
            match mode {
                HeaderTransferMode::Replace => {
                    response.headers_mut().insert(self.destination, value);
                }
                HeaderTransferMode::Append => {
                    response.headers_mut().append(self.destination, value);
                }
            }
        }
    }

    /// Capture the first occurrence from a standard response, with the
    /// destination name supplied by the configured capture action.
    pub fn from_response<B>(
        source: &http::Response<B>,
        name: HeaderName,
        destination: HeaderName,
    ) -> Self {
        Self {
            value: source.headers().get(&name).cloned(),
            destination,
        }
    }

    /// Apply the captured value once. Absence never removes a destination field.
    pub fn apply(self, headers: &mut Headers, mode: HeaderTransferMode) {
        let Some(value) = self.value else {
            return;
        };
        match (self.destination == CONTENT_LENGTH, mode) {
            (true, HeaderTransferMode::Append) => headers.append_content_length_value(value),
            (true, HeaderTransferMode::Replace) => headers.set_content_length_value(value),
            (false, HeaderTransferMode::Append) => {
                headers.append(OrdinaryHeaderName(self.destination), value);
            }
            (false, HeaderTransferMode::Replace) => {
                headers.insert(OrdinaryHeaderName(self.destination), value);
            }
        }
    }
}
