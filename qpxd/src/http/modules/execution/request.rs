use crate::http::modules::Body as ModuleBody;
use http::{HeaderName, HeaderValue, Method, Version};
use qpx_core::http_message::{OrdinaryHeaderName, Request as OwnerRequest};
use qpx_http::body::Body;
use std::borrow::Cow;

use super::views::{
    HttpModuleRequestView, append_module_header, remove_module_header, request_host,
};

/// An opaque borrowed mutable HTTP request for module events.
///
/// The [`OwnerRequest`] stays inside the module envelope; modules see only
/// semantic views, scalar operations, named header operations and body
/// moves. There is intentionally no access to the raw header map, raw
/// values, iterators, callbacks, `Deref`, parts or transport conversions.
///
/// ```compile_fail
/// use qpxd::module_api::{Body, HttpModuleRequest};
/// fn no_raw(request: &HttpModuleRequest<'_>) {
///     let _ = request.headers();
/// }
/// ```
///
/// ```compile_fail
/// use qpxd::module_api::{Body, HttpModuleRequest};
/// fn no_raw_mut(request: &mut HttpModuleRequest<'_>) {
///     let _ = request.headers_mut();
/// }
/// ```
/// Caller-supplied header values are mutation inputs only; setters do not
/// return a previous value.
///
/// ```compile_fail
/// use http::{HeaderName, HeaderValue};
/// use qpxd::module_api::HttpModuleRequest;
/// fn no_previous_value(facade: &mut HttpModuleRequest<'_>) {
///     let _: Option<HeaderValue> = facade.set_header(
///         HeaderName::from_static("x-example"), HeaderValue::from_static("new"));
/// }
/// ```
pub struct HttpModuleRequest<'a> {
    pub(super) inner: &'a mut OwnerRequest<Body>,
}

impl<'a> HttpModuleRequest<'a> {
    pub(crate) fn new(request: &'a mut OwnerRequest<Body>) -> Self {
        Self { inner: request }
    }

    /// Returns the request method.
    pub fn method(&self) -> &Method {
        self.inner.method()
    }

    /// Replaces the request method.
    pub fn set_method(&mut self, method: Method) {
        *self.inner.method_mut() = method;
    }

    /// Returns the request version.
    pub fn version(&self) -> Version {
        self.inner.version()
    }

    /// Replaces the request version.
    pub fn set_version(&mut self, version: Version) {
        *self.inner.version_mut() = version;
    }

    /// Returns the request URI.
    pub fn uri(&self) -> &http::Uri {
        self.inner.uri()
    }

    /// Replaces the request URI. Path/query rewrites are allowed; changing the
    /// session's original authority fails the enclosing request hook.
    pub fn set_uri(&mut self, uri: http::Uri) {
        *self.inner.uri_mut() = uri;
    }

    /// Returns the request scheme, if present.
    pub fn scheme(&self) -> Option<&str> {
        self.inner.uri().scheme_str()
    }

    /// Returns the request host, falling back to the Host header.
    pub fn host(&self) -> Option<&str> {
        request_host(self.inner.uri(), self.inner.headers())
    }

    /// Returns the request path.
    pub fn path(&self) -> &str {
        self.inner.uri().path()
    }

    /// Returns the request query, if present.
    pub fn query(&self) -> Option<&str> {
        self.inner.uri().query()
    }

    /// Returns the request authority, if present.
    pub fn authority(&self) -> Option<&str> {
        self.inner.uri().authority().map(|value| value.as_str())
    }

    /// Returns the request URI as a string.
    pub fn uri_string(&self) -> Cow<'_, str> {
        Cow::Owned(self.inner.uri().to_string())
    }

    /// Returns a semantic view of this request.
    pub fn as_view(&self) -> HttpModuleRequestView<'_> {
        HttpModuleRequestView::from_request(&*self.inner)
    }

    /// Returns whether this request contains the named header.
    pub fn has_header(&self, name: &HeaderName) -> bool {
        self.as_view().has_header(name)
    }

    /// Replaces all values of the named request header.
    pub fn set_header(&mut self, name: HeaderName, value: HeaderValue) {
        match OrdinaryHeaderName::try_from(name) {
            Ok(name) => {
                self.inner.headers_mut().insert(name, value);
            }
            Err(_) => self.inner.headers_mut().set_content_length_value(value),
        }
    }

    /// Appends a value to the named request header, preserving order.
    pub fn append_header(&mut self, name: HeaderName, value: HeaderValue) {
        append_module_header(self.inner.headers_mut(), name, value);
    }

    /// Removes the named request header, returning whether it was present.
    pub fn remove_header(&mut self, name: &HeaderName) -> bool {
        let present = self.as_view().has_header(name);
        remove_module_header(self.inner.headers_mut(), name, present)
    }

    /// Takes the request body, leaving an empty body behind.
    pub fn take_body(&mut self) -> ModuleBody {
        ModuleBody::from_transport(std::mem::replace(self.inner.body_mut(), Body::empty()))
    }

    /// Replaces the request body.
    pub fn set_body(&mut self, body: ModuleBody) {
        crate::http::protocol::l7::replace_module_request_body(self.inner, body.into_transport());
    }

    pub(crate) fn as_owner(&self) -> &OwnerRequest<Body> {
        self.inner
    }
}
