use crate::http::modules::Body as ModuleBody;
#[cfg(test)]
use http::Response;
use http::{HeaderName, HeaderValue, StatusCode, Version};
use qpx_core::http_message::{HeaderTransferPatch, Response as OwnerResponse};
use qpx_http::body::Body;

use super::views::{
    HttpModuleResponseView, ModuleResponseCarrier, append_module_header, remove_module_header,
};

/// An opaque owned HTTP response for module events and short-circuits.
///
/// Transport storage stays private; modules use semantic views, scalar
/// setters, named header operations and body moves. There is intentionally
/// no access to the raw header map, raw values, iterators, callbacks,
/// `Deref`, parts, builders or transport conversions.
///
/// ```compile_fail
/// use qpxd::module_api::HttpModuleResponse;
/// fn no_raw(response: &HttpModuleResponse) {
///     let _ = response.headers();
/// }
/// ```
///
/// ```compile_fail
/// use qpxd::module_api::HttpModuleResponse;
/// fn no_parts(response: HttpModuleResponse) {
///     let _ = response.into_parts();
/// }
/// ```
/// Caller-supplied header values are mutation inputs only; setters do not
/// return a previous value.
///
/// ```compile_fail
/// use http::{HeaderName, HeaderValue};
/// use qpxd::module_api::HttpModuleResponse;
/// fn no_previous_value(facade: &mut HttpModuleResponse) {
///     let _: Option<HeaderValue> = facade.set_header(
///         HeaderName::from_static("x-example"), HeaderValue::from_static("new"));
/// }
/// ```
pub struct HttpModuleResponse {
    inner: OwnerResponse<Body>,
}

impl HttpModuleResponse {
    /// Builds a short-circuit response from a status and a body.
    pub fn new(status: StatusCode, body: ModuleBody) -> Self {
        let mut inner = OwnerResponse::new(body.into_transport());
        *inner.status_mut() = status;
        Self { inner }
    }

    /// Returns the response status.
    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }

    /// Replaces the response status.
    pub fn set_status(&mut self, status: StatusCode) {
        *self.inner.status_mut() = status;
    }

    /// Returns the response version.
    pub fn version(&self) -> Version {
        self.inner.version()
    }

    /// Replaces the response version.
    pub fn set_version(&mut self, version: Version) {
        *self.inner.version_mut() = version;
    }

    /// Returns a semantic view of this response.
    pub fn as_view(&self) -> HttpModuleResponseView<'_> {
        self.inner.module_view()
    }

    /// Returns whether this response contains the named header.
    pub fn has_header(&self, name: &HeaderName) -> bool {
        self.as_view().has_header(name)
    }

    /// Replaces all values of the named response header.
    pub fn set_header(&mut self, name: HeaderName, value: HeaderValue) {
        self.inner
            .apply_header_patch(HeaderTransferPatch::literal(name, value));
    }

    /// Appends a value to the named response header, preserving order.
    pub fn append_header(&mut self, name: HeaderName, value: HeaderValue) {
        append_module_header(self.inner.headers_mut(), name, value);
    }

    /// Removes the named response header, returning whether it was present.
    pub fn remove_header(&mut self, name: &HeaderName) -> bool {
        let present = self.has_header(name);
        remove_module_header(self.inner.headers_mut(), name, present)
    }

    /// Takes the response body, leaving an empty body behind.
    pub fn take_body(&mut self) -> ModuleBody {
        ModuleBody::from_transport(std::mem::replace(self.inner.body_mut(), Body::empty()))
    }

    /// Replaces the response body.
    pub fn set_body(&mut self, body: ModuleBody) {
        *self.inner.body_mut() = body.into_transport();
    }

    /// Import a response returned by a network/client library.
    #[cfg(test)]
    pub(crate) fn from_inner(inner: Response<Body>) -> Self {
        Self::from_owner(OwnerResponse::from_http(inner))
    }

    pub(crate) fn from_owner(inner: OwnerResponse<Body>) -> Self {
        Self { inner }
    }

    pub(crate) fn into_owner(self) -> OwnerResponse<Body> {
        self.inner
    }

    pub(crate) fn as_owner_mut(&mut self) -> &mut OwnerResponse<Body> {
        &mut self.inner
    }
}
