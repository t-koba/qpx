use crate::http::response_carrier::ResponseCarrier;
use http::header::HOST;
use http::{HeaderName, HeaderValue, Method, StatusCode, Version};
#[cfg(test)]
use hyper::Response;
use qpx_core::http_message::{
    HeaderTransferMode, HeaderTransferPatch, Headers, OrdinaryHeaderName, Request as OwnerRequest,
    Response as OwnerResponse,
};
use qpx_http::body::Body;
use std::borrow::Cow;

#[derive(Debug, Clone)]
pub(super) struct FrozenRequestSnapshot {
    pub(super) method: Method,
    pub(super) version: Version,
    pub(super) uri: http::Uri,
    pub(super) headers: Headers,
}

impl FrozenRequestSnapshot {
    pub(super) fn from_request(req: &OwnerRequest<Body>) -> Self {
        Self {
            method: req.method().clone(),
            version: req.version(),
            uri: req.uri().clone(),
            headers: req.headers().clone(),
        }
    }

    pub(super) fn matches_request(&self, req: &OwnerRequest<Body>) -> bool {
        self.method == *req.method()
            && self.version == req.version()
            && self.uri == *req.uri()
            && self.headers == *req.headers()
    }
}

/// A semantic view of an HTTP module request. Raw headers are intentionally private.
///
/// ```compile_fail
/// use qpxd::module_api::HttpModuleRequestView;
/// fn cannot_read_raw_headers(view: &HttpModuleRequestView<'_>) {
///     let _ = view.headers();
/// }
/// ```
pub struct HttpModuleRequestView<'a> {
    pub(super) method: &'a Method,
    pub(super) version: Version,
    pub(super) uri: &'a http::Uri,
    pub(super) headers: &'a Headers,
}

impl<'a> HttpModuleRequestView<'a> {
    /// Borrows only the head of a caller-owned request, independent of its body type.
    pub fn from_request<B>(request: &'a OwnerRequest<B>) -> Self {
        Self {
            method: request.method(),
            version: request.version(),
            uri: request.uri(),
            headers: request.headers(),
        }
    }

    pub(super) fn from_frozen(request: &'a FrozenRequestSnapshot) -> Self {
        Self {
            method: &request.method,
            version: request.version,
            uri: &request.uri,
            headers: &request.headers,
        }
    }

    /// Returns the request method.
    pub fn method(&self) -> &Method {
        self.method
    }
    /// Returns the request HTTP version.
    pub fn version(&self) -> Version {
        self.version
    }
    /// Returns the request URI scheme, if present.
    pub fn scheme(&self) -> Option<&str> {
        self.uri.scheme_str()
    }
    /// Returns the request URI host, falling back to the Host header.
    pub fn host(&self) -> Option<&str> {
        request_host(self.uri, self.headers)
    }
    /// Returns the request URI path.
    pub fn path(&self) -> &str {
        self.uri.path()
    }
    /// Returns the request URI query, if present.
    pub fn query(&self) -> Option<&str> {
        self.uri.query()
    }
    /// Returns the request URI authority, if present.
    pub fn authority(&self) -> Option<&str> {
        self.uri.authority().map(|value| value.as_str())
    }
    pub(super) fn headers(&self) -> &Headers {
        self.headers
    }
    /// Returns whether this request contains the named header.
    pub fn has_header(&self, name: &HeaderName) -> bool {
        match OrdinaryHeaderName::try_from(name.clone()) {
            Ok(name) => self.headers.contains_key(&name),
            Err(_) => self.headers.contains_content_length(),
        }
    }
    /// Returns the request URI.
    pub fn uri(&self) -> &http::Uri {
        self.uri
    }
    /// Returns the request URI rendered as a string.
    pub fn uri_string(&self) -> Cow<'_, str> {
        Cow::Owned(self.uri.to_string())
    }
}

/// An opaque borrowed view of a downstream response for module predicates.
///
/// Raw headers are intentionally private.
///
/// ```compile_fail
/// use qpxd::module_api::HttpModuleResponseView;
/// fn cannot_read_raw_headers(view: &HttpModuleResponseView<'_>) {
///     let _ = view.headers();
/// }
/// ```
pub struct HttpModuleResponseView<'a> {
    response: ResponseViewInner<'a>,
}

enum ResponseViewInner<'a> {
    #[cfg(test)]
    Standard(&'a Response<Body>),
    Owned(&'a OwnerResponse<Body>),
}

impl<'a> HttpModuleResponseView<'a> {
    #[cfg(test)]
    pub(crate) fn from_response(response: &'a Response<Body>) -> Self {
        Self {
            response: ResponseViewInner::Standard(response),
        }
    }

    /// Returns the response status.
    pub fn status(&self) -> StatusCode {
        match self.response {
            #[cfg(test)]
            ResponseViewInner::Standard(response) => response.status(),
            ResponseViewInner::Owned(response) => response.status(),
        }
    }

    /// Returns the response HTTP version.
    pub fn version(&self) -> Version {
        match self.response {
            #[cfg(test)]
            ResponseViewInner::Standard(response) => response.version(),
            ResponseViewInner::Owned(response) => response.version(),
        }
    }

    /// Returns whether this response contains the named header.
    pub fn has_header(&self, name: &HeaderName) -> bool {
        match self.response {
            #[cfg(test)]
            ResponseViewInner::Standard(response) => response.headers().contains_key(name),
            ResponseViewInner::Owned(response) => {
                match OrdinaryHeaderName::try_from(name.clone()) {
                    Ok(name) => response.headers().contains_key(&name),
                    Err(_) => response.headers().contains_content_length(),
                }
            }
        }
    }
}

/// Private bridge for response hooks. Owned carriers move through callbacks unchanged;
/// standard carriers import/export only at their explicit library boundary.
pub(crate) trait ModuleResponseCarrier: ResponseCarrier {
    fn module_view(&self) -> HttpModuleResponseView<'_>;
    fn apply_header_patch(&mut self, patch: HeaderTransferPatch);
    fn into_module_response(self) -> OwnerResponse<Body>;
    fn from_module_response(response: OwnerResponse<Body>) -> Self;
}

/// Explicit standard-carrier parity is test-only; production hooks require owned responses.
#[cfg(test)]
impl ModuleResponseCarrier for Response<Body> {
    fn module_view(&self) -> HttpModuleResponseView<'_> {
        HttpModuleResponseView::from_response(self)
    }
    fn apply_header_patch(&mut self, patch: HeaderTransferPatch) {
        patch.apply_to_http_response(self, HeaderTransferMode::Replace);
    }
    fn into_module_response(self) -> OwnerResponse<Body> {
        OwnerResponse::from_http(self)
    }
    fn from_module_response(response: OwnerResponse<Body>) -> Self {
        response.into_http_for_library()
    }
}

impl ModuleResponseCarrier for OwnerResponse<Body> {
    fn module_view(&self) -> HttpModuleResponseView<'_> {
        HttpModuleResponseView {
            response: ResponseViewInner::Owned(self),
        }
    }
    fn apply_header_patch(&mut self, patch: HeaderTransferPatch) {
        patch.apply(self.headers_mut(), HeaderTransferMode::Replace);
    }
    fn into_module_response(self) -> OwnerResponse<Body> {
        self
    }
    fn from_module_response(response: OwnerResponse<Body>) -> Self {
        response
    }
}

pub(super) fn request_host<'a>(uri: &'a http::Uri, headers: &'a Headers) -> Option<&'a str> {
    uri.host().or_else(|| {
        headers
            .get(&OrdinaryHeaderName::try_from(HOST).ok()?)
            .and_then(|value| value.to_str().ok())
    })
}

pub(super) fn append_module_header(headers: &mut Headers, name: HeaderName, value: HeaderValue) {
    match OrdinaryHeaderName::try_from(name) {
        Ok(name) => headers.append(name, value),
        Err(_) => headers.append_content_length_value(value),
    }
}

pub(super) fn remove_module_header(
    headers: &mut Headers,
    name: &HeaderName,
    present: bool,
) -> bool {
    if present {
        match OrdinaryHeaderName::try_from(name.clone()) {
            Ok(name) => {
                headers.remove(&name);
            }
            Err(_) => headers.remove_content_length(),
        }
    }
    present
}
