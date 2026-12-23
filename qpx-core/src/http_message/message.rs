use super::*;

/// An owned request whose headers remain encapsulated across body transformations.
///
/// There is no public raw `http::request::Parts` API:
/// ```compile_fail,E0599
/// use qpx_core::http_message::Request;
/// let request = Request::new(());
/// let _ = request.into_parts();
/// ```
/// ```compile_fail,E0616
/// use qpx_core::http_message::Request;
/// let request = Request::new(());
/// let _ = request.headers.inner;
/// ```
/// Raw mutable header-map replacement is also unavailable:
/// ```compile_fail,E0308
/// use qpx_core::http_message::Request;
/// let mut request = Request::new(());
/// *request.headers_mut() = http::HeaderMap::new();
/// ```
///
/// Positive control: body stages carry the owner, not raw parts.
/// ```
/// use qpx_core::http_message::Request;
/// let mut request = Request::new(vec![1, 2, 3]);
/// request.headers_mut().set_content_length(3);
/// let (head, body) = request.into_head_and_body();
/// let request = head.map_body(|()| body.into_boxed_slice());
/// assert_eq!(request.headers().declared_content_length(), Ok(Some(3)));
/// let wire = request.into_http_for_codec().unwrap();
/// assert_eq!(wire.headers()[http::header::CONTENT_LENGTH], "3");
/// ```
#[derive(Clone, Debug)]
pub struct Request<B> {
    pub(super) method: Method,
    pub(super) uri: Uri,
    pub(super) version: Version,
    pub(super) headers: Headers,
    pub(super) extensions: Extensions,
    pub(super) body: B,
}

/// An owned response with the same header boundary as [`Request`].
///
/// ```compile_fail,E0599
/// use qpx_core::http_message::Response;
/// let response = Response::new(());
/// let _ = response.into_parts();
/// ```
#[derive(Debug)]
pub struct Response<B> {
    pub(super) status: StatusCode,
    pub(super) version: Version,
    pub(super) headers: Headers,
    pub(super) extensions: Extensions,
    pub(super) body: B,
}
