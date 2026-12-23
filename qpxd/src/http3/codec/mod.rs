#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
use ::http::Request as Http1Request;
use ::http::Response as Http1Response;
use anyhow::{Result, anyhow};
use http::header::COOKIE;
#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
use qpx_core::http_message::Request;
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
};

pub(crate) fn h1_headers_to_http(src: &::http::HeaderMap) -> Result<http::HeaderMap> {
    let mut headers = http::HeaderMap::new();
    let mut cookies = Vec::new();
    for (name, value) in src {
        let name = http::header::HeaderName::from_bytes(name.as_str().as_bytes())
            .map_err(|e| anyhow!("invalid header name from HTTP/3 message: {e}"))?;
        let sensitive = value.is_sensitive();
        let mut value = http::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|e| anyhow!("invalid header value from HTTP/3 message: {e}"))?;
        value.set_sensitive(sensitive);
        if name == COOKIE {
            cookies.push(value);
            continue;
        }
        headers.append(name, value);
    }
    if cookies.len() > 1 {
        if let Some(merged) = crate::http::codec::h2::join_duplicate_cookie_values(cookies.iter())?
        {
            headers.insert(COOKIE, merged);
        }
    } else if let Some(value) = cookies.pop() {
        headers.insert(COOKIE, value);
    }
    Ok(headers)
}

pub(crate) fn http_headers_to_h1(src: &http::HeaderMap) -> Result<::http::HeaderMap> {
    let mut headers = ::http::HeaderMap::new();
    for (name, value) in src {
        let name = ::http::header::HeaderName::from_bytes(name.as_str().as_bytes())
            .map_err(|e| anyhow!("invalid header name for HTTP/3 message: {e}"))?;
        let sensitive = value.is_sensitive();
        let mut value = ::http::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|e| anyhow!("invalid header value for HTTP/3 message: {e}"))?;
        value.set_sensitive(sensitive);
        headers.append(name, value);
    }
    Ok(headers)
}

pub(crate) fn sanitize_interim_response_for_h3(
    head: crate::upstream::raw_http1::InterimResponseHead,
) -> Result<Http1Response<()>> {
    if !head.status.is_informational() {
        return Err(anyhow!(
            "non-informational interim status for HTTP/3: {}",
            head.status
        ));
    }
    if head.status == http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(anyhow!("HTTP/3 interim responses must not use 101"));
    }
    let mut response = Http1Response::builder().status(head.status).body(())?;
    *response.headers_mut() = head.headers_for_egress();
    Ok(response)
}

// Bound decoded header field count at the semantic boundary, aligned with the
// HTTP/1 edge cap (MAX_HTTP1_REQUEST_HEADERS = 128, mapped to 431) and the H2
// transport cap (H2_MAX_HEADER_COUNT). Byte caps alone still admit thousands
// of tiny fields within budget (HTTP/2 Bomb pattern), so the count ceiling is
// the fail-closed default; per-route guard `header_count` remains the policy
// knob for stricter limits.
pub(crate) const H3_MAX_HEADER_COUNT: usize = 128;

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
#[derive(Debug, thiserror::Error)]
#[error("HTTP/3 request header fields exceeded configured limits")]
struct H3HeaderCountTooLarge;

#[cfg(all(feature = "http3-backend-h3", not(feature = "http3-backend-qpx")))]
pub(crate) fn h3_request_to_owned<B>(mut req: Http1Request<B>) -> Result<Request<B>> {
    if req.headers().len() > H3_MAX_HEADER_COUNT {
        return Err(H3HeaderCountTooLarge.into());
    }
    *req.version_mut() = http::Version::HTTP_3;
    Ok(Request::from_http(req))
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedH3ResponseHead {
    pub(crate) head: Http1Response<()>,
    pub(crate) body_allowed: bool,
    pub(crate) content_length: Option<u64>,
}

pub(crate) fn prepare_h3_response_head(
    parts: &http::response::Parts,
    request_method: &http::Method,
) -> Result<PreparedH3ResponseHead> {
    let status =
        qpx_http::protocol::semantics::validate_http_status_class(parts.status, "HTTP/3 response")?;
    let mut headers = parts.headers.clone();
    let no_body =
        *request_method == http::Method::HEAD || response_status_has_no_body(parts.status, false);
    // RFC 9110 section 9.3.6: a 2xx CONNECT response has no HTTP content; the
    // stream carries tunnel data, so a declared length must neither bound the
    // tunnel nor be forwarded. HTTP/1 and HTTP/2 egress apply the same rule.
    let successful_connect = *request_method == http::Method::CONNECT && status.is_success();
    // RFC 9110 section 8.6 gives the field the grammar `1*DIGIT`, so the
    // value a sender writes is one decimal, and the declaration the
    // response carried is replaced with a single instance of the resolved
    // decimal: the field leaves as one field whose value is that decimal,
    // never as two fields and never as a value the grammar does not have.
    let content_length = if successful_connect {
        qpx_http::protocol::semantics::strip_message_body_headers(&mut headers);
        None
    } else if no_body {
        if response_status_forbids_content_length(status)
            || (*request_method != http::Method::HEAD && status != http::StatusCode::NOT_MODIFIED)
        {
            qpx_http::protocol::semantics::strip_message_body_headers(&mut headers);
        } else {
            qpx_http::protocol::semantics::strip_message_body_framing_headers(&mut headers);
            match crate::http::codec::h2::parse_declared_content_length(&headers) {
                Ok(Some(length)) => {
                    headers.insert(
                        http::header::CONTENT_LENGTH,
                        qpx_core::http_content_length::canonical_content_length_value(length),
                    );
                }
                Ok(None) => {}
                Err(_) => {
                    headers.remove(http::header::CONTENT_LENGTH);
                }
            }
        }
        crate::http::codec::h2::parse_declared_content_length(&headers)
            .ok()
            .flatten()
    } else {
        match crate::http::codec::h2::parse_declared_content_length(&headers) {
            Ok(Some(length)) => {
                headers.insert(
                    http::header::CONTENT_LENGTH,
                    qpx_core::http_content_length::canonical_content_length_value(length),
                );
                Some(length)
            }
            Ok(None) => None,
            Err(_) => {
                headers.remove(http::header::CONTENT_LENGTH);
                None
            }
        }
    };

    let mut out = Http1Response::builder().status(status).body(())?;
    *out.headers_mut() = http_headers_to_h1(&headers)?;
    Ok(PreparedH3ResponseHead {
        head: out,
        body_allowed: !no_body,
        content_length,
    })
}

#[cfg(test)]
mod tests;
