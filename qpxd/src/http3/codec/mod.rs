use ::http::Response as Http1Response;
use anyhow::{Result, anyhow};
use qpx_http::protocol::semantics::{H3ResponseFraming, prepare_h3_response_framing};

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

pub(crate) fn check_h3_header_count(count: usize) -> Result<()> {
    if count > H3_MAX_HEADER_COUNT {
        return Err(anyhow!(
            "HTTP/3 request header fields exceeded configured limits"
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct PreparedH3ResponseHead {
    pub(crate) head: Http1Response<()>,
    pub(crate) body_allowed: bool,
    pub(crate) content_length: Option<u64>,
}

pub(crate) fn prepare_h3_response_head(
    mut parts: http::response::Parts,
    request_method: &http::Method,
) -> Result<PreparedH3ResponseHead> {
    let status =
        qpx_http::protocol::semantics::validate_http_status_class(parts.status, "HTTP/3 response")?;
    let (body_allowed, content_length) =
        match prepare_h3_response_framing(request_method, status, &mut parts.headers) {
            H3ResponseFraming::Body(length) => (true, length),
            H3ResponseFraming::NoBody(length) => (false, length),
            H3ResponseFraming::Tunnel => (true, None),
        };
    Ok(PreparedH3ResponseHead {
        head: Http1Response::from_parts(parts, ()),
        body_allowed,
        content_length,
    })
}

#[cfg(test)]
mod tests;
