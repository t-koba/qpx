use super::freshness::active_range;
use super::freshness::current_age_secs;
use super::types::{
    ByteRangeSpec, CACHE_HEADER, CachedResponseEnvelope, RequestDirectives, cache_status_header,
};
use anyhow::Result;
use http::header::{ACCEPT_RANGES, CONTENT_RANGE};
use hyper::{Method, StatusCode};
use qpx_core::http_message::OrdinaryHeaderName;
use qpx_core::http_message::Response;
use qpx_http::body::Body;
use qpx_http::digest_fields::CONTENT_DIGEST;

pub fn primary_from_variant_key(variant_key: &str) -> Option<&str> {
    let rest = variant_key.strip_prefix("obj:")?;
    rest.split(':').next()
}

pub fn response_from_envelope_for_request(
    request_method: &Method,
    req: &RequestDirectives,
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
) -> Result<Response<Body>> {
    let full_len = envelope.body_len;
    let head_response = *request_method == Method::HEAD;
    let range = (!head_response)
        .then(|| active_range(req, envelope))
        .flatten();
    let Some(range) = range else {
        let content_length = head_response.then(|| {
            envelope
                .headers
                .declared_content_length()
                .unwrap_or(full_len)
        });
        let mut response = build_response(BuildResponseParams {
            envelope,
            now_ms,
            cache_state,
            body: if head_response {
                Body::empty()
            } else {
                envelope.body.to_body()
            },
            body_len: if head_response {
                0
            } else {
                envelope.body.len()
            },
            status_override: None,
            content_length_override: content_length,
            content_range: None,
        })?;
        if head_response && full_len != 0 {
            // The cached digest covers the stored GET content, not this empty
            // HEAD message. Empty stored content keeps the same digest input.
            response.headers_mut().remove(&ord(CONTENT_DIGEST.as_str()));
        }
        return Ok(response);
    };
    let Some((start, end)) = resolve_range(range, full_len) else {
        let content_range = format!("bytes */{full_len}");
        return build_response(BuildResponseParams {
            envelope,
            now_ms,
            cache_state,
            body: Body::empty(),
            body_len: 0,
            status_override: Some(StatusCode::RANGE_NOT_SATISFIABLE),
            content_length_override: Some(0),
            content_range: Some(content_range.as_str()),
        });
    };
    let end_inclusive = end.min(full_len.saturating_sub(1));
    let selected_len = end_inclusive.saturating_sub(start).saturating_add(1);
    let partial = envelope.body.slice_to_body(start, end_inclusive);
    let content_range = format!("bytes {start}-{end_inclusive}/{full_len}");
    build_response(BuildResponseParams {
        envelope,
        now_ms,
        cache_state,
        body: if head_response {
            Body::empty()
        } else {
            partial
        },
        body_len: if head_response { 0 } else { selected_len },
        status_override: Some(StatusCode::PARTIAL_CONTENT),
        content_length_override: Some(selected_len),
        content_range: Some(content_range.as_str()),
    })
}

pub fn response_from_envelope_for_request_with_body(
    request_method: &Method,
    req: &RequestDirectives,
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
    body: Body,
    body_len: u64,
) -> Result<Response<Body>> {
    let head_response = *request_method == Method::HEAD;
    debug_assert!(!head_response);
    let content_length = (!head_response).then_some(body_len);
    let range = active_range(req, envelope)
        .and_then(|range| resolve_range(range, envelope.body_len))
        .map(|(start, end)| (start, end.min(envelope.body_len.saturating_sub(1))));
    let content_range =
        range.map(|(start, end)| format!("bytes {start}-{end}/{}", envelope.body_len));
    build_response(BuildResponseParams {
        envelope,
        now_ms,
        cache_state,
        body,
        body_len,
        status_override: content_range.as_ref().map(|_| StatusCode::PARTIAL_CONTENT),
        content_length_override: content_length,
        content_range: content_range.as_deref(),
    })
}

pub fn precondition_failed_response(cache_state: &'static str) -> Result<Response<Body>> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::PRECONDITION_FAILED;
    response
        .headers_mut()
        .insert(ord(CACHE_HEADER), cache_status_header(cache_state, None)?);
    Ok(response)
}

pub fn not_modified_from_envelope(
    request_method: &Method,
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
) -> Result<Response<Body>> {
    // A backend-decoded envelope has no inline body, so the replay body length
    // is not the representation length. A 304 describes the selected
    // representation even though this message itself carries no body.
    let head_response = *request_method == Method::HEAD;
    let declared_length = if head_response {
        envelope.headers.declared_content_length()
    } else {
        None
    };
    let content_length_override = if head_response {
        declared_length
    } else {
        Some(envelope.body_len)
    };
    let mut response = build_response(BuildResponseParams {
        envelope,
        now_ms,
        cache_state,
        body: Body::empty(),
        body_len: envelope.body_len,
        status_override: Some(StatusCode::NOT_MODIFIED),
        content_length_override,
        content_range: None,
    })?;
    if envelope.body_len != 0 {
        // A generated 304 has no message content; do not copy a digest for
        // the non-empty stored response body.
        response.headers_mut().remove(&ord(CONTENT_DIGEST.as_str()));
    }
    if head_response && declared_length.is_none() {
        // A HEAD-populated entry stores no body, so its body length would put
        // a misleading zero on the wire. An absent declaration stays absent.
        response.headers_mut().remove_content_length();
    }
    qpx_http::protocol::semantics::normalize_response_for_request(request_method, &mut response);
    Ok(response)
}

struct BuildResponseParams<'a> {
    envelope: &'a CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
    body: Body,
    body_len: u64,
    status_override: Option<StatusCode>,
    content_length_override: Option<u64>,
    content_range: Option<&'a str>,
}

fn build_response(params: BuildResponseParams<'_>) -> Result<Response<Body>> {
    let status = match params.status_override {
        Some(status) => status,
        None => qpx_http::protocol::semantics::validate_http_status_class(
            StatusCode::from_u16(params.envelope.status)
                .map_err(|err| anyhow::anyhow!("invalid cached response status: {err}"))?,
            "cached response",
        )?,
    };
    let current_age = current_age_secs(params.envelope, params.now_ms);
    let ttl = (params.cache_state == "HIT").then(|| {
        params
            .envelope
            .freshness_lifetime_secs
            .saturating_sub(current_age)
    });
    let (age, cache_status) =
        params
            .envelope
            .response_header_values(params.cache_state, current_age, ttl)?;
    let content_length = params.content_length_override.unwrap_or(params.body_len);
    let mut response = params.envelope.headers.build_response(
        status,
        params.body,
        content_length,
        age,
        cache_status,
    );
    if let Some(content_range) = params.content_range {
        // RFC 9530 Content-Digest covers this message's content, which a range
        // response does not share with the stored full representation.
        response.headers_mut().remove(&ord(CONTENT_DIGEST.as_str()));
        response.headers_mut().insert(
            ord(ACCEPT_RANGES.as_str()),
            http::HeaderValue::from_static("bytes"),
        );
        if let Ok(value) = http::HeaderValue::from_str(content_range) {
            response
                .headers_mut()
                .insert(ord(CONTENT_RANGE.as_str()), value);
        }
    }
    Ok(response)
}

pub fn resolve_range(range: &ByteRangeSpec, len: u64) -> Option<(u64, u64)> {
    if len == 0 {
        return None;
    }
    match range {
        ByteRangeSpec::From { start, end } => {
            if *start >= len {
                return None;
            }
            Some((
                *start,
                end.unwrap_or(len.saturating_sub(1))
                    .min(len.saturating_sub(1)),
            ))
        }
        ByteRangeSpec::Suffix { len: suffix_len } => {
            let suffix = (*suffix_len).min(len);
            let start = len.saturating_sub(suffix);
            Some((start, len.saturating_sub(1)))
        }
    }
}

fn ord(name: &str) -> OrdinaryHeaderName {
    OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}
#[cfg(test)]
mod tests;
