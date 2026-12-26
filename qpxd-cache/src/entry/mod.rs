use super::freshness::active_range;
use super::freshness::current_age_secs;
use super::types::{ByteRangeSpec, CachedResponseEnvelope, RequestDirectives};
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
    if *request_method == Method::HEAD {
        return bodyless_response(envelope, now_ms, cache_state, None, head_length(envelope));
    }
    let Some(range) = active_range(req, envelope) else {
        return build_response(BuildResponseParams {
            envelope,
            now_ms,
            cache_state,
            body: envelope.body.to_body(),
            status_override: None,
            content_length: Some(envelope.body.len()),
            content_range: None,
        });
    };
    let Some((start, end)) = resolve_range(range, full_len) else {
        let content_range = format!("bytes */{full_len}");
        return build_response(BuildResponseParams {
            envelope,
            now_ms,
            cache_state,
            body: Body::empty(),
            status_override: Some(StatusCode::RANGE_NOT_SATISFIABLE),
            content_length: Some(0),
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
        body: partial,
        status_override: Some(StatusCode::PARTIAL_CONTENT),
        content_length: Some(selected_len),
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
    debug_assert_ne!(*request_method, Method::HEAD);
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
        status_override: content_range.as_ref().map(|_| StatusCode::PARTIAL_CONTENT),
        content_length: Some(body_len),
        content_range: content_range.as_deref(),
    })
}

pub fn not_modified_from_envelope(
    request_method: &Method,
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
) -> Result<Response<Body>> {
    // RFC 9110 §8.6: a 304 describes the length of the corresponding 200,
    // never the interval carried in a stored 206.
    let length = if envelope.status == StatusCode::PARTIAL_CONTENT.as_u16() {
        envelope
            .headers
            .get(CONTENT_RANGE)
            .and_then(|field| super::partial::parse_content_range(field.to_str().ok()?))
            .map(|(_, _, total)| total)
    } else if *request_method == Method::HEAD {
        head_length(envelope)
    } else {
        Some(envelope.body_len)
    };
    let mut response = bodyless_response(
        envelope,
        now_ms,
        cache_state,
        Some(StatusCode::NOT_MODIFIED),
        length,
    )?;
    qpx_http::protocol::semantics::normalize_response_for_request(request_method, &mut response);
    Ok(response)
}

fn head_length(envelope: &CachedResponseEnvelope) -> Option<u64> {
    // A HEAD-only entry stores no body; zero bytes alone prove no length.
    envelope
        .headers
        .declared_content_length()
        .or_else(|| (envelope.body_len != 0).then_some(envelope.body_len))
}

fn bodyless_response(
    envelope: &CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
    status_override: Option<StatusCode>,
    content_length: Option<u64>,
) -> Result<Response<Body>> {
    let mut response = build_response(BuildResponseParams {
        envelope,
        now_ms,
        cache_state,
        body: Body::empty(),
        status_override,
        content_length,
        content_range: None,
    })?;
    if envelope.body_len != 0 {
        // A nonempty GET's digest does not cover this empty message.
        response.headers_mut().remove(&ord(CONTENT_DIGEST.as_str()));
    }
    Ok(response)
}

struct BuildResponseParams<'a> {
    envelope: &'a CachedResponseEnvelope,
    now_ms: u64,
    cache_state: &'static str,
    body: Body,
    status_override: Option<StatusCode>,
    content_length: Option<u64>,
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
    let mut response = params.envelope.headers.build_response(
        status,
        params.body,
        params.content_length,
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
