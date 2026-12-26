use crate::H3Result as Result;
use crate::qpack::HeaderDecodeError;
use http::{HeaderMap, HeaderName, HeaderValue};

pub(crate) fn validate_h3_regular_field(
    name: &str,
    value: &[u8],
) -> std::result::Result<HeaderName, HeaderDecodeError> {
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(HeaderDecodeError::message(format!(
            "HTTP/3 field name must be lowercase: {name}"
        )));
    }
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|err| HeaderDecodeError::message(err.to_string()))?;
    match header_name.as_str() {
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => Err(
            HeaderDecodeError::message(format!("HTTP/3 forbids connection-specific field {name}")),
        ),
        "te" if !te_value_allows_only_trailers(value) => Err(HeaderDecodeError::message(
            "HTTP/3 TE field may only contain trailers",
        )),
        _ => Ok(header_name),
    }
}

pub(crate) fn validate_h3_response_field(
    name: &str,
    value: &[u8],
) -> std::result::Result<HeaderName, HeaderDecodeError> {
    let header_name = validate_h3_regular_field(name, value)?;
    if header_name == http::header::TE {
        return Err(HeaderDecodeError::message(
            "HTTP/3 response fields must not contain TE",
        ));
    }
    Ok(header_name)
}

pub(crate) fn validate_h3_trailer_field(
    name: &str,
    value: &[u8],
) -> std::result::Result<HeaderName, HeaderDecodeError> {
    let header_name = validate_h3_regular_field(name, value)?;
    if qpx_http::protocol::semantics::is_prohibited_trailer_name(&header_name) {
        return Err(HeaderDecodeError::message(format!(
            "trailers must not contain field {name}"
        )));
    }
    Ok(header_name)
}

pub(crate) fn append_header(
    headers: &mut HeaderMap,
    name: HeaderName,
    value: &[u8],
    sensitive: bool,
) -> Result<()> {
    let mut value = HeaderValue::from_bytes(value)?;
    value.set_sensitive(sensitive);
    if name == http::header::COOKIE
        && let Some(existing) = headers.get(http::header::COOKIE)
    {
        let mut merged = Vec::with_capacity(existing.as_bytes().len() + 2 + value.as_bytes().len());
        merged.extend_from_slice(existing.as_bytes());
        merged.extend_from_slice(b"; ");
        merged.extend_from_slice(value.as_bytes());
        let mut merged = HeaderValue::from_bytes(&merged)?;
        merged.set_sensitive(existing.is_sensitive() || sensitive);
        headers.insert(http::header::COOKIE, merged);
        return Ok(());
    }
    headers.append(name, value);
    Ok(())
}

fn te_value_allows_only_trailers(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let mut saw_token = false;
    for token in value.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return false;
        }
        saw_token = true;
        if !token.eq_ignore_ascii_case("trailers") {
            return false;
        }
    }
    saw_token
}
