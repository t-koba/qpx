use crate::http::codec::h1_common::{
    TransferEncodingClassificationError, has_only_chunked_transfer_encoding_values,
};
use crate::http::protocol::common::trim_http_ows;
use anyhow::{Result, anyhow};
use hyper::StatusCode;
use qpx_core::config::HttpGuardProfileConfig;
use qpx_core::http_content_length::ContentLengthError;
use qpx_core::http_message::{Headers, OrdinaryHeaderName, Request};
use qpx_http::body::Body;
use std::sync::Arc;

mod json;
mod multipart;

#[cfg(test)]
use self::json::validate_json_limits;
use self::json::validate_json_limits_reader;
#[cfg(test)]
use self::multipart::validate_multipart_limits;
use self::multipart::{multipart_boundary_from_headers, validate_multipart_limits_reader};

#[derive(Debug, Clone)]
pub(crate) struct CompiledHttpGuardProfile {
    profile: HttpGuardProfileConfig,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpGuardReject {
    pub(crate) status: StatusCode,
    pub(crate) body: String,
}

/// The request-body observation limit for a request under `guard`.
///
/// The guard's own body cap may only lower the base limit the plan allows,
/// never raise it, so the effective limit is the smaller of the two. A
/// guard without a body cap leaves the base limit unchanged.
pub(crate) fn request_body_observation_limit(
    guard: Option<&CompiledHttpGuardProfile>,
    base_limit: usize,
) -> usize {
    guard
        .and_then(|profile| profile.request_body_observation_cap())
        .map(|cap| cap.min(base_limit))
        .unwrap_or(base_limit)
}

pub(crate) fn compile_http_guard_profile(
    profile: &HttpGuardProfileConfig,
) -> Arc<CompiledHttpGuardProfile> {
    Arc::new(CompiledHttpGuardProfile {
        profile: profile.clone(),
    })
}

impl CompiledHttpGuardProfile {
    pub(crate) fn header_bytes(&self) -> Option<usize> {
        self.profile.limits.header_bytes
    }

    pub(crate) fn may_require_request_body_buffering(&self) -> bool {
        self.profile.json.max_depth.is_some()
            || self.profile.json.max_fields.is_some()
            || self.profile.multipart.max_parts.is_some()
            || self.profile.multipart.max_name_bytes.is_some()
            || self.profile.multipart.max_filename_bytes.is_some()
    }

    pub(crate) fn requires_request_body_buffering(&self, req: &Request<Body>) -> bool {
        self.requires_request_body_buffering_from_headers(req.headers())
    }

    pub(crate) fn requires_request_body_buffering_from_headers(&self, headers: &Headers) -> bool {
        self.profile.json.max_depth.is_some()
            || self.profile.json.max_fields.is_some()
            || (multipart_boundary_from_headers(headers).is_some()
                && (self.profile.multipart.max_parts.is_some()
                    || self.profile.multipart.max_name_bytes.is_some()
                    || self.profile.multipart.max_filename_bytes.is_some()))
    }

    pub(crate) fn request_body_observation_cap(&self) -> Option<usize> {
        self.profile.limits.body_bytes
    }

    pub(crate) fn request_body_streaming_limit(&self) -> Option<usize> {
        self.profile.limits.body_bytes
    }

    #[cfg(test)]
    pub(crate) fn evaluate_request_async(
        &self,
        req: &Request<Body>,
    ) -> impl std::future::Future<Output = Result<Option<HttpGuardReject>>> + Send + 'static {
        let head_reject = self.evaluate_request_head(req);
        let body_evaluation = self.evaluate_request_body_async(req);
        async move {
            if let Some(reject) = head_reject? {
                return Ok(Some(reject));
            }
            body_evaluation.await
        }
    }

    pub(crate) fn evaluate_request_body_async(
        &self,
        req: &Request<Body>,
    ) -> impl std::future::Future<Output = Result<Option<HttpGuardReject>>> + Send + 'static {
        let validate_json =
            self.profile.json.max_depth.is_some() || self.profile.json.max_fields.is_some();
        let validate_multipart = self.profile.multipart.max_parts.is_some()
            || self.profile.multipart.max_name_bytes.is_some()
            || self.profile.multipart.max_filename_bytes.is_some();
        let profile = (validate_json || validate_multipart).then(|| self.profile.clone());
        let content_type = validate_json.then(|| {
            req.headers()
                .get(
                    &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE)
                        .expect("Content-Type is ordinary"),
                )
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned)
        });
        let boundary = validate_multipart.then(|| multipart_boundary_from_headers(req.headers()));
        let body_reader = (validate_json || validate_multipart)
            .then(|| crate::http::body::size::observed_request_body_reader(req))
            .flatten();
        async move {
            if let Some(body_reader) = body_reader {
                let Some(profile) = profile else {
                    return Err(anyhow!(
                        "body validation profile is unavailable for an observed request body"
                    ));
                };
                if validate_json
                    && let Some(reject) = validate_json_limits_reader(
                        &body_reader,
                        content_type.flatten().as_deref(),
                        profile.clone(),
                    )
                    .await?
                {
                    return Ok(Some(reject));
                }
                if validate_multipart
                    && let Some(reject) =
                        validate_multipart_limits_reader(&body_reader, boundary.flatten(), profile)
                            .await?
                {
                    return Ok(Some(reject));
                }
            }
            Ok(None)
        }
    }

    #[cfg(test)]
    pub(crate) fn evaluate_request(&self, req: &Request<Body>) -> Result<Option<HttpGuardReject>> {
        if let Some(reject) = self.evaluate_request_head(req)? {
            return Ok(Some(reject));
        }
        let content_type = req
            .headers()
            .get(
                &OrdinaryHeaderName::try_from(http::header::CONTENT_TYPE)
                    .expect("Content-Type is ordinary"),
            )
            .and_then(|value| value.to_str().ok());
        let boundary = multipart_boundary_from_headers(req.headers());
        let buffered = crate::http::body::size::observed_request_bytes(req);
        if let Some(bytes) = buffered {
            if let Some(reject) = validate_json_limits(&bytes, content_type, &self.profile) {
                return Ok(Some(reject));
            }
            if let Some(reject) =
                validate_multipart_limits(&bytes, boundary.as_deref(), &self.profile)
            {
                return Ok(Some(reject));
            }
        }
        Ok(None)
    }

    pub(crate) fn evaluate_request_head(
        &self,
        req: &Request<Body>,
    ) -> Result<Option<HttpGuardReject>> {
        if self.profile.protocol_safety.smuggling
            && let Some(reject) = validate_smuggling(req)
        {
            return Ok(Some(reject));
        }
        if self.profile.protocol_safety.invalid_framing
            && let Some(reject) = validate_invalid_framing(req)
        {
            return Ok(Some(reject));
        }

        if let Some(limit) = self.profile.limits.path_bytes {
            let path = req.uri().path();
            let path_len = if self.profile.normalize.path && path.len() > limit {
                normalized_path(req, true).len()
            } else {
                path.len()
            };
            if path_len > limit {
                return Ok(Some(payload_too_large(
                    "request path exceeds http_guard limit",
                )));
            }
        }

        if req.uri().query().is_some()
            && (self.profile.limits.query_pairs.is_some()
                || self.profile.limits.query_key_bytes.is_some()
                || self.profile.limits.query_value_bytes.is_some())
        {
            let query = normalized_query(req, self.profile.normalize.query);
            if let Some(reject) = validate_query_limits(&query, &self.profile) {
                return Ok(Some(reject));
            }
        }

        if let Some(reject) = validate_header_limits(req, &self.profile) {
            return Ok(Some(reject));
        }

        if let Some(limit) = self.profile.limits.body_bytes {
            let body_size = crate::http::body::size::observed_request_size(req);
            if let Some(size) = body_size
                && size as usize > limit
            {
                return Ok(Some(payload_too_large(
                    "request body exceeds http_guard limit",
                )));
            }
        }

        Ok(None)
    }
}

fn validate_header_limits(
    req: &Request<Body>,
    profile: &HttpGuardProfileConfig,
) -> Option<HttpGuardReject> {
    if let Some(limit) = profile.limits.header_count
        && req.headers().field_count() > limit
    {
        return Some(bad_request("header count exceeds http_guard limit"));
    }
    if let Some(limit) = profile.limits.header_bytes
        && req.headers().field_bytes(profile.normalize.headers) > limit
    {
        return Some(payload_too_large("header bytes exceed http_guard limit"));
    }
    None
}

fn validate_query_limits(
    query: &[(String, String)],
    profile: &HttpGuardProfileConfig,
) -> Option<HttpGuardReject> {
    if let Some(limit) = profile.limits.query_pairs
        && query.len() > limit
    {
        return Some(bad_request("query pair count exceeds http_guard limit"));
    }
    if let Some(limit) = profile.limits.query_key_bytes
        && query.iter().any(|(key, _)| key.len() > limit)
    {
        return Some(bad_request("query key exceeds http_guard limit"));
    }
    if let Some(limit) = profile.limits.query_value_bytes
        && query.iter().any(|(_, value)| value.len() > limit)
    {
        return Some(bad_request("query value exceeds http_guard limit"));
    }
    None
}

/// The length the request's Content-Length declares, read through the owner.
///
/// The guard asks the owner because a request's framing depends on the
/// length the field declares and not on the text of its values: a comma
/// list of equal members declares one length, two values that disagree
/// are a conflict, and a declaration the owner refuses is not a length at
/// all. The name is one the Content-Length gate knows, so a guard that
/// stops reading the declaration through the owner is caught by it.
fn declared_request_length(
    headers: &Headers,
) -> std::result::Result<Option<u64>, ContentLengthError> {
    headers.declared_content_length()
}

fn validate_smuggling(req: &Request<Body>) -> Option<HttpGuardReject> {
    let transfer_encoding = OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)
        .expect("Transfer-Encoding is ordinary");
    let declared = match declared_request_length(req.headers()) {
        Ok(declared) => declared,
        Err(ContentLengthError::Conflicting) => {
            return Some(bad_request("multiple conflicting Content-Length headers"));
        }
        Err(ContentLengthError::InvalidValue | ContentLengthError::InvalidHeader) => {
            return Some(bad_request("invalid Content-Length header"));
        }
    };
    if declared.is_some() && req.headers().contains_key(&transfer_encoding) {
        return Some(bad_request(
            "Transfer-Encoding with Content-Length is not allowed",
        ));
    }
    // H1 framing policy (RFC 9112): only a single `chunked` coding is a valid
    // Transfer-Encoding for HTTP/1 requests. Reject multiple, masked
    // (`gzip, chunked`), extended (`chunked; ext=1`) and unknown (`x-chunked`)
    // codings fail-closed so every ingress path shares one policy gate with
    // the transport (`h1_common::has_only_chunked_transfer_encoding`).
    // H2/H3 are skipped here; `validate_invalid_framing` owns their
    // trailers-only TE rule.
    if req.version() != http::Version::HTTP_2
        && req.version() != http::Version::HTTP_3
        && req.headers().contains_key(&transfer_encoding)
    {
        let classification = has_only_chunked_transfer_encoding_values(
            req.headers().get_all(&transfer_encoding).map(|value| {
                value
                    .to_str()
                    .map_err(|_| TransferEncodingClassificationError::InvalidHeader)
            }),
        );
        match classification {
            Ok(true) => {}
            Ok(false) | Err(TransferEncodingClassificationError::UnsupportedCoding) => {
                return Some(bad_request(
                    "unsupported Transfer-Encoding: only a single chunked coding is supported",
                ));
            }
            Err(TransferEncodingClassificationError::InvalidHeader) => {
                return Some(bad_request("invalid Transfer-Encoding header"));
            }
        }
        // Transfer-Encoding is an HTTP/1.1 framing feature; reject it on
        // HTTP/1.0 to close close-delimited request-body desyncs.
        if req.version() == http::Version::HTTP_10 {
            return Some(bad_request(
                "Transfer-Encoding is not valid on HTTP/1.0 requests",
            ));
        }
    }
    None
}

fn validate_invalid_framing(req: &Request<Body>) -> Option<HttpGuardReject> {
    if req.version() == http::Version::HTTP_2 || req.version() == http::Version::HTTP_3 {
        if req.headers().contains_key(
            &OrdinaryHeaderName::try_from(http::header::CONNECTION)
                .expect("Connection is ordinary"),
        ) {
            return Some(bad_request(
                "Connection header is not valid on HTTP/2 or HTTP/3 requests",
            ));
        }
        let te = OrdinaryHeaderName::try_from(http::header::TE).expect("TE is ordinary");
        // Check every field value: multiple `TE` field lines are equivalent to
        // one comma-joined value, so inspecting only the first would let a
        // `TE: trailers` + `TE: gzip` pair bypass the trailers-only rule.
        for value in req.headers().get_all(&te) {
            let Ok(value) = value.to_str() else {
                return Some(bad_request("invalid TE header"));
            };
            if value
                .split(',')
                .map(trim_http_ows)
                .any(|token| !token.eq_ignore_ascii_case("trailers"))
            {
                return Some(bad_request("HTTP/2 and HTTP/3 TE must be trailers"));
            }
        }
    }
    None
}

fn normalized_path(req: &Request<Body>, enabled: bool) -> String {
    let path = req.uri().path();
    if !enabled {
        return path.to_string();
    }
    let mut stack = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    format!("/{}", stack.join("/"))
}

fn normalized_query(req: &Request<Body>, enabled: bool) -> Vec<(String, String)> {
    let Some(query) = req.uri().query() else {
        return Vec::new();
    };
    let mut pairs = url::form_urlencoded::parse(query.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    if enabled {
        pairs.sort();
    }
    pairs
}

pub(super) fn bad_request(message: &str) -> HttpGuardReject {
    HttpGuardReject {
        status: StatusCode::BAD_REQUEST,
        body: message.to_string(),
    }
}

pub(super) fn payload_too_large(message: &str) -> HttpGuardReject {
    HttpGuardReject {
        status: StatusCode::PAYLOAD_TOO_LARGE,
        body: message.to_string(),
    }
}

#[cfg(test)]
mod tests;
