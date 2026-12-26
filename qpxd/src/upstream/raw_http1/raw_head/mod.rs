use crate::http::codec::h1_common::{
    TransferEncodingClassificationError, append_header_line,
    has_only_chunked_transfer_encoding_values, http1_keep_alive_from_tokens,
    is_sanitized_hop_header, raw_has_connection_token, serialize_status_line,
};
use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Version};
use qpx_http::protocol::semantics::{
    response_status_forbids_content_length, response_status_has_no_body,
};
use std::cell::RefCell;
use std::sync::OnceLock;
use tracing::warn;

const MAX_POOLED_RAW_HEAD_BUFFERS: usize = 64;
const MAX_POOLED_RAW_HEAD_CAPACITY: usize = 128 * 1024;

thread_local! {
    static RAW_HEAD_BUFFERS: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawHttp1BodyFraming {
    Empty,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

#[derive(Debug)]
pub(crate) struct RawHttp1ResponseHead {
    header_lines: BytesMut,
    proxy_status: Option<HeaderMap>,
    framing: RawHttp1BodyFraming,
    pub(super) nominated_trailers: Box<[HeaderName]>,
    connection_nominated_length_needs_close: bool,
    upstream_keep_alive: bool,
    has_date: bool,
    finalized: bool,
    status: StatusCode,
    upstream_version: Version,
    materialized_headers: OnceLock<HeaderMap>,
    serialized_http11_head: OnceLock<Bytes>,
}

impl Clone for RawHttp1ResponseHead {
    fn clone(&self) -> Self {
        let mut header_lines = take_header_buffer(self.header_lines.len());
        header_lines.extend_from_slice(&self.header_lines);
        let serialized_http11_head = OnceLock::new();
        if let Some(serialized) = self.serialized_http11_head.get() {
            let _ = serialized_http11_head.set(serialized.clone());
        }
        let materialized_headers = OnceLock::new();
        if let Some(headers) = self.materialized_headers.get() {
            let _ = materialized_headers.set(headers.clone());
        }
        Self {
            header_lines,
            proxy_status: self.proxy_status.clone(),
            framing: self.framing,
            nominated_trailers: self.nominated_trailers.clone(),
            connection_nominated_length_needs_close: self.connection_nominated_length_needs_close,
            upstream_keep_alive: self.upstream_keep_alive,
            has_date: self.has_date,
            finalized: self.finalized,
            status: self.status,
            upstream_version: self.upstream_version,
            materialized_headers,
            serialized_http11_head,
        }
    }
}

impl Drop for RawHttp1ResponseHead {
    fn drop(&mut self) {
        let mut header_lines = std::mem::take(&mut self.header_lines);
        if header_lines.capacity() > MAX_POOLED_RAW_HEAD_CAPACITY {
            return;
        }
        header_lines.clear();
        let _ = RAW_HEAD_BUFFERS.try_with(|buffers| {
            let mut buffers = buffers.borrow_mut();
            if buffers.len() < MAX_POOLED_RAW_HEAD_BUFFERS {
                buffers.push(header_lines);
            }
        });
    }
}

impl RawHttp1ResponseHead {
    pub(crate) fn from_parsed(
        headers: &[httparse::Header<'_>],
        request_method: &Method,
        status: StatusCode,
        version: Version,
    ) -> Result<Self> {
        for header in headers {
            if header
                .value
                .iter()
                .any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
            {
                return Err(anyhow!("invalid upstream HTTP field value"));
            }
        }
        let content_length = parse_content_length(headers)?;
        let successful_connect = request_method == Method::CONNECT && status.is_success();
        let no_body = request_method == Method::HEAD || response_status_has_no_body(status, false);
        let reset_content_framing = status == StatusCode::RESET_CONTENT
            && request_method != Method::HEAD
            && !successful_connect;
        // HEAD is self-delimiting by request method; other 205 responses can
        // only return to the pool after an explicit zero-length declaration.
        let reset_content_upstream_reusable = status != StatusCode::RESET_CONTENT
            || request_method == Method::HEAD
            || (!successful_connect
                && content_length == Some(0)
                && !headers
                    .iter()
                    .any(|header| header.name.eq_ignore_ascii_case("transfer-encoding")));
        let chunked = if no_body {
            false
        } else {
            has_only_chunked_transfer_encoding_values(
                headers
                    .iter()
                    .filter(|header| header.name.eq_ignore_ascii_case("transfer-encoding"))
                    .map(|header| {
                        std::str::from_utf8(header.value)
                            .map_err(|_| TransferEncodingClassificationError::InvalidHeader)
                    }),
            )
            .map_err(anyhow::Error::new)?
        };
        let connection_nominated_length_needs_close = content_length.is_some()
            && !successful_connect
            && !no_body
            && !chunked
            && raw_has_connection_token(headers, b"content-length");
        let transfer_encoding_overrides_zero_length = chunked && !successful_connect;
        // A message carrying both Transfer-Encoding and Content-Length has
        // ambiguous framing (RFC 9112 §6.3). Its connection must not return
        // to the pool even though TE wins for this response's own decoding.
        let conflicting_framing = content_length.is_some()
            && headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("transfer-encoding"));
        let framing =
            if no_body || (content_length == Some(0) && !transfer_encoding_overrides_zero_length) {
                RawHttp1BodyFraming::Empty
            } else if chunked {
                RawHttp1BodyFraming::Chunked
            } else if let Some(length) = content_length {
                RawHttp1BodyFraming::ContentLength(length)
            } else {
                RawHttp1BodyFraming::CloseDelimited
            };
        let upstream_keep_alive = http1_keep_alive_from_tokens(version, |token| {
            raw_has_connection_token(headers, token.as_bytes())
        }) && request_method != Method::CONNECT
            && reset_content_upstream_reusable
            && !conflicting_framing;
        let strip_content_length = response_status_forbids_content_length(status)
            || (no_body && request_method != Method::HEAD && status != StatusCode::NOT_MODIFIED)
            || chunked;
        let preserve_proxy_auth = status == StatusCode::PROXY_AUTHENTICATION_REQUIRED;
        let has_connection_header = headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case("connection"));
        let header_capacity = headers
            .iter()
            .map(|header| header.name.len() + header.value.len() + 4)
            .sum::<usize>()
            .saturating_add(128);
        let mut header_lines = take_header_buffer(header_capacity);
        let mut proxy_status = None;
        let mut has_date = false;
        // RFC 9110 section 8.6: the value a sender writes is one decimal,
        // so the field leaves in the canonical form - one field line
        // whose value is the resolved decimal - at the position of the
        // first line that carried it, and every further line that carried
        // it is dropped.
        let canonical_content_length =
            content_length.map(qpx_core::http_content_length::canonical_content_length_value);
        let mut content_length_written = false;

        for header in headers {
            let name = header.name.as_bytes();
            if is_sanitized_hop_header(name, preserve_proxy_auth)
                || (has_connection_header && raw_has_connection_token(headers, name))
            {
                continue;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                if reset_content_framing {
                    if !content_length_written {
                        content_length_written = true;
                        append_header_line(&mut header_lines, b"Content-Length", b"0");
                    }
                    continue;
                }
                if strip_content_length {
                    continue;
                }
                // The owner resolved the declaration before this loop, so
                // a line that carries the field's name always has a
                // resolved length.
                if !content_length_written && let Some(value) = canonical_content_length.as_ref() {
                    content_length_written = true;
                    append_header_line(&mut header_lines, name, value.as_bytes());
                }
                continue;
            }
            if name.eq_ignore_ascii_case(b"proxy-status") {
                let map = proxy_status.get_or_insert_with(HeaderMap::new);
                map.append(
                    HeaderName::from_static("proxy-status"),
                    HeaderValue::from_bytes(header.value)?,
                );
                continue;
            }
            if name.eq_ignore_ascii_case(b"date") {
                has_date = true;
            }
            append_header_line(&mut header_lines, name, header.value);
        }
        if reset_content_framing && !content_length_written {
            append_header_line(&mut header_lines, b"Content-Length", b"0");
        }

        Ok(Self {
            header_lines,
            proxy_status,
            framing,
            nominated_trailers: if chunked {
                crate::http::codec::h1_common::raw_connection_tokens(headers)
                    .filter_map(|token| HeaderName::from_bytes(token).ok())
                    .collect()
            } else {
                Box::default()
            },
            connection_nominated_length_needs_close,
            upstream_keep_alive,
            has_date,
            finalized: false,
            status,
            upstream_version: version,
            materialized_headers: OnceLock::new(),
            serialized_http11_head: OnceLock::new(),
        })
    }

    pub(crate) fn finalize(&mut self, proxy_name: &str) {
        if self.finalized {
            return;
        }
        debug_assert!(self.materialized_headers.get().is_none());
        if !self.has_date {
            let date = crate::http::protocol::l7::cached_date_header_value();
            append_header_line(&mut self.header_lines, b"Date", date.as_bytes());
        }
        self.append_proxy_status(proxy_name);
        // RFC 9110 §7.6.3: response Via describes the upstream sender, not the
        // downstream protocol used to serialize this head.
        if let Some(via) =
            qpx_http::protocol::semantics::via_header_value(self.upstream_version, proxy_name)
        {
            append_header_line(&mut self.header_lines, b"Via", via.as_bytes());
        }
        self.finalized = true;
    }

    pub(crate) fn materialized_headers(&self) -> Result<HeaderMap> {
        if !self.finalized {
            return Err(anyhow!("raw HTTP/1 response head was not finalized"));
        }
        if let Some(headers) = self.materialized_headers.get() {
            return Ok(headers.clone());
        }

        let mut block = BytesMut::with_capacity(self.header_lines.len() + 2);
        block.extend_from_slice(&self.header_lines);
        block.extend_from_slice(b"\r\n");
        let field_count = self
            .header_lines
            .windows(2)
            .filter(|pair| pair[0] == b'\r' && pair[1] == b'\n')
            .count()
            .max(1);
        let mut parsed = vec![httparse::EMPTY_HEADER; field_count];
        let headers = match httparse::parse_headers(&block, &mut parsed)? {
            httparse::Status::Complete((consumed, headers)) if consumed == block.len() => {
                crate::http::codec::h1_common::parse_header_map(headers)?
            }
            httparse::Status::Complete(_) => {
                return Err(anyhow!("raw HTTP/1 response head has trailing bytes"));
            }
            httparse::Status::Partial => {
                return Err(anyhow!("raw HTTP/1 response head is incomplete"));
            }
        };
        let _ = self.materialized_headers.set(headers);
        self.materialized_headers
            .get()
            .cloned()
            .ok_or_else(|| anyhow!("materialized response headers were not initialized"))
    }

    fn append_proxy_status(&mut self, proxy_name: &str) {
        if self.proxy_status.is_none() {
            match qpx_http::proxy_status::proxy_identifier_value(proxy_name) {
                Ok(value) => {
                    append_header_line(&mut self.header_lines, b"Proxy-Status", value.as_bytes());
                    return;
                }
                Err(error) => {
                    warn!(error = %error, "proxy identifier requires structured serialization");
                }
            }
        }

        let mut headers = self.proxy_status.take().unwrap_or_default();
        if let Err(error) = qpx_http::proxy_status::append_proxy_status(&mut headers, proxy_name) {
            warn!(error = %error, "discarding invalid inbound Proxy-Status field");
            headers.clear();
            if let Err(error) =
                qpx_http::proxy_status::append_proxy_status(&mut headers, proxy_name)
            {
                warn!(error = %error, "failed to emit Proxy-Status field");
                return;
            }
        }
        for value in headers.get_all("proxy-status") {
            append_header_line(&mut self.header_lines, b"Proxy-Status", value.as_bytes());
        }
    }

    pub(crate) fn header_lines(&self) -> &[u8] {
        self.header_lines.as_ref()
    }

    pub(crate) fn framing(&self) -> RawHttp1BodyFraming {
        self.framing
    }

    pub(crate) fn upstream_keep_alive(&self) -> bool {
        self.upstream_keep_alive
    }

    /// The incoming length still bounds this hop, but a Connection nomination
    /// removes it from the forwarded head; closing then delimits the body.
    pub(crate) fn requires_close_delimited_egress(&self) -> bool {
        self.connection_nominated_length_needs_close
    }

    pub(crate) fn is_finalized(&self) -> bool {
        self.finalized
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    pub(crate) fn upstream_version(&self) -> Version {
        self.upstream_version
    }

    pub(crate) fn serialized_http11_head(&self) -> Bytes {
        debug_assert!(self.finalized);
        self.serialized_http11_head
            .get_or_init(|| {
                let mut head = BytesMut::with_capacity(self.header_lines.len() + 32);
                serialize_status_line(&mut head, Version::HTTP_11, self.status);
                head.extend_from_slice(&self.header_lines);
                head.extend_from_slice(b"\r\n");
                head.freeze()
            })
            .clone()
    }
}

fn take_header_buffer(required_capacity: usize) -> BytesMut {
    RAW_HEAD_BUFFERS.with_borrow_mut(|buffers| {
        let mut buffer = buffers
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(required_capacity));
        buffer.clear();
        buffer.reserve(required_capacity);
        buffer
    })
}

/// The Content-Length that the raw header lines declare.
///
/// The raw head has no header map to hand the owner, so it hands the raw
/// header lines to the owner's named-value entry point, which finds the
/// field's own values: the member grammar and the conflict rule stay with
/// the owner, and a member that is not a digit sequence is refused here as
/// it is everywhere else.
fn parse_content_length(headers: &[httparse::Header<'_>]) -> Result<Option<u64>> {
    qpx_core::http_content_length::declared_content_length_in_named_values(
        headers.iter().map(|header| (header.name, header.value)),
    )
    .map_err(anyhow::Error::new)
}

#[cfg(test)]
mod tests;
