use anyhow::{Result, anyhow};
use bytes::{BufMut, BytesMut};
use hyper::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH,
    CONTENT_TYPE, COOKIE, DATE, ETAG, EXPECT, EXPIRES, FORWARDED, HOST, HeaderMap, HeaderName,
    HeaderValue, LAST_MODIFIED, SERVER, SET_COOKIE, TRAILER, TRANSFER_ENCODING, UPGRADE, VARY, VIA,
};
use hyper::{StatusCode, Version};
use memchr::memchr;
use std::cell::RefCell;

#[cfg(test)]
pub(crate) use qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES as MAX_HEADER_BYTES;

// Chunk-size lines are body framing, independent of the head and trailer budget.
pub(crate) const MAX_CHUNK_LINE_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Http1ReadLimits {
    pub(crate) timeout: std::time::Duration,
    pub(crate) max_header_bytes: usize,
}

impl Http1ReadLimits {
    pub(crate) fn new(timeout: std::time::Duration, max_header_bytes: usize) -> Self {
        Self {
            timeout,
            max_header_bytes,
        }
    }
}

pub(crate) fn serialize_status_line(head: &mut BytesMut, version: Version, status: StatusCode) {
    let version = match version {
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    };
    head.extend_from_slice(version.as_bytes());
    head.extend_from_slice(b" ");
    head.extend_from_slice(status.as_str().as_bytes());
    head.extend_from_slice(b" ");
    if let Some(reason) = status.canonical_reason() {
        head.extend_from_slice(reason.as_bytes());
    }
    head.extend_from_slice(b"\r\n");
}

/// Shared HTTP/1 persistence rule for parsed and raw `Connection` tokens.
///
/// RFC 9112 section 9.6 gives `close` precedence at every HTTP/1 version;
/// HTTP/1.0 persists only when `keep-alive` is explicitly present. The caller
/// supplies its own token lookup so each header representation keeps its
/// existing parsing and validation.
pub(crate) fn http1_keep_alive_from_tokens(
    version: Version,
    mut has_connection_token: impl FnMut(&str) -> bool,
) -> bool {
    if has_connection_token("close") {
        return false;
    }
    version != Version::HTTP_10 || has_connection_token("keep-alive")
}

pub(crate) fn http1_keep_alive(version: Version, headers: &HeaderMap) -> bool {
    http1_keep_alive_from_tokens(version, |token| {
        qpx_core::http_token::header_values_contain_token(headers, &CONNECTION, token)
    })
}

/// Whether the unparsed headers carry the Connection token.
///
/// The token search in `qpx_core::http_token` answers the same question for
/// parsed headers; this one answers it for headers that were never parsed,
/// which is why it keeps its own bytes.
pub(crate) fn raw_has_connection_token(headers: &[httparse::Header<'_>], expected: &[u8]) -> bool {
    headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("connection")
            && header
                .value
                .split(|byte| *byte == b',')
                .map(trim_ascii)
                .any(|token| token.eq_ignore_ascii_case(expected))
    })
}

/// Whether a raw HTTP/1 field is removed when crossing a proxy hop.
///
/// When `preserve_proxy_auth` is set for a 407 response, this retains
/// `Proxy-Authenticate` and `Proxy-Authentication-Info`; it always removes
/// `Proxy-Authorization`. Callers must still remove Connection-nominated fields,
/// including these proxy-auth fields on 407 responses.
pub(crate) fn is_sanitized_hop_header(name: &[u8], preserve_proxy_auth: bool) -> bool {
    name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"proxy-authorization")
        || name.eq_ignore_ascii_case(b"proxy-connection")
        || name.eq_ignore_ascii_case(b"te")
        || name.eq_ignore_ascii_case(b"trailer")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"upgrade")
        || (!preserve_proxy_auth
            && (name.eq_ignore_ascii_case(b"proxy-authenticate")
                || name.eq_ignore_ascii_case(b"proxy-authentication-info")))
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransferEncodingClassificationError {
    InvalidHeader,
    UnsupportedCoding,
}

impl std::fmt::Display for TransferEncodingClassificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidHeader => "invalid transfer-encoding header",
            Self::UnsupportedCoding => {
                "unsupported transfer-encoding: only a single chunked coding is supported"
            }
        })
    }
}

impl std::error::Error for TransferEncodingClassificationError {}

pub(crate) fn has_only_chunked_transfer_encoding(headers: &HeaderMap) -> Result<bool> {
    has_only_chunked_transfer_encoding_values(headers.get_all(TRANSFER_ENCODING).iter().map(
        |value| {
            value
                .to_str()
                .map_err(|_| TransferEncodingClassificationError::InvalidHeader)
        },
    ))
    .map_err(anyhow::Error::new)
}

/// Whether decoded Transfer-Encoding field values contain exactly one `chunked` coding.
///
/// Callers select and decode their own header representation so raw and parsed inputs keep
/// their existing validation and error mapping.
pub(crate) fn has_only_chunked_transfer_encoding_values<'a>(
    values: impl IntoIterator<Item = std::result::Result<&'a str, TransferEncodingClassificationError>>,
) -> std::result::Result<bool, TransferEncodingClassificationError> {
    let mut count = 0;
    let mut chunked = false;
    for value in values {
        for token in value?
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            count += 1;
            chunked = token.eq_ignore_ascii_case("chunked");
        }
    }
    match (count, chunked) {
        (0, _) => Ok(false),
        (1, true) => Ok(true),
        _ => Err(TransferEncodingClassificationError::UnsupportedCoding),
    }
}

pub(crate) fn append_header_line(out: &mut impl BufMut, name: &[u8], value: &[u8]) {
    out.put_slice(name);
    out.put_slice(b": ");
    out.put_slice(value);
    out.put_slice(b"\r\n");
}

pub(crate) fn serialize_headers(headers: &HeaderMap, out: &mut impl BufMut) -> Result<()> {
    for (name, value) in headers {
        append_header_line(out, name.as_str().as_bytes(), value.as_bytes());
    }
    Ok(())
}

pub(crate) fn find_crlf(buf: &BytesMut) -> Option<usize> {
    let mut cursor = 0;
    while let Some(offset) = memchr(b'\r', &buf[cursor..]) {
        let index = cursor + offset;
        if buf.get(index + 1).copied() == Some(b'\n') {
            return Some(index);
        }
        cursor = index + 1;
    }
    None
}

pub(crate) fn take_crlf_line(buf: &mut BytesMut) -> Option<BytesMut> {
    let index = find_crlf(buf)?;
    let mut line = buf.split_to(index + 2);
    line.truncate(index);
    Some(line)
}

pub(crate) fn parse_header_map(headers: &[httparse::Header<'_>]) -> Result<HeaderMap> {
    let mut out = HeaderMap::with_capacity(headers.len());
    parse_header_map_into(headers, &mut out, false)?;
    Ok(out)
}

pub(crate) fn parse_header_map_recycled(headers: &[httparse::Header<'_>]) -> Result<HeaderMap> {
    let mut out = qpx_http::header_pool::take(headers.len().saturating_add(4));
    parse_header_map_into(headers, &mut out, true)?;
    Ok(out)
}

fn parse_header_map_into(
    headers: &[httparse::Header<'_>],
    out: &mut HeaderMap,
    intern_common_values: bool,
) -> Result<()> {
    for header in headers {
        let name = parse_header_name(header.name.as_bytes())?;
        let value = if intern_common_values {
            intern_common_header_value(&name, header.value)?
        } else {
            HeaderValue::from_bytes(header.value)?
        };
        out.append(name, value);
    }
    Ok(())
}

fn parse_header_name(raw: &[u8]) -> Result<HeaderName> {
    let known = match raw.len() {
        3 if raw.eq_ignore_ascii_case(b"age") => Some(http::header::AGE),
        3 if raw.eq_ignore_ascii_case(b"via") => Some(VIA),
        4 if raw.eq_ignore_ascii_case(b"date") => Some(DATE),
        4 if raw.eq_ignore_ascii_case(b"etag") => Some(ETAG),
        4 if raw.eq_ignore_ascii_case(b"host") => Some(HOST),
        4 if raw.eq_ignore_ascii_case(b"vary") => Some(VARY),
        6 if raw.eq_ignore_ascii_case(b"cookie") => Some(COOKIE),
        6 if raw.eq_ignore_ascii_case(b"expect") => Some(EXPECT),
        6 if raw.eq_ignore_ascii_case(b"server") => Some(SERVER),
        7 if raw.eq_ignore_ascii_case(b"expires") => Some(EXPIRES),
        7 if raw.eq_ignore_ascii_case(b"trailer") => Some(TRAILER),
        7 if raw.eq_ignore_ascii_case(b"upgrade") => Some(UPGRADE),
        9 if raw.eq_ignore_ascii_case(b"forwarded") => Some(FORWARDED),
        10 if raw.eq_ignore_ascii_case(b"connection") => Some(CONNECTION),
        10 if raw.eq_ignore_ascii_case(b"set-cookie") => Some(SET_COOKIE),
        12 if raw.eq_ignore_ascii_case(b"content-type") => Some(CONTENT_TYPE),
        13 if raw.eq_ignore_ascii_case(b"accept-ranges") => Some(ACCEPT_RANGES),
        13 if raw.eq_ignore_ascii_case(b"cache-control") => Some(CACHE_CONTROL),
        13 if raw.eq_ignore_ascii_case(b"last-modified") => Some(LAST_MODIFIED),
        14 if raw.eq_ignore_ascii_case(b"content-length") => Some(CONTENT_LENGTH),
        16 if raw.eq_ignore_ascii_case(b"content-encoding") => Some(CONTENT_ENCODING),
        16 if raw.eq_ignore_ascii_case(b"content-language") => Some(CONTENT_LANGUAGE),
        17 if raw.eq_ignore_ascii_case(b"transfer-encoding") => Some(TRANSFER_ENCODING),
        _ => None,
    };
    known.map_or_else(|| HeaderName::from_bytes(raw).map_err(Into::into), Ok)
}

const MAX_INTERNED_COMMON_VALUES_PER_NAME: usize = 4;
const MAX_INTERNED_COMMON_HEADER_VALUE_BYTES: usize = 256;
const INTERNED_COMMON_HEADER_NAME_COUNT: usize = 20;

thread_local! {
    static INTERNED_COMMON_HEADER_VALUES: RefCell<[Vec<HeaderValue>; INTERNED_COMMON_HEADER_NAME_COUNT]> =
        RefCell::new(std::array::from_fn(|_| Vec::new()));
}

fn intern_common_header_value(name: &HeaderName, raw: &[u8]) -> Result<HeaderValue> {
    if raw.len() > MAX_INTERNED_COMMON_HEADER_VALUE_BYTES {
        return HeaderValue::from_bytes(raw).map_err(Into::into);
    }
    let Some(slot) = common_header_value_slot(name) else {
        return HeaderValue::from_bytes(raw).map_err(Into::into);
    };
    INTERNED_COMMON_HEADER_VALUES.with_borrow_mut(|values_by_name| {
        let values = &mut values_by_name[slot];
        if let Some(cached) = values.iter().find(|cached| cached.as_bytes() == raw) {
            return Ok(cached.clone());
        }
        let value = HeaderValue::from_bytes(raw)?;
        if values.len() == MAX_INTERNED_COMMON_VALUES_PER_NAME {
            values.remove(0);
        }
        values.push(value.clone());
        Ok(value)
    })
}

fn common_header_value_slot(name: &HeaderName) -> Option<usize> {
    match name.as_str() {
        "accept-ranges" => Some(0),
        "age" => Some(1),
        "cache-control" => Some(2),
        "connection" => Some(3),
        "content-encoding" => Some(4),
        "content-language" => Some(5),
        "content-length" => Some(6),
        "content-type" => Some(7),
        "date" => Some(8),
        "etag" => Some(9),
        "expect" => Some(10),
        "expires" => Some(11),
        "host" => Some(12),
        "last-modified" => Some(13),
        "server" => Some(14),
        "trailer" => Some(15),
        "transfer-encoding" => Some(16),
        "upgrade" => Some(17),
        "vary" => Some(18),
        "via" => Some(19),
        _ => None,
    }
}

pub(crate) fn parse_version(version: Option<u8>, missing_message: &'static str) -> Result<Version> {
    match version {
        Some(0) => Ok(Version::HTTP_10),
        Some(1) => Ok(Version::HTTP_11),
        Some(other) => Err(anyhow!("unsupported HTTP version: 1.{}", other)),
        None => Err(anyhow!(missing_message)),
    }
}

/// Shared synthetic chunked-stream fixture for `>1GiB` streaming tests.
///
/// Generates chunked-encoding bytes on `poll_read` without materializing the
/// body: each chunk is a hex size line, `chunk_size` fill bytes and CRLF,
/// terminated by `0\r\n\r\n`. Both HTTP/1 paths under test (inbound request
/// bodies and raw upstream responses) already share this module's framing
/// helpers, so the generator lives here; its only state is a few cursors.
#[cfg(test)]
pub(crate) mod large_chunked_fixture {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    pub(crate) const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
    pub(crate) const DEFAULT_CHUNK_COUNT: usize = 1025;
    const FILL: [u8; 8192] = [b'x'; 8192];
    const FINAL: &[u8] = b"0\r\n\r\n";

    pub(crate) struct LargeChunkedFixture {
        chunks_left: usize,
        chunk_size: usize,
        header: Vec<u8>,
        header_pos: usize,
        payload_remaining: usize,
        crlf_pos: usize,
        final_pos: usize,
    }

    impl LargeChunkedFixture {
        pub(crate) fn new() -> Self {
            Self::with_chunks(DEFAULT_CHUNK_COUNT, DEFAULT_CHUNK_SIZE)
        }

        pub(crate) fn with_chunks(chunk_count: usize, chunk_size: usize) -> Self {
            assert!(
                chunk_size > 0,
                "chunked fixture needs a positive chunk size"
            );
            Self {
                chunks_left: chunk_count,
                chunk_size,
                header: format!("{chunk_size:X}\r\n").into_bytes(),
                header_pos: 0,
                payload_remaining: chunk_size,
                crlf_pos: 0,
                final_pos: 0,
            }
        }

        pub(crate) fn is_complete(&self) -> bool {
            self.chunks_left == 0 && self.final_pos == FINAL.len()
        }

        fn poll_fill(&mut self, buf: &mut ReadBuf<'_>) {
            while buf.remaining() > 0 {
                if self.chunks_left > 0 {
                    if self.header_pos < self.header.len() {
                        let n = buf.remaining().min(self.header.len() - self.header_pos);
                        buf.put_slice(&self.header[self.header_pos..self.header_pos + n]);
                        self.header_pos += n;
                        continue;
                    }
                    if self.payload_remaining > 0 {
                        let n = buf.remaining().min(self.payload_remaining).min(FILL.len());
                        buf.put_slice(&FILL[..n]);
                        self.payload_remaining -= n;
                        continue;
                    }
                    if self.crlf_pos < 2 {
                        let tail = b"\r\n";
                        let n = buf.remaining().min(2 - self.crlf_pos);
                        buf.put_slice(&tail[self.crlf_pos..self.crlf_pos + n]);
                        self.crlf_pos += n;
                        continue;
                    }
                    self.chunks_left -= 1;
                    self.header_pos = 0;
                    self.payload_remaining = self.chunk_size;
                    self.crlf_pos = 0;
                    continue;
                }
                if self.final_pos < FINAL.len() {
                    let n = buf.remaining().min(FINAL.len() - self.final_pos);
                    buf.put_slice(&FINAL[self.final_pos..self.final_pos + n]);
                    self.final_pos += n;
                    continue;
                }
                break;
            }
        }
    }

    impl tokio::io::AsyncRead for LargeChunkedFixture {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.get_mut().poll_fill(buf);
            Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for LargeChunkedFixture {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize, std::io::Error>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), std::io::Error>> {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_crlf_line_preserves_bytes_after_the_terminator() {
        let mut buf = BytesMut::from(&b"line\r\nnext"[..]);

        assert_eq!(take_crlf_line(&mut buf).as_deref(), Some(&b"line"[..]));
        assert_eq!(&buf[..], b"next");
    }

    #[test]
    fn take_crlf_line_leaves_incomplete_buffer_unchanged() {
        let mut buf = BytesMut::from(&b"line\r"[..]);

        assert!(take_crlf_line(&mut buf).is_none());
        assert_eq!(&buf[..], b"line\r");
    }

    #[test]
    fn http_10_close_overrides_keep_alive_in_parsed_connection() {
        let mut headers = HeaderMap::new();
        headers.append(CONNECTION, HeaderValue::from_static("keep-alive, close"));
        assert!(!http1_keep_alive(Version::HTTP_10, &headers));

        let mut keep_alive_only = HeaderMap::new();
        keep_alive_only.append(CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(http1_keep_alive(Version::HTTP_10, &keep_alive_only));
    }

    #[test]
    fn raw_connection_token_matching_trims_and_ignores_ascii_case() {
        let headers = [
            httparse::Header {
                name: "X-Connection",
                value: b"upgrade",
            },
            httparse::Header {
                name: "Connection",
                value: b"keep-alive,\tUpGrAdE  ",
            },
            httparse::Header {
                name: "connection",
                value: b" close ",
            },
        ];

        assert!(!raw_has_connection_token(&headers[..1], b"upgrade"));
        assert!(raw_has_connection_token(&headers, b"upgrade"));
        assert!(raw_has_connection_token(&headers, b"keep-alive"));
        assert!(raw_has_connection_token(&headers, b"close"));
        assert!(!raw_has_connection_token(&headers, b"keep"));
        assert!(!raw_has_connection_token(&headers, b"upgrade-extra"));
    }

    #[test]
    fn hop_header_filter_preserves_proxy_auth_only_when_requested() {
        let common_hop_headers: [&[u8]; 8] = [
            b"connection",
            b"keep-alive",
            b"proxy-authorization",
            b"proxy-connection",
            b"te",
            b"trailer",
            b"transfer-encoding",
            b"upgrade",
        ];
        for name in common_hop_headers {
            assert!(is_sanitized_hop_header(name, false), "{name:?}");
            assert!(is_sanitized_hop_header(name, true), "{name:?}");
        }

        for name in [
            b"proxy-authenticate".as_slice(),
            b"proxy-authentication-info",
        ] {
            assert!(is_sanitized_hop_header(name, false), "{name:?}");
            assert!(!is_sanitized_hop_header(name, true), "{name:?}");
        }
        assert!(!is_sanitized_hop_header(b"X-End-To-End", false));
        assert!(!is_sanitized_hop_header(b"x-end-to-end", true));
    }

    #[test]
    fn transfer_encoding_classifier_requires_one_chunked_coding() {
        assert!(!has_only_chunked_transfer_encoding_values(std::iter::empty()).unwrap());
        assert!(has_only_chunked_transfer_encoding_values([Ok("Chunked")]).unwrap());
        assert!(has_only_chunked_transfer_encoding_values([Ok("chunked,"), Ok(" 	")]).unwrap());
        assert_eq!(
            has_only_chunked_transfer_encoding_values([Ok("gzip, chunked")])
                .unwrap_err()
                .to_string(),
            "unsupported transfer-encoding: only a single chunked coding is supported"
        );
        assert!(has_only_chunked_transfer_encoding_values([Ok("chunked"), Ok("chunked")]).is_err());
        assert_eq!(
            has_only_chunked_transfer_encoding_values([Err(
                TransferEncodingClassificationError::InvalidHeader,
            )])
            .unwrap_err()
            .to_string(),
            "invalid transfer-encoding header"
        );
    }

    #[test]
    fn response_parser_interns_bounded_non_sensitive_values() {
        let parsed = [httparse::Header {
            name: "Content-Type",
            value: b"application/qpx-intern-test",
        }];

        let first = parse_header_map_recycled(&parsed).expect("first parse");
        let second = parse_header_map_recycled(&parsed).expect("second parse");

        assert_eq!(
            first[http::header::CONTENT_TYPE].as_bytes().as_ptr(),
            second[http::header::CONTENT_TYPE].as_bytes().as_ptr()
        );
    }

    #[test]
    fn response_parser_never_interns_set_cookie_values() {
        let parsed = [httparse::Header {
            name: "Set-Cookie",
            value: b"session=qpx-sensitive-test; Secure; HttpOnly",
        }];

        let first = parse_header_map_recycled(&parsed).expect("first parse");
        let second = parse_header_map_recycled(&parsed).expect("second parse");

        assert_ne!(
            first[http::header::SET_COOKIE].as_bytes().as_ptr(),
            second[http::header::SET_COOKIE].as_bytes().as_ptr()
        );
    }

    #[test]
    fn request_parser_interns_host_but_not_cookie() {
        let parsed = [
            httparse::Header {
                name: "Host",
                value: b"example.test",
            },
            httparse::Header {
                name: "Cookie",
                value: b"session=qpx-sensitive-test",
            },
        ];

        let first = parse_header_map_recycled(&parsed).expect("first parse");
        let second = parse_header_map_recycled(&parsed).expect("second parse");

        assert_eq!(
            first[http::header::HOST].as_bytes().as_ptr(),
            second[http::header::HOST].as_bytes().as_ptr()
        );
        assert_ne!(
            first[http::header::COOKIE].as_bytes().as_ptr(),
            second[http::header::COOKIE].as_bytes().as_ptr()
        );
    }

    #[test]
    fn header_name_fast_path_is_case_insensitive_and_preserves_extensions() {
        assert_eq!(
            parse_header_name(b"cOnTeNt-LeNgTh").unwrap(),
            CONTENT_LENGTH
        );
        assert_eq!(
            parse_header_name(b"X-Qpx-Extension").unwrap(),
            HeaderName::from_static("x-qpx-extension")
        );
    }
}
