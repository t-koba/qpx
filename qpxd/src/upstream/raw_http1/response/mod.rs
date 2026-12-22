use super::io::{determine_response_body_kind, fill_buffer_capped, response_body_allows_reuse};
use super::{
    Http1ConnectionRecycler, Http1ReadLimits, INITIAL_READ_BUF_SIZE, InterimResponseHead,
    RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, RawHttp1BodyFraming, RawHttp1ResponseContext,
    RawHttp1ResponseHead, parse_declared_content_length,
};
use crate::http::codec::h1_common::{http1_keep_alive, parse_header_map_recycled, parse_version};
use anyhow::{Result, anyhow};
use bytes::{Buf, BytesMut};
use hyper::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use hyper::{HeaderMap, Method, Response, StatusCode, Version};
use qpx_http::body::Body;
use std::cell::RefCell;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

#[derive(Debug, Clone, Copy)]
pub(super) enum ResponseBodyKind {
    Empty,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

pub(super) struct ParsedResponseHead {
    pub(super) version: Version,
    pub(super) status: StatusCode,
    pub(super) headers: HeaderMap,
    pub(super) body_kind: ResponseBodyKind,
}

struct CachedFinalizedRawResponseHead {
    // The complete upstream head includes its protocol/version. Keep the existing
    // downstream-version partition, but it no longer supplies response Via.
    wire_head: Box<[u8]>,
    request_method: Method,
    request_version: Version,
    proxy_name: String,
    raw: Arc<RawHttp1ResponseHead>,
}

thread_local! {
    static FINALIZED_RAW_RESPONSE_HEAD: RefCell<Option<CachedFinalizedRawResponseHead>> =
        const { RefCell::new(None) };
}

// Keep the timeout/read state machine shared across transport implementations.
pub(super) async fn read_response_head_with_interim(
    stream: &mut (dyn AsyncRead + Unpin + Send),
    mut buf: BytesMut,
    request_method: &Method,
    head_idle_timeout: tokio::time::Duration,
    max_header_bytes: usize,
    request_write_complete: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(Vec<InterimResponseHead>, ParsedResponseHead, BytesMut)> {
    buf.clear();
    buf.reserve(INITIAL_READ_BUF_SIZE);
    let mut request_write_complete = request_write_complete;
    let mut interim = Vec::new();
    loop {
        let parsed = loop {
            if buf.is_empty() {
                fill_buffer_capped(
                    stream,
                    &mut buf,
                    1,
                    max_header_bytes,
                    head_idle_timeout,
                    &mut request_write_complete,
                )
                .await?;
            }
            match try_parse_response_head(&buf, request_method, max_header_bytes)? {
                Some(parsed) => break parsed,
                None => {
                    let next_min_len = buf.len().saturating_add(1);
                    fill_buffer_capped(
                        stream,
                        &mut buf,
                        next_min_len,
                        max_header_bytes,
                        head_idle_timeout,
                        &mut request_write_complete,
                    )
                    .await?;
                }
            }
        };

        let (consumed, version, status, headers, body_kind) = parsed;
        buf.advance(consumed);
        if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
            interim.push(InterimResponseHead::new(status, headers));
            continue;
        }
        return Ok((
            interim,
            ParsedResponseHead {
                version,
                status,
                headers,
                body_kind,
            },
            buf,
        ));
    }
}

pub(super) enum RawResponseHeadDeadline {
    PerReadIdleTimeout,
    CallerManaged,
}

pub(super) async fn read_finalized_raw_response_head_with_interim(
    stream: &mut (dyn AsyncRead + Unpin + Send),
    mut buf: BytesMut,
    context: RawHttp1ResponseContext<'_>,
    deadline: RawResponseHeadDeadline,
    mut interim_sink: Option<&mut super::InterimResponseSink>,
) -> Result<(
    Vec<InterimResponseHead>,
    Arc<RawHttp1ResponseHead>,
    BytesMut,
)> {
    let RawHttp1ResponseContext {
        request_method,
        request_version,
        proxy_name,
        max_header_bytes,
    } = context;
    let enforce_idle_timeout = matches!(deadline, RawResponseHeadDeadline::PerReadIdleTimeout);
    buf.clear();
    buf.reserve(INITIAL_READ_BUF_SIZE);
    let mut interim = Vec::new();
    loop {
        let parsed = loop {
            if buf.is_empty() {
                fill_raw_response_head_buffer(
                    stream,
                    &mut buf,
                    max_header_bytes,
                    enforce_idle_timeout,
                )
                .await?;
            }
            if let Some(cached) = FINALIZED_RAW_RESPONSE_HEAD.with_borrow(|cache| {
                let cached = cache.as_ref()?;
                let consumed = cached.wire_head.len();
                (cached.request_method == *request_method
                    && cached.request_version == request_version
                    && cached.proxy_name == proxy_name
                    && buf.len() >= consumed
                    && &buf[..consumed] == cached.wire_head.as_ref())
                .then(|| (consumed, cached.raw.clone()))
            }) {
                let status = cached.1.status();
                break (cached.0, status, None, Some(cached.1));
            }
            match try_parse_raw_response_head(&buf, request_method, max_header_bytes)? {
                Some(parsed) => break parsed,
                None => {
                    fill_raw_response_head_buffer(
                        stream,
                        &mut buf,
                        max_header_bytes,
                        enforce_idle_timeout,
                    )
                    .await?;
                }
            }
        };

        let (consumed, status, headers, raw) = parsed;
        let wire_head = raw
            .as_ref()
            .is_some_and(|head| !head.is_finalized())
            .then(|| Box::<[u8]>::from(&buf[..consumed]));
        buf.advance(consumed);
        if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
            let headers = headers
                .ok_or_else(|| anyhow!("informational raw response is missing parsed headers"))?;
            let head = InterimResponseHead::new(status, headers);
            if let Some(sink) = interim_sink.as_deref_mut() {
                sink.send(head).await?;
            } else {
                interim.push(head);
            }
            continue;
        }
        let mut raw =
            raw.ok_or_else(|| anyhow!("final raw response is missing response metadata"))?;
        if !raw.is_finalized() {
            Arc::make_mut(&mut raw).finalize(proxy_name);
            let wire_head = wire_head
                .ok_or_else(|| anyhow!("new raw response is missing its serialized head"))?;
            FINALIZED_RAW_RESPONSE_HEAD.with_borrow_mut(|cache| {
                *cache = Some(CachedFinalizedRawResponseHead {
                    wire_head,
                    request_method: request_method.clone(),
                    request_version,
                    proxy_name: proxy_name.to_owned(),
                    raw: raw.clone(),
                });
            });
        }
        return Ok((interim, raw, buf));
    }
}

async fn fill_raw_response_head_buffer(
    stream: &mut (dyn AsyncRead + Unpin + Send),
    buf: &mut BytesMut,
    max_header_bytes: usize,
    enforce_idle_timeout: bool,
) -> Result<()> {
    if buf.len() >= max_header_bytes {
        return Err(anyhow!("HTTP/1 header block exceeded configured limit"));
    }
    let next_min_len = buf.len() + 1;
    if enforce_idle_timeout {
        return fill_buffer_capped(
            stream,
            buf,
            next_min_len,
            max_header_bytes,
            RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
            &mut None,
        )
        .await;
    }
    buf.reserve(1);
    if stream
        .take((max_header_bytes - buf.len()) as u64)
        .read_buf(buf)
        .await?
        == 0
    {
        return Err(super::UpstreamConnectionClosed.into());
    }
    Ok(())
}

const COMMON_HTTP1_RESPONSE_HEADERS: usize = 32;
const MAX_HTTP1_RESPONSE_HEADERS: usize = 128;

type ParsedResponseHeadTuple = (usize, Version, StatusCode, HeaderMap, ResponseBodyKind);
type RawParsedResponseHeadTuple = (
    usize,
    StatusCode,
    Option<HeaderMap>,
    Option<Arc<RawHttp1ResponseHead>>,
);

fn try_parse_response_head(
    buf: &[u8],
    request_method: &Method,
    max_header_bytes: usize,
) -> Result<Option<ParsedResponseHeadTuple>> {
    try_parse_response_head_with(buf, max_header_bytes, |response, consumed| {
        finish_parsed_response_head(response, consumed, request_method)
    })
}

fn try_parse_raw_response_head(
    buf: &[u8],
    request_method: &Method,
    max_header_bytes: usize,
) -> Result<Option<RawParsedResponseHeadTuple>> {
    try_parse_response_head_with(buf, max_header_bytes, |response, consumed| {
        finish_raw_response_head(response, consumed, request_method)
    })
}

fn try_parse_response_head_with<T>(
    buf: &[u8],
    max_header_bytes: usize,
    finish: impl FnOnce(&httparse::Response<'_, '_>, usize) -> Result<T>,
) -> Result<Option<T>> {
    let finish = |response: &httparse::Response<'_, '_>, consumed| {
        if consumed > max_header_bytes {
            return Err(anyhow!("HTTP/1 header block exceeded configured limit"));
        }
        finish(response, consumed)
    };
    let mut common_headers =
        [const { std::mem::MaybeUninit::uninit() }; COMMON_HTTP1_RESPONSE_HEADERS];
    let mut response = httparse::Response::new(&mut []);
    match httparse::ParserConfig::default().parse_response_with_uninit_headers(
        &mut response,
        buf,
        &mut common_headers,
    ) {
        Ok(httparse::Status::Complete(consumed)) => {
            return finish(&response, consumed).map(Some);
        }
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => {}
        Err(error) => return Err(error.into()),
    }

    let mut maximum_headers =
        [const { std::mem::MaybeUninit::uninit() }; MAX_HTTP1_RESPONSE_HEADERS];
    let mut response = httparse::Response::new(&mut []);
    match httparse::ParserConfig::default().parse_response_with_uninit_headers(
        &mut response,
        buf,
        &mut maximum_headers,
    ) {
        Ok(httparse::Status::Complete(consumed)) => finish(&response, consumed).map(Some),
        Ok(httparse::Status::Partial) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn validate_response_head_status(
    response: &httparse::Response<'_, '_>,
) -> Result<(Version, StatusCode)> {
    let version = parse_version(response.version, "missing upstream HTTP version")?;
    let code = response
        .code
        .ok_or_else(|| anyhow!("upstream response missing status code"))?;
    if !(100..=599).contains(&code) {
        return Err(anyhow!("upstream response status is out of range: {code}"));
    }
    Ok((version, StatusCode::from_u16(code)?))
}

fn finish_raw_response_head(
    response: &httparse::Response<'_, '_>,
    consumed: usize,
    request_method: &Method,
) -> Result<RawParsedResponseHeadTuple> {
    let (version, status) = validate_response_head_status(response)?;
    if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
        return Ok((
            consumed,
            status,
            Some(parse_header_map_recycled(response.headers)?),
            None,
        ));
    }
    Ok((
        consumed,
        status,
        None,
        Some(Arc::new(RawHttp1ResponseHead::from_parsed(
            response.headers,
            request_method,
            status,
            version,
        )?)),
    ))
}

fn finish_parsed_response_head(
    response: &httparse::Response<'_, '_>,
    consumed: usize,
    request_method: &Method,
) -> Result<ParsedResponseHeadTuple> {
    let (version, status) = validate_response_head_status(response)?;
    let headers = parse_header_map_recycled(response.headers)?;
    let body_kind = determine_response_body_kind(request_method, status, &headers)?;
    Ok((consumed, version, status, headers, body_kind))
}

pub(super) fn build_response_with_timeout<S>(
    stream: S,
    mut head: ParsedResponseHead,
    mut prefix: BytesMut,
    write_buf: BytesMut,
    recycler: Option<Http1ConnectionRecycler<S>>,
    read_limits: Http1ReadLimits,
) -> Response<Body>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Ambiguous framing is unsafe to pool even though the body decoder gives
    // Transfer-Encoding precedence for this response. Snapshot it before
    // stripping Content-Length from the forwarded headers.
    let conflicting_framing =
        head.headers.contains_key(CONTENT_LENGTH) && head.headers.contains_key(TRANSFER_ENCODING);
    if matches!(head.body_kind, ResponseBodyKind::Chunked) {
        head.headers.remove(CONTENT_LENGTH);
    }
    let reset_content_framed = head.status != StatusCode::RESET_CONTENT
        || (!head.headers.contains_key(TRANSFER_ENCODING)
            && parse_declared_content_length(&head.headers).ok().flatten() == Some(0));
    let upstream_reusable = head.status != StatusCode::SWITCHING_PROTOCOLS
        && reset_content_framed
        && !conflicting_framing
        && http1_keep_alive(head.version, &head.headers);
    let body = match head.body_kind {
        ResponseBodyKind::Empty => {
            if let Some(recycler) = recycler.filter(|_| upstream_reusable && prefix.is_empty()) {
                recycler.recycle(stream, prefix, write_buf);
            }
            Body::empty()
        }
        ResponseBodyKind::ContentLength(length) if prefix.len() as u64 >= length => {
            let bytes = prefix.split_to(length as usize).freeze();
            if let Some(recycler) = recycler.filter(|_| upstream_reusable && prefix.is_empty()) {
                recycler.recycle(stream, prefix, write_buf);
            }
            Body::from(bytes)
        }
        kind => {
            let body = super::body::Http1ResponseBody::new(
                stream,
                prefix,
                kind,
                write_buf,
                recycler.filter(|_| response_body_allows_reuse(kind) && upstream_reusable),
                super::MAX_EMITTED_BODY_FRAME_SIZE,
                read_limits,
            );
            Body::wrap(body)
        }
    }
    .mark_read_timeout_enforced()
    .mark_trailers_sanitized();
    let mut response = Response::new(body);
    *response.status_mut() = head.status;
    *response.version_mut() = head.version;
    *response.headers_mut() = head.headers;
    response
}

pub(super) fn build_raw_response<S>(
    max_header_bytes: usize,
    stream: S,
    head: Arc<RawHttp1ResponseHead>,
    prefix: BytesMut,
    write_buf: BytesMut,
    recycler: Option<Http1ConnectionRecycler<S>>,
) -> Response<Body>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    build_raw_response_inner(
        stream,
        head,
        prefix,
        write_buf,
        recycler,
        RawResponseBuildOptions {
            materialized_headers: None,
            max_body_frame_size: super::MAX_EMITTED_BODY_FRAME_SIZE,
            read_limits: Http1ReadLimits::new(
                RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
                max_header_bytes,
            ),
        },
    )
}

pub(super) struct RawResponseBuildOptions {
    pub(super) materialized_headers: Option<HeaderMap>,
    pub(super) max_body_frame_size: usize,
    pub(super) read_limits: Http1ReadLimits,
}

pub(super) fn build_raw_response_inner<S>(
    stream: S,
    head: Arc<RawHttp1ResponseHead>,
    mut prefix: BytesMut,
    write_buf: BytesMut,
    recycler: Option<Http1ConnectionRecycler<S>>,
    options: RawResponseBuildOptions,
) -> Response<Body>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let RawResponseBuildOptions {
        materialized_headers,
        max_body_frame_size,
        read_limits,
    } = options;
    let body_kind = match head.framing() {
        RawHttp1BodyFraming::Empty => ResponseBodyKind::Empty,
        RawHttp1BodyFraming::ContentLength(length) => ResponseBodyKind::ContentLength(length),
        RawHttp1BodyFraming::Chunked => ResponseBodyKind::Chunked,
        RawHttp1BodyFraming::CloseDelimited => ResponseBodyKind::CloseDelimited,
    };
    let upstream_reusable =
        head.status() != StatusCode::SWITCHING_PROTOCOLS && head.upstream_keep_alive();
    let body = match body_kind {
        ResponseBodyKind::Empty => {
            if let Some(recycler) = recycler.filter(|_| upstream_reusable && prefix.is_empty()) {
                recycler.recycle(stream, prefix, write_buf);
            }
            Body::empty()
        }
        ResponseBodyKind::ContentLength(length) if prefix.len() as u64 >= length => {
            let bytes = prefix.split_to(length as usize).freeze();
            if let Some(recycler) = recycler.filter(|_| upstream_reusable && prefix.is_empty()) {
                recycler.recycle(stream, prefix, write_buf);
            }
            Body::from(bytes)
        }
        kind => {
            let body = super::body::Http1ResponseBody::new(
                stream,
                prefix,
                kind,
                write_buf,
                recycler.filter(|_| response_body_allows_reuse(kind) && upstream_reusable),
                max_body_frame_size,
                read_limits,
            );
            Body::wrap(body)
        }
    }
    .mark_read_timeout_enforced()
    .mark_trailers_sanitized();
    let mut response = Response::new(body);
    *response.status_mut() = head.status();
    *response.version_mut() = head.upstream_version();
    if let Some(headers) = materialized_headers {
        *response.headers_mut() = headers;
    } else {
        response.extensions_mut().insert(head);
    }
    response
}

#[cfg(test)]
mod parse_tests {
    use super::super::MAX_HEADER_BYTES;
    use super::*;

    fn expect_parse_error<T>(result: anyhow::Result<T>, message: &str) -> anyhow::Error {
        match result {
            Ok(_) => panic!("{message}"),
            Err(error) => error,
        }
    }

    fn response_head_with_total_bytes(total_bytes: usize, extra_headers: usize) -> Vec<u8> {
        let mut prefix = b"HTTP/1.1 200 OK\r\n".to_vec();
        for index in 0..extra_headers {
            prefix.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
        }
        prefix.extend_from_slice(b"X-Large: ");
        let suffix = b"\r\n\r\n";
        assert!(total_bytes >= prefix.len() + suffix.len());
        let mut response = Vec::with_capacity(total_bytes);
        response.extend_from_slice(&prefix);
        response.resize(total_bytes - suffix.len(), b'x');
        response.extend_from_slice(suffix);
        assert_eq!(response.len(), total_bytes);
        response
    }

    #[test]
    fn finalized_raw_head_materializes_at_ingress_field_limit() {
        let mut raw =
            b"HTTP/1.1 204 No Content\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n".to_vec();
        for index in 0..127 {
            raw.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");

        let parsed = try_parse_raw_response_head(&raw, &Method::GET, MAX_HEADER_BYTES)
            .expect("parse")
            .expect("complete");
        let mut head = (*parsed.3.expect("raw head")).clone();
        head.finalize("qpx");

        let headers = head.materialized_headers().expect("materialized headers");
        assert_eq!(headers.len(), 130);
        assert!(headers.contains_key("x-test-126"));
        assert!(headers.contains_key("proxy-status"));
        assert!(headers.contains_key("via"));
    }

    #[test]
    fn response_head_parser_promotes_storage_and_enforces_byte_limit() {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_vec();
        for index in 0..40 {
            raw.extend_from_slice(format!("X-Test-{index}: value\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");

        let parsed = try_parse_response_head(&raw, &Method::GET, MAX_HEADER_BYTES)
            .expect("parse")
            .expect("complete");
        assert_eq!(parsed.3.len(), 41);

        for extra_headers in [0, 40] {
            let exact = response_head_with_total_bytes(MAX_HEADER_BYTES, extra_headers);
            let parsed = try_parse_response_head(&exact, &Method::GET, MAX_HEADER_BYTES)
                .expect("parse exact response head")
                .expect("complete exact response head");
            assert_eq!(parsed.0, MAX_HEADER_BYTES);
            let parsed_raw = try_parse_raw_response_head(&exact, &Method::GET, MAX_HEADER_BYTES)
                .expect("parse exact raw response head")
                .expect("complete exact raw response head");
            assert_eq!(parsed_raw.0, MAX_HEADER_BYTES);

            let oversized = response_head_with_total_bytes(MAX_HEADER_BYTES + 1, extra_headers);
            for error in [
                expect_parse_error(
                    try_parse_response_head(&oversized, &Method::GET, MAX_HEADER_BYTES),
                    "parsed response byte limit",
                ),
                expect_parse_error(
                    try_parse_raw_response_head(&oversized, &Method::GET, MAX_HEADER_BYTES),
                    "raw response byte limit",
                ),
            ] {
                assert!(
                    error
                        .to_string()
                        .contains("HTTP/1 header block exceeded configured limit"),
                    "{error}"
                );
            }
        }

        let body = vec![b'b'; MAX_HEADER_BYTES + 1];
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        let head_len = head.len();
        let mut head_and_body = head.as_bytes().to_vec();
        head_and_body.extend_from_slice(&body);
        let parsed = try_parse_response_head(&head_and_body, &Method::GET, head_len)
            .expect("parse head with read-ahead body")
            .expect("complete head with read-ahead body");
        assert_eq!(parsed.0, head_len);
        assert_eq!(&head_and_body[parsed.0..], body.as_slice());
        let parsed = try_parse_raw_response_head(&head_and_body, &Method::GET, head_len)
            .expect("parse raw head with read-ahead body")
            .expect("complete raw head with read-ahead body");
        assert_eq!(parsed.0, head_len);
        assert_eq!(&head_and_body[parsed.0..], body.as_slice());
    }
}
