use super::conn_age::ConnectionAgeLimit;
use crate::http::codec::h1_common::{
    Http1ReadLimits, has_only_chunked_transfer_encoding, http1_keep_alive,
    parse_header_map_recycled, parse_version,
};
use crate::http::codec::h1_request_body::{
    forward_chunked_request_body, forward_content_length_request_body, has_bare_lf,
};
use crate::http::codec::lazy_timeout::timeout_after_pending;
use crate::upstream::raw_http1::InterimResponseHead;
use anyhow::{Result, anyhow};
use bytes::{Buf, Bytes, BytesMut};
use http::{Method, Request, StatusCode, Uri, Version};
use hyper::header::{EXPECT, HOST, HeaderMap, TRANSFER_ENCODING};
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_observability::RequestHandler;
use std::convert::Infallible;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Duration;

mod response;
pub(crate) mod write;
mod zero_copy;

use self::response::{ConnectionHeaderMode, http1_upgrade_accepted, write_status_and_headers};
pub(crate) use self::response::{
    send_http1_interim_response, send_http1_response_with_interim,
    send_raw_http1_response_relay_with_interim, send_static_http1_response,
};
use self::zero_copy::ZeroCopySocket;

/// Sends a response on a plain TCP HTTP/1.1 connection, retaining the file-region
/// fast path used by origin responses while preserving the normal framing contract.
#[expect(
    clippy::too_many_arguments,
    reason = "the TCP wrapper preserves the established HTTP/1.1 response contract"
)]
pub(crate) async fn send_http1_response_with_interim_tcp(
    writer: &mut TcpStream,
    request_version: Version,
    request_method: &Method,
    response: OwnerResponse<Body>,
    interim: &[InterimResponseHead],
    request_keep_alive: bool,
    body_read_timeout: Duration,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
) -> Result<bool> {
    let zero_copy = ZeroCopySocket::for_tcp(writer);
    response::send_http1_response_with_interim_zero_copy(
        writer,
        request_version,
        request_method,
        response,
        interim,
        request_keep_alive,
        body_read_timeout,
        write_timeout,
        head_buf,
        zero_copy.as_ref(),
    )
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBodyKind {
    Empty,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug)]
struct ParsedRequestHead {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    body_kind: RequestBodyKind,
    consumed: usize,
    keep_alive: bool,
    upgrade: bool,
    send_continue: bool,
    empty_path_absolute_options: bool,
}

type BodyReadResult<R> = Result<(R, BytesMut)>;

enum RequestBodyRead<R>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    Inline { read_half: R, read_buf: BytesMut },
    Spawned(JoinHandle<BodyReadResult<R>>),
}

struct ServeHttp1PartsOptions<U> {
    read_limits: Http1ReadLimits,
    write_timeout: Duration,
    body_channel_capacity: usize,
    zero_copy: Option<ZeroCopySocket>,
    age_limit: Option<ConnectionAgeLimit>,
    reunite: U,
}

#[cfg(test)]
pub(crate) async fn serve_http1_with_interim<I, S>(
    io: I,
    service: S,
    header_read_timeout: Duration,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
{
    serve_http1_with_interim_and_capacity(
        io,
        service,
        Http1ReadLimits::new(
            header_read_timeout,
            qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES,
        ),
        Duration::from_secs(30),
        16,
        None,
    )
    .await
}

pub(crate) async fn serve_http1_with_interim_and_capacity<I, S>(
    io: I,
    service: S,
    read_limits: Http1ReadLimits,
    write_timeout: Duration,
    body_channel_capacity: usize,
    age_limit: Option<ConnectionAgeLimit>,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
{
    let (read_half, write_half) = tokio::io::split(io);
    serve_http1_parts(
        read_half,
        write_half,
        BytesMut::new(),
        service,
        ServeHttp1PartsOptions {
            read_limits,
            write_timeout,
            body_channel_capacity,
            zero_copy: None,
            age_limit,
            reunite: |read_half: tokio::io::ReadHalf<I>, write_half: tokio::io::WriteHalf<I>| {
                Ok(read_half.unsplit(write_half))
            },
        },
    )
    .await
}

pub(crate) async fn serve_http1_tcp_with_interim_and_capacity<S>(
    io: TcpStream,
    prefix: Bytes,
    service: S,
    read_limits: Http1ReadLimits,
    write_timeout: Duration,
    body_channel_capacity: usize,
    age_limit: Option<ConnectionAgeLimit>,
) -> Result<()>
where
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
{
    let zero_copy = ZeroCopySocket::for_tcp(&io);
    let read_buf = prefix
        .try_into_mut()
        .unwrap_or_else(|prefix| BytesMut::from(prefix.as_ref()));
    let (read_half, write_half) = io.into_split();
    serve_http1_parts(
        read_half,
        write_half,
        read_buf,
        service,
        ServeHttp1PartsOptions {
            read_limits,
            write_timeout,
            body_channel_capacity,
            zero_copy,
            age_limit,
            reunite: |read_half: tokio::net::tcp::OwnedReadHalf,
                      write_half: tokio::net::tcp::OwnedWriteHalf| {
                read_half
                    .reunite(write_half)
                    .map_err(|_| anyhow!("failed to reunite HTTP/1 TCP stream"))
            },
        },
    )
    .await
}

async fn serve_http1_parts<R, W, S, U, I>(
    mut read_half: R,
    mut write_half: W,
    mut read_buf: BytesMut,
    service: S,
    options: ServeHttp1PartsOptions<U>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Send
        + Sync
        + 'static,
    U: FnOnce(R, W) -> Result<I>,
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ServeHttp1PartsOptions {
        read_limits,
        write_timeout,
        body_channel_capacity,
        zero_copy,
        age_limit,
        reunite,
    } = options;
    let mut reunite = Some(reunite);
    let mut response_head_buf = BytesMut::with_capacity(512);

    loop {
        // Bound the idle wait for the next request head by the age cap so a
        // silent keep-alive connection expires at the cap instead of waiting
        // out the full header timeout. In-flight requests are unaffected: the
        // cap still only bites between requests. The outer deadline bounds the
        // entire head read absolutely: the inner per-read timeout is rearmed
        // on every partial byte, so a trickle would otherwise hold the
        // connection open past the cap indefinitely.
        // When the cap is unset the header timeout stays per-read; only a set
        // cap arms an absolute outer deadline (the remaining age) for the
        // whole head, leaving per-read header-timeout semantics intact.
        let head_result = if let Some(limit) = age_limit {
            match tokio::time::timeout(
                limit.remaining(),
                read_http1_request_head(&mut read_half, &mut read_buf, read_limits),
            )
            .await
            {
                Ok(inner) => inner,
                Err(_) => {
                    if age_limit.is_some_and(|limit| limit.expired()) {
                        return Ok(());
                    }
                    return Err(anyhow!("HTTP/1 request header read timed out"));
                }
            }
        } else {
            read_http1_request_head(&mut read_half, &mut read_buf, read_limits).await
        };
        let parsed = match head_result {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return Ok(()),
            Err(err) => {
                if age_limit.is_some_and(|limit| limit.expired()) {
                    return Ok(());
                }
                let status = if err.downcast_ref::<RequestHeaderFieldsTooLarge>().is_some() {
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                write_status_and_headers(
                    &mut write_half,
                    &mut response_head_buf,
                    Version::HTTP_11,
                    status,
                    &HeaderMap::new(),
                    ConnectionHeaderMode::Close,
                    write_timeout,
                )
                .await?;
                let _ = write_half.shutdown().await;
                return Err(err);
            }
        };

        read_buf.advance(parsed.consumed);
        if age_limit.is_some_and(|limit| limit.expired()) {
            // The cap only bites between requests: the in-flight request that
            // just completed is untouched, but nothing new is processed on an
            // expired connection. The response path already flushed, so a
            // plain close is the graceful shutdown (existing Connection: close
            // handling reuses this same return path).
            return Ok(());
        }
        let mut request = Request::new(Body::empty());
        *request.method_mut() = parsed.method.clone();
        *request.uri_mut() = parsed.uri;
        *request.version_mut() = parsed.version;
        *request.headers_mut() = parsed.headers;
        if parsed.empty_path_absolute_options {
            request
                .extensions_mut()
                .insert(crate::http::protocol::EmptyPathAbsoluteOptions);
        }
        if parsed.upgrade || parsed.method == Method::CONNECT {
            if parsed.body_kind != RequestBodyKind::Empty {
                write_status_and_headers(
                    &mut write_half,
                    &mut response_head_buf,
                    parsed.version,
                    StatusCode::BAD_REQUEST,
                    &HeaderMap::new(),
                    ConnectionHeaderMode::Close,
                    write_timeout,
                )
                .await?;
                let _ = write_half.shutdown().await;
                return Err(anyhow!(
                    "HTTP/1 CONNECT and Upgrade requests must not include request bodies"
                ));
            }
            let upgrade_commit = crate::http::protocol::upgrade::install(&mut request);
            let mut response = match service.call(request).await {
                Ok(response) => response,
                Err(impossible) => match impossible {},
            };
            let interim = response
                .extensions_mut()
                .remove::<Vec<InterimResponseHead>>()
                .unwrap_or_default();
            let status = response.status();
            let keep_alive = send_http1_response_with_interim(
                &mut write_half,
                parsed.version,
                &parsed.method,
                response,
                &interim,
                parsed.keep_alive,
                read_limits.timeout,
                write_timeout,
                &mut response_head_buf,
            )
            .await?;
            if http1_upgrade_accepted(parsed.upgrade, &parsed.method, status) {
                let reunite = reunite
                    .take()
                    .ok_or_else(|| anyhow!("HTTP/1 stream was already reunited"))?;
                let io = reunite(read_half, write_half)?;
                let io = crate::http::protocol::io_prefix::PrefixedIo::new(io, read_buf.freeze());
                upgrade_commit.resolve_with_io(io);
                return Ok(());
            }
            if !keep_alive {
                let _ = write_half.shutdown().await;
                return Ok(());
            }
            if age_limit.is_some_and(|limit| limit.expired()) {
                return Ok(());
            }
            continue;
        }

        let body_prefix = read_buf.split();
        if parsed.send_continue {
            response::send_continue_head(&mut write_half, write_timeout).await?;
        }

        let (body, body_read) = prepare_request_body(
            read_half,
            body_prefix,
            parsed.body_kind,
            request.headers(),
            read_limits,
            body_channel_capacity,
        );
        *request.body_mut() = body;

        let mut response = match service.call(request).await {
            Ok(response) => response,
            Err(impossible) => match impossible {},
        };
        let interim = response
            .extensions_mut()
            .remove::<Vec<InterimResponseHead>>()
            .unwrap_or_default();
        let keep_alive = response::send_http1_response_with_interim_zero_copy(
            &mut write_half,
            parsed.version,
            &parsed.method,
            response,
            &interim,
            parsed.keep_alive,
            read_limits.timeout,
            write_timeout,
            &mut response_head_buf,
            zero_copy.as_ref(),
        )
        .await?;

        if !keep_alive {
            if let RequestBodyRead::Spawned(body_task) = body_read {
                body_task.abort();
            }
            return Ok(());
        }
        if age_limit.is_some_and(|limit| limit.expired()) {
            if let RequestBodyRead::Spawned(body_task) = body_read {
                body_task.abort();
            }
            return Ok(());
        }

        match body_read {
            RequestBodyRead::Inline {
                read_half: next_read_half,
                read_buf: next_buf,
            } => {
                read_half = next_read_half;
                read_buf = next_buf;
            }
            RequestBodyRead::Spawned(body_task) => {
                let (next_read_half, next_buf) = body_task.await??;
                read_half = next_read_half;
                read_buf = next_buf;
            }
        }
    }
}

fn prepare_request_body<R>(
    read_half: R,
    read_buf: BytesMut,
    kind: RequestBodyKind,
    headers: &HeaderMap,
    read_limits: Http1ReadLimits,
    body_channel_capacity: usize,
) -> (Body, RequestBodyRead<R>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    match kind {
        RequestBodyKind::Empty => (
            Body::empty(),
            RequestBodyRead::Inline {
                read_half,
                read_buf,
            },
        ),
        RequestBodyKind::ContentLength(length) => {
            let (sender, body) = Body::channel_with_capacity(body_channel_capacity.max(1));
            let task = tokio::spawn(async move {
                forward_content_length_request_body(
                    read_half,
                    read_buf,
                    length,
                    sender,
                    read_limits.timeout,
                )
                .await
            });
            (body, RequestBodyRead::Spawned(task))
        }
        RequestBodyKind::Chunked => {
            let nominated: Vec<_> =
                qpx_http::protocol::semantics::connection_nominated_header_names(headers).collect();
            let (sender, body) = Body::channel_with_capacity(body_channel_capacity.max(1));
            let task = tokio::spawn(async move {
                forward_chunked_request_body(read_half, read_buf, sender, read_limits, &nominated)
                    .await
            });
            (body, RequestBodyRead::Spawned(task))
        }
    }
}

async fn read_http1_request_head(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    buf: &mut BytesMut,
    read_limits: Http1ReadLimits,
) -> Result<Option<ParsedRequestHead>> {
    loop {
        match try_parse_http1_request_head(read_limits.max_header_bytes, buf.as_ref())? {
            Some(parsed) => return Ok(Some(parsed)),
            None => {
                // With a partial parse, every buffered byte still belongs to the head.
                if buf.len() >= read_limits.max_header_bytes {
                    return Err(RequestHeaderFieldsTooLarge.into());
                }
                let remaining = read_limits.max_header_bytes - buf.len();
                let read_result = {
                    let mut limited_reader = (&mut *reader).take(remaining as u64);
                    timeout_after_pending(read_limits.timeout, limited_reader.read_buf(buf)).await
                };
                let n = match read_result {
                    Ok(Ok(n)) => n,
                    Ok(Err(err)) => return Err(err.into()),
                    Err(_) => return Err(anyhow!("HTTP/1 request header read timed out")),
                };
                if n == 0 {
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(anyhow!("client connection closed mid-header"));
                }
            }
        }
    }
}

const COMMON_HTTP1_REQUEST_HEADERS: usize = 32;
const MAX_HTTP1_REQUEST_HEADERS: usize = 128;

fn try_parse_http1_request_head(
    max_header_bytes: usize,
    buf: &[u8],
) -> Result<Option<ParsedRequestHead>> {
    let mut common_headers =
        [const { std::mem::MaybeUninit::uninit() }; COMMON_HTTP1_REQUEST_HEADERS];
    let mut request = httparse::Request::new(&mut []);
    match httparse::ParserConfig::default().parse_request_with_uninit_headers(
        &mut request,
        buf,
        &mut common_headers,
    ) {
        Ok(httparse::Status::Complete(consumed)) => {
            return finish_parsed_http1_request(max_header_bytes, buf, &request, consumed)
                .map(Some);
        }
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => {}
        Err(error) => return Err(error.into()),
    }

    let mut maximum_headers =
        [const { std::mem::MaybeUninit::uninit() }; MAX_HTTP1_REQUEST_HEADERS];
    let mut request = httparse::Request::new(&mut []);
    match httparse::ParserConfig::default().parse_request_with_uninit_headers(
        &mut request,
        buf,
        &mut maximum_headers,
    ) {
        Ok(httparse::Status::Complete(consumed)) => {
            finish_parsed_http1_request(max_header_bytes, buf, &request, consumed).map(Some)
        }
        Ok(httparse::Status::Partial) => Ok(None),
        Err(httparse::Error::TooManyHeaders) => Err(RequestHeaderFieldsTooLarge.into()),
        Err(error) => Err(error.into()),
    }
}

fn finish_parsed_http1_request(
    max_header_bytes: usize,
    buf: &[u8],
    request: &httparse::Request<'_, '_>,
    consumed: usize,
) -> Result<ParsedRequestHead> {
    // `buf` may also contain a body or pipelined request; cap only the parsed head.
    if consumed > max_header_bytes {
        return Err(RequestHeaderFieldsTooLarge.into());
    }
    // httparse tolerates bare LF as a line terminator. Refuse it in the head
    // itself: a downstream reader using CRLF alone would frame the same bytes
    // differently. Bytes after the head belong to the body or next request.
    if has_bare_lf(&buf[..consumed]) {
        return Err(anyhow!("invalid HTTP/1 request head: bare LF"));
    }
    let method = request
        .method
        .ok_or_else(|| anyhow!("missing request method"))?
        .parse::<Method>()
        .map_err(|_| anyhow!("invalid request method"))?;
    let target = request
        .path
        .ok_or_else(|| anyhow!("missing request target"))?;
    let uri = target
        .parse::<Uri>()
        .or_else(|_| Uri::builder().path_and_query(target).build())
        .map_err(|err| anyhow!("invalid request target: {err}"))?;
    let empty_path_absolute_options = is_empty_path_absolute_options_target(&method, target, &uri);
    let version = parse_version(request.version, "missing HTTP version")?;
    let headers = parse_header_map_recycled(request.headers)?;
    validate_request_host(&headers, version)?;
    let body_kind = determine_request_body_kind(&headers, version)?;
    let keep_alive = http1_keep_alive(version, &headers);
    let upgrade = request_has_upgrade(&headers);
    // Owner validation at the genuine H1 codec boundary: snapshot the parsed
    // head once via `from_http` so the shared Expect policy sees the same
    // bytes the codec parsed, without exposing a raw map in-domain.
    let expect_valid = {
        let mut snapshot = Request::builder()
            .method(method.clone())
            .uri(uri.clone())
            .version(version)
            .body(())
            .expect("codec snapshot request");
        *snapshot.headers_mut() = headers.clone();
        let owner = qpx_core::http_message::Request::from_http(snapshot);
        qpx_http::protocol::semantics::validate_expect_header(owner.headers()).is_ok()
    };
    let send_continue = version == Version::HTTP_11
        && body_kind != RequestBodyKind::Empty
        && expect_continue(&headers)
        && expect_valid;
    Ok(ParsedRequestHead {
        method,
        uri,
        version,
        headers,
        body_kind,
        consumed,
        keep_alive,
        upgrade,
        send_continue,
        empty_path_absolute_options,
    })
}

fn is_empty_path_absolute_options_target(method: &Method, target: &str, uri: &Uri) -> bool {
    if method != Method::OPTIONS || uri.scheme().is_none() || uri.authority().is_none() {
        return false;
    }
    let Some((_, after_scheme)) = target.split_once(':') else {
        return false;
    };
    let Some(authority_and_suffix) = after_scheme.strip_prefix("//") else {
        return false;
    };
    !authority_and_suffix.contains(['/', '?', '#'])
}

#[derive(Debug, thiserror::Error)]
#[error("HTTP/1 request header fields exceeded configured limits")]
struct RequestHeaderFieldsTooLarge;

#[doc(hidden)]
pub(crate) fn fuzz_parse_http1_request_head(bytes: &[u8]) {
    let _ = try_parse_http1_request_head(qpx_core::config::DEFAULT_HTTP1_MAX_HEADER_BYTES, bytes);
}

fn request_has_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(hyper::header::UPGRADE)
        && qpx_core::http_token::header_values_contain_token(
            headers,
            &hyper::header::CONNECTION,
            "upgrade",
        )
}

fn expect_continue(headers: &HeaderMap) -> bool {
    qpx_core::http_token::header_values_contain_token(headers, &EXPECT, "100-continue")
}

fn validate_request_host(headers: &HeaderMap, version: Version) -> Result<()> {
    let mut values = headers.get_all(HOST).iter();
    let Some(value) = values.next() else {
        return if version == Version::HTTP_11 {
            Err(anyhow!("missing Host header in HTTP/1.1 request"))
        } else {
            Ok(())
        };
    };
    if values.next().is_some() {
        return Err(anyhow!("multiple Host headers are not allowed"));
    }
    let host = value.to_str().map_err(|_| anyhow!("invalid Host header"))?;
    if qpx_http::protocol::address::parse_authority_host_port(host, 80).is_none() {
        return Err(anyhow!("invalid Host header"));
    }
    Ok(())
}

fn determine_request_body_kind(headers: &HeaderMap, version: Version) -> Result<RequestBodyKind> {
    let transfer_encoding_present = headers.contains_key(TRANSFER_ENCODING);
    // RFC 9112 section 6.1: Transfer-Encoding has no defined meaning for
    // HTTP/1.0 senders. Treat any present framing as faulty and fail closed
    // through the existing bad-request/close path.
    if version == Version::HTTP_10 && transfer_encoding_present {
        return Err(anyhow!(
            "transfer-encoding is not defined for HTTP/1.0 requests"
        ));
    }
    let has_chunked = has_only_chunked_transfer_encoding(headers)?;
    // The shared classifier reports `false` both when the header is absent and
    // when it is present with no usable coding. A request cannot fall back to
    // an empty body in the latter case: RFC 9112 section 6.1 requires rejecting
    // a request whose body length cannot be determined, otherwise a pipelined
    // follow-up could be read as the next request on the connection.
    if transfer_encoding_present && !has_chunked {
        return Err(anyhow!(
            "invalid transfer-encoding: expected exactly one chunked coding"
        ));
    }
    let declared_length = super::h2::parse_declared_content_length(headers)?;
    if has_chunked && declared_length.is_some() {
        return Err(anyhow!(
            "both transfer-encoding and content-length are present"
        ));
    }
    if has_chunked {
        return Ok(RequestBodyKind::Chunked);
    }
    if let Some(length) = declared_length {
        return Ok(if length == 0 {
            RequestBodyKind::Empty
        } else {
            RequestBodyKind::ContentLength(length)
        });
    }
    Ok(RequestBodyKind::Empty)
}

#[cfg(test)]
mod tests;
