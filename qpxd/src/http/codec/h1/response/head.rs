use super::ConnectionHeaderMode;
use super::body::{flush_with_timeout, write_all_with_timeout};

use crate::http::codec::h1_common::serialize_status_line;

use crate::upstream::raw_http1::InterimResponseHead;
use anyhow::{Result, anyhow};

use bytes::BytesMut;
use http::{Method, StatusCode, Version};
use hyper::header::{CONNECTION, HeaderMap, HeaderValue, TRAILER};

use tokio::io::AsyncWrite;

use tokio::time::Duration;

/// Serialize one informational head at the egress boundary. TcpStream writes
/// go directly to the kernel; no separate flush is needed for incremental relay.
pub(crate) async fn send_http1_interim_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    head: &InterimResponseHead,
    write_timeout: Duration,
    head_buf: &mut BytesMut,
) -> Result<()> {
    if !head.status.is_informational() {
        return Err(anyhow!(
            "non-informational interim status for HTTP/1: {}",
            head.status
        ));
    }
    if head.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(anyhow!("HTTP/1 interim responses must not use 101"));
    }
    let headers = head.headers_for_egress();
    write_status_and_headers(
        writer,
        head_buf,
        Version::HTTP_11,
        head.status,
        &headers,
        ConnectionHeaderMode::Omit,
        write_timeout,
    )
    .await
}

pub(in crate::http::codec::h1) async fn write_status_and_headers<W>(
    writer: &mut W,
    head_buf: &mut BytesMut,
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    serialize_status_and_headers(head_buf, version, status, headers, connection_mode);
    write_all_with_timeout(writer, head_buf, write_timeout).await?;
    Ok(())
}

pub(super) fn serialize_status_and_headers(
    head: &mut BytesMut,
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
) {
    head.clear();
    head.reserve(512);
    serialize_status_line(head, version, status);

    for (name, value) in headers {
        if name == CONNECTION || name.as_str().eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    serialize_connection_headers(head, headers, connection_mode);
    head.extend_from_slice(b"\r\n");
}

pub(super) fn serialize_status_and_raw_headers(
    head: &mut BytesMut,
    version: Version,
    status: StatusCode,
    raw_header_lines: &[u8],
    additional_headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
    chunked: bool,
) {
    head.clear();
    head.reserve(raw_header_lines.len().saturating_add(128));
    serialize_status_line(head, version, status);
    head.extend_from_slice(raw_header_lines);
    for (name, value) in additional_headers {
        if name == CONNECTION || name.as_str().eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        head.extend_from_slice(name.as_str().as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    if chunked {
        head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    serialize_connection_headers(head, additional_headers, connection_mode);
    head.extend_from_slice(b"\r\n");
}

pub(super) fn serialize_connection_headers(
    head: &mut BytesMut,
    headers: &HeaderMap,
    connection_mode: ConnectionHeaderMode,
) {
    match connection_mode {
        ConnectionHeaderMode::Omit => {}
        ConnectionHeaderMode::Close => head.extend_from_slice(b"Connection: close\r\n"),
        ConnectionHeaderMode::KeepAlive => {
            head.extend_from_slice(b"Connection: keep-alive\r\n");
        }
        ConnectionHeaderMode::Preserve => {
            for value in headers.get_all(CONNECTION) {
                head.extend_from_slice(b"Connection: ");
                head.extend_from_slice(value.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
        }
    }
}

pub(in crate::http::codec::h1) async fn send_continue_head<W>(
    writer: &mut W,
    write_timeout: Duration,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_all_with_timeout(writer, b"HTTP/1.1 100 Continue\r\n\r\n", write_timeout).await?;
    flush_with_timeout(writer, write_timeout).await
}

pub(super) fn determine_connection_header_mode(
    request_version: Version,
    request_method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
    keep_alive: bool,
) -> ConnectionHeaderMode {
    if status.is_informational() {
        if headers.contains_key(CONNECTION) {
            return ConnectionHeaderMode::Preserve;
        }
        return ConnectionHeaderMode::Omit;
    }
    if status == StatusCode::SWITCHING_PROTOCOLS && headers.contains_key(CONNECTION) {
        return ConnectionHeaderMode::Preserve;
    }
    if request_method == Method::CONNECT && status.is_success() {
        if headers.contains_key(CONNECTION) {
            return ConnectionHeaderMode::Preserve;
        }
        return ConnectionHeaderMode::Omit;
    }
    if !keep_alive {
        return ConnectionHeaderMode::Close;
    }
    if request_version == Version::HTTP_10 {
        return ConnectionHeaderMode::KeepAlive;
    }
    ConnectionHeaderMode::Omit
}

pub(in crate::http::codec::h1) fn http1_upgrade_accepted(
    request_upgrade: bool,
    request_method: &Method,
    status: StatusCode,
) -> bool {
    (request_upgrade && status == StatusCode::SWITCHING_PROTOCOLS)
        || (request_method == Method::CONNECT && status.is_success())
}

pub(super) fn prepare_http1_trailer_metadata(
    headers: &mut HeaderMap,
    first_trailers: Option<&mut HeaderMap>,
) -> bool {
    if headers.contains_key(TRAILER) {
        return true;
    }
    let Some(trailers) = first_trailers else {
        return false;
    };
    let _ = qpx_http::protocol::semantics::sanitize_response_trailers(trailers);
    let Some(value) = serialize_trailer_field_names(trailers) else {
        return false;
    };
    headers.insert(TRAILER, value);
    true
}

pub(super) fn serialize_trailer_field_names(trailers: &HeaderMap) -> Option<HeaderValue> {
    let mut names = Vec::<String>::new();
    for name in trailers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if !names.iter().any(|existing| existing == &lower) {
            names.push(lower);
        }
    }
    if names.is_empty() {
        return None;
    }
    HeaderValue::from_str(names.join(", ").as_str()).ok()
}
