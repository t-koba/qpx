use super::{ConnectionHeaderMode, serialize_connection_headers, serialize_status_and_headers};
use crate::http::codec::h1_common::serialize_status_line;
use bytes::BytesMut;
use http::header::{CONNECTION, HeaderMap, HeaderValue};

#[test]
fn connection_header_modes_preserve_their_exact_serialization() {
    let mut headers = HeaderMap::new();
    headers.append(CONNECTION, HeaderValue::from_static("keep-alive"));
    headers.append(CONNECTION, HeaderValue::from_static("upgrade"));

    for (mode, expected) in [
        (ConnectionHeaderMode::Omit, b"".as_slice()),
        (
            ConnectionHeaderMode::Close,
            b"Connection: close\r\n".as_slice(),
        ),
        (
            ConnectionHeaderMode::KeepAlive,
            b"Connection: keep-alive\r\n".as_slice(),
        ),
        (
            ConnectionHeaderMode::Preserve,
            b"Connection: keep-alive\r\nConnection: upgrade\r\n".as_slice(),
        ),
    ] {
        let mut head = BytesMut::new();
        serialize_connection_headers(&mut head, &headers, mode);
        assert_eq!(head.as_ref(), expected, "{mode:?}");
    }
}

#[test]
fn status_line_keeps_separator_for_empty_reason() {
    use crate::upstream::raw_http1::RawHttp1ResponseHead;
    use http::{Method, StatusCode, Version};

    let unknown = StatusCode::from_u16(299).expect("valid status");
    let mut head = BytesMut::new();
    serialize_status_and_headers(
        &mut head,
        Version::HTTP_11,
        unknown,
        &HeaderMap::new(),
        ConnectionHeaderMode::Omit,
    );
    assert!(
        head.as_ref().starts_with(b"HTTP/1.1 299 \r\n"),
        "live response head: {:?}",
        head.as_ref().split(|byte| *byte == b'\r').next()
    );

    let mut raw = RawHttp1ResponseHead::from_parsed(&[], &Method::GET, unknown, Version::HTTP_11)
        .expect("raw head");
    raw.finalize("qpx");
    let encoded = raw.serialized_http11_head();
    assert!(
        encoded.starts_with(b"HTTP/1.1 299 \r\n"),
        "raw head status line: {:?}",
        encoded.split(|byte| *byte == b'\r').next()
    );
}

#[test]
fn status_line_preserves_version_reason_and_missing_reason_behavior() {
    let mut head = BytesMut::new();
    serialize_status_line(&mut head, http::Version::HTTP_10, http::StatusCode::OK);
    assert_eq!(head.as_ref(), b"HTTP/1.0 200 OK\r\n");

    head.clear();
    let unknown_status = http::StatusCode::from_u16(299).expect("valid status");
    serialize_status_line(&mut head, http::Version::HTTP_11, unknown_status);
    assert_eq!(head.as_ref(), b"HTTP/1.1 299 \r\n");
}
