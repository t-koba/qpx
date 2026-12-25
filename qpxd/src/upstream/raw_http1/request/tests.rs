use super::{
    announced_request_trailer_names, classify_bodyless_http1_request,
    serialize_bodyless_http1_request,
};
use bytes::{Bytes, BytesMut};
use hyper::header::{CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request};
use qpx_http::body::Body;
use tokio::io::AsyncReadExt;
use tokio::time::Duration;

async fn write_and_collect_content_length_body(
    mut body: Body,
    declared_length: u64,
) -> (anyhow::Result<()>, Vec<u8>) {
    let (mut upstream, mut downstream) = tokio::io::duplex(64);
    let result = super::write_content_length_body(
        &mut upstream,
        &mut body,
        declared_length,
        Duration::from_secs(1),
    )
    .await;
    drop(upstream);

    let mut sent = Vec::new();
    downstream
        .read_to_end(&mut sent)
        .await
        .expect("read request body");
    (result, sent)
}

#[test]
fn announced_request_trailer_names_reject_prohibited_fields() {
    for name in [
        "connection",
        "content-length",
        "trailer",
        "transfer-encoding",
    ] {
        let mut trailers = HeaderMap::new();
        trailers.insert(HeaderName::from_static(name), HeaderValue::from_static("x"));
        assert_eq!(announced_request_trailer_names(&trailers), None, "{name}");
    }
}

#[test]
fn classifies_and_serializes_empty_request_once() {
    let request = Request::builder()
        .method(Method::GET)
        .uri("/asset?encoding=br")
        .header("host", "origin.test")
        .body(Body::empty())
        .expect("request");
    let classified = classify_bodyless_http1_request(request)
        .expect("content-length validation")
        .expect("bodyless request");
    let mut head = BytesMut::new();

    let method =
        serialize_bodyless_http1_request(classified, &mut head).expect("serialize request head");

    assert_eq!(method, Method::GET);
    assert_eq!(
        head.as_ref(),
        b"GET /asset?encoding=br HTTP/1.1\r\nhost: origin.test\r\n\r\n"
    );
}

#[test]
fn preserves_declared_body_for_streaming_writer() {
    let request = Request::builder()
        .method(Method::GET)
        .uri("/asset")
        .header(CONTENT_LENGTH, "1")
        .body(Body::empty())
        .expect("request");

    let classified = classify_bodyless_http1_request(request).expect("content-length validation");

    assert!(classified.is_err());
}

#[tokio::test]
async fn content_length_request_body_rejects_underflow_after_forwarding_available_bytes() {
    let body = Body::replay_chunks(
        vec![Bytes::from_static(b"O"), Bytes::from_static(b"K")],
        None,
    );
    let (error, sent) = write_and_collect_content_length_body(body, 3).await;

    assert_eq!(
        error.expect_err("short body must fail").to_string(),
        "request body ended before declared content-length was satisfied"
    );
    assert_eq!(sent, b"OK");
}

#[tokio::test]
async fn unknown_length_request_uses_each_chunk_length_for_chunked_framing() {
    let body = Body::replay_chunks(
        vec![Bytes::from_static(b"ab"), Bytes::from_static(b"cde")],
        None,
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.test")
        .body(body)
        .expect("request");
    let (mut upstream, mut downstream) = tokio::io::duplex(256);
    let mut head = BytesMut::new();

    super::write_http1_request(&mut upstream, request, &mut head, Duration::from_secs(1))
        .await
        .expect("write chunked request");
    drop(upstream);

    let mut sent = Vec::new();
    downstream
        .read_to_end(&mut sent)
        .await
        .expect("read serialized request");
    let head_end = sent
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("request head terminator");
    let serialized_head = std::str::from_utf8(&sent[..head_end + 4]).expect("ASCII request head");
    assert!(serialized_head.contains("transfer-encoding: chunked\r\n"));
    assert!(!serialized_head.contains("content-length:"));
    // The second chunk carries three bytes, not the cumulative five bytes.
    assert_eq!(&sent[head_end + 4..], b"2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n");
}

#[tokio::test]
async fn content_length_request_body_rejects_overflow_after_valid_prefix() {
    let body = Body::replay_chunks(
        vec![Bytes::from_static(b"O"), Bytes::from_static(b"K!")],
        None,
    );
    let (error, sent) = write_and_collect_content_length_body(body, 1).await;

    assert_eq!(
        error.expect_err("excess body bytes must fail").to_string(),
        "request body exceeded declared content-length"
    );
    assert_eq!(sent, b"O");
}

#[tokio::test]
async fn transfer_encoding_head_uses_framing_writer_not_bodyless_serializer() {
    for method in [Method::GET, Method::HEAD] {
        let request = Request::builder()
            .method(method.clone())
            .uri("/asset")
            .header("host", "origin.test")
            .header("transfer-encoding", "chunked")
            .body(Body::empty())
            .expect("request");
        let classified =
            classify_bodyless_http1_request(request).expect("content-length validation");
        let request = match classified {
            Ok(_) => panic!("{method} with transfer-encoding must use the framing writer"),
            Err(request) => request,
        };

        let (mut upstream, mut downstream) = tokio::io::duplex(256);
        let mut head = BytesMut::new();
        super::write_http1_request(&mut upstream, request, &mut head, Duration::from_secs(1))
            .await
            .expect("write request");
        drop(upstream);
        let mut sent = Vec::new();
        downstream
            .read_to_end(&mut sent)
            .await
            .expect("read request");

        assert_eq!(
            sent,
            format!("{method} /asset HTTP/1.1\r\nhost: origin.test\r\n\r\n").as_bytes()
        );
    }
}

#[test]
fn rejects_conflicting_content_length_before_upstream_io() {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri("/asset")
        .body(Body::empty())
        .expect("request");
    request
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("0"));
    request
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("1"));

    let error = match classify_bodyless_http1_request(request) {
        Err(error) => error,
        Ok(_) => panic!("conflicting content-length must fail"),
    };

    assert!(
        error.to_string().contains("conflicting content-length"),
        "{error}"
    );
}
