use super::*;

#[tokio::test]
async fn send_http1_response_sanitizes_forbidden_trailer_declarations() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(CONTENT_LENGTH, HeaderValue::from_static("99"));
    trailers.insert("authorization", HeaderValue::from_static("Bearer secret"));
    trailers.insert("set-cookie", HeaderValue::from_static("sid=1"));
    trailers.insert("x-checksum", HeaderValue::from_static("abc"));
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::replay(Bytes::new(), Some(trailers)))
        .expect("response");

    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();
    send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        false,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send response");
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("trailer: x-checksum"));
    assert!(lower.contains("x-checksum: abc"));
    for forbidden in ["content-length: 99", "authorization", "set-cookie"] {
        assert!(!lower.contains(forbidden), "leaked {forbidden}: {text}");
    }
}

/// Shared egress check for finalized 204/205/304 owner responses: the body is
/// discarded, the head carries the status-specific framing, and reuse is checked
/// only where the original test required it.
async fn assert_finalized_no_body_egress(
    method: &Method,
    status: StatusCode,
    expected_lengths: &[&str],
    expect_keep_alive: Option<bool>,
    check_trailer_absent: bool,
) {
    let response = finalized_response(method, status);
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        method,
        response,
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send response");
    if let Some(expected) = expect_keep_alive {
        assert_eq!(keep_alive, expected, "{method} {status}");
    }
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(
        raw.starts_with(format!("HTTP/1.1 {}", status.as_u16()).as_bytes()),
        "{method} {status}: {raw:?}"
    );
    let expected = expected_lengths
        .iter()
        .map(|line| (*line).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(content_length_lines(&raw), expected, "{method} {status}");
    if check_trailer_absent {
        assert!(
            !raw.windows(b"Trailer:".len())
                .any(|window| window == b"Trailer:"),
            "{method} {status}: {raw:?}"
        );
    }
    assert!(raw.ends_with(b"\r\n\r\n"), "{method} {status}: {raw:?}");
}

#[tokio::test]
async fn finalized_no_body_statuses_carry_status_specific_http1_framing() {
    for (method, status, expected_lengths, expect_keep_alive, check_trailer_absent) in [
        (&Method::HEAD, StatusCode::NO_CONTENT, &[][..], None, true),
        (
            &Method::GET,
            StatusCode::RESET_CONTENT,
            &["content-length: 0"][..],
            Some(true),
            false,
        ),
        (
            &Method::GET,
            StatusCode::NOT_MODIFIED,
            &["content-length: 7"][..],
            None,
            true,
        ),
    ] {
        assert_finalized_no_body_egress(
            method,
            status,
            expected_lengths,
            expect_keep_alive,
            check_trailer_absent,
        )
        .await;
    }
}

#[tokio::test]
async fn successful_connect_205_omits_content_length_at_http1_egress() {
    let response = Response::builder()
        .status(StatusCode::RESET_CONTENT)
        .header(CONTENT_LENGTH, "7")
        .body(Body::empty())
        .expect("response");
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let mut head_buf = BytesMut::new();

    let keep_alive = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::CONNECT,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect("send CONNECT response");
    drop(write_half);
    drop(read_half);

    assert!(!keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    assert!(raw.starts_with(b"HTTP/1.1 205"));
    assert!(content_length_lines(&raw).is_empty());
    assert!(raw.ends_with(b"\r\n\r\n"));
}

#[tokio::test]
async fn send_http1_no_body_status_removes_trailer_metadata() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::RESET_CONTENT)
        .header(CONTENT_LENGTH, "7")
        .header(TRAILER, "x-end")
        .body(Body::empty())
        .expect("response");
    let mut head_buf = BytesMut::new();

    let keep_alive = send_get_response(&mut write_half, response, &mut head_buf).await;
    drop(write_half);
    drop(read_half);

    assert!(keep_alive);
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 205"));
    assert!(!text.contains("Content-Length:"));
    assert!(!text.contains("Trailer:"));
    assert!(text.ends_with("\r\n\r\n"));
}

#[tokio::test]
async fn send_http1_response_stops_when_response_body_limit_is_exceeded() {
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::from("abcde").limit_bytes(4))
        .expect("response");
    let mut head_buf = BytesMut::new();

    let err = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        true,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut head_buf,
    )
    .await
    .expect_err("response body cap should fail the send");
    drop(write_half);
    drop(read_half);

    assert!(err.to_string().contains("response body limit exceeded"));
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8(raw).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 200"));
    assert!(!text.ends_with("abcde"));
}

async fn capture_http1_response(
    mut response: Response<Body>,
) -> (std::result::Result<bool, anyhow::Error>, Vec<u8>) {
    crate::http::protocol::l7::finalize_response_in_place(
        &Method::GET,
        Version::HTTP_11,
        "qpx",
        &mut response,
        false,
    );
    let (mut client, server) = tokio::io::duplex(4096);
    let (read_half, mut write_half) = tokio::io::split(server);
    let result = send_http1_response_with_interim(
        &mut write_half,
        Version::HTTP_11,
        &Method::GET,
        OwnerResponse::from_http(response),
        &[],
        false,
        Duration::from_secs(30),
        Duration::from_secs(30),
        &mut BytesMut::new(),
    )
    .await;
    drop(write_half);
    drop(read_half);

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.expect("read response");
    (result, raw)
}

#[tokio::test]
async fn send_http1_response_preserves_trailers_with_zero_content_length() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", HeaderValue::from_static("abc"));
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "0")
        .body(Body::replay(Bytes::new(), Some(trailers)))
        .expect("response");

    let (result, raw) = capture_http1_response(response).await;
    result.expect("send response");
    let text = String::from_utf8(raw).expect("utf8");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("transfer-encoding: chunked"), "{text}");
    assert!(!lower.contains("content-length:"), "{text}");
    assert!(lower.contains("trailer: x-checksum"), "{text}");
    assert!(lower.contains("x-checksum: abc"), "{text}");
    assert!(lower.ends_with("0\r\nx-checksum: abc\r\n\r\n"), "{text}");
}

#[tokio::test]
async fn send_http1_response_keeps_zero_content_length_for_empty_body() {
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "0")
        .body(Body::empty())
        .expect("response");

    let (result, raw) = capture_http1_response(response).await;
    result.expect("send response");
    let lower = String::from_utf8(raw).expect("utf8").to_ascii_lowercase();
    assert!(lower.contains("content-length: 0"), "{lower}");
    assert!(!lower.contains("transfer-encoding:"), "{lower}");
}

#[tokio::test]
async fn send_http1_response_rejects_data_with_zero_content_length() {
    let (mut sender, body) = Body::channel_with_capacity(16);
    sender
        .send_data(Bytes::from_static(b"unexpected"))
        .await
        .expect("queue body data");
    drop(sender);
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "0")
        .body(body)
        .expect("response");

    let (result, raw) = capture_http1_response(response).await;
    let error = result.expect_err("declared zero length must reject body data");
    assert!(
        error
            .to_string()
            .contains("response body exceeded declared content-length")
    );
    assert!(
        raw.is_empty(),
        "invalid first body frame must be rejected before the response head: {raw:?}"
    );
}

#[tokio::test]
async fn send_http1_response_preserves_late_trailers_with_content_length() {
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", HeaderValue::from_static("abc"));
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_LENGTH, "2")
        .body(Body::replay(Bytes::from_static(b"ok"), Some(trailers)))
        .expect("response");

    let (result, raw) = capture_http1_response(response).await;
    result.expect("send response");
    let text = String::from_utf8(raw).expect("utf8");
    let lower = text.to_ascii_lowercase();
    assert!(lower.contains("transfer-encoding: chunked"), "{text}");
    assert!(!lower.contains("content-length:"), "{text}");
    assert!(
        lower.ends_with("2\r\nok\r\n0\r\nx-checksum: abc\r\n\r\n"),
        "{text}"
    );
}
