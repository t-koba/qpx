use crate::http::codec::h1_common::MAX_HEADER_BYTES;
use crate::http::codec::h1_common::large_chunked_fixture::{
    DEFAULT_CHUNK_COUNT, DEFAULT_CHUNK_SIZE, LargeChunkedFixture,
};
use crate::http::codec::h1_request_body::*;
use qpx_http::body::Body;
use tokio::io::{AsyncWriteExt, duplex};

fn run_with_hard_timeout<T: Send + 'static>(
    hard: std::time::Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(hard)
        .expect("parsing did not return within hard timeout (spin?)")
}

#[tokio::test]
async fn chunked_request_body_streams_past_previous_1gib_cap_with_bounded_memory() {
    let expected = DEFAULT_CHUNK_SIZE as u64 * DEFAULT_CHUNK_COUNT as u64;
    assert!(
        expected > 1024 * 1024 * 1024,
        "streaming test must exceed previous 1GiB framing cap"
    );
    let reader = LargeChunkedFixture::new();
    let (sender, body) = Body::channel();
    drop(body);
    let (reader, _) = forward_chunked_request_body(
        reader,
        BytesMut::new(),
        sender,
        Http1ReadLimits::new(Duration::from_secs(30), MAX_HEADER_BYTES),
        &[],
    )
    .await
    .expect("chunked body past 1GiB must stream without framing cap");
    assert!(reader.is_complete(), "all chunked bytes must be consumed");
}

#[tokio::test]
async fn interrupted_chunk_reports_error_to_body_consumer() {
    let (sender, mut body) = Body::channel();
    let result = forward_chunked_request_body(
        tokio::io::empty(),
        BytesMut::from(&b"2\r\nx"[..]),
        sender,
        Http1ReadLimits::new(Duration::from_secs(1), MAX_HEADER_BYTES),
        &[],
    )
    .await;

    assert!(result.is_err());
    assert_eq!(body.data().await.unwrap().unwrap(), &b"x"[..]);
    assert!(matches!(body.data().await, Some(Err(_))));
}

#[tokio::test]
async fn request_body_reader_times_out_idle_content_length() {
    let (mut client, server) = duplex(4096);
    client.write_all(b"abc").await.expect("write partial body");
    let (read_half, write_half) = tokio::io::split(server);
    drop(write_half);
    let (sender, mut body) = Body::channel();

    let err = forward_content_length_request_body(
        read_half,
        BytesMut::new(),
        10,
        sender,
        Duration::from_millis(10),
    )
    .await
    .expect_err("idle body must time out");
    assert!(err.to_string().contains("request body read timed out"));
    assert_eq!(
        body.data()
            .await
            .expect("buffered prefix")
            .expect("body data"),
        &b"abc"[..]
    );
    assert!(matches!(body.data().await, Some(Err(_))));
}

#[tokio::test]
async fn content_length_request_body_reports_error_after_early_eof() {
    for prefix in [&b""[..], &b"abc"[..]] {
        let (sender, mut body) = Body::channel();

        let err = forward_content_length_request_body(
            tokio::io::empty(),
            BytesMut::from(prefix),
            4,
            sender,
            Duration::from_secs(1),
        )
        .await
        .expect_err("EOF before declared length must fail");
        assert_eq!(
            err.to_string(),
            "client request body closed before content-length completed"
        );
        if !prefix.is_empty() {
            assert_eq!(
                body.data()
                    .await
                    .expect("buffered prefix")
                    .expect("body data"),
                prefix
            );
        }
        assert!(matches!(body.data().await, Some(Err(_))));
    }
}

#[tokio::test]
async fn content_length_request_body_preserves_buffered_pipelined_request() {
    let (sender, mut body) = Body::channel();
    let next_request = b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut read_buf = BytesMut::from(&b"BODY"[..]);
    read_buf.extend_from_slice(next_request);

    let (_, read_buf) = forward_content_length_request_body(
        tokio::io::empty(),
        read_buf,
        4,
        sender,
        Duration::from_secs(1),
    )
    .await
    .expect("complete buffered body");
    assert_eq!(read_buf.as_ref(), next_request);
    assert_eq!(
        body.data().await.expect("request body").expect("body data"),
        &b"BODY"[..]
    );
    assert!(body.data().await.is_none());
}

#[test]
fn chunk_size_partial_line_times_out_instead_of_spinning() {
    run_with_hard_timeout(std::time::Duration::from_secs(2), || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let (mut client, server) = duplex(1024);
            client.write_all(b"4").await.expect("partial chunk-size");
            let (read_half, write_half) = tokio::io::split(server);
            drop(write_half);
            let (sender, _body) = Body::channel();
            let err = forward_chunked_request_body(
                read_half,
                BytesMut::new(),
                sender,
                Http1ReadLimits::new(Duration::from_millis(20), MAX_HEADER_BYTES),
                &[],
            )
            .await
            .expect_err("partial chunk-size must time out");
            assert!(
                err.to_string().contains("timed out"),
                "unexpected error: {err}"
            );
            // Keep the peer open until the read times out so the server
            // side pends instead of seeing EOF.
            drop(client);
        })
    });
}

#[test]
fn trailer_partial_headers_time_out_instead_of_spinning() {
    run_with_hard_timeout(std::time::Duration::from_secs(2), || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let (mut client, server) = duplex(4096);
            client
                .write_all(b"0\r\nX-Test: partial")
                .await
                .expect("partial trailers");
            let (read_half, write_half) = tokio::io::split(server);
            drop(write_half);
            let (sender, _body) = Body::channel();
            let err = forward_chunked_request_body(
                read_half,
                BytesMut::new(),
                sender,
                Http1ReadLimits::new(Duration::from_millis(20), MAX_HEADER_BYTES),
                &[],
            )
            .await
            .expect_err("partial trailers must time out");
            assert!(
                err.to_string().contains("timed out"),
                "unexpected error: {err}"
            );
            drop(client);
        })
    });
}

#[test]
fn oversized_partial_line_fails_on_cap_instead_of_spinning() {
    run_with_hard_timeout(std::time::Duration::from_secs(2), || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let (client, server) = duplex(4096);
            let (mut read_half, write_half) = tokio::io::split(server);
            drop(write_half);
            let mut buf = BytesMut::new();
            buf.extend_from_slice(&vec![
                b'A';
                super::super::h1_common::MAX_CHUNK_LINE_BYTES + 1
            ]);
            let err = super::read_crlf_line(&mut read_half, &mut buf, Duration::from_millis(20))
                .await
                .expect_err("oversized partial line must fail on cap");
            assert!(
                err.to_string().contains("exceeded"),
                "unexpected error: {err}"
            );
            drop(client);
        })
    });
}

type BufferedResult = std::result::Result<(tokio::io::Empty, BytesMut), anyhow::Error>;

/// Run the parser on a fully preloaded body with no transport reads.
async fn forward_buffered(bytes: &'static [u8]) -> (BufferedResult, Body) {
    let (sender, body) = Body::channel();
    let result = tokio::time::timeout(
        Duration::from_millis(500),
        forward_chunked_request_body(
            tokio::io::empty(),
            BytesMut::from(bytes),
            sender,
            Http1ReadLimits::new(Duration::from_millis(50), b"X: y\r\n\r\n".len()),
            &[],
        ),
    )
    .await
    .expect("buffered chunked parse did not finish within test timeout");
    (result, body)
}

#[tokio::test]
async fn chunked_rejects_unterminated_quoted_chunk_extension() {
    let (result, mut body) =
        forward_buffered(b"0;x=\"\r\n\r\nGET /next HTTP/1.1\r\nHost: example.test\r\n\r\n").await;

    let err = result.expect_err("unterminated quoted extension must be rejected");
    assert!(err.to_string().contains("invalid chunk-size line"), "{err}");
    assert!(
        matches!(body.data().await, Some(Err(_))),
        "the body must not complete successfully"
    );
}

#[tokio::test]
async fn chunked_rejects_backslash_before_unterminated_quote() {
    let (result, mut body) = forward_buffered(b"0;x=\\\"\r\n\r\n").await;

    let err = result.expect_err("backslash outside quoted string must not hide the quote");
    assert!(err.to_string().contains("invalid chunk-size line"), "{err}");
    assert!(matches!(body.data().await, Some(Err(_))));
}

#[tokio::test]
async fn chunked_accepts_balanced_quoted_chunk_extension() {
    let (result, mut body) = forward_buffered(b"0;x=\"ok\"\r\n\r\n").await;

    result.expect("balanced quoted extension");
    assert!(body.trailers().await.expect("trailers").is_none());
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn chunked_rejects_non_hexdig_chunk_sizes() {
    for bytes in [
        &b"+1\r\nA\r\n0\r\n\r\n"[..],
        &b" 1\r\nA\r\n0\r\n\r\n"[..],
        &b"1 \r\nA\r\n0\r\n\r\n"[..],
        &b"0\x0b;x=y\r\n\r\n"[..],
        &b"\r\n\r\n"[..],
    ] {
        let (result, mut body) = forward_buffered(bytes).await;

        let err = result.expect_err("non-HEXDIG chunk size must be rejected");
        assert!(err.to_string().contains("invalid chunk-size"), "{err}");
        assert!(matches!(body.data().await, Some(Err(_))));
    }
}

#[tokio::test]
async fn chunked_accepts_bws_before_chunk_extension() {
    let (result, mut body) = forward_buffered(b"2 \t;name=value\r\nAB\r\n0\r\n\r\n").await;

    let (_, leftover) = result.expect("BWS before chunk extension");
    assert!(leftover.is_empty());
    assert_eq!(body.data().await.expect("chunk").expect("data"), &b"AB"[..]);
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn chunked_accepts_uppercase_and_leading_zero_chunk_sizes() {
    let (result, mut body) = forward_buffered(b"0002\r\nAB\r\nA\r\n0123456789\r\n0\r\n\r\n").await;

    let (_, leftover) = result.expect("valid HEXDIG chunk sizes");
    assert!(leftover.is_empty());
    assert_eq!(
        body.data().await.expect("first chunk").expect("data"),
        &b"AB"[..]
    );
    assert_eq!(
        body.data().await.expect("second chunk").expect("data"),
        &b"0123456789"[..]
    );
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn chunked_rejects_bare_lf_in_chunk_size_line() {
    let (result, mut body) = forward_buffered(b"0;x=\"a\nb\"\r\n\r\n").await;

    let err = result.expect_err("bare LF in chunk-size line must be rejected");
    assert!(err.to_string().contains("invalid chunk-size line"), "{err}");
    assert!(matches!(body.data().await, Some(Err(_))));
}

#[tokio::test]
async fn chunked_accepts_plain_and_extended_chunk_size_lines() {
    let (result, mut body) = forward_buffered(
        b"2\r\nAB\r\n2;name=value\r\nCD\r\n2;name=\"value with spaces\"\r\nEF\r\n0\r\n\r\n",
    )
    .await;

    let (_, leftover) = result.expect("valid chunk-size lines");
    assert!(leftover.is_empty());
    for expected in [&b"AB"[..], &b"CD"[..], &b"EF"[..]] {
        assert_eq!(
            body.data().await.expect("chunk data").expect("body data"),
            expected
        );
    }
    assert!(body.data().await.is_none());
}

#[tokio::test]
async fn chunked_rejects_bare_lf_in_trailers() {
    let (result, mut body) = forward_buffered(b"0\r\nX: y\n\r\n").await;

    let err = result.expect_err("bare LF trailer must be rejected");
    let message = err.to_string();
    assert!(message.contains("bare LF"), "{message}");
    assert!(
        message.contains("invalid HTTP/1 request trailers"),
        "{message}"
    );
    assert!(matches!(body.data().await, Some(Err(_))));
}

#[tokio::test]
async fn chunked_accepts_crlf_trailers() {
    let (result, mut body) = forward_buffered(b"0\r\nX: y\r\n\r\n").await;

    let (_, leftover) = result.expect("CRLF trailers");
    assert!(leftover.is_empty());
    assert!(forward_buffered(b"0\r\nX: yy\r\n\r\n").await.0.is_err());
    let trailers = body
        .trailers()
        .await
        .expect("trailers")
        .expect("trailer block");
    assert_eq!(trailers["x"], "y");
}

#[tokio::test]
async fn chunked_checks_only_the_consumed_trailer_block_for_bare_lf() {
    let next_request = &b"GET /next HTTP/1.1\r\nHost: example.test\n\r\n"[..];
    let (result, mut body) =
        forward_buffered(b"0\r\nX: y\r\n\r\nGET /next HTTP/1.1\r\nHost: example.test\n\r\n").await;

    let (_, leftover) = result.expect("bare LF in the next request is not trailers");
    assert_eq!(leftover.as_ref(), next_request);
    let trailers = body
        .trailers()
        .await
        .expect("trailers")
        .expect("trailer block");
    assert_eq!(trailers["x"], "y");
}
