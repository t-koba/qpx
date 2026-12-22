use super::super::{
    MAX_EMITTED_BODY_FRAME_SIZE, MAX_HEADER_BYTES, RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT,
};
use super::*;
use crate::http::codec::h1_common::large_chunked_fixture::{
    DEFAULT_CHUNK_COUNT, DEFAULT_CHUNK_SIZE, LargeChunkedFixture,
};
use http_body::Body as _;
use http_body_util::BodyExt as _;
use std::future::poll_fn;
use tokio::io::AsyncWriteExt as _;

fn read_limits() -> Http1ReadLimits {
    Http1ReadLimits::new(RAW_HTTP1_RESPONSE_BODY_IDLE_TIMEOUT, MAX_HEADER_BYTES)
}

#[tokio::test]
async fn immediately_ready_body_read_does_not_allocate_timeout_timer() {
    let (mut upstream, proxy) = tokio::io::duplex(64);
    upstream.write_all(b"body").await.expect("write body");
    let mut body = Http1ResponseBody::new(
        proxy,
        BytesMut::new(),
        ResponseBodyKind::ContentLength(4),
        BytesMut::new(),
        None,
        MAX_EMITTED_BODY_FRAME_SIZE,
        read_limits(),
    );

    let frame = body
        .frame()
        .await
        .expect("body frame")
        .expect("read body frame");

    assert_eq!(frame.into_data().expect("data frame"), b"body"[..]);
    assert!(body.read_timer.is_none());
    assert!(!body.read_timer_armed);
}

#[tokio::test]
async fn buffered_body_is_emitted_in_fair_bounded_frames() {
    let (_upstream, proxy) = tokio::io::duplex(64);
    let body_bytes = MAX_EMITTED_BODY_FRAME_SIZE * 2 + 7;
    let mut body = Http1ResponseBody::new(
        proxy,
        BytesMut::from(vec![b'x'; body_bytes].as_slice()),
        ResponseBodyKind::ContentLength(body_bytes as u64),
        BytesMut::new(),
        None,
        MAX_EMITTED_BODY_FRAME_SIZE,
        read_limits(),
    );

    for expected in [MAX_EMITTED_BODY_FRAME_SIZE, MAX_EMITTED_BODY_FRAME_SIZE, 7] {
        let frame = body
            .frame()
            .await
            .expect("body frame")
            .expect("valid body frame")
            .into_data()
            .expect("data frame");
        assert_eq!(frame.len(), expected);
        if body.is_end_stream() {
            assert!(frame.is_unique(), "idle read buffer still owns final frame");
        }
    }
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn transport_frame_limit_caps_each_upstream_read() {
    const FRAME_LIMIT: usize = 4096;
    let body_bytes = FRAME_LIMIT * 3;
    let (mut upstream, proxy) = tokio::io::duplex(body_bytes * 2);
    upstream
        .write_all(&vec![b'x'; body_bytes])
        .await
        .expect("write body");
    let mut prefix = BytesMut::with_capacity(body_bytes * 2);
    prefix.clear();
    let mut body = Http1ResponseBody::new(
        proxy,
        prefix,
        ResponseBodyKind::ContentLength(body_bytes as u64),
        BytesMut::new(),
        None,
        FRAME_LIMIT,
        read_limits(),
    );

    for _ in 0..3 {
        let frame = body
            .frame()
            .await
            .expect("body frame")
            .expect("valid body frame")
            .into_data()
            .expect("data frame");
        assert_eq!(frame.len(), FRAME_LIMIT);
    }
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn pending_body_read_arms_timeout_timer() {
    let (_upstream, proxy) = tokio::io::duplex(64);
    let mut body = Http1ResponseBody::new(
        proxy,
        BytesMut::new(),
        ResponseBodyKind::ContentLength(4),
        BytesMut::new(),
        None,
        MAX_EMITTED_BODY_FRAME_SIZE,
        read_limits(),
    );

    poll_fn(|cx| {
        assert!(Pin::new(&mut body).poll_frame(cx).is_pending());
        assert!(body.read_timer.is_some());
        assert!(body.read_timer_armed);
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn body_read_reuses_timeout_timer_across_pending_reads() {
    let (mut upstream, proxy) = tokio::io::duplex(64);
    let mut body = Http1ResponseBody::new(
        proxy,
        BytesMut::new(),
        ResponseBodyKind::ContentLength(8),
        BytesMut::new(),
        None,
        MAX_EMITTED_BODY_FRAME_SIZE,
        read_limits(),
    );

    poll_fn(|cx| {
        assert!(Pin::new(&mut body).poll_frame(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    upstream.write_all(b"body").await.expect("write body");

    let frame = body
        .frame()
        .await
        .expect("body frame")
        .expect("read body frame");

    assert_eq!(frame.into_data().expect("data frame"), b"body"[..]);
    assert!(body.read_timer.is_some());
    assert!(!body.read_timer_armed);
    poll_fn(|cx| {
        assert!(Pin::new(&mut body).poll_frame(cx).is_pending());
        assert!(body.read_timer.is_some());
        assert!(body.read_timer_armed);
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn chunked_body_streams_past_previous_1gib_cap_with_bounded_memory() {
    let expected = DEFAULT_CHUNK_SIZE as u64 * DEFAULT_CHUNK_COUNT as u64;
    assert!(
        expected > 1024 * 1024 * 1024,
        "streaming test must exceed previous 1GiB framing cap"
    );
    let mut body = Http1ResponseBody::new(
        LargeChunkedFixture::new(),
        BytesMut::new(),
        ResponseBodyKind::Chunked,
        BytesMut::new(),
        None,
        MAX_EMITTED_BODY_FRAME_SIZE,
        read_limits(),
    );
    let mut total = 0u64;
    let mut frames = 0u32;
    let mut max_frame = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("chunked body past 1GiB must stream without framing cap");
        if let Some(data) = frame.data_ref() {
            total += data.len() as u64;
            max_frame = max_frame.max(data.len());
            frames += 1;
            assert!(
                data.len() <= MAX_EMITTED_BODY_FRAME_SIZE,
                "response frames stay bounded"
            );
        }
    }
    assert_eq!(
        total, expected,
        "all chunked payload bytes must be delivered"
    );
    assert!(frames > 0, "chunked body must emit data frames");
    assert!(
        max_frame <= MAX_EMITTED_BODY_FRAME_SIZE,
        "no frame exceeds the bounded emission size"
    );
}
