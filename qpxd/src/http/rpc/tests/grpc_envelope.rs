use super::*;

#[test]
fn parses_grpc_web_trailer_frame() {
    let body = Bytes::from(frame_grpc_web_trailers(
        b"grpc-status: 7\r\ngrpc-message: denied\r\nx-label: blue\r\nx-label: green\r\n",
    ));
    let mut observer = GrpcFrameObserver::grpc_web(false, None, None);
    observer.feed(&body).expect("feed");
    let summary = observer.finish().expect("summary");
    let trailers = summary.trailers.expect("trailers");
    assert_eq!(
        trailers
            .get("grpc-status")
            .and_then(|value| value.to_str().ok()),
        Some("7")
    );
    assert_eq!(
        trailers
            .get_all("x-label")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["blue", "green"]
    );
    assert_eq!(summary.message_count, 0);
}

#[test]
fn parses_grpc_frame_across_chunk_boundaries() {
    let body = frame_grpc_message(Bytes::from_static(b"hello"));
    let mut observer = GrpcFrameObserver::new(None);
    for chunk in body.chunks(2) {
        observer.feed(chunk).expect("feed");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 5);
}

#[test]
fn grpc_observer_parses_five_byte_header_split_one_byte_at_a_time() {
    let mut body = frame_grpc_message(Bytes::from_static(b"hello"));
    body.extend_from_slice(&frame_grpc_message(Bytes::from_static(b"world")));
    let mut observer = GrpcFrameObserver::new(None);
    for byte in body {
        observer.feed(&[byte]).expect("feed byte");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 2);
    assert_eq!(summary.message_bytes, 10);
}

#[test]
fn grpc_observer_rejects_messages_over_limit() {
    let body = frame_grpc_message(Bytes::from_static(b"hello"));
    let mut observer = GrpcFrameObserver::new(Some(4));
    let err = observer.feed(&body[..5]).expect_err("too large");
    assert!(matches!(
        err,
        GrpcFrameError::MessageTooLarge { len: 5, max: 4 }
    ));
}

#[test]
fn grpc_web_observer_uses_separate_trailer_limit() {
    let body = Bytes::from(frame_grpc_web_trailers(b"grpc-status: 0\r\n"));
    let mut observer = GrpcFrameObserver::grpc_web(false, Some(4), Some(64));
    observer.feed(&body[..5]).expect("trailer header allowed");
    observer.feed(&body[5..]).expect("trailer body allowed");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 0);

    let mut observer = GrpcFrameObserver::grpc_web(false, Some(1024), Some(4));
    let err = observer.feed(&body[..5]).expect_err("trailer too large");
    assert!(matches!(
        err,
        GrpcFrameError::TrailerTooLarge { len: 16, max: 4 }
    ));
}

#[test]
fn grpc_web_observer_rejects_huge_trailer_length_without_explicit_limit() {
    let mut observer = GrpcFrameObserver::grpc_web(false, None, None);
    let err = observer
        .feed(&[0x80, 0xff, 0xff, 0xff, 0xff])
        .expect_err("huge trailer length must be rejected before allocation");
    assert!(matches!(
        err,
        GrpcFrameError::TrailerTooLarge {
            len: 4_294_967_295,
            max: DEFAULT_MAX_GRPC_WEB_TRAILER_BYTES
        }
    ));
}

#[test]
fn grpc_web_text_observer_decodes_incrementally() {
    let encoded = BASE64.encode(frame_grpc_message(Bytes::from_static(b"hello")));
    let mut observer = GrpcFrameObserver::grpc_web(true, None, None);
    for chunk in encoded.as_bytes().chunks(3) {
        observer.feed(chunk).expect("feed");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 5);
}

#[test]
fn grpc_web_text_observer_parses_base64_quantum_split_one_byte_at_a_time() {
    let mut body = frame_grpc_message(Bytes::from_static(b"hello"));
    body.extend_from_slice(&frame_grpc_web_trailers(b"grpc-status: 0\r\n"));
    let encoded = BASE64.encode(body);
    let mut observer = GrpcFrameObserver::grpc_web(true, None, None);
    for byte in encoded.bytes() {
        observer.feed(&[byte]).expect("feed base64 byte");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 5);
    assert_eq!(
        summary
            .trailers
            .as_ref()
            .and_then(|trailers| trailers.get("grpc-status"))
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
}

#[test]
fn grpc_web_text_observer_accepts_independently_padded_frames() {
    // Encoders may emit each frame as an independently padded base64 chunk:
    // padding ends the chunk, not the response.
    let first = BASE64.encode(frame_grpc_message(Bytes::from_static(b"ab")));
    let second = BASE64.encode(frame_grpc_message(Bytes::from_static(b"c")));
    assert!(
        first.ends_with('='),
        "frame encoding must carry padding, got {first}"
    );
    let mut encoded = first;
    encoded.push_str(&second);
    let mut observer = GrpcFrameObserver::grpc_web(true, None, None);
    for chunk in encoded.as_bytes().chunks(3) {
        observer.feed(chunk).expect("feed");
    }
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 2);
    assert_eq!(summary.message_bytes, 3);
}

#[test]
fn grpc_web_text_observer_accepts_padded_prefix_split() {
    // A one-byte prefix encoded alone carries padding mid-stream.
    let body = [
        frame_grpc_message(Bytes::from_static(b"ab")),
        frame_grpc_message(Bytes::from_static(b"c")),
    ]
    .concat();
    let mut encoded = BASE64.encode(&body[..1]);
    encoded.push_str(&BASE64.encode(&body[1..]));
    let mut observer = GrpcFrameObserver::grpc_web(true, None, None);
    observer.feed(encoded.as_bytes()).expect("feed");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 2);
    assert_eq!(summary.message_bytes, 3);
}

#[test]
fn grpc_web_text_observer_accepts_empty_final_message() {
    let encoded = BASE64.encode([0, 0, 0, 0, 0]);
    let mut observer = GrpcFrameObserver::grpc_web(true, None, None);
    observer.feed(encoded.as_bytes()).expect("feed");
    let summary = observer.finish().expect("summary");
    assert_eq!(summary.message_count, 1);
    assert_eq!(summary.message_bytes, 0);
}

#[test]
fn grpc_web_text_observer_rejects_oversized_message_before_finish() {
    let encoded = BASE64.encode(frame_grpc_message(Bytes::from_static(b"hello")));
    let mut observer = GrpcFrameObserver::grpc_web(true, Some(4), None);
    observer
        .feed(&encoded.as_bytes()[..4])
        .expect("partial header");
    let err = observer
        .feed(&encoded.as_bytes()[4..8])
        .expect_err("frame header should reveal oversized message");
    assert!(matches!(
        err,
        GrpcFrameError::MessageTooLarge { len: 5, max: 4 }
    ));
}
