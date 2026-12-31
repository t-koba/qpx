use super::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_MAX_PUSH_ID, FRAME_PING,
    FRAME_PRIORITY_UPDATE_PUSH, FRAME_PRIORITY_UPDATE_REQUEST, FRAME_PUSH_PROMISE,
    FRAME_WINDOW_UPDATE, H3_EXCESSIVE_LOAD, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_ID_ERROR,
    H3_STREAM_CREATION_ERROR, MAX_BUFFERED_PRIORITY_UPDATES, MAX_TRACKED_PRIORITY_REQUESTS,
    PeerControlState, PeerSettings, PriorityUpdates, StreamPriority, decode_settings_frame,
    encode_varint, parse_priority, parse_priority_fields, push_varint, read_frame,
    read_frame_header_after_idle, read_varint_slice, validate_control_stream_frame,
    validate_message_stream_frame,
};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn control_frame_header_allows_idle_before_next_frame() {
    let (mut reader, mut writer) = tokio::io::duplex(16);
    let write_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        writer
            .write_all(&[FRAME_PING as u8, 0])
            .await
            .expect("frame header should write");
    });

    let header = read_frame_header_after_idle(&mut reader, Duration::from_millis(10))
        .await
        .expect("idle time must not consume the partial-frame timeout");

    assert_eq!(header, Some((FRAME_PING, 0)));
    write_task.await.expect("writer task should complete");
}

#[tokio::test]
async fn control_frame_header_times_out_after_partial_varint() {
    let (mut reader, mut writer) = tokio::io::duplex(16);
    writer
        .write_all(&[0x40])
        .await
        .expect("partial frame type should write");

    let err = read_frame_header_after_idle(&mut reader, Duration::from_millis(10))
        .await
        .expect_err("partial frame header must time out");

    assert!(matches!(err, super::ControlFrameHeaderError::Timeout));
}

#[test]
fn quic_varint_roundtrip() {
    for value in [0, 63, 64, 15293, 16383, 16384, 1_000_000, (1 << 30) - 1] {
        let encoded = encode_varint(value).unwrap();
        let (decoded, used) = read_varint_slice(&encoded).unwrap();
        assert_eq!(decoded, value);
        assert_eq!(used, encoded.len());
    }
}

#[test]
fn settings_reject_reserved_http2_identifiers() {
    let mut payload = Vec::new();
    push_varint(&mut payload, 0x2);
    push_varint(&mut payload, 1);
    let err = decode_settings_frame(payload.as_slice()).unwrap_err();
    assert!(
        err.to_string()
            .contains("reserved HTTP/2 SETTINGS parameter 0x2"),
        "{err}"
    );
}

#[test]
fn control_stream_rejects_data_frames() {
    let err = validate_control_stream_frame(FRAME_DATA, false).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
}

#[test]
fn client_control_stream_rejects_max_push_id() {
    let err = validate_control_stream_frame(FRAME_MAX_PUSH_ID, true).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    assert!(validate_control_stream_frame(FRAME_GOAWAY, true).is_ok());
}

#[test]
fn priority_parser_ignores_invalid_urgency_and_tracks_incremental() {
    assert_eq!(
        parse_priority("u=0, i=?1"),
        StreamPriority {
            urgency: 0,
            incremental: true
        }
    );
    assert_eq!(parse_priority("u=9").urgency, 3);
    assert!(!parse_priority("i=?0").incremental);
}

#[test]
fn message_stream_rejects_control_only_frames() {
    use super::MessagePhase;
    for ty in [FRAME_DATA, super::FRAME_HEADERS] {
        let err =
            validate_message_stream_frame(ty, MessagePhase::AfterTrailers, false).unwrap_err();
        assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    }
    let request = |ty| validate_message_stream_frame(ty, MessagePhase::Head, false);
    assert_eq!(
        validate_message_stream_frame(FRAME_PUSH_PROMISE, MessagePhase::Body, true)
            .unwrap_err()
            .code,
        super::H3_ID_ERROR
    );
    for endpoint_is_client in [false, true] {
        assert!(validate_control_stream_frame(0x21, endpoint_is_client).is_ok());
    }
    assert!(request(0x21).is_ok());
    let err = request(FRAME_CANCEL_PUSH).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    let err = request(FRAME_PUSH_PROMISE).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    let err = request(FRAME_WINDOW_UPDATE).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    let err = validate_control_stream_frame(FRAME_PING, false).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    let err = request(FRAME_PRIORITY_UPDATE_REQUEST).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
    assert!(validate_control_stream_frame(FRAME_PRIORITY_UPDATE_REQUEST, false).is_ok());
    let err = validate_control_stream_frame(FRAME_PRIORITY_UPDATE_REQUEST, true).unwrap_err();
    assert_eq!(err.code, H3_FRAME_UNEXPECTED);
}

#[tokio::test]
async fn read_frame_rejects_oversized_payload_before_allocation() {
    let mut input = [FRAME_DATA as u8, 5u8].as_slice();
    let err = read_frame(&mut input, 4).await.unwrap_err();
    assert!(
        err.to_string().contains("exceeds limit 4"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn control_state_wakes_all_settings_waiters() {
    let state = PeerControlState::default();
    let mut waiters = Vec::new();
    for _ in 0..4 {
        let state = state.clone();
        waiters.push(tokio::spawn(async move { state.wait_for_settings().await }));
    }
    tokio::task::yield_now().await;

    state
        .register_settings(PeerSettings {
            qpack_max_table_capacity: 4096,
            ..PeerSettings::default()
        })
        .await
        .unwrap();

    for waiter in waiters {
        let settings = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("settings waiter should wake")
            .expect("settings waiter task should complete");
        assert_eq!(settings.qpack_max_table_capacity, 4096);
    }
}

#[tokio::test]
async fn control_state_rejects_malformed_goaway_payload() {
    let state = PeerControlState::default();
    let err = state
        .handle_control_frame(FRAME_GOAWAY, &[0x40], true)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_FRAME_ERROR);
}

#[tokio::test]
async fn control_state_rejects_duplicate_qpack_streams() {
    let state = PeerControlState::default();
    state.register_encoder_stream().await.unwrap();
    state.register_decoder_stream().await.unwrap();

    let err = state.register_encoder_stream().await.unwrap_err();
    assert_eq!(err.code, H3_STREAM_CREATION_ERROR);
    let err = state.register_decoder_stream().await.unwrap_err();
    assert_eq!(err.code, H3_STREAM_CREATION_ERROR);
}

#[tokio::test]
async fn control_state_enforces_goaway_monotonicity() {
    let state = PeerControlState::default();
    assert_eq!(state.goaway_id_snapshot(), None);
    state
        .handle_control_frame(FRAME_GOAWAY, &[0x00], true)
        .await
        .unwrap();
    assert_eq!(state.goaway_id_snapshot(), Some(0));
    let err = state
        .handle_control_frame(FRAME_GOAWAY, &[0x04], true)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_ID_ERROR);
    assert_eq!(state.goaway_id_snapshot(), Some(0));
}

#[tokio::test]
async fn control_state_enforces_max_push_id_monotonicity() {
    let state = PeerControlState::default();
    state
        .handle_control_frame(FRAME_MAX_PUSH_ID, &[0x05], false)
        .await
        .unwrap();
    let err = state
        .handle_control_frame(FRAME_MAX_PUSH_ID, &[0x04], false)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_ID_ERROR);
}

#[tokio::test]
async fn control_state_rejects_cancel_push_for_unpromised_id() {
    let state = PeerControlState::default();
    state
        .handle_control_frame(FRAME_MAX_PUSH_ID, &[0x05], false)
        .await
        .unwrap();

    // qpx never sends PUSH_PROMISE, so the client's grant does not make a
    // cancellation refer to a push that exists.
    let mut payload = &[0x04][..];
    let err = state
        .handle_control_frame_from_reader(&mut payload, FRAME_CANCEL_PUSH, 1, 128, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_ID_ERROR);

    // The frame still must contain exactly one varint before semantic checks.
    let mut payload = &[0x04, 0x00][..];
    let err = state
        .handle_control_frame_from_reader(&mut payload, FRAME_CANCEL_PUSH, 2, 128, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_FRAME_ERROR);
}

#[test]
fn parse_priority_fields_combines_repeated_field_lines() {
    assert_eq!(parse_priority_fields(&http::HeaderMap::new()), None);

    let mut malformed = http::HeaderMap::new();
    malformed.append(
        "priority",
        http::HeaderValue::from_static("u=\"unterminated"),
    );
    assert_eq!(parse_priority_fields(&malformed), None);

    let mut headers = http::HeaderMap::new();
    headers.append("priority", http::HeaderValue::from_static("u=1"));
    headers.append("priority", http::HeaderValue::from_static("i"));

    assert_eq!(
        parse_priority_fields(&headers),
        Some(StreamPriority {
            urgency: 1,
            incremental: true,
        })
    );
}

#[tokio::test]
async fn buffered_request_priority_update_does_not_change_admission_priority() {
    let state = PeerControlState::default();
    let mut payload = Vec::new();
    push_varint(&mut payload, 4);
    payload.extend_from_slice(b"u=0, i=?1");

    state
        .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
        .await
        .unwrap();

    let (admission_priority, _guard) =
        state.register_server_request(4, Some(parse_priority("u=7")));
    assert_eq!(
        admission_priority,
        StreamPriority {
            urgency: 7,
            incremental: false
        }
    );
    assert!(state.has_started_request_without_buffered_priority(4));
    assert_eq!(
        state.latest_priority_for_request(4),
        Some(StreamPriority {
            urgency: 0,
            incremental: true
        })
    );
}

#[tokio::test]
async fn control_state_applies_priority_updates_after_request_start_without_buffering() {
    let state = PeerControlState::default();
    let (priority, _guard) = state.register_server_request(4, Some(parse_priority("u=7")));
    assert_eq!(
        priority,
        StreamPriority {
            urgency: 7,
            incremental: false
        }
    );

    let mut payload = Vec::new();
    push_varint(&mut payload, 4);
    payload.extend_from_slice(b"u=0, i=?1");
    state
        .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
        .await
        .unwrap();

    assert!(state.has_started_request_without_buffered_priority(4));
    assert_eq!(
        state.latest_priority_for_request(4),
        Some(StreamPriority {
            urgency: 0,
            incremental: true
        })
    );
}

#[tokio::test]
async fn control_state_reads_known_payloads_without_frame_buffer() {
    let state = PeerControlState::default();
    let mut payload = Vec::new();
    push_varint(&mut payload, 4);
    payload.extend_from_slice(b"u=0, i=?1");
    let mut payload_reader = payload.as_slice();

    state
        .handle_control_frame_from_reader(
            &mut payload_reader,
            FRAME_PRIORITY_UPDATE_REQUEST,
            payload.len() as u64,
            128,
            false,
        )
        .await
        .unwrap();

    let (admission_priority, _guard) = state.register_server_request(4, None);
    assert_eq!(admission_priority, StreamPriority::default());
    assert_eq!(
        state.latest_priority_for_request(4),
        Some(StreamPriority {
            urgency: 0,
            incremental: true
        })
    );
}

#[tokio::test]
async fn control_state_discards_unknown_frame_payload_before_next_frame() {
    let state = PeerControlState::default();
    let mut payload = &[0xaa, 0xbb, 0x00][..];

    state
        .handle_control_frame_from_reader(&mut payload, 0x21, 2, 128, true)
        .await
        .unwrap();
    assert_eq!(payload, &[0x00]);

    state
        .handle_control_frame_from_reader(&mut payload, FRAME_GOAWAY, 1, 128, true)
        .await
        .unwrap();
    assert_eq!(state.goaway_id_snapshot(), Some(0));
}

#[tokio::test]
async fn control_state_reader_ignores_integer_incremental() {
    let state = PeerControlState::default();
    let mut payload = Vec::new();
    push_varint(&mut payload, 4);
    payload.extend_from_slice(b"u=0, i=1");
    let mut payload_reader = payload.as_slice();

    state
        .handle_control_frame_from_reader(
            &mut payload_reader,
            FRAME_PRIORITY_UPDATE_REQUEST,
            payload.len() as u64,
            128,
            false,
        )
        .await
        .unwrap();

    let (admission_priority, _guard) = state.register_server_request(4, None);
    assert_eq!(admission_priority, StreamPriority::default());
    assert_eq!(
        state.latest_priority_for_request(4),
        Some(StreamPriority {
            urgency: 0,
            incremental: false
        })
    );
}

#[tokio::test]
async fn control_state_reader_rejects_trailing_single_varint_payload() {
    let state = PeerControlState::default();
    let mut payload = [0x00, 0x00].as_slice();
    let err = state
        .handle_control_frame_from_reader(&mut payload, FRAME_GOAWAY, 2, 128, true)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_FRAME_ERROR);
}

#[tokio::test]
async fn control_state_rejects_invalid_priority_update_targets_and_push() {
    let state = PeerControlState::default();
    let mut payload = Vec::new();
    push_varint(&mut payload, 1);
    payload.extend_from_slice(b"u=0");
    let err = state
        .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_ID_ERROR);

    let mut push_payload = Vec::new();
    push_varint(&mut push_payload, 0);
    push_payload.extend_from_slice(b"u=0");
    let err = state
        .handle_control_frame(FRAME_PRIORITY_UPDATE_PUSH, &push_payload, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_ID_ERROR);
}

#[tokio::test]
async fn control_state_caps_buffered_priority_updates() {
    let state = PeerControlState::default();
    for idx in 0..MAX_BUFFERED_PRIORITY_UPDATES {
        let mut payload = Vec::new();
        push_varint(&mut payload, (idx as u64) * 4);
        payload.extend_from_slice(b"u=1");
        state
            .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
            .await
            .unwrap();
    }

    let mut payload = Vec::new();
    push_varint(&mut payload, (MAX_BUFFERED_PRIORITY_UPDATES as u64) * 4);
    payload.extend_from_slice(b"u=1");
    let err = state
        .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
        .await
        .unwrap_err();
    assert_eq!(err.code, H3_EXCESSIVE_LOAD);
}

#[tokio::test]
async fn active_guard_keeps_retained_observer_after_many_starts() {
    let state = PeerControlState::default();
    let retained: u64 = 0;
    let (_, _guard) = state.register_server_request(retained, None);
    let observer = PriorityUpdates::new(state.clone(), retained);

    for idx in 1..=(MAX_TRACKED_PRIORITY_REQUESTS as u64 + 16) {
        state.register_server_request(idx * 4, None);
    }

    let mut payload = Vec::new();
    push_varint(&mut payload, retained);
    payload.extend_from_slice(b"u=0, i=?1");
    state
        .handle_control_frame(FRAME_PRIORITY_UPDATE_REQUEST, &payload, false)
        .await
        .unwrap();

    assert_eq!(
        observer.latest().await,
        StreamPriority {
            urgency: 0,
            incremental: true
        }
    );
    assert_eq!(
        state.latest_priority_for_request(retained),
        Some(StreamPriority {
            urgency: 0,
            incremental: true
        })
    );
}

#[tokio::test]
async fn released_guard_allows_old_entry_eviction() {
    let state = PeerControlState::default();
    let retained: u64 = 0;
    {
        let (_, _guard) = state.register_server_request(retained, None);
        // Guard live here; drop at scope end to unpin.
    }

    for idx in 1..=(MAX_TRACKED_PRIORITY_REQUESTS as u64 + 16) {
        state.register_server_request(idx * 4, None);
    }

    assert_eq!(state.latest_priority_for_request(retained), None);
}

#[tokio::test]
async fn all_active_history_never_loops_and_stays_pinned() {
    let state = PeerControlState::default();
    let over = MAX_TRACKED_PRIORITY_REQUESTS as u64 + 16;
    let mut guards = Vec::with_capacity(over as usize);
    for idx in 0..over {
        let stream_id = idx * 4;
        let (_, guard) = state.register_server_request(stream_id, None);
        guards.push(guard);
    }

    // Every tracked id is active; tracking temporarily exceeds the cap without
    // evicting any pinned history.
    assert_eq!(state.tracked_priority_count(), over as usize);
    for idx in 0..over {
        assert!(
            state.latest_priority_for_request(idx * 4).is_some(),
            "pinned history for stream {} must survive",
            idx * 4
        );
    }

    // Dropping all guards without another request trims overflow synchronously
    // until exactly the cap remains.
    drop(guards);
    assert_eq!(
        state.tracked_priority_count(),
        MAX_TRACKED_PRIORITY_REQUESTS
    );
}
