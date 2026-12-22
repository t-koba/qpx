use super::*;

#[tokio::test]
async fn validated_input_keeps_small_leftover_without_creating_a_spool() {
    let (stdout_tx, mut stdout_rx) = mpsc::channel(1);
    let (stdin_tx, stdin_rx) = oneshot::channel();
    stdin_tx.send(StdinReadOutcome::Complete).unwrap();
    stdout_tx
        .send(Bytes::from_static(b"Status: 200\r\n\r\nready"))
        .await
        .unwrap();
    let mut prepared = prepare_response(&mut stdout_rx, stdin_rx, 5, b"invalid")
        .await
        .ok()
        .expect("prepare response");
    assert!(prepared.staged.is_none());
    assert!(prepared.next_staged_chunk().await.unwrap().is_none());
    assert_eq!(prepared.body_leftover, b"ready"[..]);
}

#[tokio::test]
async fn stages_bounded_output_until_validation_then_replays_in_order() {
    let (stdout_tx, mut stdout_rx) = mpsc::channel(1);
    let (stdin_tx, stdin_rx) = oneshot::channel();
    let producer = tokio::spawn(async move {
        stdout_tx
            .send(Bytes::from_static(b"Status: 202\r\n\r\nfirst"))
            .await
            .unwrap();
        stdout_tx.send(Bytes::from_static(b"second")).await.unwrap();
        stdout_tx.send(Bytes::from_static(b"third")).await.unwrap();
        // Sending beyond channel capacity must finish before input validates.
        stdin_tx.send(StdinReadOutcome::Complete).unwrap();
    });
    let mut prepared = prepare_response(&mut stdout_rx, stdin_rx, 16, b"invalid")
        .await
        .ok()
        .expect("prepare response");
    assert_eq!(prepared.meta.status, 202);
    let mut body = Vec::new();
    while let Some(chunk) = prepared.next_staged_chunk().await.unwrap() {
        assert!(chunk.len() <= 6, "replay must not merge executor chunks");
        body.extend_from_slice(&chunk);
    }
    while let Some(chunk) = stdout_rx.recv().await {
        body.extend_from_slice(&chunk);
    }
    assert_eq!(body, b"firstsecondthird");
    producer.await.unwrap();
}

#[tokio::test]
async fn staging_limit_fails_before_commit() {
    let (stdout_tx, mut stdout_rx) = mpsc::channel(1);
    let (_stdin_tx, stdin_rx) = oneshot::channel();
    stdout_tx
        .send(Bytes::from_static(b"Status: 200\r\n\r\n1234"))
        .await
        .unwrap();
    let response = prepare_response(&mut stdout_rx, stdin_rx, 3, b"invalid")
        .await
        .err()
        .expect("staging must not exceed backend limit");
    assert_eq!(response.status, 502);
    assert_eq!(response.body, b"bad gateway (CGI output staging failed)");
}

#[tokio::test]
async fn invalid_headers_still_drain_stdout_until_input_is_validated() {
    let (stdout_tx, mut stdout_rx) = mpsc::channel(1);
    let (stdin_tx, stdin_rx) = oneshot::channel();
    let producer = tokio::spawn(async move {
        stdout_tx
            .send(Bytes::from_static(b"invalid header\r\n\r\n"))
            .await
            .unwrap();
        for _ in 0..32 {
            stdout_tx
                .send(Bytes::from_static(b"discard"))
                .await
                .unwrap();
        }
        stdin_tx.send(StdinReadOutcome::Truncated).unwrap();
    });
    let response = timeout(
        Duration::from_secs(2),
        prepare_response(&mut stdout_rx, stdin_rx, 8, b"invalid"),
    )
    .await
    .expect("output must not block validation")
    .err()
    .expect("input must be rejected");
    assert_eq!(response.status, 400);
    assert_eq!(response.body, b"request body truncated");
    producer.await.unwrap();
}
