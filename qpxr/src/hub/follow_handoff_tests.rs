use super::*;

fn follow_test_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn follow_test_hub() -> ExporterHub {
    ExporterHub::new(
        None,
        1024,
        1024 * 1024,
        Duration::from_secs(3600),
        Arc::new(Vec::new()),
        1024,
    )
    .expect("hub builds")
}

#[tokio::test]
async fn follow_handoff_skips_snapshot_overlap_exactly_once() {
    let hub = follow_test_hub();
    let now = follow_test_now();
    // FOLLOW order: subscribe before reading history.
    let mut rx = hub.live_tx.subscribe();
    hub.publish_encoded_block(now, Bytes::from_static(b"A"))
        .await;
    let snapshot = hub.history_snapshot().await;
    assert_eq!(snapshot.entries.len(), 1);
    let mut full = snapshot.blocks();
    let boundary = snapshot.into_boundary();
    hub.publish_encoded_block(now, Bytes::from_static(b"B"))
        .await;
    // Drain exactly the two live publications with the FOLLOW skip.
    let mut delivered = Vec::new();
    for _ in 0..2 {
        let block = rx.recv().await.expect("live block");
        if boundary.is_already_sent(block.seq) {
            continue;
        }
        delivered.push(block.bytes);
    }
    assert_eq!(delivered, vec![Bytes::from_static(b"B")]);
    full.extend(delivered);
    assert_eq!(
        full,
        vec![Bytes::from_static(b"A"), Bytes::from_static(b"B")]
    );
}

#[tokio::test]
async fn follow_handoff_keeps_live_blocks_evicted_from_snapshot() {
    let hub = ExporterHub::new(
        None,
        1024,
        1,
        Duration::from_secs(3600),
        Arc::new(Vec::new()),
        1024,
    )
    .expect("hub builds");
    let now = follow_test_now();
    let mut rx = hub.live_tx.subscribe();
    hub.publish_encoded_block(now, Bytes::from_static(b"A"))
        .await;
    hub.publish_encoded_block(now, Bytes::from_static(b"B"))
        .await;
    let snapshot = hub.history_snapshot().await;
    assert_eq!(snapshot.blocks(), vec![Bytes::from_static(b"B")]);
    let boundary = snapshot.into_boundary();

    let mut delivered = Vec::new();
    for _ in 0..2 {
        let block = rx.recv().await.expect("live block");
        if boundary.is_already_sent(block.seq) {
            continue;
        }
        delivered.push(block.bytes);
    }
    assert_eq!(
        delivered,
        vec![Bytes::from_static(b"A")],
        "live block evicted from snapshot must still be delivered"
    );
}

#[tokio::test]
async fn history_snapshot_keeps_sequences_across_timestamp_gap() {
    let hub = ExporterHub::new(
        None,
        1024,
        1024 * 1024,
        Duration::from_secs(1),
        Arc::new(Vec::new()),
        1024,
    )
    .expect("hub builds");
    let now = follow_test_now();
    let stale = now.saturating_sub(2_000_000_000);
    hub.publish_encoded_block(now, Bytes::from_static(b"A"))
        .await;
    hub.publish_encoded_block(stale, Bytes::from_static(b"B"))
        .await;
    hub.publish_encoded_block(now, Bytes::from_static(b"C"))
        .await;

    let snapshot = hub.history_snapshot().await;
    assert_eq!(
        snapshot.blocks(),
        vec![Bytes::from_static(b"A"), Bytes::from_static(b"C")]
    );
    assert_eq!(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        vec![0, 2]
    );
    assert!(
        snapshot
            .entries
            .windows(2)
            .all(|pair| pair[0].seq < pair[1].seq),
        "history snapshot entries must stay ordered by sequence for sublinear FOLLOW lookup"
    );
    let boundary = snapshot.into_boundary();
    assert!(boundary.is_already_sent(0));
    assert!(!boundary.is_already_sent(1));
    assert!(boundary.is_already_sent(2));
    assert!(!boundary.is_past(2));
    assert!(boundary.is_past(3));
}

#[test]
fn snapshot_boundary_skips_nothing_when_empty() {
    let empty = HistorySnapshot {
        entries: Vec::new(),
        published_seq: 0,
    }
    .into_boundary();
    assert!(!empty.is_already_sent(0));
    assert!(!empty.is_past(0));
    assert!(empty.is_past(1));
    let boundary = HistorySnapshot {
        entries: vec![SequencedBlock {
            seq: 7,
            bytes: Bytes::from_static(b"G"),
        }],
        published_seq: 7,
    }
    .into_boundary();
    assert!(!boundary.is_already_sent(6));
    assert!(boundary.is_already_sent(7));
    assert!(!boundary.is_already_sent(8));
    assert!(!boundary.is_past(7));
    assert!(boundary.is_past(8));
}
