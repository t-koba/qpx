use super::*;

fn test_now_unix_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[tokio::test]
async fn history_snapshot_expires_idle_blocks_by_age() {
    let hub = ExporterHub::new(
        None,
        1024,
        1024 * 1024,
        Duration::from_millis(1),
        Arc::new(Vec::new()),
        1024,
    )
    .expect("hub builds");
    hub.publish_encoded_block(test_now_unix_nanos(), Bytes::from_static(b"block"))
        .await;
    assert_eq!(hub.history_snapshot().await.entries.len(), 1);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        hub.history_snapshot().await.entries.is_empty(),
        "idle history must age out of snapshots"
    );
}
