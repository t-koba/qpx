use super::*;

#[test]
fn history_age_limit_saturates_to_u64_nanos() {
    assert_eq!(duration_as_saturating_nanos(Duration::ZERO), 0);
    assert_eq!(
        duration_as_saturating_nanos(Duration::from_nanos(u64::MAX)),
        u64::MAX
    );
    assert_eq!(
        duration_as_saturating_nanos(Duration::from_secs(u64::MAX)),
        u64::MAX
    );
}

#[test]
fn rotation_preserves_an_existing_capture_file() {
    static TEST_DIR_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "qpxr-rotation-{}-{}",
        std::process::id(),
        TEST_DIR_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    ensure_dir_secure(&dir).expect("secure test dir");
    let now = time::OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
    let existing = dir.join(capture_file_name(now, 1));
    fs::write(&existing, b"previous capture").expect("precreate capture");
    let mut sink = RotatingFileSink {
        dir: dir.clone(),
        rotate_bytes: 1024,
        current_size: 0,
        index: 0,
        file: open_secure_file(&dir.join(".bootstrap.tmp")).expect("bootstrap file"),
        preface: Arc::new(b"preface".to_vec()),
        blocks_since_flush: 0,
    };

    sink.rotate_at(now).expect("rotate");

    assert_eq!(
        fs::read(&existing).expect("existing capture"),
        b"previous capture"
    );
    let next = dir.join(capture_file_name(now, 2));
    assert_eq!(fs::read(&next).expect("new capture"), b"preface");
    assert_eq!(sink.index, 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn capture_file_rotation_handles_u64_overflow() {
    assert!(!should_rotate_capture_file(0, u64::MAX, 1));
    assert!(!should_rotate_capture_file(10, 5, 20));
    assert!(should_rotate_capture_file(10, 11, 20));
    assert!(should_rotate_capture_file(u64::MAX - 1, 8, u64::MAX));
}
