use super::*;
use tempfile::NamedTempFile;

#[cfg(unix)]
#[test]
fn default_shm_dir_uses_private_user_scoped_path() {
    let dir = ShmRingBuffer::default_shm_dir();
    assert!(!dir.starts_with(std::env::temp_dir().join("qpx")));
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        assert_eq!(dir, PathBuf::from(runtime_dir));
    } else {
        let dir_text = dir.to_string_lossy();
        assert!(dir_text.contains("/.qpx/run") || dir_text.contains("/qpx-"));
    }
}

#[cfg(unix)]
#[test]
fn test_shm_ring_buffer() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let path = temp_file.path();

    let mut ring = ShmRingBuffer::create_or_open(path, 1024)?;

    assert_eq!(ring.try_pop()?, None);

    let msg1 = b"Hello, world!";
    assert!(ring.try_push(msg1)?);

    let msg2 = b"Another message";
    assert!(ring.try_push(msg2)?);

    let mut out = Vec::with_capacity(64);
    assert!(ring.try_pop_into(&mut out)?);
    assert_eq!(out.as_slice(), msg1.as_slice());
    assert!(ring.try_pop_into(&mut out)?);
    assert_eq!(out.as_slice(), msg2.as_slice());
    assert!(!ring.try_pop_into(&mut out)?);
    assert_eq!(ring.try_pop()?, None);

    Ok(())
}

#[cfg(unix)]
#[test]
fn test_shm_ring_buffer_wrap() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let path = temp_file.path();

    let mut ring = ShmRingBuffer::create_or_open(path, HEADER_SIZE + 20)?;

    let msg1 = b"0123456789"; // 10 bytes + 4 = 14
    assert!(ring.try_push(msg1)?);

    assert_eq!(ring.try_pop()?.as_deref(), Some(msg1.as_slice()));

    // Buffer capacity is 20. Read and Write indices should both be 14 now.
    // Let's write another 10-byte message (costs 14 bytes). It will wrap.
    let msg2 = b"ABCDEFGHIJ";
    assert!(ring.try_push(msg2)?);

    assert_eq!(ring.try_pop()?.as_deref(), Some(msg2.as_slice()));

    Ok(())
}

#[cfg(unix)]
#[test]
fn shm_ring_rejects_message_that_fills_entire_capacity() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let mut ring = ShmRingBuffer::create_or_open(temp_file.path(), HEADER_SIZE + 20)?;

    assert_eq!(ring.max_msg_bytes().load(Ordering::Relaxed), 15);

    let msg = b"0123456789ABCDE"; // 15 bytes + 4 = 19
    assert!(ring.try_push(msg)?);
    assert_eq!(ring.try_pop()?.as_deref(), Some(msg.as_slice()));

    // A legacy header can advertise more than the ring can actually hold.
    ring.max_msg_bytes().store(20, Ordering::Relaxed);
    let result = ring.try_push(&[0; 16]);
    assert!(result.is_err(), "expected an error, got {result:?}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn shm_ring_wait_for_space_rejects_message_that_fills_entire_capacity() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let ring = ShmRingBuffer::create_or_open(temp_file.path(), HEADER_SIZE + 20)?;
    ring.max_msg_bytes().store(20, Ordering::Relaxed);

    let result = tokio::time::timeout(Duration::from_millis(50), ring.wait_for_space(16)).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "expected an immediate error, got {result:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn test_shm_ring_buffer_vectored_push() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let path = temp_file.path();
    let mut ring = ShmRingBuffer::create_or_open(path, 1024)?;

    assert!(ring.try_push_vectored(&[b"head", b"-", b"payload"])?);
    let mut out = Vec::new();
    assert!(ring.try_pop_into(&mut out)?);
    assert_eq!(out.as_slice(), b"head-payload");

    Ok(())
}

#[cfg(unix)]
#[test]
fn shm_ring_rejects_existing_hardlinked_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("capture.shm");
    let other = dir.path().join("capture.link");
    File::create(&path)?;
    fs::hard_link(&path, &other)?;

    let err = match ShmRingBuffer::create_or_open(&path, 1024) {
        Ok(_) => panic!("hardlinked SHM file must be rejected"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("exactly one hard link"),
        "unexpected error: {err}"
    );
    Ok(())
}

#[cfg(not(unix))]
#[test]
fn shm_ring_buffer_fails_closed_without_owner_only_file_permissions() {
    let temp_file = NamedTempFile::new().expect("temp file");
    let err = match ShmRingBuffer::create_or_open(temp_file.path(), 1024) {
        Ok(_) => panic!("non-Unix SHM file creation must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("owner-only file permissions"),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn shm_ring_push_wakes_consumer_registered_during_drain() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let mut ring = ShmRingBuffer::create_or_open(temp_file.path(), 1024)?;
    ring.unlink_doorbells()?;

    assert!(ring.try_push(b"first")?);
    // This state can arise if the consumer drains a message after a producer
    // snapshots a nonempty ring, then registers before that producer publishes.
    ring.consumer_waiting().store(1, Ordering::Release);
    assert!(ring.try_push(b"second")?);

    tokio::time::timeout(Duration::from_millis(100), ring.data_doorbell.wait())
        .await
        .map_err(|_| anyhow!("producer did not wake the registered consumer"))??;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn shm_ring_wait_for_data_rechecks_after_missed_doorbell() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let mut producer = ShmRingBuffer::create_or_open(temp_file.path(), 1024)?;
    let mut consumer = ShmRingBuffer::create_or_open(temp_file.path(), 1024)?;
    producer.unlink_doorbells()?;

    let mut wait = Box::pin(consumer.wait_for_data());
    tokio::select! {
        biased;
        result = &mut wait => panic!("empty-ring wait completed unexpectedly: {result:?}"),
        _ = sleep(Duration::from_millis(1)) => {}
    }
    assert_eq!(producer.consumer_waiting().load(Ordering::Acquire), 1);

    // Simulate a lost doorbell by clearing its waiter flag before publishing.
    // The ring state, not the notification, must eventually release the waiter.
    producer.consumer_waiting().store(0, Ordering::Release);
    assert!(producer.try_push(b"payload")?);
    timeout(Duration::from_millis(250), &mut wait)
        .await
        .map_err(|_| anyhow!("data wait did not recheck the ring predicate"))??;
    drop(wait);
    assert_eq!(consumer.try_pop()?.as_deref(), Some(b"payload".as_slice()));
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn shm_ring_wait_for_space_rechecks_after_missed_doorbell() -> Result<()> {
    let temp_file = NamedTempFile::new()?;
    let mut producer = ShmRingBuffer::create_or_open(temp_file.path(), 1024)?;
    let mut consumer = ShmRingBuffer::create_or_open(temp_file.path(), 1024)?;
    producer.unlink_doorbells()?;

    let existing = vec![0; 900];
    assert!(producer.try_push(&existing)?);
    let mut wait = Box::pin(producer.wait_for_space(100));
    tokio::select! {
        biased;
        result = &mut wait => panic!("full-ring wait completed unexpectedly: {result:?}"),
        _ = sleep(Duration::from_millis(1)) => {}
    }
    assert_eq!(consumer.producer_waiting().load(Ordering::Acquire), 1);

    // Simulate a lost doorbell while freeing enough space for the waiter.
    consumer.producer_waiting().store(0, Ordering::Release);
    assert_eq!(consumer.try_pop()?.as_deref(), Some(existing.as_slice()));
    timeout(Duration::from_millis(250), &mut wait)
        .await
        .map_err(|_| anyhow!("space wait did not recheck the ring predicate"))??;
    drop(wait);
    assert!(producer.try_push(&[1; 100])?);
    Ok(())
}
