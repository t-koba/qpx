use crate::reverse::transport::request_template::*;
use std::sync::atomic::{AtomicU64, Ordering};

static GUARD_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A plain temp file for guard tests. Secure spool creation is
/// owner-permission based and unavailable on some platforms; the guard
/// itself only needs a path and a handle.
fn plain_guarded_file(tag: &str) -> (std::path::PathBuf, SpoolFile<TokioFile>) {
    let id = GUARD_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "qpx-spool-guard-test-{}-{tag}-{id}",
        std::process::id()
    ));
    std::fs::write(&path, b"guarded").expect("test file");
    let handle = TokioFile::from_std(
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open the test file"),
    );
    (
        path.clone(),
        SpoolFile::new(handle, path, "request", "retry_template"),
    )
}

#[test]
fn spool_guard_unlinks_on_drop() {
    let (path, guard) = plain_guarded_file("drop");
    assert!(path.exists());
    drop(guard);
    assert!(!path.exists());
}

#[test]
fn completed_template_keeps_unlink_on_drop() {
    let (path, guard) = plain_guarded_file("transfer");
    let template = SpooledTemplateFile { guard };
    assert!(path.exists());
    drop(template);
    assert!(!path.exists());
}

#[cfg(unix)]
fn retry_template_spool_files() -> std::collections::BTreeSet<std::path::PathBuf> {
    std::fs::read_dir(std::env::temp_dir())
        .expect("temp dir is readable")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("qpx-retry-template-"))
        })
        .collect()
}

#[tokio::test]
#[cfg(unix)]
async fn failed_recording_leaves_no_spool_file() {
    let before = retry_template_spool_files();
    {
        let mut recorder = TemplateBodyRecorder::new(RETRY_TEMPLATE_MEMORY_BYTES + 1024);
        recorder
            .record_chunk(&Bytes::from(vec![0u8; RETRY_TEMPLATE_MEMORY_BYTES + 1]))
            .await
            .expect("first chunk spools");
        recorder
            .record_chunk(&Bytes::from(vec![0u8; 2048]))
            .await
            .expect_err("second chunk exceeds the limit");
    }
    let leaked: Vec<_> = retry_template_spool_files()
        .difference(&before)
        .cloned()
        .collect();
    assert!(leaked.is_empty(), "spool files left behind: {leaked:?}");
}
