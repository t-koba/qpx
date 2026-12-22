// `LogOutputConfig` and `build_log_sink` serve only the `#[cfg(unix)]`
// symlink tests below; gating the imports identically keeps `-D warnings`
// green on Windows where those tests compile out.
#[cfg(unix)]
use super::{LogOutputConfig, build_log_sink};
use super::{RotationCleanup, cleanup_old_logs, is_daily_suffix, is_rotation_suffix};
use std::sync::atomic::{AtomicU64, Ordering};

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn probe_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qpx-rotation-{name}-{}-{}",
        std::process::id(),
        PROBE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear probe dir");
    }
    std::fs::create_dir_all(&dir).expect("create probe dir");
    // Canonicalize so the probe never sits under a symlinked ancestor
    // (e.g. macOS $TMPDIR via /var, or /tmp via /private/tmp), which the
    // product's private-dir enforcement correctly rejects.
    std::fs::canonicalize(&dir).expect("canonicalize probe dir")
}

fn write_file(dir: &std::path::Path, name: &str, contents: &str) {
    std::fs::write(dir.join(name), contents).expect("write probe file");
}

fn cleanup_for(dir: &std::path::Path, rotation: &str, keep: usize) -> RotationCleanup {
    RotationCleanup {
        dir: dir.to_path_buf(),
        base_name: "access.log".to_string(),
        rotation: rotation.to_string(),
        keep,
    }
}

#[test]
fn rotation_suffix_validation_matches_emitted_formats() {
    assert!(is_rotation_suffix("daily", "2026-10-12"));
    assert!(is_rotation_suffix("hourly", "2026-10-12-09"));
    assert!(!is_rotation_suffix("daily", "0-unrelated"));
    assert!(!is_rotation_suffix("daily", "2026-10-12-09"));
    assert!(!is_rotation_suffix("hourly", "2026-10-12"));
    assert!(!is_rotation_suffix("daily", "2026-13-40"));
    assert!(!is_rotation_suffix("hourly", "2026-10-12-24"));
    assert!(!is_rotation_suffix("minutely", "2026-10-12"));
    assert!(!is_rotation_suffix("bogus", "2026-10-12"));
}

#[test]
fn rotation_cleanup_spares_unrelated_prefix_files() {
    let dir = probe_dir("cleanup");
    write_file(&dir, "access.log.0-unrelated", "operator notes");
    write_file(&dir, "access.log.2026-10-11", "old");
    write_file(&dir, "access.log.2026-10-12", "new");
    cleanup_old_logs(&cleanup_for(&dir, "daily", 1));
    assert!(
        dir.join("access.log.0-unrelated").exists(),
        "unrelated same-prefix file must survive retention"
    );
    assert!(
        dir.join("access.log.2026-10-12").exists(),
        "newest valid rotation output must survive"
    );
    assert!(
        !dir.join("access.log.2026-10-11").exists(),
        "oldest valid rotation output beyond keep must be evicted"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn daily_suffix_validates_calendar_days() {
    for suffix in ["2024-02-29", "2000-02-29", "2024-04-30", "2026-12-31"] {
        assert!(is_daily_suffix(suffix), "{suffix} should be valid");
    }
    for suffix in [
        "2023-02-29",
        "2100-02-29",
        "0000-01-01",
        "2026-00-10",
        "2026-13-01",
        "2026-01-00",
        "2026-04-31",
        "2026-11-31",
    ] {
        assert!(!is_daily_suffix(suffix), "{suffix} should be invalid");
    }
}

#[test]
fn rotation_cleanup_ignores_impossible_calendar_dates() {
    let dir = probe_dir("cleanup-impossible-date");
    write_file(&dir, "access.log.2026-11-29", "old");
    write_file(&dir, "access.log.2026-11-30", "new");
    write_file(&dir, "access.log.2026-11-31", "not a rotation output");
    cleanup_old_logs(&cleanup_for(&dir, "daily", 1));
    assert!(
        dir.join("access.log.2026-11-30").exists(),
        "newest valid rotation output must survive"
    );
    assert!(
        dir.join("access.log.2026-11-31").exists(),
        "impossible date must not occupy a retention slot"
    );
    assert!(
        !dir.join("access.log.2026-11-29").exists(),
        "oldest valid rotation output beyond keep must be evicted"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rotation_cleanup_fails_closed_on_unknown_modes() {
    let dir = probe_dir("cleanup-unknown");
    write_file(&dir, "access.log.2026-10-11", "old");
    write_file(&dir, "access.log.2026-10-12", "new");
    cleanup_old_logs(&cleanup_for(&dir, "bogus", 1));
    assert!(dir.join("access.log.2026-10-11").exists());
    assert!(dir.join("access.log.2026-10-12").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn rotation_cleanup_leaves_symlinks_untouched() {
    let dir = probe_dir("cleanup-links");
    let outside = probe_dir("cleanup-links-outside");
    let target = outside.join("victim.txt");
    std::fs::write(&target, "original").expect("write outside target");
    write_file(&dir, "access.log.2026-10-11", "old");
    write_file(&dir, "access.log.2026-10-12", "new");
    std::os::unix::fs::symlink(&target, dir.join("access.log.2026-10-10"))
        .expect("plant probe symlink");
    cleanup_old_logs(&cleanup_for(&dir, "daily", 1));
    // The planted link is neither deleted nor allowed to displace real logs.
    assert!(
        std::fs::symlink_metadata(dir.join("access.log.2026-10-10"))
            .expect("metadata")
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_to_string(&target).expect("read"), "original");
    assert!(dir.join("access.log.2026-10-12").exists());
    assert!(!dir.join("access.log.2026-10-11").exists());
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&outside).ok();
}

#[cfg(unix)]
#[test]
fn log_sink_rejects_symlinked_rotation_targets() {
    use std::io::Write as _;

    for rotation in ["daily", "hourly"] {
        let dir = probe_dir(rotation);
        let outside = probe_dir(&format!("{rotation}-outside"));
        let target = outside.join("victim.txt");
        std::fs::write(&target, "original").expect("write outside target");
        // Create the real current rotation file through the library's own
        // appender, so the probe tracks the exact emitted filename.
        let mut appender = match rotation {
            "hourly" => tracing_appender::rolling::hourly(&dir, "access.log"),
            _ => tracing_appender::rolling::daily(&dir, "access.log"),
        };
        writeln!(appender, "probe").expect("write current rotation file");
        let current = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_str().expect("utf8").to_string())
            .find(|name| {
                name.starts_with("access.log.")
                    && is_rotation_suffix(rotation, &name["access.log.".len()..])
            })
            .expect("current rotation file exists");
        // Sanity: without a symlink, init succeeds.
        let config = LogOutputConfig {
            enabled: true,
            path: Some(dir.join("access.log").to_string_lossy().into_owned()),
            format: "combined".to_string(),
            rotation: rotation.to_string(),
            rotation_count: 7,
        };
        assert!(build_log_sink(&config, "test").is_ok());
        // Replace the actual rotation target with a symlink escape.
        std::fs::remove_file(dir.join(&current)).expect("remove current file");
        std::os::unix::fs::symlink(&target, dir.join(&current)).expect("plant symlink");
        let err = match build_log_sink(&config, "test") {
            Ok(_) => panic!("symlinked rotation target must fail init"),
            Err(err) => err,
        };
        assert!(
            format!("{err:#}").contains("symlink"),
            "unexpected error for {rotation}: {err:#}"
        );
        assert_eq!(std::fs::read_to_string(&target).expect("read"), "original");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }
}
