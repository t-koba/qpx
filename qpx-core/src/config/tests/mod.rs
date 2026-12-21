use super::*;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, path::PathBuf};

fn unique_tmp_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut dir = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.push(format!(
        "qpx-config-test-{}-{}-{}",
        std::process::id(),
        nanos,
        seq
    ));
    dir
}

fn write_config(path: &PathBuf, input: &str) -> std::io::Result<()> {
    fs::write(path, input)
}

/// The forward edge shared by config documents that only need a valid edge.
const FORWARD_EDGE: &str = "\
edges:
- kind: forward
  name: forward
  listen: 127.0.0.1:18080
  default_action:
    type: direct";

/// Writes `yaml` into a fresh temporary directory, loads it and removes the
/// directory again.
fn load_yaml(name: &str, yaml: &str) -> Result<Config, ConfigLoadError> {
    let dir = unique_tmp_dir();
    fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join(name);
    write_config(&path, yaml).expect("write");
    let loaded = load_config(&path);
    fs::remove_dir_all(&dir).ok();
    loaded
}

/// Every case must fail to load with a message containing `expected`.
fn assert_rejected(cases: impl IntoIterator<Item = (&'static str, String, &'static str)>) {
    for (name, yaml, expected) in cases {
        let err = load_yaml(&format!("{name}.yaml"), &yaml).expect_err(name);
        assert!(
            err.to_string().contains(expected),
            "{name}: unexpected error: {err}"
        );
    }
}

mod browser_policy_tests;
mod capture_tests;
mod cors_tests;
mod http_module_tests;
mod load_merge_tests;
mod observability_tests;
mod reverse_tests;
mod runtime_resolution_tests;
mod sample_config_tests;
mod schema_tests;
mod streaming_limits_tests;
mod validation_tests;
