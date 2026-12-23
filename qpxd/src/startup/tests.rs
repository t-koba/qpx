use super::*;
use qpx_core::config::load_configs_with_sources;
use std::collections::HashSet;
use tokio::runtime::RuntimeFlavor;

#[cfg(unix)]
#[test]
fn fsevents_rebuilds_only_when_retiring_registrations() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    std::fs::create_dir(&a)?;
    std::fs::create_dir(&b)?;
    let both = WatchPlan::sources(&[a.join("config"), b.join("set")]);
    let mut active = Registrations::from([(b.clone(), directory_identity(&b))]);
    assert!(!both.needs_new_stream(&active));
    active.insert(a.clone(), directory_identity(&a));
    assert!(!both.needs_new_stream(&active));
    assert!(WatchPlan::sources(&[b.join("set")]).needs_new_stream(&active));
    std::fs::remove_dir(&a)?;
    std::os::unix::fs::symlink(&b, &a)?;
    assert!(both.needs_new_stream(&active));
    assert!(WatchPlan::sources(&[b.join("set")]).needs_new_stream(&active));
    Ok(())
}

#[cfg(unix)]
#[test]
fn refresh_changes_only_stale_and_new_registrations() -> Result<()> {
    use std::fs;
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let link = root.join("current");
    let old = root.join("old");
    let new = root.join("new");
    fs::create_dir(&old)?;
    fs::create_dir(&new)?;
    std::os::unix::fs::symlink(&old, &link)?;
    let mut active = Registrations::new();
    let mut refresh = |name: &str| {
        let mut changes = Vec::new();
        let mut plan = WatchPlan::sources(&[root.join(name)]);
        plan.add_source(link.join("set"));
        plan.refresh(&mut active, |dir, add| {
            changes.push((dir.to_owned(), add));
            Ok(())
        })?;
        Ok::<_, anyhow::Error>(changes)
    };
    assert_eq!(refresh("config")?.len(), 3);
    assert!(refresh("other")?.is_empty());
    fs::remove_file(&link)?;
    std::os::unix::fs::symlink(&new, &link)?;
    let changes = refresh("other")?;
    assert_eq!(changes.len(), 4);
    assert_eq!(
        HashSet::from_iter(changes),
        HashSet::from([
            (old, false),
            (new, true),
            (link.clone(), false),
            (link.clone(), true)
        ])
    );
    assert!(refresh("other")?.is_empty());
    Ok(())
}

const EDGE: &str = "edges: [{kind: forward, name: test, listen: '127.0.0.1:18080', default_action: {type: direct}}]";

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reload_rechecks_new_include_after_watch_install() -> Result<()> {
    use qpx_core::config::load_configs_tracking_sources;
    use std::fs;
    use tokio::time::{Duration, timeout};

    for initially_valid in [false, true] {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root.yaml");
        let paths = std::slice::from_ref(&root);
        let one = temp.path().join("a/one.yaml");
        let two = temp.path().join("b/two.yaml");
        for file in [&one, &two] {
            fs::create_dir(file.parent().unwrap())?;
        }
        if initially_valid {
            fs::write(&one, "{}")?;
            fs::write(&two, EDGE)?;
        }
        fs::write(&root, EDGE)?;
        let (config, sources) = load_configs_with_sources(paths)?;
        let mut active = ActiveWatches::new(&config, sources)?;
        fs::write(&root, "include: [a/one.yaml, b/two.yaml]")?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;

        let load = |sources: &mut Vec<PathBuf>| load_configs_tracking_sources(paths, sources);
        assert!(
            active
                .load_reload(&config, |sources| {
                    let result = load(sources);
                    assert_eq!(result.is_ok(), initially_valid);
                    result
                })
                .is_none()
        );
        // Change each newly discovered file before the next watch refresh.
        if initially_valid {
            fs::write(&two, "[")?;
        } else {
            fs::write(&one, "{}")?;
            assert!(
                active
                    .load_reload(&config, |sources| {
                        let result = load(sources);
                        assert!(result.is_err());
                        result
                    })
                    .is_none()
            );
            fs::write(&two, EDGE)?;
        }
        let loaded = active.load_reload(&config, load).expect("stable sources");
        assert_eq!(loaded.is_ok(), !initially_valid);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn config_directory_swap_tracks_missing_target_and_repair() -> Result<()> {
    use std::{fs, os::unix::fs::symlink};
    use tokio::time::{Duration, timeout};

    use qpx_core::config::load_configs_tracking_sources;

    for path in ["current/edge.yaml", "root.yaml", "current/root.yaml"] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        fs::create_dir(dir.join("old"))?;
        fs::write(dir.join("old/edge.yaml"), EDGE)?;
        symlink("old", dir.join("current"))?;
        let root = dir.join(path);
        let relative = path == "current/root.yaml";
        if relative {
            fs::create_dir(dir.join("new"))?;
            for generation in ["old", "new"] {
                fs::write(
                    dir.join(generation).join("root.yaml"),
                    "include: [edge.yaml]",
                )?;
            }
        } else if path == "root.yaml" {
            fs::write(&root, "include: [current/edge.yaml]")?;
        }
        let paths = &[root];
        let (config, sources) = load_configs_with_sources(paths)?;
        let mut active = ActiveWatches::new(&config, sources)?;
        symlink("new", dir.join("staged"))?;
        fs::rename(dir.join("staged"), dir.join("current"))?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        active.refresh(&config);
        let reject = |active: &mut ActiveWatches| {
            assert!(load_configs_tracking_sources(paths, &mut active.attempted).is_err());
            active.finish_reload(&config, false);
        };
        reject(&mut active);
        let repaired = dir.join("new/edge.yaml");
        if relative {
            // Only the failed load visited new/edge.yaml. Its creation and
            // subsequent repairs must wake the watcher without a root edit.
            for invalid in ["[", "edges: []"] {
                fs::write(&repaired, invalid)?;
                timeout(Duration::from_secs(2), active.watcher.recv()).await??;
                reject(&mut active);
            }
        } else {
            fs::create_dir(dir.join("new"))?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;
            reject(&mut active);
        }
        fs::write(&repaired, EDGE)?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        let updated = load_configs_tracking_sources(paths, &mut active.attempted)?;
        active.finish_reload(&updated, true);
        fs::write(dir.join("old/edge.yaml"), "stale")?;
        assert!(
            timeout(Duration::from_millis(20), active.watcher.recv())
                .await
                .is_err()
        );
        fs::write(repaired, format!("{EDGE}\n"))?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
    }
    Ok(())
}

#[tokio::test]
async fn initial_cli_watches_match_loaded_config() -> Result<()> {
    use std::fs;

    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let root = dir.join("root.yaml");
    let include = dir.join("security.yaml");
    let set = dir.join("domains.txt");
    fs::write(&set, "example.org\n")?;
    fs::write(
        &include,
        format!(
            r#"security:
  named_sets:
  - name: domains
    type: domain
    file: {:?}
"#,
            set
        ),
    )?;
    fs::write(&root, format!("include: [security.yaml]\n{EDGE}"))?;

    let (config, sources) = load_configs_with_sources(std::slice::from_ref(&root))?;
    fs::write(&root, EDGE)?;
    let watcher = ActiveWatches::new(&config, sources)?.watcher;
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        **watcher.sources.load(),
        HashSet::from([root, include, set])
    );
    #[cfg(target_os = "linux")]
    {
        let mut watcher = watcher;
        for path in [root, include, set] {
            fs::write(path, "changed")?;
            tokio::time::timeout(std::time::Duration::from_secs(2), watcher.recv()).await??;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_config(entry: &std::path::Path) -> Result<ProxyConfig> {
    serde_json::from_value(serde_json::json!({
        "edges": [],
        "security": {"named_sets": [{"name": "domains", "type": "domain", "file": entry}]}
    }))
    .map_err(Into::into)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn intermediate_link_watch_is_optional_unless_also_a_config_source() -> Result<()> {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let middle = dir.join("middle");
    let entry = dir.join("set");
    let target = dir.join("final/set");
    fs::create_dir(&middle)?;
    fs::create_dir(dir.join("final"))?;
    fs::write(&target, "example.org")?;
    symlink("../final/set", middle.join("link"))?;
    symlink("middle/link", &entry)?;
    fs::set_permissions(&middle, fs::Permissions::from_mode(0o111))?;
    assert_eq!(fs::read_to_string(&entry)?, "example.org");
    let config = set_config(&entry)?;
    let mut active = ActiveWatches::new(&config, vec![])?;
    if fs::read_dir(&middle).is_err() {
        assert!(ActiveWatches::new(&config, vec![middle.join("link")]).is_err());
    }
    fs::set_permissions(&middle, fs::Permissions::from_mode(0o700))?;
    fs::write(target, "example.net")?;
    tokio::time::timeout(std::time::Duration::from_secs(2), active.watcher.recv()).await??;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn named_set_follows_directory_link_rotations_and_missing_leaf() -> Result<()> {
    use std::{fs, os::unix::fs::symlink};
    use tokio::time::{Duration, timeout};
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let entry = dir.join("set");
    let current = dir.join("current");
    let staged = dir.join("staged");
    symlink("current/set", &entry)?;
    symlink("first", &current)?;
    fs::create_dir(dir.join("first"))?;
    let mut old = dir.join("first/set");
    fs::write(&old, "example.org")?;
    let config = set_config(&entry)?;
    let mut active = ActiveWatches::new(&config, vec![])?;
    for generation in ["second", "third"] {
        fs::create_dir(dir.join(generation))?;
        symlink(generation, &staged)?;
        fs::rename(&staged, &current)?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        active.refresh(&config);
        fs::write(old, "ignored")?;
        assert!(
            timeout(Duration::from_millis(20), active.watcher.recv())
                .await
                .is_err()
        );
        old = dir.join(generation).join("set");
        fs::write(&old, "example.net")?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn named_set_watches_follow_atomic_symlink_replacement() -> Result<()> {
    use std::{fs, os::unix::fs::symlink};
    use tokio::time::{Duration, timeout};

    let temp = tempfile::tempdir()?;
    let dir = temp.path().canonicalize()?;
    let entry = dir.join("domains.txt ");
    let staged = dir.join("staged");
    let old = dir.join("old");
    let new = dir.join("new");
    fs::write(&old, "example.org")?;
    fs::write(&new, "example.net")?;
    symlink(&old, &entry)?;
    symlink(&new, &staged)?;
    let config = set_config(&entry)?;
    let mut active = ActiveWatches::new(&config, vec![])?;
    fs::rename(&staged, &entry)?;
    timeout(Duration::from_secs(2), active.watcher.recv()).await??;
    active.refresh(&config);
    fs::write(old, "example.com")?;
    assert!(
        timeout(Duration::from_millis(20), active.watcher.recv())
            .await
            .is_err()
    );
    fs::write(new, "example.com")?;
    timeout(Duration::from_secs(2), active.watcher.recv()).await??;

    // A dangling configured parent must not become a mandatory watch.
    let current = dir.join("current");
    symlink("next", &current)?;
    let mut direct = ActiveWatches::new(&set_config(&current.join("set"))?, vec![])?;

    symlink("next/set", &staged)?;
    fs::rename(&staged, &entry)?;
    timeout(Duration::from_secs(2), active.watcher.recv()).await??;
    active.refresh(&config);
    assert!(!entry.try_exists()?);
    fs::create_dir(&staged)?;
    fs::write(staged.join("set"), "example.org")?;
    assert!(
        timeout(Duration::from_millis(20), active.watcher.recv())
            .await
            .is_err()
    );
    fs::rename(staged, dir.join("next"))?;
    timeout(Duration::from_secs(2), direct.watcher.recv()).await??;
    timeout(Duration::from_secs(2), active.watcher.recv()).await??;
    active.refresh(&config);
    fs::write(entry, "example.net")?;
    timeout(Duration::from_secs(2), active.watcher.recv()).await??;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn refreshed_watches_filter_entries_and_observe_close_write() -> Result<()> {
    use std::fs;
    use tokio::time::{Duration, timeout};

    let temp = tempfile::tempdir()?;
    let old = temp.path().join("config");
    let dir = temp.path().join("next");
    fs::create_dir(&dir)?;
    let current = dir.join("config");
    let file = fs::File::create(&current)?;
    let mut watcher = ConfigWatcher::new()?;
    watcher.watch(WatchPlan::sources(std::slice::from_ref(&old)))?;
    fs::write(old, "stale")?;
    watcher.watch(WatchPlan::sources(std::slice::from_ref(&current)))?;
    fs::write(dir.join("config.bak"), "unrelated")?;
    fs::read(current)?;
    assert!(
        timeout(Duration::from_millis(20), watcher.recv())
            .await
            .is_err()
    );
    drop(file);
    timeout(Duration::from_secs(2), watcher.recv()).await??;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn queued_config_burst_triggers_one_reload_then_accepts_new_edits() -> Result<()> {
    use tokio::time::{Duration, timeout};

    let temp = tempfile::tempdir()?;
    let files: Vec<_> = (0..64)
        .map(|i| temp.path().join(format!("{i}.yaml")))
        .collect();
    let mut watcher = ConfigWatcher::new()?;
    watcher.watch(WatchPlan::sources(&files))?;
    // CREATE, MODIFY and CLOSE_WRITE at 32 bytes each exceed 4096 bytes.
    for file in &files {
        std::fs::write(file, "first")?;
    }
    timeout(Duration::from_secs(2), watcher.recv()).await??;
    assert!(
        timeout(Duration::from_millis(20), watcher.recv())
            .await
            .is_err()
    );
    std::fs::write(&files[0], "next")?;
    timeout(Duration::from_secs(2), watcher.recv()).await??;
    Ok(())
}

#[test]
fn single_worker_uses_multi_thread_scheduler() {
    let runtime = build_runtime(1, 4).expect("build single-worker runtime");

    assert_eq!(
        runtime.handle().runtime_flavor(),
        RuntimeFlavor::MultiThread
    );
}

#[test]
fn multiple_workers_use_multi_thread_scheduler() {
    let runtime = build_runtime(2, 4).expect("build multi-worker runtime");

    assert_eq!(
        runtime.handle().runtime_flavor(),
        RuntimeFlavor::MultiThread
    );
}
