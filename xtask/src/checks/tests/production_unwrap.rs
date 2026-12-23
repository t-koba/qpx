use super::*;

#[test]
fn production_unwrap_ratchet_flags_new_and_raised_sites() {
    let baseline = BTreeMap::from([(unwrap_key("a.rs", "f", "expect"), 2usize)]);
    let actual = BTreeMap::from([
        (unwrap_key("a.rs", "f", "expect"), 3usize),
        (unwrap_key("b.rs", "g", "unwrap"), 1usize),
    ]);
    let (added, stale) = ratchet_differences(&actual, &baseline);
    assert_eq!(added.len(), 2);
    assert!(stale.is_empty());
}

#[test]
fn production_unwrap_ratchet_scans_every_workspace_member() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "qpx-xtask-member-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let source = root.join("sample-member/src");
    fs::create_dir_all(&source).expect("create the fixture workspace member");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"sample-member\"]\n",
    )
    .expect("write the fixture workspace manifest");
    fs::write(
        source.join("lib.rs"),
        "pub fn authority_host(authority: &str) -> &str {\n    authority.split(':').next().unwrap()\n}\n",
    )
    .expect("write the fixture source");
    let error = check_production_unwraps(&root).expect_err("a member unwrap must be ratcheted");
    fs::remove_dir_all(&root).expect("remove the fixture workspace");
    let message = error.to_string();
    assert!(
        message.contains("sample-member") && message.contains("unwrap() in authority_host"),
        "unexpected error: {message}"
    );
}

#[test]
fn workspace_member_crates_rejects_unreadable_members() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "qpx-xtask-members-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root).expect("create the fixture workspace");
    let manifest = root.join("Cargo.toml");
    fs::write(&manifest, "[workspace]\nmembers = [\"crates/*\"]\n")
        .expect("write the pattern manifest");
    let error = workspace_member_crates(&root).expect_err("a pattern member must fail closed");
    assert!(
        error.to_string().contains("crates/*"),
        "unexpected error: {error}"
    );
    fs::write(&manifest, "[workspace]\nmembers = [\"missing-member\"]\n")
        .expect("write the missing-member manifest");
    let error = workspace_member_crates(&root).expect_err("a missing directory must fail closed");
    assert!(
        error.to_string().contains("missing-member"),
        "unexpected error: {error}"
    );
    fs::remove_dir_all(&root).expect("remove the fixture workspace");
}

#[test]
fn production_unwrap_ratchet_flags_stale_entries() {
    let baseline = BTreeMap::from([
        (unwrap_key("a.rs", "f", "expect"), 2usize),
        (unwrap_key("b.rs", "g", "unwrap"), 1usize),
    ]);
    let actual = BTreeMap::from([(unwrap_key("a.rs", "f", "expect"), 1usize)]);
    let (added, stale) = ratchet_differences(&actual, &baseline);
    assert!(added.is_empty());
    assert_eq!(stale.len(), 2);
}
