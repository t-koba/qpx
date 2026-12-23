use super::*;

#[test]
fn private_directory_creation_is_concurrent_safe() {
    const WORKERS: usize = 16;
    let root = temp_dir("concurrent-directory");
    let target = root.join("objects").join("ab").join("cd");
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut workers = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let barrier = Arc::clone(&barrier);
        let target = target.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            ensure_private_dir(&target)
        }));
    }

    for worker in workers {
        worker
            .join()
            .expect("directory creation worker")
            .expect("create private directory");
    }
    assert!(target.is_dir());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn private_directory_creation_accepts_an_absolute_path_anchor() {
    let root = temp_dir("absolute-path-anchor");
    let target = root.join("objects");
    ensure_private_dir(&target).expect("create directory below absolute path anchor");
    assert!(target.is_dir());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn private_directory_creation_rejects_parent_traversal_before_mutation() {
    let root = temp_dir("parent-traversal");
    let child = root.join("untrusted");
    let target = child.join("..").join("objects");
    let error = ensure_private_dir(&target).expect_err("reject parent traversal");
    assert!(error.to_string().contains("parent-directory component"));
    assert!(!child.exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn private_directory_memo_skips_the_walk_until_invalidated() {
    let root = temp_dir("memo-encoded-bytes");
    let target = root.join("objects").join("ab");
    let key = target.as_os_str().as_encoded_bytes().to_vec();

    ensure_private_dir(&target).expect("create private directory");
    assert!(
        ENSURED_PRIVATE_DIRS
            .get()
            .expect("memo initialized")
            .lock()
            .expect("memo lock")
            .contains(&key),
        "ensured path must be memoized as encoded bytes"
    );

    // A memo hit skips the directory walk: removing the ensured directory
    // must not be silently repaired by a second ensure call.
    fs::remove_dir_all(&target).expect("remove ensured directory");
    ensure_private_dir(&target).expect("memoized path must be accepted");
    assert!(
        !target.exists(),
        "memo hit must not re-run the directory guard"
    );

    invalidate_ensured_dir(&target);
    assert!(
        !ENSURED_PRIVATE_DIRS
            .get()
            .expect("memo initialized")
            .lock()
            .expect("memo lock")
            .contains(&key),
        "invalidation must drop the memoized path bytes"
    );

    // With the entry gone, the next call must walk and rebuild the tree.
    ensure_private_dir(&target).expect("re-walk after invalidation");
    assert!(
        target.is_dir(),
        "fresh walk must recreate the removed directory"
    );
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn private_directory_creation_follows_trusted_symlink_and_rejects_traversal() {
    use std::os::unix::fs::symlink;

    let root = temp_dir("symlink-component");
    let real = root.join("real");
    fs::create_dir(&real).expect("create symlink target");
    let link = root.join("link");
    symlink(&real, &link).expect("create symlink component");
    let target = link.join("objects");

    ensure_private_dir(&target).expect("follow symlink owned by current user");
    assert!(real.join("objects").is_dir());
    assert!(
        ENSURED_PRIVATE_DIRS
            .get()
            .expect("memo initialized")
            .lock()
            .expect("memo lock")
            .contains(target.as_os_str().as_encoded_bytes()),
        "a validated path must be memoized"
    );

    let traversal = link.join("..").join("objects");
    let error = ensure_private_dir(&traversal).expect_err("reject parent traversal");
    assert!(error.to_string().contains("parent-directory component"));
    assert!(!root.join("objects").exists());
    let _ = fs::remove_dir_all(root);
}
