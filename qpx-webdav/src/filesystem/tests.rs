use super::*;
use tempfile::tempdir;

fn id(path: &str) -> ResourceId {
    ResourceId::parse(path).unwrap()
}

// A Windows directory capability can block replacement outright. That is a
// safe outcome, not a skipped security test: validate the old object and
// still execute the complete operation lifecycle against the pinned handle.
fn replace_directory(path: &Path, saved: &Path, outside: &Path) -> bool {
    if let Err(error) = fs::rename(path, saved) {
        #[cfg(windows)]
        {
            assert!(matches!(error.raw_os_error(), Some(5 | 32 | 33)), "{error}");
            assert!(path.is_dir());
            assert!(!saved.exists());
            return false;
        }
        #[cfg(not(windows))]
        panic!("replacement failed: {error}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside, path).unwrap();
    #[cfg(not(unix))]
    {
        // No symlink privilege is required for the replacement regression.
        // A substituted ordinary directory must not become authoritative.
        fs::create_dir(path).unwrap();
        fs::write(path.join("sentinel"), b"outside").unwrap();
        let _ = outside;
    }
    true
}

fn exercise_store(store: &FileSystemDataStore, scenario: &str) {
    assert!(store.metadata(&id("/")).unwrap().unwrap().is_collection);
    store.create_collection(&id("/docs")).unwrap();
    assert!(store.put(&id("/docs/a"), b"first", None).unwrap());
    assert_eq!(store.read(&id("/docs/a")).unwrap(), b"first".as_slice());
    assert!(!store.put(&id("/docs/a"), b"second", None).unwrap());
    assert_eq!(store.read(&id("/docs/a")).unwrap(), b"second".as_slice());
    store.copy(&id("/docs"), &id("/copied"), false).unwrap();
    assert_eq!(
        store.children(&id("/copied")).unwrap(),
        vec![id("/copied/a")]
    );
    assert_eq!(store.read(&id("/copied/a")).unwrap(), b"second".as_slice());
    store
        .move_resource(&id("/copied"), &id("/moved"), false)
        .unwrap_or_else(|error| {
            panic!("{scenario}: directory MOVE /copied -> /moved failed: {error:#}")
        });
    assert!(store.metadata(&id("/copied")).unwrap().is_none());
    assert_eq!(store.read(&id("/moved/a")).unwrap(), b"second".as_slice());
    store.put(&id("/target"), b"old", None).unwrap();
    store.read(&id("/target")).unwrap(); // prime destination cache
    store.copy(&id("/moved/a"), &id("/target"), true).unwrap();
    assert_eq!(store.read(&id("/target")).unwrap(), b"second".as_slice());
    store.put(&id("/moved/a"), b"third", None).unwrap();
    store
        .move_resource(&id("/moved/a"), &id("/target"), true)
        .unwrap_or_else(|error| {
            panic!("{scenario}: overwrite MOVE /moved/a -> /target failed: {error:#}")
        });
    assert!(store.metadata(&id("/moved/a")).unwrap().is_none());
    assert_eq!(store.read(&id("/target")).unwrap(), b"third".as_slice());
    store.delete(&id("/docs")).unwrap();
    store.delete(&id("/moved")).unwrap();
    store.delete(&id("/target")).unwrap();
    assert!(store.children(&id("/")).unwrap().is_empty());
}

#[test]
fn root_and_root_ancestor_replacement_do_not_redirect_operations() {
    for replace_ancestor in [false, true] {
        let directory = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("sentinel"), b"outside").unwrap();
        let ancestor = directory.path().join("ancestor");
        let root = ancestor.join("root");
        let store = FileSystemDataStore::open(&root).unwrap();
        let replaced = if replace_ancestor { &ancestor } else { &root };
        let saved = directory.path().join("saved");
        let changed = replace_directory(replaced, &saved, outside.path());
        let scenario =
            format!("replace_ancestor={replace_ancestor}, replacement_changed={changed}");
        exercise_store(&store, &scenario);
        assert_eq!(
            fs::read(outside.path().join("sentinel")).unwrap(),
            b"outside"
        );
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
        #[cfg(not(unix))]
        if changed {
            assert_eq!(fs::read_dir(replaced).unwrap().count(), 1);
        }
        let redirected_root = if replace_ancestor {
            replaced.join("root")
        } else {
            replaced.to_path_buf()
        };
        let pinned_root = if changed {
            if replace_ancestor {
                saved.join("root")
            } else {
                saved
            }
        } else {
            root
        };
        let marker = id("/replacement-marker");
        store.put(&marker, b"pinned", None).unwrap();
        assert_eq!(
            fs::read(pinned_root.join("replacement-marker")).unwrap(),
            b"pinned",
            "{scenario}: operation did not use the opened root"
        );
        if changed {
            assert!(
                !redirected_root.join("replacement-marker").exists(),
                "{scenario}: operation was redirected to the replacement root"
            );
        }
        store.delete(&marker).unwrap();
        assert_eq!(fs::read_dir(pinned_root).unwrap().count(), 0);
    }
}

#[test]
fn acquired_parent_survives_replacement_before_leaf_operations() {
    let directory = tempdir().unwrap();
    let outside = tempdir().unwrap();
    fs::write(outside.path().join("sentinel"), b"outside").unwrap();
    let store = FileSystemDataStore::open(directory.path().join("root")).unwrap();
    store.create_collection(&id("/parent")).unwrap();
    store.put(&id("/parent/a"), b"original", None).unwrap();
    let source = store.resolve_parent(&id("/parent/a")).unwrap();
    let target = store.resolve_parent(&id("/parent/b")).unwrap();
    let replaced = store.root().join("parent");
    let saved = directory.path().join("saved");
    let changed = replace_directory(&replaced, &saved, outside.path());
    assert!(!source.put(b"updated").unwrap());
    source.copy_to(&target).unwrap();
    let mut bytes = Vec::new();
    target.open_read().unwrap().read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"updated");
    source.remove().unwrap();
    target.remove().unwrap();
    assert_eq!(
        fs::read_dir(if changed { &saved } else { &replaced })
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        fs::read(outside.path().join("sentinel")).unwrap(),
        b"outside"
    );
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
}

#[test]
fn recursive_delete_uses_acquired_directory_after_replacement() {
    let directory = tempdir().unwrap();
    let outside = tempdir().unwrap();
    fs::write(outside.path().join("sentinel"), b"outside").unwrap();
    let store = FileSystemDataStore::open(directory.path().join("root")).unwrap();
    store.create_collection(&id("/tree")).unwrap();
    store.create_collection(&id("/tree/nested")).unwrap();
    store
        .put(&id("/tree/nested/file"), b"inside", None)
        .unwrap();
    let tree = store
        .resolve_parent(&id("/tree"))
        .unwrap()
        .open_dir()
        .unwrap();
    let replaced = store.root().join("tree");
    let saved = directory.path().join("saved");
    let changed = replace_directory(&replaced, &saved, outside.path());
    Parent::remove_children(&tree).unwrap();
    assert_eq!(
        fs::read_dir(if changed { &saved } else { &replaced })
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        fs::read(outside.path().join("sentinel")).unwrap(),
        b"outside"
    );
}

#[cfg(windows)]
#[test]
fn recursive_delete_unlinks_nested_directory_symlinks() {
    let directory = tempdir().unwrap();
    let outside = tempdir().unwrap();
    fs::write(outside.path().join("sentinel"), b"outside").unwrap();
    let store = FileSystemDataStore::open(directory.path().join("root")).unwrap();
    let link = store.root().join("link");
    if let Err(error) = std::os::windows::fs::symlink_dir(outside.path(), &link) {
        // Some Windows environments do not grant symbolic-link creation.
        // Exercise the regression wherever the host policy permits it.
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return;
        }
        panic!("create directory symlink: {error}");
    }

    Parent::remove_children(&store.directory).unwrap();
    assert!(fs::symlink_metadata(&link).is_err());
    assert_eq!(
        fs::read(outside.path().join("sentinel")).unwrap(),
        b"outside"
    );
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn every_operation_rejects_in_root_and_outside_links() {
    use std::os::unix::fs::symlink;
    for inside in [false, true] {
        let directory = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let store = FileSystemDataStore::open(directory.path()).unwrap();
        store.create_collection(&id("/real")).unwrap();
        store.put(&id("/real/file"), b"inside", None).unwrap();
        fs::write(outside.path().join("file"), b"outside").unwrap();
        let target = if inside {
            directory.path().join("real")
        } else {
            outside.path().to_path_buf()
        };
        symlink(&target, directory.path().join("link")).unwrap();
        symlink(target.join("file"), directory.path().join("leaf")).unwrap();
        for linked in [id("/link"), id("/leaf"), id("/link/file")] {
            assert!(store.metadata(&linked).is_err());
            assert!(store.read(&linked).is_err());
            assert!(
                store
                    .read_with_metadata_and_content_type_file_backed(&linked, None)
                    .is_err()
            );
            assert!(store.put(&linked, b"bad", None).is_err());
            assert!(store.create_collection(&linked).is_err());
            assert!(store.children(&linked).is_err());
            assert!(store.delete(&linked).is_err());
            assert!(store.copy(&linked, &id("/copied"), true).is_err());
            assert!(store.move_resource(&linked, &id("/moved"), true).is_err());
            assert!(store.copy(&id("/real/file"), &linked, true).is_err());
            assert!(
                store
                    .move_resource(&id("/real/file"), &linked, true)
                    .is_err()
            );
        }
        assert!(store.put(&id("/link/new"), b"bad", None).is_err());
        assert!(store.create_collection(&id("/link/newdir")).is_err());
        assert!(store.children(&id("/")).is_err());
        store.create_collection(&id("/nested")).unwrap();
        symlink(&target, directory.path().join("nested/link")).unwrap();
        assert!(store.copy(&id("/nested"), &id("/copytree"), true).is_err());
        store.delete(&id("/nested")).unwrap(); // nested links are unlinked
        assert_eq!(fs::read(outside.path().join("file")).unwrap(), b"outside");
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
        assert_eq!(store.read(&id("/real/file")).unwrap(), b"inside".as_slice());
    }
}

#[test]
fn configured_missing_parent_and_parent_components_are_created() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path().join("missing/../root")).unwrap();
    store.put(&id("/file"), b"inside", None).unwrap();
    // Unix preserves `..` until lookup; Windows absolute path processing
    // normalizes it before lookup and need not create the canceled segment.
    #[cfg(unix)]
    assert!(directory.path().join("missing").is_dir());
    assert_eq!(
        fs::read(directory.path().join("root/file")).unwrap(),
        b"inside"
    );
}

#[cfg(unix)]
#[test]
fn configured_linked_ancestor_is_allowed_but_root_leaf_is_not() {
    use std::os::unix::fs::symlink;
    let directory = tempdir().unwrap();
    let actual = tempdir().unwrap();
    symlink(actual.path(), directory.path().join("ancestor")).unwrap();
    let store = FileSystemDataStore::open(directory.path().join("ancestor/new/root")).unwrap();
    store.put(&id("/file"), b"inside", None).unwrap();
    assert_eq!(
        fs::read(actual.path().join("new/root/file")).unwrap(),
        b"inside"
    );
    symlink(actual.path(), directory.path().join("leaf")).unwrap();
    assert!(FileSystemDataStore::open(directory.path().join("leaf")).is_err());
}

#[test]
fn cached_read_never_authorizes_a_substituted_leaf() {
    let directory = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    store.put(&id("/file"), b"inside", None).unwrap();
    let first = store.read_with_metadata(&id("/file")).unwrap().unwrap();
    let old = directory.path().join("old");
    fs::rename(directory.path().join("file"), &old).unwrap();
    fs::write(outside.path().join("file"), b"outside").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path().join("file"), directory.path().join("file")).unwrap();
    #[cfg(not(unix))]
    fs::create_dir(directory.path().join("file")).unwrap();
    #[cfg(unix)]
    assert!(store.read_with_metadata(&id("/file")).is_err());
    #[cfg(not(unix))]
    assert!(
        store
            .read_with_metadata(&id("/file"))
            .unwrap()
            .unwrap()
            .metadata
            .is_collection
    );
    assert_eq!(first.body, b"inside".as_slice());
    assert_eq!(fs::read(outside.path().join("file")).unwrap(), b"outside");
}

#[test]
fn failed_atomic_put_cleans_its_temporary_file() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    let parent = store.resolve_parent(&id("/file")).unwrap();
    let temporary = Path::new(".qpx-upload-test");
    let mut options = OpenOptions::new();
    options
        .create_new(true)
        .write(true)
        .follow(FollowSymlinks::No);
    let file = cap::open(&parent.directory, temporary, &options).unwrap();
    // Deterministically replace a previously missing target with a directory
    // before install. The real rename fails and the real cleanup runs.
    fs::create_dir(directory.path().join("file")).unwrap();
    assert!(parent.install(b"body", temporary, file).is_err());
    assert_eq!(store.children(&id("/")).unwrap(), vec![id("/file")]);
}

#[cfg(unix)]
fn make_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is a live, NUL-terminated string for this call.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

#[cfg(unix)]
#[test]
fn special_file_reads_and_copies_are_bounded() {
    const CHILD: &str = "QPX_WEBDAV_FIFO_TEST_CHILD";
    if let Some(directory) = std::env::var_os(CHILD) {
        let directory = PathBuf::from(directory);
        let store = FileSystemDataStore::open(directory.as_path()).unwrap();
        make_fifo(&directory.as_path().join("fifo"));
        // No writer ever opens this FIFO. Blocking open would hang, even
        // for file-backed responses that do not materialize any bytes.
        assert!(store.read_with_metadata(&id("/fifo")).is_err());
        assert!(
            store
                .read_with_metadata_and_content_type_file_backed(&id("/fifo"), None)
                .is_err()
        );
        assert!(store.copy(&id("/fifo"), &id("/copy"), false).is_err());
        assert!(!directory.as_path().join("copy").exists());
        for read in [
            store.read_with_metadata(&id("/")).unwrap().unwrap(),
            store
                .read_with_metadata_and_content_type_file_backed(&id("/"), None)
                .unwrap()
                .unwrap(),
        ] {
            assert!(read.metadata.is_collection);
            assert!(read.body.is_empty());
            assert!(read.file.is_none());
        }
        // Deterministically replace each authorized type hint before the
        // real no-follow open. No timing race or writer is involved.
        let parent = store.resolve_parent(&id("/raced")).unwrap();
        for is_directory in [false, true] {
            let path = directory.as_path().join("raced");
            if is_directory {
                fs::create_dir(&path).unwrap();
            } else {
                fs::write(&path, b"regular").unwrap();
            }
            let hint = parent.metadata().unwrap().unwrap();
            if is_directory {
                fs::remove_dir(&path).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
            make_fifo(&path);
            assert!(parent.open_read_with_hint(&hint).is_err());
            fs::remove_file(&path).unwrap();
        }
        return;
    }
    // A disposable process bounds regressions without leaking a blocked
    // thread into the suite. Kill and reap on timeout before failing.
    let directory = tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "filesystem::tests::special_file_reads_and_copies_are_bounded",
            "--nocapture",
        ])
        .env(CHILD, directory.path())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "FIFO child failed: {status}");
            break;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("FIFO read/copy blocked");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn copy_creation_and_failure_never_broaden_source_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    store.put(&id("/source"), b"private", None).unwrap();
    let path = directory.path().join("source");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let permissions = fs::metadata(&path).unwrap().permissions();
    let target = store.resolve_parent(&id("/created")).unwrap();
    // This is the real create_new boundary, before any copy or final chmod.
    let created = target.create_copy_file(&permissions).unwrap();
    assert_eq!(created.metadata().unwrap().len(), 0);
    assert_eq!(created.metadata().unwrap().permissions().mode() & 0o177, 0);
    drop(created);

    // A write-only source forces the real transfer to fail after creation.
    // Keep this bounded and independent of data size, disk limits or races.
    let mut unreadable = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let failed = store.resolve_parent(&id("/failed")).unwrap();
    assert!(failed.copy_file(&mut unreadable, permissions).is_err());
    let partial = fs::metadata(directory.path().join("failed")).unwrap();
    assert_eq!(partial.permissions().mode() & 0o177, 0);
    assert_eq!(partial.len(), 0);
    store.copy(&id("/source"), &id("/success"), false).unwrap();
    assert_eq!(
        fs::read(directory.path().join("success")).unwrap(),
        b"private"
    );
    assert_eq!(
        fs::metadata(directory.path().join("success"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn copy_preserves_file_permissions_and_cache_checks_replacement_identity() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    store.put(&id("/file"), b"first", None).unwrap();
    let path = directory.path().join("file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let old = store.read_with_metadata(&id("/file")).unwrap().unwrap();
    store.copy(&id("/file"), &id("/copy"), false).unwrap();
    assert_eq!(
        fs::metadata(directory.path().join("copy"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    let replacement = directory.path().join("replacement");
    fs::write(&replacement, b"other").unwrap();
    fs::File::options()
        .write(true)
        .open(&replacement)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    fs::rename(replacement, path).unwrap();
    assert_eq!(old.body, b"first".as_slice());
    let mut retained_bytes = [0; 5];
    std::os::unix::fs::FileExt::read_exact_at(
        old.file.as_ref().unwrap().as_ref(),
        &mut retained_bytes,
        0,
    )
    .unwrap();
    assert_eq!(&retained_bytes, b"first");
    assert_eq!(store.read(&id("/file")).unwrap(), b"other".as_slice());
    assert_eq!(
        store.children(&id("/")).unwrap(),
        vec![id("/copy"), id("/file")]
    );
}

#[test]
fn filesystem_store_is_atomic_and_confined() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    store
        .create_collection(&ResourceId::parse("/docs").unwrap())
        .unwrap();
    let file = ResourceId::parse("/docs/report.txt").unwrap();
    assert!(store.put(&file, b"first", Some("text/plain")).unwrap());
    assert_eq!(store.read(&file).unwrap(), b"first".as_slice());
    assert!(!store.put(&file, b"second", Some("text/plain")).unwrap());
    assert_eq!(store.read(&file).unwrap(), b"second".as_slice());
}

#[test]
fn file_backed_reads_preserve_materialized_read_api() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    let file = ResourceId::parse("/asset.bin").unwrap();
    assert!(store.put(&file, b"payload", None).unwrap());

    let backed = store
        .read_with_metadata_and_content_type_file_backed(&file, None)
        .unwrap()
        .expect("file-backed resource");
    assert_eq!(backed.body, Bytes::from_static(b"payload"));
    assert!(backed.file.is_some());
    assert_eq!(store.read(&file).unwrap(), b"payload".as_slice());
}

#[test]
fn cached_reads_preserve_file_responses_without_blocking_collection_move() {
    for file_backed in [false, true] {
        let directory = tempdir().unwrap();
        let store = FileSystemDataStore::open(directory.path()).unwrap();
        store.create_collection(&id("/source")).unwrap();
        let file = id("/source/file");
        store.put(&file, b"payload", None).unwrap();
        let first = store.read_resource(&file, file_backed).unwrap().unwrap();
        let cached = store.read_resource(&file, file_backed).unwrap().unwrap();
        assert_eq!(first.body.as_ptr(), cached.body.as_ptr());
        assert_eq!(cached.body, b"payload".as_slice());
        let mut response_file = cached.file.as_ref().unwrap().try_clone().unwrap();
        std::io::Seek::rewind(&mut response_file).unwrap();
        let mut response_body = Vec::new();
        response_file.read_to_end(&mut response_body).unwrap();
        assert_eq!(response_body, b"payload");
        if file_identity(&Metadata::from_file(&response_file).unwrap()).is_none() {
            assert!(store.read_cache.load().entries[0].read.file.is_none());
        }
        // No response is active, but its reusable body stays cached.
        drop(response_file);
        drop(cached);
        drop(first);
        store
            .move_resource(&id("/source"), &id("/moved"), false)
            .unwrap();
        assert!(store.metadata(&file).unwrap().is_none());
        assert_eq!(
            store.read(&id("/moved/file")).unwrap(),
            b"payload".as_slice()
        );
        store.delete(&id("/moved")).unwrap();
    }
}

#[test]
fn large_file_backed_reads_retain_zero_copy_region_without_materializing_body() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    let file = ResourceId::parse("/large.bin").unwrap();
    let content = vec![b'x'; READ_CACHE_MAX_OBJECT_BYTES + 1];
    assert!(store.put(&file, &content, None).unwrap());

    let backed = store
        .read_with_metadata_and_content_type_file_backed(&file, None)
        .unwrap()
        .expect("file-backed resource");
    assert!(backed.body.is_empty());
    assert_eq!(backed.metadata.content_length, content.len() as u64);
    let first_file = backed.file.expect("open file region");

    let cached = store
        .read_with_metadata_and_content_type_file_backed(&file, None)
        .unwrap()
        .expect("cached file-backed resource");
    let cached_file = cached.file.expect("cached open file region");
    #[cfg(unix)]
    assert!(Arc::ptr_eq(&first_file, &cached_file));
    #[cfg(not(unix))]
    drop(cached_file);

    assert!(!store.put(&file, &content, None).unwrap());
    let replaced = store
        .read_with_metadata_and_content_type_file_backed(&file, None)
        .unwrap()
        .expect("replaced file-backed resource");
    let replaced_file = replaced.file.expect("replaced open file region");
    assert!(!Arc::ptr_eq(&first_file, &replaced_file));
}

#[cfg(unix)]
#[test]
fn filesystem_store_rejects_symlinks() {
    use std::os::unix::fs::symlink;
    let directory = tempdir().unwrap();
    let outside = tempdir().unwrap();
    symlink(outside.path(), directory.path().join("escape")).unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    assert!(
        store
            .read(&ResourceId::parse("/escape/secret").unwrap())
            .is_err()
    );
}

#[test]
fn copy_and_move_reject_same_or_descendant_destinations() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    let source = ResourceId::parse("/source").unwrap();
    let child = ResourceId::parse("/source/child").unwrap();
    let file = ResourceId::parse("/source/file.txt").unwrap();
    store.create_collection(&source).unwrap();
    store.create_collection(&child).unwrap();
    store.put(&file, b"payload", None).unwrap();

    let descendant = ResourceId::parse("/source/child/copied").unwrap();
    assert!(store.copy(&source, &descendant, true).is_err());
    assert!(store.metadata(&descendant).unwrap().is_none());
    assert!(store.metadata(&source).unwrap().is_some());
    assert_eq!(store.read(&file).unwrap(), b"payload".as_slice());

    assert!(store.copy(&source, &source, true).is_err());
    assert!(store.metadata(&source).unwrap().is_some());
    assert_eq!(store.read(&file).unwrap(), b"payload".as_slice());

    let exact_file = ResourceId::parse("/exact.txt").unwrap();
    store.put(&exact_file, b"exact", None).unwrap();
    assert!(store.copy(&exact_file, &exact_file, true).is_err());
    assert_eq!(store.read(&exact_file).unwrap(), b"exact".as_slice());

    let moved = ResourceId::parse("/source/child/moved").unwrap();
    assert!(store.move_resource(&source, &moved, true).is_err());
    assert!(store.metadata(&moved).unwrap().is_none());
    assert!(store.metadata(&source).unwrap().is_some());
    assert_eq!(store.read(&file).unwrap(), b"payload".as_slice());

    assert!(store.move_resource(&source, &source, true).is_err());
    assert!(store.metadata(&source).unwrap().is_some());
    assert_eq!(store.read(&file).unwrap(), b"payload".as_slice());

    assert!(store.move_resource(&exact_file, &exact_file, true).is_err());
    assert_eq!(store.read(&exact_file).unwrap(), b"exact".as_slice());
}

#[test]
fn copy_and_move_onto_ancestor_are_rejected_and_preserve_data() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    let ancestor = ResourceId::parse("/a").unwrap();
    let source = ResourceId::parse("/a/b").unwrap();
    let payload = ResourceId::parse("/a/b/payload.txt").unwrap();
    store.create_collection(&ancestor).unwrap();
    store.create_collection(&source).unwrap();
    store.put(&payload, b"payload", None).unwrap();

    assert!(store.copy(&source, &ancestor, true).is_err());
    assert!(store.metadata(&ancestor).unwrap().is_some());
    assert!(store.metadata(&source).unwrap().is_some());
    assert_eq!(store.read(&payload).unwrap(), b"payload".as_slice());

    assert!(store.move_resource(&source, &ancestor, true).is_err());
    assert!(store.metadata(&ancestor).unwrap().is_some());
    assert!(store.metadata(&source).unwrap().is_some());
    assert_eq!(store.read(&payload).unwrap(), b"payload".as_slice());
}

#[cfg(unix)]
#[test]
fn filesystem_store_rejects_symlinked_root() {
    use std::os::unix::fs::symlink;
    let target = tempdir().unwrap();
    let parent = tempdir().unwrap();
    let link = parent.path().join("linked-root");
    symlink(target.path(), &link).unwrap();
    assert!(FileSystemDataStore::open(&link).is_err());
    // Direct directory roots keep working.
    assert!(FileSystemDataStore::open(target.path()).is_ok());
}

#[test]
fn children_preserve_literal_delimiter_names() {
    let directory = tempdir().unwrap();
    let store = FileSystemDataStore::open(directory.path()).unwrap();
    for name in ["a%23b.txt", "a#b.txt", "normal.txt"] {
        fs::write(store.root().join(name), b"payload").unwrap();
    }
    let children = store.children(&id("/")).unwrap();
    let names: Vec<&str> = children.iter().map(|child| child.as_str()).collect();
    assert_eq!(names, ["/a#b.txt", "/a%23b.txt", "/normal.txt"]);
}
