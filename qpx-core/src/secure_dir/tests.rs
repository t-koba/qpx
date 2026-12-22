use super::*;

#[cfg(unix)]
#[test]
fn trusted_dir_keeps_shared_parent_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let shared = dir.path().join("shared");
    fs::create_dir(&shared).expect("create shared dir");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).expect("share dir");
    ensure_trusted_dir(&shared, "test").expect("trusted shared dir");
    assert_eq!(
        fs::metadata(&shared)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777,
        0o1777
    );
    ensure_private_dir(&shared, "test").expect("private dir");
    assert_eq!(
        fs::metadata(&shared)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
}

#[test]
fn rejects_parent_dir_components() {
    let err = ensure_private_dir(Path::new("some/../path"), "test").unwrap_err();
    assert!(matches!(err, SecureDirError::ParentDir { .. }));
}

#[test]
fn rejects_non_directory_components() {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("file");
    fs::write(&file, b"data").expect("write file");
    let err = ensure_private_dir(&file, "test").unwrap_err();
    assert!(matches!(err, SecureDirError::NotDirectory { .. }));
}

#[cfg(windows)]
#[test]
fn accepts_verbatim_canonical_path() {
    let dir = tempfile::tempdir().expect("temp dir");
    // Windows canonical paths are verbatim (`\\?\C:\...`): the prefix alone is
    // not an inspectable path, so the chain walk must not stop on it.
    let canonical = fs::canonicalize(dir.path()).expect("canonicalize");
    ensure_trusted_dir(&canonical, "test").expect("verbatim path");
    ensure_private_dir(&canonical, "test").expect("verbatim path");
}

#[cfg(unix)]
#[test]
fn creates_missing_components_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let target = dir.path().join("a").join("b");
    ensure_private_dir(&target, "test").expect("secure dir");
    for path in [dir.path().join("a"), target] {
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", path.display());
    }
}

#[cfg(unix)]
#[test]
fn restricts_existing_target_to_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let target = dir.path().join("existing");
    fs::create_dir(&target).expect("create");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).expect("chmod");
    ensure_private_dir(&target, "test").expect("secure dir");
    let mode = fs::metadata(&target)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
}

#[cfg(unix)]
#[test]
fn rejects_attacker_writable_component() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let open = dir.path().join("open");
    fs::create_dir(&open).expect("create");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).expect("chmod");
    let err = ensure_private_dir(&open, "test").unwrap_err();
    assert!(matches!(
        err,
        SecureDirError::AttackerWritableAncestor { .. }
    ));
}

#[cfg(unix)]
#[test]
fn follows_trusted_symlink_to_private_directory() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("temp dir");
    let real = dir.path().join("real");
    fs::create_dir(&real).expect("create");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    ensure_private_dir(&link, "test").expect("trusted symlink");
    let mode = fs::metadata(&real).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[cfg(unix)]
#[test]
fn rejects_symlink_to_non_directory() {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("file");
    fs::write(&file, b"data").expect("write");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link).expect("symlink");
    let err = ensure_private_dir(&link, "test").unwrap_err();
    assert!(matches!(
        err,
        SecureDirError::SymlinkTargetNotDirectory { .. }
    ));
}
