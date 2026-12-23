//! Secure creation and validation of private directory chains.
//!
//! A directory chain is only private when every existing component is a real
//! directory owned by root or the current user and is not writable by another
//! local user. Callers that keep sensitive material in a directory (MITM CA
//! state, ACME material, shared memory rings, capture files, logs) use
//! [`ensure_private_dir`](crate::secure_dir::ensure_private_dir), and callers that only need a trusted
//! parent (socket directories, shared runtime bases) use
//! [`ensure_trusted_dir`](crate::secure_dir::ensure_trusted_dir), so one implementation owns those checks and
//! their error vocabulary.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Error returned when a private directory chain cannot be created or trusted.
#[derive(Debug, Error)]
pub enum SecureDirError {
    /// The path contains a `..` component, which makes the walked chain ambiguous.
    #[error("refusing {label} path with parent-directory component: {path}")]
    ParentDir {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected path.
        path: PathBuf,
    },
    /// An existing path component is not a directory.
    #[error("{label} path is not a directory: {path}")]
    NotDirectory {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected path.
        path: PathBuf,
    },
    /// Creating a missing path component failed.
    #[error("failed to create {label} directory {path}")]
    CreateDir {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Path that could not be created.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Inspecting a path component failed.
    #[error("failed to inspect {label} directory {path}")]
    InspectPath {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Path that could not be inspected.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// A symlink component is owned by neither root nor the current user.
    #[cfg(unix)]
    #[error("refusing {label} symlink component not owned by root or current user: {path}")]
    UntrustedSymlinkOwner {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected symlink path.
        path: PathBuf,
    },
    /// Resolving a trusted symlink component failed.
    #[cfg(unix)]
    #[error("failed to resolve {label} directory {path}")]
    ResolveSymlink {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Symlink path that could not be resolved.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Inspecting the resolved target of a symlink component failed.
    #[cfg(unix)]
    #[error("failed to inspect resolved {label} directory {path}")]
    InspectResolvedPath {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Resolved path that could not be inspected.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The resolved target of a symlink component is not a directory.
    #[cfg(unix)]
    #[error("{label} symlink target is not a directory: {path}")]
    SymlinkTargetNotDirectory {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Resolved symlink target.
        path: PathBuf,
    },
    /// Symlink components are not supported on this platform.
    #[cfg(not(unix))]
    #[error("refusing {label} symlink component: {path}")]
    SymlinkUnsupported {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected symlink path.
        path: PathBuf,
    },
    /// An ancestor directory is owned by neither root nor the current user.
    #[cfg(unix)]
    #[error("refusing {label} ancestor directory not owned by root or current user: {path}")]
    UntrustedAncestorOwner {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected ancestor path.
        path: PathBuf,
    },
    /// An ancestor directory is writable by other users.
    #[cfg(unix)]
    #[error("refusing attacker-writable {label} ancestor directory: {path}")]
    AttackerWritableAncestor {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected ancestor path.
        path: PathBuf,
    },
    /// An ancestor directory is group-writable and owned by another user.
    #[cfg(unix)]
    #[error("refusing group-writable {label} ancestor directory not owned by current user: {path}")]
    GroupWritableAncestor {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Rejected ancestor path.
        path: PathBuf,
    },
    /// Restricting the target directory to owner-only permissions failed.
    #[cfg(unix)]
    #[error("failed to set permissions on {label} directory {path}")]
    SetPermissions {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Path whose permissions could not be set.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Restricting the target directory to an owner-only ACL failed.
    #[cfg(windows)]
    #[error("failed to restrict {label} directory ACL {path}")]
    SetAcl {
        /// Caller-provided name of the directory's purpose.
        label: String,
        /// Path whose ACL could not be set.
        path: PathBuf,
        /// Underlying ACL error.
        #[source]
        source: crate::secure_file::SecureFileError,
    },
}

/// Ensures `path` exists as a chain of trusted directories.
///
/// Every component from the path root is inspected. Missing components are
/// created owner-only. Existing components must be directories owned by root
/// or the current user and must not be writable by other users. Symlinks are
/// followed only when root or the current user owns them, and their targets
/// are validated like any other component. Existing permissions are left
/// unchanged, so shared parents such as `/tmp`, `/run` or `XDG_RUNTIME_DIR`
/// stay as the host configured them.
///
/// Use this for the parent of a private file (a socket directory) or a shared
/// runtime base. Use [`ensure_private_dir`] when the directory itself holds
/// private data.
///
/// `label` names the directory's purpose in every error message.
pub fn ensure_trusted_dir(path: &Path, label: &str) -> Result<(), SecureDirError> {
    ensure_dir_chain(path, label, false)
}

/// Ensures `path` exists as a chain of private directories and is trusted.
///
/// Validated like [`ensure_trusted_dir`], and on Unix the final target is also
/// restricted to mode `0700` so pre-existing loose permissions on a private
/// data directory do not expose its contents.
///
/// `label` names the directory's purpose in every error message.
pub fn ensure_private_dir(path: &Path, label: &str) -> Result<(), SecureDirError> {
    ensure_dir_chain(path, label, true)
}

/// Refuses `path` when it exists and is a symbolic link.
///
/// The entry itself is inspected without following it, so a link planted in
/// place of an expected file or directory cannot redirect a later write.
/// Callers that open the path must still use no-follow semantics where the
/// platform offers them; `label` names the path's purpose in the error.
pub fn reject_symlink(path: &Path, label: &str) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::other(format!(
            "{label} must not be a symlink: {}",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_dir_chain(path: &Path, label: &str, restrict: bool) -> Result<(), SecureDirError> {
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SecureDirError::ParentDir {
                label: label.to_string(),
                path: path.to_path_buf(),
            });
        }
    }

    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        // A Windows prefix (`C:`, `\\?\C:`) is not a path by itself: it only becomes
        // inspectable once the root component follows, so nothing exists yet.
        if matches!(component, Component::Prefix(_)) {
            continue;
        }
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => set_private_dir_permissions(&current, label)?,
                    // Another qpx process may create the same shared directory
                    // first; its directory is validated below like any existing one.
                    Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(source) => {
                        return Err(SecureDirError::CreateDir {
                            label: label.to_string(),
                            path: current.clone(),
                            source,
                        });
                    }
                }
                fs::symlink_metadata(&current).map_err(|source| SecureDirError::InspectPath {
                    label: label.to_string(),
                    path: current.clone(),
                    source,
                })?
            }
            Err(source) => {
                return Err(SecureDirError::InspectPath {
                    label: label.to_string(),
                    path: current.clone(),
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() {
            current = resolve_trusted_symlink_component(&current, &meta, label)?;
            continue;
        }
        if !meta.is_dir() {
            return Err(SecureDirError::NotDirectory {
                label: label.to_string(),
                path: current.clone(),
            });
        }
        reject_untrusted_dir_component(&current, &meta, label)?;
    }
    if restrict {
        set_private_dir_permissions(path, label)?;
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_trusted_symlink_component(
    path: &Path,
    meta: &fs::Metadata,
    label: &str,
) -> Result<PathBuf, SecureDirError> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no preconditions and only reads the current process credentials.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(SecureDirError::UntrustedSymlinkOwner {
            label: label.to_string(),
            path: path.to_path_buf(),
        });
    }
    let resolved = fs::canonicalize(path).map_err(|source| SecureDirError::ResolveSymlink {
        label: label.to_string(),
        path: path.to_path_buf(),
        source,
    })?;
    let resolved_meta =
        fs::metadata(&resolved).map_err(|source| SecureDirError::InspectResolvedPath {
            label: label.to_string(),
            path: resolved.clone(),
            source,
        })?;
    if !resolved_meta.is_dir() {
        return Err(SecureDirError::SymlinkTargetNotDirectory {
            label: label.to_string(),
            path: resolved,
        });
    }
    reject_untrusted_dir_component(&resolved, &resolved_meta, label)?;
    Ok(resolved)
}

#[cfg(not(unix))]
fn resolve_trusted_symlink_component(
    path: &Path,
    _meta: &fs::Metadata,
    label: &str,
) -> Result<PathBuf, SecureDirError> {
    Err(SecureDirError::SymlinkUnsupported {
        label: label.to_string(),
        path: path.to_path_buf(),
    })
}

/// Rejects one resolved directory component that another local user could
/// replace or modify.
///
/// [`ensure_trusted_dir`] applies this to every component it walks; callers
/// that resolve components themselves (symlink targets, shared memory bases,
/// handoff directories) call it directly so one implementation owns the
/// ownership and writability policy and its error vocabulary.
#[cfg(unix)]
pub fn reject_untrusted_dir_component(
    path: &Path,
    meta: &fs::Metadata,
    label: &str,
) -> Result<(), SecureDirError> {
    use std::os::unix::fs::MetadataExt;

    let mode = meta.mode();
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let sticky_bit = u32::from(libc::S_ISVTX);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let sticky_bit = libc::S_ISVTX;
    let sticky = mode & sticky_bit != 0;
    // SAFETY: geteuid has no preconditions and only reads the current process credentials.
    let euid = unsafe { libc::geteuid() };
    if sticky && mode & 0o022 != 0 && meta.uid() != 0 && meta.uid() != euid {
        return Err(SecureDirError::AttackerWritableAncestor {
            label: label.to_string(),
            path: path.to_path_buf(),
        });
    }
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(SecureDirError::UntrustedAncestorOwner {
            label: label.to_string(),
            path: path.to_path_buf(),
        });
    }
    // A sticky directory such as /tmp may be world-writable: only its owner (or
    // root) can remove entries, and the owner check above already passed.
    if mode & 0o002 != 0 && !sticky {
        return Err(SecureDirError::AttackerWritableAncestor {
            label: label.to_string(),
            path: path.to_path_buf(),
        });
    }
    if !sticky && mode & 0o020 != 0 && meta.uid() != euid {
        return Err(SecureDirError::GroupWritableAncestor {
            label: label.to_string(),
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn reject_untrusted_dir_component(
    _path: &Path,
    _meta: &fs::Metadata,
    _label: &str,
) -> Result<(), SecureDirError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_dir_permissions(path: &Path, label: &str) -> Result<(), SecureDirError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
        SecureDirError::SetPermissions {
            label: label.to_string(),
            path: path.to_path_buf(),
            source,
        }
    })
}

#[cfg(windows)]
fn set_private_dir_permissions(path: &Path, label: &str) -> Result<(), SecureDirError> {
    crate::secure_file::apply_owner_only_directory_acl(path).map_err(|source| {
        SecureDirError::SetAcl {
            label: label.to_string(),
            path: path.to_path_buf(),
            source,
        }
    })
}

#[cfg(not(any(unix, windows)))]
fn set_private_dir_permissions(_path: &Path, _label: &str) -> Result<(), SecureDirError> {
    Ok(())
}

#[cfg(test)]
mod tests;
