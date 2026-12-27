use crate::{ResourceId, ResourceMetadata, ResourceRead, WebDavDataStore};
use anyhow::{Context, Result, anyhow};
use arc_swap::ArcSwap;
use bytes::Bytes;
use cap_fs_ext::{OpenOptionsFollowExt, OpenOptionsMaybeDirExt};
#[cfg(unix)]
use cap_primitives::fs::OpenOptionsExt as _;
use cap_primitives::fs::{self as cap, FollowSymlinks, Metadata, OpenOptions};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const READ_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const READ_CACHE_MAX_ENTRIES: usize = 64;
// Keep replayable bodies in memory only while they fit the cache body's
// in-memory tier. Larger resources use their verified file region directly so
// a zero-copy response does not first pay for a redundant materialization.
const READ_CACHE_MAX_OBJECT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct ReadCacheEntry {
    resource: ResourceId,
    content_length: u64,
    modified: SystemTime,
    file_identity: Option<FileIdentity>,
    read: ResourceRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(unix)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(not(unix))]
struct FileIdentity;

#[cfg(unix)]
fn file_identity(metadata: &Metadata) -> Option<FileIdentity> {
    use cap_primitives::fs::MetadataExt as _;

    Some(FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

#[cfg(not(unix))]
fn file_identity(_metadata: &Metadata) -> Option<FileIdentity> {
    None
}

#[derive(Debug, Clone, Default)]
struct ReadCacheSnapshot {
    entries: Vec<ReadCacheEntry>,
}

/// Filesystem-backed WebDAV data store rooted at a configured directory.
///
/// All I/O goes through the directory capability acquired at open time;
/// symlinks are never followed, and recently read small bodies are
/// served from an in-memory read cache.
#[derive(Debug)]
pub struct FileSystemDataStore {
    root: PathBuf,
    directory: fs::File,
    read_cache: ArcSwap<ReadCacheSnapshot>,
}

impl FileSystemDataStore {
    /// Opens or creates the root directory and acquires its capability.
    ///
    /// Configured ancestor directories are created as needed and the root
    /// leaf is opened without following symlinks.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = std::path::absolute(root)?;
        // Configuration may have linked ancestors. Acquire them once using
        // ambient authority, but create/open the root leaf relative to that
        // acquired parent without following a link.
        let directory = if let Some(name) = root.file_name() {
            let parent = acquire_configured_directory(root.parent().unwrap())?;
            match cap::open_dir_nofollow(&parent, Path::new(name)) {
                Ok(directory) => directory,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    create_directory(&parent, Path::new(name))?;
                    cap::open_dir_nofollow(&parent, Path::new(name))?
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            acquire_configured_directory(&root)?
        };
        Ok(Self {
            root,
            directory,
            read_cache: ArcSwap::from_pointee(ReadCacheSnapshot::default()),
        })
    }

    /// Advisory configured location only: after a local rename it may no
    /// longer name the acquired directory. Never use this path as I/O authority.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve_parent(&self, resource: &ResourceId) -> Result<Parent> {
        let mut directory = self.directory.try_clone()?;
        let mut segments = resource.segments().peekable();
        while let Some(segment) = segments.next() {
            if segments.peek().is_none() {
                return Ok(Parent {
                    directory,
                    name: segment.into(),
                });
            }
            directory = cap::open_dir_nofollow(&directory, Path::new(segment))?;
        }
        // Only read/stat/list use this reference; mutations reject the root.
        Ok(Parent {
            directory,
            name: ".".into(),
        })
    }

    fn resource_metadata(metadata: &Metadata) -> Result<(ResourceMetadata, SystemTime)> {
        let modified_time = metadata.modified()?.into_std();
        let modified = modified_time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let modified_nanos = modified_time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos();
        Ok((
            ResourceMetadata {
                is_collection: metadata.is_dir(),
                content_length: metadata.len(),
                content_type: None,
                etag: format!(
                    "\"{:x}-{:x}-{:x}\"",
                    metadata.len(),
                    modified,
                    modified_nanos
                ),
                modified_unix_seconds: modified,
            },
            modified_time,
        ))
    }

    fn invalidate_read_cache(&self, resource: &ResourceId) {
        self.read_cache.rcu(|current| {
            let mut entries = Vec::with_capacity(current.entries.len());
            for entry in &current.entries {
                if resource.is_ancestor_or_same(&entry.resource) {
                    continue;
                }
                entries.push(entry.clone());
            }
            Arc::new(ReadCacheSnapshot { entries })
        });
    }

    fn cache_read(
        &self,
        resource: &ResourceId,
        metadata: &Metadata,
        modified: SystemTime,
        read: &ResourceRead,
    ) {
        let file_identity = file_identity(metadata);
        let complete_body = read.body.len() as u64 == metadata.len();
        let reusable_file_region =
            read.body.is_empty() && read.file.is_some() && file_identity.is_some();
        if (!complete_body && !reusable_file_region)
            || read.body.len() > READ_CACHE_MAX_OBJECT_BYTES
        {
            return;
        }
        let mut cached_read = read.clone();
        if file_identity.is_none() {
            // Without identity checks only the materialized body is reusable.
            // In particular, retaining an idle file handle on Windows prevents
            // renaming its ancestor directory, even with delete sharing.
            cached_read.file = None;
        }
        let new_entry = ReadCacheEntry {
            resource: resource.clone(),
            content_length: metadata.len(),
            modified,
            file_identity,
            read: cached_read,
        };
        self.read_cache.rcu(|current| {
            let mut entries =
                Vec::with_capacity(current.entries.len().min(READ_CACHE_MAX_ENTRIES - 1) + 1);
            entries.push(new_entry.clone());
            let mut total_bytes = read.body.len();
            for entry in &current.entries {
                if entry.resource == *resource
                    || entries.len() == READ_CACHE_MAX_ENTRIES
                    || total_bytes + entry.read.body.len() > READ_CACHE_MAX_BYTES
                {
                    continue;
                }
                total_bytes += entry.read.body.len();
                entries.push(entry.clone());
            }
            Arc::new(ReadCacheSnapshot { entries })
        });
    }

    fn read_resource(
        &self,
        resource: &ResourceId,
        file_backed: bool,
    ) -> Result<Option<ResourceRead>> {
        // Open before consulting the cache. Only the no-follow open and its
        // own metadata authorize a read, never a check on a pathname.
        let mut file = match self
            .resolve_parent(resource)
            .and_then(|parent| parent.open_read())
        {
            Ok(file) => file,
            Err(error) if is_not_found(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = Metadata::from_file(&file)?;
        let (resource_metadata, modified) = Self::resource_metadata(&metadata)?;
        let etag = http::HeaderValue::from_str(&resource_metadata.etag)?;
        if !metadata.is_file() {
            return Ok(Some(ResourceRead {
                metadata: Arc::new(resource_metadata),
                etag,
                body: Bytes::new(),
                file: None,
            }));
        }
        let identity = file_identity(&metadata);
        if let Some(entry) = self.read_cache.load().entries.iter().find(|entry| {
            entry.resource.is_same_resource(resource)
                && entry.content_length == metadata.len()
                && entry.modified == modified
                && entry.file_identity == identity
                && (entry.read.body.len() as u64 == metadata.len()
                    || (file_backed && entry.read.file.is_some() && identity.is_some()))
        }) {
            let mut read = entry.read.clone();
            if read.file.is_none() {
                // The cache may retain bytes without a handle. Preserve file-
                // backed responses using this read's verified no-follow open.
                read.file = Some(Arc::new(file));
            }
            return Ok(Some(read));
        }
        let mut body = Bytes::new();
        if !file_backed || metadata.len() <= READ_CACHE_MAX_OBJECT_BYTES as u64 {
            let mut bytes = Vec::with_capacity(metadata.len().min(usize::MAX as u64) as usize);
            file.read_to_end(&mut bytes)?;
            if bytes.len() as u64 != metadata.len() {
                return Err(anyhow!("WebDAV resource length changed while it was read"));
            }
            body = Bytes::from(bytes);
        }
        let completed = Metadata::from_file(&file)?;
        if completed.len() != metadata.len() || completed.modified()?.into_std() != modified {
            return Err(anyhow!("WebDAV resource changed while it was read"));
        }
        let read = ResourceRead {
            metadata: Arc::new(resource_metadata),
            etag,
            body,
            file: Some(Arc::new(file)),
        };
        self.cache_read(resource, &metadata, modified, &read);
        Ok(Some(read))
    }
}

// Only startup configuration uses ambient paths. Missing ancestors are made
// under an acquired parent, rather than checked and later reopened by pathname.
fn acquire_configured_directory(path: &Path) -> Result<fs::File> {
    match cap::open_ambient_dir(path, cap_primitives::ambient_authority()) {
        Ok(directory) => Ok(directory),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = acquire_configured_directory(
                path.parent()
                    .ok_or_else(|| anyhow!("WebDAV root has no ancestor"))?,
            )?;
            if let Some(name) = path.file_name() {
                create_directory(&parent, Path::new(name))?;
                Ok(cap::open_dir(&parent, Path::new(name))?)
            } else {
                // A configured `missing/..` still creates `missing`, just as
                // create_dir_all did. Only configuration has parent authority.
                Ok(cap::open_parent_dir(
                    &parent,
                    cap_primitives::ambient_authority(),
                )?)
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn create_directory(parent: &fs::File, name: &Path) -> Result<()> {
    match cap::create_dir(parent, name, &cap::DirOptions::new()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// One owned directory capability plus one basename. Local renames do not
/// change which directory object this capability authorizes.
struct Parent {
    directory: fs::File,
    name: PathBuf,
}

impl Parent {
    fn metadata(&self) -> Result<Option<Metadata>> {
        match cap::stat(&self.directory, &self.name, FollowSymlinks::No) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Err(anyhow!("WebDAV symlink traversal is forbidden"))
            }
            Ok(metadata) => Ok(Some(metadata)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn validate_read_type(metadata: &Metadata) -> Result<()> {
        if !metadata.is_file() && !metadata.is_dir() {
            return Err(anyhow!(
                "WebDAV read target is not a regular file or directory"
            ));
        }
        Ok(())
    }
    fn open_read(&self) -> Result<fs::File> {
        let metadata = self
            .metadata()?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        self.open_read_with_hint(&metadata)
    }
    fn open_read_with_hint(&self, metadata: &Metadata) -> Result<fs::File> {
        Self::validate_read_type(metadata)?;
        let mut options = OpenOptions::new();
        // On Windows maybe_dir also denies delete sharing. Apply it only to
        // directories, so retained regular-file regions do not block PUT/MOVE.
        // This stat is only a type hint: the subsequent no-follow open remains
        // authoritative if the leaf changes in between.
        options
            .read(true)
            .follow(FollowSymlinks::No)
            .maybe_dir(metadata.is_dir());
        // A regular file or directory can be replaced with a FIFO after stat.
        // Never block on its open; reject the opened special type before I/O.
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK);
        let file = cap::open(&self.directory, &self.name, &options)?;
        Self::validate_read_type(&Metadata::from_file(&file)?)?;
        Ok(file)
    }
    fn open_dir(&self) -> Result<fs::File> {
        Ok(cap::open_dir_nofollow(&self.directory, &self.name)?)
    }
    fn child(directory: &fs::File, name: std::ffi::OsString) -> Result<Self> {
        Ok(Self {
            directory: directory.try_clone()?,
            name: name.into(),
        })
    }
    fn remove(&self) -> Result<()> {
        let Some(metadata) = self.metadata()? else {
            return Ok(());
        };
        if metadata.is_dir() {
            let directory = self.open_dir()?;
            Self::remove_children(&directory)?;
            // Windows may prevent deletion while the leaf is open. Retain the
            // parent; a relative final unlink never traverses a replacement.
            drop(directory);
            cap::remove_dir(&self.directory, &self.name)?;
        } else {
            cap::remove_file(&self.directory, &self.name)?;
        }
        Ok(())
    }
    fn remove_children(directory: &fs::File) -> Result<()> {
        for entry in cap::read_base_dir(directory)? {
            let child = Self::child(directory, entry?.file_name())?;
            let metadata = cap::stat(directory, &child.name, FollowSymlinks::No)?;
            if metadata.file_type().is_symlink() {
                // Nested links are unlinked, unlike explicitly addressed links.
                // Stable Windows Rust cannot distinguish directory links via
                // FileTypeExt, so retry the directory unlink form if removing
                // the link as a file fails. Both operations are relative to
                // the pinned parent and unlink, rather than traverse, the link.
                let remove_file = cap::remove_file(directory, &child.name);
                #[cfg(windows)]
                if let Err(file_error) = remove_file {
                    cap::remove_dir(directory, &child.name).map_err(|_| file_error)?;
                }
                #[cfg(not(windows))]
                remove_file?;
            } else {
                child.remove()?;
            }
        }
        Ok(())
    }
    fn copy_to(&self, destination: &Self) -> Result<()> {
        let mut source = self.open_read()?;
        let metadata = source.metadata()?;
        if metadata.is_file() {
            destination.copy_file(&mut source, metadata.permissions())?;
        } else {
            cap::create_dir(
                &destination.directory,
                &destination.name,
                &cap::DirOptions::new(),
            )?;
            let target = destination.open_dir()?;
            for entry in cap::read_base_dir(&source)? {
                let name = entry?.file_name();
                Self::child(&source, name.clone())?.copy_to(&Self::child(&target, name)?)?;
            }
        }
        Ok(())
    }
    fn create_copy_file(&self, permissions: &fs::Permissions) -> Result<fs::File> {
        let mut options = OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .follow(FollowSymlinks::No);
        // Restrict access before the first byte is copied, including on error.
        // The final chmod still restores source permissions masked by umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            options.mode(permissions.mode());
        }
        #[cfg(not(unix))]
        let _ = permissions;
        Ok(cap::open(&self.directory, &self.name, &options)?)
    }
    fn copy_file(&self, source: &mut fs::File, permissions: fs::Permissions) -> Result<()> {
        let mut output = self.create_copy_file(&permissions)?;
        std::io::copy(source, &mut output)?;
        output.set_permissions(permissions)?;
        Ok(())
    }
    fn put(&self, body: &[u8]) -> Result<bool> {
        let metadata = self.metadata()?;
        let created = metadata.is_none();
        if metadata.is_some_and(|metadata| !metadata.is_file()) {
            return Err(anyhow!("WebDAV PUT target is not a regular file"));
        }
        let temporary = PathBuf::from(format!(".qpx-upload-{}", Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options
            .create_new(true)
            .write(true)
            .follow(FollowSymlinks::No);
        let file = cap::open(&self.directory, &temporary, &options)?;
        self.install(body, &temporary, file)?;
        Ok(created)
    }

    fn install(&self, body: &[u8], temporary: &Path, mut file: fs::File) -> Result<()> {
        let result = (|| -> Result<()> {
            file.write_all(body)?;
            file.sync_all()?;
            drop(file);
            cap::rename(&self.directory, temporary, &self.directory, &self.name)
                .with_context(|| "failed to atomically install DAV resource")?;
            Ok(())
        })();
        if result.is_err() {
            let _ = cap::remove_file(&self.directory, temporary);
        }
        result
    }
    fn prepare_destination(&self, overwrite: bool) -> Result<()> {
        if self.metadata()?.is_some() {
            if !overwrite {
                return Err(anyhow!("WebDAV destination already exists"));
            }
            self.remove()?;
        }
        Ok(())
    }
}

impl WebDavDataStore for FileSystemDataStore {
    fn metadata(&self, resource: &ResourceId) -> Result<Option<ResourceMetadata>> {
        let metadata = match self
            .resolve_parent(resource)
            .and_then(|parent| parent.metadata())
        {
            Ok(Some(metadata)) => metadata,
            Ok(None) => return Ok(None),
            Err(error) if is_not_found(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(Self::resource_metadata(&metadata)?.0))
    }
    fn read(&self, resource: &ResourceId) -> Result<Bytes> {
        let read = self
            .read_with_metadata(resource)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        if read.metadata.is_collection {
            return Err(anyhow!("WebDAV resource is not a regular file"));
        }
        Ok(read.body)
    }
    fn read_with_metadata(&self, resource: &ResourceId) -> Result<Option<ResourceRead>> {
        self.read_resource(resource, false)
    }
    fn read_with_metadata_and_content_type_file_backed(
        &self,
        resource: &ResourceId,
        content_type: Option<String>,
    ) -> Result<Option<ResourceRead>> {
        let Some(mut read) = self.read_resource(resource, true)? else {
            return Ok(None);
        };
        if read.metadata.content_type != content_type {
            Arc::make_mut(&mut read.metadata).content_type = content_type;
        }
        Ok(Some(read))
    }
    fn put(&self, resource: &ResourceId, body: &[u8], _content_type: Option<&str>) -> Result<bool> {
        if resource.is_root() {
            return Err(anyhow!("WebDAV root has no parent"));
        }
        let parent = self.resolve_parent(resource)?;
        let created = parent.put(body)?;
        self.invalidate_read_cache(resource);
        Ok(created)
    }
    fn create_collection(&self, resource: &ResourceId) -> Result<()> {
        if resource.is_root() {
            return Err(anyhow!("WebDAV root has no parent"));
        }
        let parent = self.resolve_parent(resource)?;
        cap::create_dir(&parent.directory, &parent.name, &cap::DirOptions::new())?;
        Ok(())
    }
    fn delete(&self, resource: &ResourceId) -> Result<()> {
        if resource.is_root() {
            return Err(anyhow!("WebDAV root deletion is forbidden"));
        }
        let parent = self.resolve_parent(resource)?;
        if parent.metadata()?.is_none() {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        }
        parent.remove()?;
        self.invalidate_read_cache(resource);
        Ok(())
    }
    fn copy(&self, source: &ResourceId, destination: &ResourceId, overwrite: bool) -> Result<()> {
        if source.is_ancestor_or_same(destination) || destination.is_ancestor_or_same(source) {
            return Err(anyhow!("WebDAV source and destination must not overlap"));
        }
        let source = self.resolve_parent(source)?;
        source
            .metadata()?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let target = self.resolve_parent(destination)?;
        target.prepare_destination(overwrite)?;
        source.copy_to(&target)?;
        self.invalidate_read_cache(destination);
        Ok(())
    }
    fn move_resource(
        &self,
        source: &ResourceId,
        destination: &ResourceId,
        overwrite: bool,
    ) -> Result<()> {
        if source.is_ancestor_or_same(destination) || destination.is_ancestor_or_same(source) {
            return Err(anyhow!("WebDAV source and destination must not overlap"));
        }
        let origin = self.resolve_parent(source)?;
        origin
            .metadata()?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        let target = self.resolve_parent(destination)?;
        target.prepare_destination(overwrite)?;
        cap::rename(
            &origin.directory,
            &origin.name,
            &target.directory,
            &target.name,
        )
        .with_context(|| "WebDAV MOVE must be atomic")?;
        self.invalidate_read_cache(source);
        self.invalidate_read_cache(destination);
        Ok(())
    }
    fn children(&self, resource: &ResourceId) -> Result<Vec<ResourceId>> {
        let parent = self.resolve_parent(resource)?;
        let metadata = parent
            .metadata()?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
        if !metadata.is_dir() {
            return Ok(Vec::new());
        }
        let directory = parent.open_dir()?;
        let mut children = Vec::new();
        for entry in cap::read_base_dir(&directory)? {
            let name = entry?.file_name();
            Parent::child(&directory, name.clone())?.metadata()?;
            let name = name
                .into_string()
                .map_err(|_| anyhow!("WebDAV resource name is not valid UTF-8"))?;
            children.push(ResourceId::from_literal(&format!("{resource}/{name}"))?);
        }
        children.sort();
        Ok(children)
    }
}

#[cfg(test)]
mod tests;
