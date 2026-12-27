use crate::ResourceId;
use anyhow::Result;
use bytes::Bytes;
use http::HeaderValue;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Error returned when a BIND targets an existing alias without replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingAlreadyExists;

impl std::fmt::Display for BindingAlreadyExists {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("WebDAV binding already exists")
    }
}

impl std::error::Error for BindingAlreadyExists {}

/// Properties of a stored WebDAV or CalDAV resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceMetadata {
    /// Whether the resource is a collection.
    pub is_collection: bool,
    /// Body length in bytes.
    pub content_length: u64,
    /// Stored content type, when one is known.
    pub content_type: Option<String>,
    /// Entity tag derived from the resource state.
    pub etag: String,
    /// Last modification time as Unix seconds.
    pub modified_unix_seconds: u64,
}

/// Read result including metadata, etag, materialized body, and
/// optionally an open file for zero-copy output.
#[derive(Debug, Clone)]
pub struct ResourceRead {
    /// Metadata of the read resource.
    pub metadata: Arc<ResourceMetadata>,
    /// Pre-validated etag header value.
    pub etag: HeaderValue,
    /// Materialized response body; empty when served from `file` or when the
    /// resource is a collection.
    pub body: Bytes,
    /// Open file handle for the resource body when available.
    pub file: Option<Arc<File>>,
}

/// Byte range of an open file that can serve a response body without copying.
#[derive(Debug, Clone)]
pub struct ResourceFileRegion {
    /// Open file containing the range.
    pub file: Arc<File>,
    /// Byte offset of the range start.
    pub offset: u64,
    /// Length of the range in bytes.
    pub len: u64,
}

/// Binding-resolved metadata used to authorize a request.
#[derive(Debug, Clone, Default)]
pub struct ResourceAccessContext {
    /// Binding target that replaces the requested resource, if any.
    pub resolved_resource: Option<ResourceId>,
    /// Dead properties of the effective resource.
    pub properties: Vec<DeadProperty>,
    /// Content type of the effective resource.
    pub content_type: Option<String>,
}

/// A WebDAV dead property stored for a resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadProperty {
    /// XML namespace URI of the property.
    pub namespace: String,
    /// Local property name.
    pub name: String,
    /// Property value serialized as XML text.
    pub value_xml: String,
}

/// Depth covered by a WebDAV lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockDepth {
    /// The lock applies only to the locked resource.
    Zero,
    /// The lock applies to the resource and its descendants.
    Infinity,
}

/// Exclusivity of a WebDAV lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockScope {
    /// Only one lock may exist on the resource.
    Exclusive,
    /// Multiple shared locks may coexist.
    Shared,
}

/// An active WebDAV lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockRecord {
    /// Lock token presented in DAV lock headers.
    pub token: String,
    /// Locked resource.
    pub resource: ResourceId,
    /// Raw XML body describing the lock owner.
    pub owner_xml: Option<String>,
    /// Depth covered by the lock.
    pub depth: LockDepth,
    /// Lock exclusivity.
    pub scope: LockScope,
    /// Expiry time as Unix seconds.
    pub expires_unix_seconds: u64,
}

/// A stored version snapshot of a WebDAV resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionRecord {
    /// Version name unique within the resource.
    pub version_name: String,
    /// Resource the version belongs to.
    pub resource: ResourceId,
    /// Version body bytes.
    pub body: Vec<u8>,
    /// Content type recorded with the version.
    pub content_type: Option<String>,
    /// Dead properties captured with the version.
    pub properties: Vec<DeadProperty>,
    /// Creation time as Unix seconds.
    pub created_unix_seconds: u64,
}

impl LockRecord {
    /// Returns true when `now` is at or after the recorded expiry time.
    pub fn is_expired(&self, now: SystemTime) -> bool {
        now.duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs() >= self.expires_unix_seconds)
            .unwrap_or(false)
    }
}

/// Data-plane operations for WebDAV/CalDAV resource content.
///
/// Implementations are shared across request handling and must be safe to
/// call from multiple threads.
pub trait WebDavDataStore: Send + Sync + 'static {
    /// Returns metadata for `resource`, or `None` when it does not exist.
    fn metadata(&self, resource: &ResourceId) -> Result<Option<ResourceMetadata>>;
    /// Reads the full body of `resource`; fails when it is missing or is not a
    /// regular file.
    fn read(&self, resource: &ResourceId) -> Result<Bytes>;
    /// Reads `resource` with its metadata, or returns `None` when missing.
    fn read_with_metadata(&self, resource: &ResourceId) -> Result<Option<ResourceRead>>;
    /// Reads `resource` with its metadata and reports `content_type` in place
    /// of any content type recorded by the store.
    fn read_with_metadata_and_content_type(
        &self,
        resource: &ResourceId,
        content_type: Option<String>,
    ) -> Result<Option<ResourceRead>> {
        let Some(mut read) = self.read_with_metadata(resource)? else {
            return Ok(None);
        };
        if read.metadata.content_type != content_type {
            Arc::make_mut(&mut read.metadata).content_type = content_type;
        }
        Ok(Some(read))
    }

    /// Reads metadata and returns an open file region when the caller can use zero-copy output.
    /// Implementations that cannot safely expose a file region must retain the materialized
    /// body, which keeps non-HTTP/1.1 and encrypted transports fully portable.
    fn read_with_metadata_and_content_type_file_backed(
        &self,
        resource: &ResourceId,
        content_type: Option<String>,
    ) -> Result<Option<ResourceRead>> {
        self.read_with_metadata_and_content_type(resource, content_type)
    }
    /// Stores `body` at `resource` with `content_type`; returns `true` when the
    /// resource was created and `false` when it replaced an existing file.
    fn put(&self, resource: &ResourceId, body: &[u8], content_type: Option<&str>) -> Result<bool>;
    /// Creates `resource` as a collection; fails when the parent is missing or
    /// the resource already exists.
    fn create_collection(&self, resource: &ResourceId) -> Result<()>;
    /// Removes `resource` and, for a collection, its descendants; fails when
    /// the resource does not exist or is the root.
    fn delete(&self, resource: &ResourceId) -> Result<()>;
    /// Copies `source` to `destination`, replacing it only when `overwrite` is
    /// true; source and destination must not overlap.
    fn copy(&self, source: &ResourceId, destination: &ResourceId, overwrite: bool) -> Result<()>;
    /// Moves `source` to `destination`, replacing it only when `overwrite` is
    /// true; source and destination must not overlap.
    fn move_resource(
        &self,
        source: &ResourceId,
        destination: &ResourceId,
        overwrite: bool,
    ) -> Result<()>;
    /// Lists the direct children of a collection, or an empty list when
    /// `resource` is not a collection.
    fn children(&self, resource: &ResourceId) -> Result<Vec<ResourceId>>;
}

/// Metadata-plane operations for WebDAV/CalDAV resources.
///
/// Stores dead properties, content types, locks, versions, checkout
/// owners, and bindings for resources.
pub trait WebDavMetadataStore: Send + Sync + 'static {
    /// Returns the stored content type for `resource`, if any.
    fn content_type(&self, resource: &ResourceId) -> Result<Option<String>>;
    /// Sets or clears the stored content type for `resource`.
    fn set_content_type(&self, resource: &ResourceId, content_type: Option<&str>) -> Result<()>;
    /// Returns the dead properties stored for `resource`.
    fn properties(&self, resource: &ResourceId) -> Result<Vec<DeadProperty>>;
    /// Inserts or replaces the given dead properties, matched by namespace and
    /// name, keeping all other stored properties.
    fn set_properties(&self, resource: &ResourceId, properties: &[DeadProperty]) -> Result<()>;
    /// Removes the dead properties named by namespace and local name.
    fn remove_properties(&self, resource: &ResourceId, names: &[(String, String)]) -> Result<()>;
    /// Applies a property update in one write: removes `remove` entries and
    /// replaces or adds `set` entries.
    fn patch_properties(
        &self,
        resource: &ResourceId,
        set: &[DeadProperty],
        remove: &[(String, String)],
    ) -> Result<()>;
    /// Returns unexpired locks that apply to `resource`.
    ///
    /// With `include_ancestors`, depth-infinity locks on ancestor collections
    /// are included as well.
    fn locks(&self, resource: &ResourceId, include_ancestors: bool) -> Result<Vec<LockRecord>>;
    /// Stores or updates a lock identified by its token.
    fn put_lock(&self, lock: &LockRecord) -> Result<()>;
    /// Removes the lock with `token`, returning whether one was removed.
    fn remove_lock(&self, token: &str) -> Result<bool>;
    /// Removes all metadata, locks, versions, and bindings for `resource` and
    /// its descendants.
    fn remove_resource_metadata(&self, resource: &ResourceId) -> Result<()>;
    /// Copies metadata for `source` and its descendants to `destination`,
    /// replacing existing metadata in the destination subtree.
    fn copy_resource_metadata(&self, source: &ResourceId, destination: &ResourceId) -> Result<()>;
    /// Moves metadata for `source` and its descendants to `destination`,
    /// replacing existing metadata in the destination subtree while preserving
    /// destination ACL properties unless the source carries an ACL.
    fn move_resource_metadata(&self, source: &ResourceId, destination: &ResourceId) -> Result<()>;
    /// Returns the stored versions of `resource`.
    fn versions(&self, resource: &ResourceId) -> Result<Vec<VersionRecord>>;
    /// Appends a version for its resource; fails when `version_name` already
    /// exists.
    fn put_version(&self, version: &VersionRecord) -> Result<()>;
    /// Returns the subject that currently has `resource` checked out.
    fn checkout_owner(&self, resource: &ResourceId) -> Result<Option<String>>;
    /// Sets or clears the checkout owner of `resource`.
    fn set_checkout_owner(&self, resource: &ResourceId, owner: Option<&str>) -> Result<()>;
    /// Resolves a binding chain starting at `resource`, returning `resource`
    /// unchanged when it is not an alias.
    ///
    /// Fails on a binding cycle.
    fn resolve_binding(&self, resource: &ResourceId) -> Result<ResourceId>;
    /// Resolves a binding chain starting at `resource`, returning `None` when
    /// the resource is not bound to another target.
    ///
    /// Fails on a binding cycle.
    fn resolve_binding_if_present(&self, resource: &ResourceId) -> Result<Option<ResourceId>>;
    /// Binds `alias` to `target`; fails with [`BindingAlreadyExists`] when the
    /// alias exists and `replace` is false, or when the binding would create a
    /// cycle.
    fn put_binding(&self, alias: &ResourceId, target: &ResourceId, replace: bool) -> Result<()>;
    /// Removes the binding at `alias`, returning whether one existed.
    fn remove_binding(&self, alias: &ResourceId) -> Result<bool>;
    /// Returns the aliases bound directly under `collection`.
    fn child_bindings(&self, collection: &ResourceId) -> Result<Vec<ResourceId>>;
    /// Resolves any binding on `resource` and reads the effective resource's
    /// properties and content type for authorization.
    fn resource_access_context(&self, resource: &ResourceId) -> Result<ResourceAccessContext> {
        let resolved_resource = self.resolve_binding_if_present(resource)?;
        let effective = resolved_resource.as_ref().unwrap_or(resource);
        let properties = self.properties(effective)?;
        let content_type = self.content_type(effective)?;
        Ok(ResourceAccessContext {
            resolved_resource,
            properties,
            content_type,
        })
    }
}

/// Combined data and metadata transaction boundary used by `WebDavService`.
pub trait WebDavStore: WebDavDataStore + WebDavMetadataStore {}

impl<T> WebDavStore for T where T: WebDavDataStore + WebDavMetadataStore {}

/// Combined store pairing a data store with a persistent metadata store.
///
/// Content types are read from and written to the metadata store across
/// the combined boundary.
#[derive(Debug)]
pub struct PersistentWebDavStore<D, M> {
    data: D,
    metadata: M,
}

impl<D, M> PersistentWebDavStore<D, M> {
    /// Creates a store that keeps content in `data` and metadata in `metadata`.
    pub fn new(data: D, metadata: M) -> Self {
        Self { data, metadata }
    }
}

impl<D: WebDavDataStore, M: WebDavMetadataStore> WebDavDataStore for PersistentWebDavStore<D, M> {
    fn metadata(&self, resource: &ResourceId) -> Result<Option<ResourceMetadata>> {
        let Some(mut metadata) = self.data.metadata(resource)? else {
            return Ok(None);
        };
        metadata.content_type = self.metadata.content_type(resource)?;
        Ok(Some(metadata))
    }

    fn read(&self, resource: &ResourceId) -> Result<Bytes> {
        self.data.read(resource)
    }

    fn read_with_metadata(&self, resource: &ResourceId) -> Result<Option<ResourceRead>> {
        let content_type = self.metadata.content_type(resource)?;
        self.read_with_metadata_and_content_type(resource, content_type)
    }

    fn read_with_metadata_and_content_type(
        &self,
        resource: &ResourceId,
        content_type: Option<String>,
    ) -> Result<Option<ResourceRead>> {
        let Some(mut read) = self.data.read_with_metadata(resource)? else {
            return Ok(None);
        };
        if read.metadata.content_type != content_type {
            Arc::make_mut(&mut read.metadata).content_type = content_type;
        }
        Ok(Some(read))
    }

    fn read_with_metadata_and_content_type_file_backed(
        &self,
        resource: &ResourceId,
        content_type: Option<String>,
    ) -> Result<Option<ResourceRead>> {
        let Some(mut read) = self
            .data
            .read_with_metadata_and_content_type_file_backed(resource, content_type.clone())?
        else {
            return Ok(None);
        };
        if read.metadata.content_type != content_type {
            Arc::make_mut(&mut read.metadata).content_type = content_type;
        }
        Ok(Some(read))
    }

    fn put(&self, resource: &ResourceId, body: &[u8], content_type: Option<&str>) -> Result<bool> {
        let created = self.data.put(resource, body, content_type)?;
        self.metadata.set_content_type(resource, content_type)?;
        Ok(created)
    }

    fn create_collection(&self, resource: &ResourceId) -> Result<()> {
        self.data.create_collection(resource)
    }

    fn delete(&self, resource: &ResourceId) -> Result<()> {
        self.data.delete(resource)
    }

    fn copy(&self, source: &ResourceId, destination: &ResourceId, overwrite: bool) -> Result<()> {
        self.data.copy(source, destination, overwrite)
    }

    fn move_resource(
        &self,
        source: &ResourceId,
        destination: &ResourceId,
        overwrite: bool,
    ) -> Result<()> {
        self.data.move_resource(source, destination, overwrite)
    }

    fn children(&self, resource: &ResourceId) -> Result<Vec<ResourceId>> {
        self.data.children(resource)
    }
}

impl<D: Send + Sync + 'static, M: WebDavMetadataStore> WebDavMetadataStore
    for PersistentWebDavStore<D, M>
{
    fn content_type(&self, resource: &ResourceId) -> Result<Option<String>> {
        self.metadata.content_type(resource)
    }

    fn set_content_type(&self, resource: &ResourceId, content_type: Option<&str>) -> Result<()> {
        self.metadata.set_content_type(resource, content_type)
    }

    fn properties(&self, resource: &ResourceId) -> Result<Vec<DeadProperty>> {
        self.metadata.properties(resource)
    }

    fn set_properties(&self, resource: &ResourceId, properties: &[DeadProperty]) -> Result<()> {
        self.metadata.set_properties(resource, properties)
    }

    fn remove_properties(&self, resource: &ResourceId, names: &[(String, String)]) -> Result<()> {
        self.metadata.remove_properties(resource, names)
    }

    fn patch_properties(
        &self,
        resource: &ResourceId,
        set: &[DeadProperty],
        remove: &[(String, String)],
    ) -> Result<()> {
        self.metadata.patch_properties(resource, set, remove)
    }

    fn locks(&self, resource: &ResourceId, include_ancestors: bool) -> Result<Vec<LockRecord>> {
        self.metadata.locks(resource, include_ancestors)
    }

    fn put_lock(&self, lock: &LockRecord) -> Result<()> {
        self.metadata.put_lock(lock)
    }

    fn remove_lock(&self, token: &str) -> Result<bool> {
        self.metadata.remove_lock(token)
    }

    fn remove_resource_metadata(&self, resource: &ResourceId) -> Result<()> {
        self.metadata.remove_resource_metadata(resource)
    }

    fn copy_resource_metadata(&self, source: &ResourceId, destination: &ResourceId) -> Result<()> {
        self.metadata.copy_resource_metadata(source, destination)
    }

    fn move_resource_metadata(&self, source: &ResourceId, destination: &ResourceId) -> Result<()> {
        self.metadata.move_resource_metadata(source, destination)
    }

    fn versions(&self, resource: &ResourceId) -> Result<Vec<VersionRecord>> {
        self.metadata.versions(resource)
    }

    fn put_version(&self, version: &VersionRecord) -> Result<()> {
        self.metadata.put_version(version)
    }

    fn checkout_owner(&self, resource: &ResourceId) -> Result<Option<String>> {
        self.metadata.checkout_owner(resource)
    }

    fn set_checkout_owner(&self, resource: &ResourceId, owner: Option<&str>) -> Result<()> {
        self.metadata.set_checkout_owner(resource, owner)
    }

    fn resolve_binding(&self, resource: &ResourceId) -> Result<ResourceId> {
        self.metadata.resolve_binding(resource)
    }

    fn resolve_binding_if_present(&self, resource: &ResourceId) -> Result<Option<ResourceId>> {
        self.metadata.resolve_binding_if_present(resource)
    }

    fn put_binding(&self, alias: &ResourceId, target: &ResourceId, replace: bool) -> Result<()> {
        self.metadata.put_binding(alias, target, replace)
    }

    fn remove_binding(&self, alias: &ResourceId) -> Result<bool> {
        self.metadata.remove_binding(alias)
    }

    fn child_bindings(&self, collection: &ResourceId) -> Result<Vec<ResourceId>> {
        self.metadata.child_bindings(collection)
    }

    fn resource_access_context(&self, resource: &ResourceId) -> Result<ResourceAccessContext> {
        self.metadata.resource_access_context(resource)
    }
}
