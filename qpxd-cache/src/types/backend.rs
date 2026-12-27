//! The storage-backend contract used by the cache.

use super::*;

/// Storage backend contract for cache objects, response metadata, and variant
/// indexes.
///
/// Implementations may provide backend-enforced commit leases and streaming body
/// handles; wrappers must delegate those capabilities. Methods with default
/// implementations may be overridden for efficiency or remote coordination.
// async-trait emits `#[must_use]` on the boxed future, which is already `#[must_use]`;
// newer clippy reports it as `double_must_use`.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait CacheBackend: Send + Sync {
    /// Backend-enforced publication lease. `None` means coordination is only
    /// process-local (the default for local backends); remote backends must
    /// return a lease their own protocol enforces across independent clients.
    /// Wrappers must delegate this capability.
    async fn lock_commit(
        &self,
        _namespace: &str,
        _primary: &str,
    ) -> Result<Option<Arc<dyn CommitLease>>> {
        Ok(None)
    }

    /// Path-index lease, acquired after a per-primary lease. Backends with
    /// striped locks must use a separate lock domain to avoid stripe aliasing.
    /// Namespace-wide leases already cover the index and skip this call.
    async fn lock_index(
        &self,
        namespace: &str,
        index: &str,
    ) -> Result<Option<Arc<dyn CommitLease>>> {
        self.lock_commit(namespace, index).await
    }

    /// Reads the raw object stored at `key`; `None` is a miss.
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Bytes>>;
    /// Reads raw objects for `keys`, returning one entry per key in order.
    async fn get_many(&self, namespace: &str, keys: &[String]) -> Result<Vec<Option<Bytes>>>;
    /// Reads and decodes the variant index at `key`. Malformed JSON is an error.
    async fn get_decoded_variant_index(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Arc<VariantIndex>>> {
        let Some(raw) = self.get(namespace, key).await? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(serde_json::from_slice(&raw)?)))
    }
    /// Reads and decodes cached response envelopes for `keys` in order. Objects
    /// without the cache metadata magic are treated as missing.
    async fn get_decoded_response_metadata_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<Vec<Option<Arc<CachedResponseEnvelope>>>> {
        self.get_many(namespace, keys)
            .await?
            .into_iter()
            .map(|raw| {
                raw.filter(|bytes| bytes.starts_with(CACHE_METADATA_MAGIC))
                    .map(decode_cached_response_metadata)
                    .transpose()
                    .map(|decoded| decoded.map(Arc::new))
            })
            .collect()
    }
    /// Returns a compound single-variant response when the backend can do so
    /// without making the normal index, metadata, and body reads separately.
    fn get_response_candidate(
        &self,
        _namespace: &str,
        _index_key: &str,
        _now_ms: u64,
    ) -> Result<Option<CachedResponseCandidate>> {
        Ok(None)
    }

    /// Reads one stored cache body, defaulting to wrapping `get` bytes in memory.
    async fn get_object(&self, namespace: &str, key: &str) -> Result<Option<CachedBody>> {
        Ok(self.get(namespace, key).await?.map(CachedBody::from_bytes))
    }
    /// On None/error, no producer may still use the object. On success the
    /// returned completion signal must cover that producer's resource lifetime.
    async fn get_object_stream(
        &self,
        _namespace: &str,
        _key: &str,
        _expected_len: u64,
        _range: Option<(u64, u64)>,
    ) -> Result<Option<CachedBodyStream>> {
        Err(anyhow!(
            "cache backend must implement streaming get_object_stream"
        ))
    }
    /// Writes a raw object under `key` with the given TTL in seconds.
    async fn put(&self, namespace: &str, key: &str, value: &[u8], ttl_secs: u64) -> Result<()>;
    /// Writes one stored cache body. The default stores in-memory bodies through
    /// `put` and rejects file-backed bodies.
    async fn put_object(
        &self,
        namespace: &str,
        key: &str,
        body: &CachedBody,
        ttl_secs: u64,
    ) -> Result<()> {
        match body {
            CachedBody::Memory(value) => self.put(namespace, key, value.as_ref(), ttl_secs).await,
            CachedBody::File(_) => Err(anyhow!(
                "cache backend must implement streaming put_object for file-backed cache bodies"
            )),
        }
    }
    /// Consume the complete body stream before publishing the object. Any
    /// stream error must fail the write without publishing or replacing the
    /// target object; temporary staging data must not be visible as a hit.
    async fn put_object_stream(
        &self,
        _namespace: &str,
        _key: &str,
        _body: Body,
        _max_body_bytes: usize,
        _body_read_timeout: Duration,
        _ttl_secs: u64,
    ) -> Result<u64> {
        Err(anyhow!(
            "cache backend must implement streaming put_object_stream"
        ))
    }

    /// Permanently retire a response's metadata without disrupting an already
    /// held body stream. Split-object backends delete only the metadata key;
    /// co-located backends must override this to retire metadata with the body
    /// object, so independent eviction cannot make the response discoverable.
    /// An error must prevent publication of the replacement's variant index.
    async fn retire_response_metadata(&self, namespace: &str, key: &str) -> Result<()> {
        self.delete(namespace, key).await
    }

    /// Authoritative index/metadata publication guarded by the current writer
    /// lease. Backends with a remote lease MUST override this so the token is
    /// checked in the same backend operation as the mutation; wrappers must
    /// delegate it. The default is only for process-local backends.
    async fn put_fenced(
        &self,
        namespace: &str,
        key: &str,
        value: &[u8],
        ttl_secs: u64,
        _token: Option<&str>,
        _fence_key: Option<&str>,
    ) -> Result<()> {
        self.put(namespace, key, value, ttl_secs).await
    }

    /// Fenced counterpart of `retire_response_metadata`.
    async fn retire_fenced(
        &self,
        namespace: &str,
        key: &str,
        _token: Option<&str>,
        _fence_key: Option<&str>,
    ) -> Result<()> {
        self.retire_response_metadata(namespace, key).await
    }

    /// Fenced counterpart of `delete`, used for the authoritative index.
    async fn delete_fenced(
        &self,
        namespace: &str,
        key: &str,
        _token: Option<&str>,
        _fence_key: Option<&str>,
    ) -> Result<()> {
        self.delete(namespace, key).await
    }

    /// Stores a response body together with its envelope metadata.
    /// `encode_metadata` receives the body length and returns the serialized
    /// envelope, so backends can co-locate metadata with the body in a single
    /// object. The default keeps the body and the metadata as separate
    /// objects.
    async fn put_response(
        &self,
        namespace: &str,
        key: &str,
        body: Body,
        options: BodyStreamWriteOptions,
        encode_metadata: MetadataEncoder,
    ) -> Result<u64> {
        let body_key = cache_body_storage_key(key);
        let body_len = self
            .put_object_stream(
                namespace,
                body_key.as_str(),
                body,
                options.max_body_bytes,
                options.body_read_timeout,
                options.ttl_secs,
            )
            .await?;
        let metadata = encode_metadata(body_len)?;
        self.put(namespace, key, &metadata, options.ttl_secs)
            .await?;
        Ok(body_len)
    }
    /// Deletes the object stored at `key`.
    async fn delete(&self, namespace: &str, key: &str) -> Result<()>;
}
