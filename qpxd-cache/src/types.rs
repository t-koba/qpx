use anyhow::{Result, anyhow};
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::Bytes;
use hyper::{Method, StatusCode};
use qpx_core::config::RuntimeConfig;
use qpx_core::http_content_length::VarySelector;
use qpx_core::http_message::Response;
use qpx_http::body::Body;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

pub const CACHE_HEADER: &str = "cache-status";

/// Options for storing a streamed cache object.
pub struct BodyStreamWriteOptions {
    pub max_body_bytes: usize,
    pub body_read_timeout: Duration,
    pub ttl_secs: u64,
}

/// Builds the serialized response envelope once the body length is known.
/// Keeping this synchronous lets co-locating backends write the body and the
/// envelope in one object.
pub type MetadataEncoder = Box<dyn FnOnce(u64) -> Result<Vec<u8>> + Send>;
pub const INDEX_TTL_SECS: u64 = 24 * 60 * 60;
pub const MAX_CACHE_OBJECT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_VARIANTS_PER_PRIMARY: usize = 256;
const BACKGROUND_REVALIDATIONS_SHARDS: usize = 64;
const REQUEST_COLLAPSE_SHARDS: usize = 64;

/// Cross-client publication lease owned by a backend.
///
/// `release` is the normal, awaited path; implementations must also make a
/// dropped lease best-effort releasable so a cancelled commit cannot strand
/// coordination. Releasing twice must be harmless.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait CommitLease: Send + Sync {
    async fn release(&self) -> Result<()>;

    /// Re-checks that this client still owns the backend-enforced lease.
    /// Publication paths call this immediately before their critical section,
    /// so a lease that expired or was reclaimed cannot silently publish.
    async fn validate(&self) -> Result<()> {
        Ok(())
    }

    /// Whether this lease also fences all index keys in the namespace.
    fn covers_namespace(&self) -> bool {
        false
    }

    /// Opaque holder token that a remote backend must check atomically with
    /// each authoritative mutation. `None` means process-local coordination.
    fn fence_token(&self) -> Option<&str> {
        None
    }

    /// Backend-specific coordination key to compare inside the same atomic
    /// mutation. Redis uses it for the server-side lease key; HTTP does not.
    fn fence_key(&self) -> Option<&str> {
        None
    }
}

/// Bounds cache writeback work so slow durable backends cannot exhaust runtime
/// tasks, memory, or file descriptors while origin responses keep flowing.
pub struct CacheWritebackAdmission {
    permits: Arc<Semaphore>,
}

impl CacheWritebackAdmission {
    /// Creates the per-runtime controller with the runtime config's default capacity.
    pub fn with_default_capacity() -> Self {
        let capacity = RuntimeConfig::default().cache_writeback_concurrency;
        Self {
            permits: Arc::new(Semaphore::new(capacity)),
        }
    }

    /// Creates a controller with a positive capacity. The upper bound is Tokio's
    /// intrinsic `Semaphore::MAX_PERMITS`, not a recommended operating limit.
    pub fn with_capacity(capacity: usize) -> Result<Self> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&capacity) {
            return Err(anyhow!(
                "cache writeback capacity must be in 1..={} (Tokio semaphore maximum)",
                Semaphore::MAX_PERMITS
            ));
        }
        Ok(Self {
            permits: Arc::new(Semaphore::new(capacity)),
        })
    }

    pub(crate) fn try_acquire(&self) -> Option<CacheWritebackPermit> {
        self.permits
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|permit| CacheWritebackPermit { _permit: permit })
    }
}

pub(crate) struct CacheWritebackPermit {
    _permit: OwnedSemaphorePermit,
}

pub(crate) fn cache_status_header(
    state: &'static str,
    ttl: Option<u64>,
) -> Result<http::HeaderValue> {
    const SFV_MAX_INTEGER: u64 = 999_999_999_999_999;
    let value = match state {
        "HIT" => match ttl {
            // Delta-seconds saturate at u64::MAX, but RFC 9651 integers stop at
            // SFV_MAX_INTEGER. Clamp the reported ttl instead of failing the
            // whole response: a longer remaining lifetime is still a hit.
            Some(ttl) => format!("qpx; hit; ttl={}", ttl.min(SFV_MAX_INTEGER)),
            None => "qpx; hit".to_string(),
        },
        "MISS" => "qpx; fwd=miss".to_string(),
        "BYPASS" => "qpx; fwd=bypass".to_string(),
        "REVALIDATED" => "qpx; fwd=stale; fwd-status=304".to_string(),
        _ => return Err(anyhow!("unsupported internal cache status: {state}")),
    };
    // Every shape is constructed from fixed RFC 9651 tokens plus a decimal u64.
    // Conformance tests validate the complete shape set; reparsing it for every
    // cache hit adds no runtime safety and materially penalizes the hot path.
    http::HeaderValue::from_maybe_shared(value)
        .map_err(|err| anyhow!("invalid generated Cache-Status header value: {err}"))
}

/// Tracks which `(namespace, variant)` entries currently have an in-flight
/// background revalidation, so duplicates are suppressed. Owned per-runtime by
/// `CacheRuntime` (see the qpxd runtime (`CacheRuntime`)); resetting it on config reload is
/// harmless because entries are transient and self-heal.
pub struct InFlightRevalidations {
    shards: Vec<Mutex<HashSet<Arc<str>>>>,
    mask: usize,
}

impl InFlightRevalidations {
    fn new(shards: usize) -> Self {
        let shards = shards.max(1);
        debug_assert!(shards.is_power_of_two());
        Self {
            shards: qpx_http::sharding::sync_mutex_shards(shards, HashSet::new),
            mask: shards.saturating_sub(1),
        }
    }

    /// Creates a registry with the default shard count.
    pub fn with_default_shards() -> Self {
        Self::new(BACKGROUND_REVALIDATIONS_SHARDS)
    }

    /// Begins a background revalidation for `(namespace, variant_key)`, returning a
    /// guard that releases the slot on drop, or `None` if one is already in flight.
    pub fn try_begin(
        self: &Arc<Self>,
        namespace: &str,
        variant_key: &str,
    ) -> Option<BackgroundRevalidationGuard> {
        let key: Arc<str> = format!("{namespace}::{variant_key}").into();
        if !self.try_insert(key.clone()) {
            return None;
        }
        Some(BackgroundRevalidationGuard {
            registry: Arc::clone(self),
            key,
        })
    }

    fn try_insert(&self, key: Arc<str>) -> bool {
        let shard = qpx_http::sharding::masked(key.as_ref(), self.mask);
        let mut set = self.shards[shard].lock().unwrap_or_else(|p| p.into_inner());
        set.insert(key)
    }

    fn remove(&self, key: &str) {
        let shard = qpx_http::sharding::masked(key, self.mask);
        let mut set = self.shards[shard].lock().unwrap_or_else(|p| p.into_inner());
        let _ = set.remove(key);
    }
}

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

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Bytes>>;
    async fn get_many(&self, namespace: &str, keys: &[String]) -> Result<Vec<Option<Bytes>>>;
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
    async fn get_decoded_response_metadata_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<Vec<Option<Arc<CachedResponseEnvelope>>>> {
        self.get_many(namespace, keys)
            .await?
            .into_iter()
            .map(|raw| {
                raw.map(decode_cached_response_metadata)
                    .transpose()
                    .map(|decoded| decoded.map(Arc::new))
            })
            .collect()
    }
    /// Returns a compound single-variant response when the backend can do so
    /// without making the normal index, metadata, and body reads separately.
    /// `default_variant_key` is the canonical Vary-less variant the backend
    /// probes when no variant index exists for the primary.
    fn get_response_candidate(
        &self,
        _namespace: &str,
        _index_key: &str,
        _default_variant_key: &str,
        _now_ms: u64,
    ) -> Result<Option<CachedResponseCandidate>> {
        Ok(None)
    }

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
    async fn put(&self, namespace: &str, key: &str, value: &[u8], ttl_secs: u64) -> Result<()>;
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
    async fn delete(&self, namespace: &str, key: &str) -> Result<()>;
}

pub struct CachedResponseCandidate {
    pub(crate) envelope: Arc<CachedResponseEnvelope>,
    pub(crate) body: CachedBodyStream,
}

impl CachedResponseCandidate {
    /// Creates a response candidate from already validated metadata and body.
    pub fn new(envelope: Arc<CachedResponseEnvelope>, body: CachedBodyStream) -> Self {
        Self { envelope, body }
    }
}

#[derive(Debug, Clone)]
pub struct CacheRequestKey {
    pub method: std::sync::Arc<str>,
    pub scheme: std::sync::Arc<str>,
    pub authority: std::sync::Arc<str>,
    pub path_and_query: std::sync::Arc<str>,
    pub content_digest: Option<std::sync::Arc<str>>,
    pub(crate) primary_index_storage_key: std::sync::Arc<OnceLock<std::sync::Arc<str>>>,
    pub(crate) primary_default_variant_storage_key: std::sync::Arc<OnceLock<std::sync::Arc<str>>>,
}

#[derive(Debug)]
/// Live cache results retain the opaque response head.
///
/// ```compile_fail
/// use qpxd_cache::LookupOutcome;
/// fn raw_parts(outcome: LookupOutcome) {
///     if let LookupOutcome::Hit(response) = outcome {
///         let _ = response.into_parts();
///     }
/// }
/// ```
///
/// ```compile_fail
/// use qpxd_cache::LookupOutcome;
/// fn raw_framing(outcome: LookupOutcome) {
///     if let LookupOutcome::Hit(mut response) = outcome {
///         response.headers_mut().insert(
///             http::header::CONTENT_LENGTH, http::HeaderValue::from_static("7"));
///     }
/// }
/// ```
pub enum LookupOutcome {
    Hit(Response<Body>),
    StaleWhileRevalidate(Box<Response<Body>>, RevalidationState),
    Miss,
    Revalidate(RevalidationState),
    OnlyIfCachedMiss,
}

/// State carried by a cache lookup that may need origin revalidation.
///
/// The cached response envelope is intentionally internal to `qpxd-cache`;
/// downstream users can pass this state through without reading its stored
/// response headers.
///
/// ```compile_fail
/// use qpxd_cache::RevalidationState;
///
/// fn read_cached_headers(state: &RevalidationState) {
///     let _ = state.envelope.header_map();
/// }
/// ```
///
/// Neither the historical wire pairs nor a hydrated raw map are an API:
///
/// ```compile_fail,E0616
/// use qpxd_cache::RevalidationState;
/// fn read_wire_pairs(state: &RevalidationState) {
///     let _ = &state.envelope.headers.pairs;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use qpxd_cache::RevalidationState;
/// fn read_raw_map(state: &RevalidationState) {
///     let _ = &state.envelope.headers.map;
/// }
/// ```
#[derive(Clone)]
pub struct RevalidationState {
    pub backend: Arc<dyn CacheBackend>,
    pub namespace: String,
    pub variant_key: String,
    pub(crate) stored_key: CacheRequestKey,
    /// The stored response and request have the same target URI. RFC 9111
    /// scopes validators to the URI that produced the stored response;
    /// No-Vary-Search extends response reuse matching, not validator sourcing.
    pub(crate) same_uri: bool,
    pub request_method: Method,
    pub request_directives: RequestDirectives,
    pub(super) envelope: CachedResponseEnvelope,
    pub stale_if_error_secs: Option<u64>,
    /// Per-runtime background-revalidation registry, carried so the spawned task
    /// can dedupe without a process-global.
    pub revalidations: Arc<InFlightRevalidations>,
}

impl RevalidationState {
    /// Attempts to claim the background-revalidation slot for this entry, returning
    /// a guard or `None` if one is already in flight.
    pub fn begin_background_revalidation(&self) -> Option<BackgroundRevalidationGuard> {
        self.revalidations
            .try_begin(&self.namespace, &self.variant_key)
    }
}

impl std::fmt::Debug for RevalidationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevalidationState")
            .field("namespace", &self.namespace)
            .field("variant_key", &self.variant_key)
            .field("request_method", &self.request_method)
            .field("same_uri", &self.same_uri)
            .field("request_directives", &self.request_directives)
            .field("envelope", &self.envelope)
            .field("stale_if_error_secs", &self.stale_if_error_secs)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct CachedResponseEnvelope {
    pub status: u16,
    // Only the private metadata codec can project stored pairs. Cached consumers
    // use typed declarations, non-length lookup or final-response egress.
    pub(crate) headers: CachedHeaders,
    /// The cached Date is a single valid origin field, not a receipt fallback.
    pub(crate) date_is_origin: bool,
    pub body: CachedBody,
    pub body_len: u64,
    pub stored_at_ms: u64,
    pub initial_age_secs: u64,
    pub response_delay_secs: u64,
    pub freshness_lifetime_secs: u64,
    pub vary_headers: Vec<String>,
    pub vary_values: Vec<(String, VarySelector)>,
    /// The parse for this envelope's stored target policy, also used to compute its
    /// freshness lifetime. Lookups only use envelopes with a matching policy.
    pub response_directives: OnceLock<ResponseDirectives>,
    /// Last rendered age-dependent response fields. Cache age advances in whole
    /// seconds, so all hits within the same second can share immutable values.
    pub(crate) response_header_values: OnceLock<Arc<ArcSwapOption<CachedResponseHeaderValues>>>,
}

#[derive(Debug)]
pub(crate) struct CachedResponseHeaderValues {
    cache_state: &'static str,
    current_age: u64,
    ttl: Option<u64>,
    pub(crate) age: http::HeaderValue,
    pub(crate) cache_status: http::HeaderValue,
}

impl CachedResponseEnvelope {
    /// First case-insensitive ETag value from the hydrated headers.
    pub fn etag(&self) -> Option<&str> {
        self.headers
            .get(http::header::ETAG)
            .and_then(|value| value.to_str().ok())
    }

    /// First case-insensitive Last-Modified value from the hydrated headers.
    pub fn last_modified(&self) -> Option<&str> {
        self.headers
            .get(http::header::LAST_MODIFIED)
            .and_then(|value| value.to_str().ok())
    }

    /// First case-insensitive Date value from the hydrated headers.
    pub fn date(&self) -> Option<&str> {
        self.headers
            .get(http::header::DATE)
            .and_then(|value| value.to_str().ok())
    }

    pub fn response_directives(&self) -> &ResponseDirectives {
        self.response_directives
            .get_or_init(|| self.headers.directives())
    }

    pub(crate) fn response_header_values(
        &self,
        cache_state: &'static str,
        current_age: u64,
        ttl: Option<u64>,
    ) -> Result<(http::HeaderValue, http::HeaderValue)> {
        let cache = self
            .response_header_values
            .get_or_init(|| Arc::new(ArcSwapOption::empty()));
        let cached = cache.load();
        if let Some(values) = cached.as_ref()
            && values.cache_state == cache_state
            && values.current_age == current_age
            && values.ttl == ttl
        {
            return Ok((values.age.clone(), values.cache_status.clone()));
        }
        drop(cached);
        let values = Arc::new(CachedResponseHeaderValues {
            cache_state,
            current_age,
            ttl,
            age: http::HeaderValue::from_maybe_shared(current_age.to_string())
                .map_err(|error| anyhow!("invalid generated Age header value: {error}"))?,
            cache_status: cache_status_header(cache_state, ttl)?,
        });
        let rendered = (values.age.clone(), values.cache_status.clone());
        cache.store(Some(Arc::clone(&values)));
        Ok(rendered)
    }
}

mod body;

pub(crate) use self::body::bounded_cache_body_stream;
#[cfg(test)]
pub(crate) use self::body::spool_registry::created as created_spool_paths;
pub use self::body::{CachedBody, CachedBodyStream};

mod cached_headers;
pub(crate) use cached_headers::CachedHeaders;
pub use cached_headers::{decode_cached_response_metadata, encode_cached_response_metadata};

pub fn cache_body_storage_key(variant_key: &str) -> String {
    format!("{variant_key}:body")
}

pub(crate) fn is_cache_body_storage_key(key: &str) -> bool {
    key.strip_suffix(":body")
        .is_some_and(|variant| !variant.is_empty())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VariantIndex {
    pub variants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) search_path: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RequestDirectives {
    pub no_store: bool,
    pub no_cache: bool,
    pub only_if_cached: bool,
    pub max_age: Option<u64>,
    pub max_stale: Option<Option<u64>>,
    pub min_fresh: Option<u64>,
    pub has_conditional: bool,
    pub if_match: Vec<String>,
    pub if_none_match: Vec<String>,
    pub if_modified_since: Option<u64>,
    pub if_unmodified_since: Option<u64>,
    pub if_range: Option<IfRangeCondition>,
    pub range: Option<ByteRangeSpec>,
    pub has_unsupported_conditionals: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfRangeCondition {
    Etag(String),
    Date(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteRangeSpec {
    From { start: u64, end: Option<u64> },
    Suffix { len: u64 },
}

#[derive(Debug, Clone, Default)]
pub struct ResponseDirectives {
    pub no_store: bool,
    pub no_cache: bool,
    pub no_cache_fields: Vec<String>,
    pub must_understand: bool,
    pub private: bool,
    pub private_fields: Vec<String>,
    pub public: bool,
    pub must_revalidate: bool,
    /// True only for bare ordinary syntax or its valid targeted equivalent;
    /// permits shared storage of Authorization-bearing responses under RFC 9111 §3.5.
    pub must_revalidate_authorization_storage: bool,
    pub proxy_revalidate: bool,
    pub immutable: bool,
    pub no_transform: bool,
    pub max_age: Option<u64>,
    pub s_maxage: Option<u64>,
    pub invalid_freshness: bool,
    pub stale_while_revalidate: Option<u64>,
    pub stale_if_error: Option<u64>,
}

impl ResponseDirectives {
    pub(crate) fn excluded_fields(&self) -> impl Iterator<Item = &str> {
        self.no_cache_fields
            .iter()
            .chain(&self.private_fields)
            .map(String::as_str)
    }

    /// Whether a stale response must not be reused without origin revalidation.
    ///
    /// RFC 9111 §5.2.2.10: s-maxage incorporates proxy-revalidate semantics, so
    /// a shared cache MUST NOT reuse a stale s-maxage response until it has
    /// been successfully validated with the origin — exactly like explicit
    /// must-revalidate and proxy-revalidate.
    ///
    /// RFC 9111 §5.2.2.4: an unqualified response no-cache MUST NOT satisfy
    /// another request without forwarding for validation and receiving a
    /// successful response, even for caches configured to send stale. This
    /// covers the stale-while-revalidate and stale-if-error gates, which
    /// otherwise serve stale while the fresh and max-stale gates refuse.
    /// `no_cache` is set only for bare (or fail-closed empty) no-cache;
    /// qualified field lists live in `no_cache_fields` and stay reusable.
    pub fn forbids_stale_reuse(&self) -> bool {
        self.must_revalidate || self.proxy_revalidate || self.s_maxage.is_some() || self.no_cache
    }
}

#[derive(Debug, Clone)]
pub enum CacheEntryDisposition {
    ServeFresh,
    ServeStale,
    ServeStaleWhileRevalidate,
    RequiresRevalidation,
}

pub struct BackgroundRevalidationGuard {
    registry: Arc<InFlightRevalidations>,
    key: Arc<str>,
}

/// Per-runtime request-collapse registry: coalesces concurrent cache fills for the
/// same key behind a single leader. Owned by `CacheRuntime`.
pub struct InFlightLookups {
    shards: Vec<Mutex<HashMap<Arc<str>, Arc<Notify>>>>,
    mask: usize,
}

impl InFlightLookups {
    fn new(shards: usize) -> Self {
        let shards = shards.max(1);
        debug_assert!(shards.is_power_of_two());
        Self {
            shards: qpx_http::sharding::sync_mutex_shards(shards, HashMap::new),
            mask: shards.saturating_sub(1),
        }
    }

    /// Creates a registry with the default shard count.
    pub fn with_default_shards() -> Self {
        Self::new(REQUEST_COLLAPSE_SHARDS)
    }

    /// Joins the request-collapse group for `key`: the first caller becomes the
    /// leader (and receives a guard that wakes followers on drop), others wait.
    pub fn begin(self: &Arc<Self>, key: &CacheRequestKey) -> RequestCollapseJoin {
        let key = key.primary_hash_arc();
        let shard = qpx_http::sharding::masked(key.as_ref(), self.mask);
        let mut entries = self.shards[shard].lock().unwrap_or_else(|p| p.into_inner());
        if let Some(notify) = entries.get(key.as_ref()) {
            let mut notified = Box::pin(notify.clone().notified_owned());
            // Register now: notify_waiters() in the leader's drop only wakes
            // waiters that are already attached to the notification.
            let _ = notified.as_mut().enable();
            return RequestCollapseJoin::Follower(RequestCollapseWaiter { notified });
        }
        let notify = Arc::new(Notify::new());
        entries.insert(key.clone(), notify.clone());
        RequestCollapseJoin::Leader(RequestCollapseGuard {
            registry: Arc::clone(self),
            key,
            notify,
        })
    }

    fn remove(&self, key: &str) {
        let shard = qpx_http::sharding::masked(key, self.mask);
        let mut entries = self.shards[shard].lock().unwrap_or_else(|p| p.into_inner());
        let _ = entries.remove(key);
    }
}

pub enum RequestCollapseJoin {
    Leader(RequestCollapseGuard),
    Follower(RequestCollapseWaiter),
}

pub struct RequestCollapseGuard {
    registry: Arc<InFlightLookups>,
    key: Arc<str>,
    notify: Arc<Notify>,
}

pub struct RequestCollapseWaiter {
    notified: Pin<Box<OwnedNotified>>,
}

impl Drop for BackgroundRevalidationGuard {
    fn drop(&mut self) {
        self.registry.remove(self.key.as_ref());
    }
}

impl RequestCollapseWaiter {
    pub async fn wait(&mut self, timeout_dur: std::time::Duration) -> bool {
        tokio::time::timeout(timeout_dur, self.notified.as_mut())
            .await
            .is_ok()
    }
}

impl Drop for RequestCollapseGuard {
    fn drop(&mut self) {
        self.registry.remove(self.key.as_ref());
        self.notify.notify_waiters();
    }
}

#[derive(Debug, Clone)]
pub enum VarySpec {
    Any,
    Fields(Vec<String>),
}

#[cfg(test)]
mod cache_status_tests {
    use super::{CacheWritebackAdmission, CachedBody, CachedResponseEnvelope, cache_status_header};
    use std::sync::{Arc, OnceLock};

    #[test]
    fn generated_cache_status_shapes_are_rfc_9651_lists() {
        for (state, ttl) in [
            ("HIT", None),
            ("HIT", Some(0)),
            ("HIT", Some(999_999_999_999_999)),
            ("MISS", None),
            ("BYPASS", None),
            ("REVALIDATED", None),
        ] {
            let value = cache_status_header(state, ttl).expect("build Cache-Status");
            qpx_http::structured_fields::parse_list(value.as_bytes())
                .expect("parse generated Cache-Status");
        }
        let saturated = cache_status_header("HIT", Some(u64::MAX)).expect("clamped ttl");
        assert_eq!(
            saturated.to_str().expect("valid header text"),
            "qpx; hit; ttl=999999999999999"
        );
        qpx_http::structured_fields::parse_list(saturated.as_bytes())
            .expect("parse clamped Cache-Status");
    }

    #[test]
    fn cache_writeback_admission_is_bounded_and_recovers_capacity() {
        for (admission, capacity) in [
            (CacheWritebackAdmission::with_default_capacity(), 16),
            (CacheWritebackAdmission::with_capacity(2).unwrap(), 2),
        ] {
            let mut permits = (0..capacity)
                .map(|_| admission.try_acquire().expect("writeback permit"))
                .collect::<Vec<_>>();

            assert!(admission.try_acquire().is_none());
            permits.pop();
            assert!(admission.try_acquire().is_some());
        }
    }

    #[test]
    fn cache_writeback_admission_rejects_invalid_capacity_before_constructing_semaphore() {
        use tokio::sync::Semaphore;

        assert!(CacheWritebackAdmission::with_capacity(0).is_err());
        assert!(CacheWritebackAdmission::with_capacity(Semaphore::MAX_PERMITS + 1).is_err());
        assert!(CacheWritebackAdmission::with_capacity(Semaphore::MAX_PERMITS).is_ok());
    }

    #[test]
    fn age_dependent_response_fields_are_shared_only_for_an_exact_value_set() {
        let envelope = CachedResponseEnvelope {
            status: 200,
            headers: crate::types::CachedHeaders::from_pairs(Vec::new()),
            body: CachedBody::default(),
            body_len: 0,
            stored_at_ms: 0,
            initial_age_secs: 0,
            response_delay_secs: 0,
            freshness_lifetime_secs: 60,
            vary_headers: Vec::new(),
            vary_values: Vec::new(),
            response_directives: OnceLock::new(),
            date_is_origin: false,
            response_header_values: OnceLock::new(),
        };

        let first = envelope
            .response_header_values("HIT", 7, Some(53))
            .expect("first response fields");
        let first_cached = envelope
            .response_header_values
            .get()
            .expect("initialized response field cache")
            .load_full()
            .expect("first cached response fields");
        let repeated = envelope
            .response_header_values("HIT", 7, Some(53))
            .expect("repeated response fields");
        let repeated_cached = envelope
            .response_header_values
            .get()
            .expect("initialized response field cache")
            .load_full()
            .expect("repeated cached response fields");
        let advanced = envelope
            .response_header_values("HIT", 8, Some(52))
            .expect("advanced response fields");

        assert!(Arc::ptr_eq(&first_cached, &repeated_cached));
        assert_eq!(first, repeated);
        assert_ne!(first, advanced);
        assert_eq!(advanced.0, "8");
        assert_eq!(advanced.1, "qpx; hit; ttl=52");
    }
}
