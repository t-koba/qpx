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
    /// Releases the backend-enforced publication lease. Calling it twice must be
    /// harmless, and a dropped lease must still be best-effort releasable.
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

mod backend;
mod cached_response;
pub use cached_response::*;
mod body;
pub use backend::CacheBackend;

pub(crate) use self::body::bounded_cache_body_stream;
#[cfg(test)]
pub(crate) use self::body::spool_registry::created as created_spool_paths;
pub use self::body::{CachedBody, CachedBodyStream};

mod cached_headers;
pub(crate) use cached_headers::{CACHE_METADATA_MAGIC, CachedHeaders};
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
    pub if_none_match: Vec<Vec<u8>>,
    pub if_modified_since: Option<u64>,
    pub if_range: Option<IfRangeCondition>,
    pub range: Option<ByteRangeSpec>,
    pub has_unsupported_conditionals: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfRangeCondition {
    Etag(Vec<u8>),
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
    /// Stale on arrival but usable as the first-hand result of a completed fill.
    ServeFirstHand,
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
    shards: Vec<Mutex<HashMap<Arc<str>, Arc<RequestCollapseState>>>>,
    mask: usize,
}

struct RequestCollapseState {
    notify: Arc<Notify>,
    published_variant: OnceLock<Arc<str>>,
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
        if let Some(state) = entries.get(key.as_ref()) {
            let mut notified = Box::pin(state.notify.clone().notified_owned());
            // Register now: notify_waiters() in the leader's drop only wakes
            // waiters that are already attached to the notification.
            let _ = notified.as_mut().enable();
            return RequestCollapseJoin::Follower(RequestCollapseWaiter {
                notified,
                state: state.clone(),
            });
        }
        let state = Arc::new(RequestCollapseState {
            notify: Arc::new(Notify::new()),
            published_variant: OnceLock::new(),
        });
        entries.insert(key.clone(), state.clone());
        RequestCollapseJoin::Leader(RequestCollapseGuard {
            registry: Arc::clone(self),
            key,
            state,
        })
    }

    fn remove(&self, key: &str) {
        let shard = qpx_http::sharding::masked(key, self.mask);
        let mut entries = self.shards[shard].lock().unwrap_or_else(|p| p.into_inner());
        let _ = entries.remove(key);
    }
}

/// Result of joining the request-collapse group for one cache key.
pub enum RequestCollapseJoin {
    /// This caller leads the fill and must hold the guard until the response is
    /// stored or abandoned; dropping it wakes all followers.
    Leader(RequestCollapseGuard),
    /// Another caller leads the fill; wait for its publication result and then
    /// either use the stored response as first-hand or retry an ordinary lookup.
    Follower(RequestCollapseWaiter),
}

/// Leader guard for a request-collapse fill; dropping it removes the group entry
/// and wakes all followers.
pub struct RequestCollapseGuard {
    registry: Arc<InFlightLookups>,
    key: Arc<str>,
    state: Arc<RequestCollapseState>,
}

/// Waiter for a request-collapse fill.
pub struct RequestCollapseWaiter {
    notified: Pin<Box<OwnedNotified>>,
    state: Arc<RequestCollapseState>,
}

/// Result of waiting for a request-collapse leader.
pub enum RequestCollapseWaitResult {
    /// The leader did not complete before the caller's deadline.
    TimedOut,
    /// The leader completed; `published_variant` identifies the cache variant
    /// that may be treated as first-hand for matching followers.
    Completed {
        /// Exact cache variant key published by the leader, if any.
        published_variant: Option<Arc<str>>,
    },
}

impl Drop for BackgroundRevalidationGuard {
    fn drop(&mut self) {
        self.registry.remove(self.key.as_ref());
    }
}

impl RequestCollapseGuard {
    /// Records the cache variant published for this group.
    pub fn mark_published(&self, variant_key: &str) {
        let _ = self.state.published_variant.set(Arc::from(variant_key));
    }
}

impl RequestCollapseWaiter {
    /// Waits for the leader and reports the exact published variant, if any.
    pub async fn wait(&mut self, timeout_dur: std::time::Duration) -> RequestCollapseWaitResult {
        if tokio::time::timeout(timeout_dur, self.notified.as_mut())
            .await
            .is_err()
        {
            return RequestCollapseWaitResult::TimedOut;
        }
        let published_variant = self.state.published_variant.get().cloned();
        RequestCollapseWaitResult::Completed { published_variant }
    }
}

impl Drop for RequestCollapseGuard {
    fn drop(&mut self) {
        self.registry.remove(self.key.as_ref());
        self.state.notify.notify_waiters();
    }
}

#[derive(Debug, Clone)]
pub enum VarySpec {
    Any,
    Fields(Vec<String>),
}

#[cfg(test)]
mod cache_status_tests;
