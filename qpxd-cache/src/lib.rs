//! RFC 9111 HTTP proxy cache primitives used by `qpxd`.
//!
//! `qpxd-cache` owns cache entries, freshness and Vary selection, request
//! collapse, revalidation, invalidation, opt-in RFC 9875 Cache Groups, and the
//! memory, disk, Redis, and HTTP storage backends. `qpxd` owns request-path
//! orchestration, policy integration, and runtime assembly; `qid` owns identity,
//! sessions, tokens, policy decisions, and audit.

#![warn(missing_docs)]

mod backend_disk;
mod backend_http;
mod backend_redis;
mod directives;
mod freshness;
mod groups;
mod hash;
mod vary;

mod backends;
mod entry;
mod invalidate;
mod key;
mod lookup_ops;
mod metrics;
mod no_vary_search;
mod partial;
mod store;
mod types;
mod util;

pub use backends::build_backends;
pub use directives::parse_cache_control_response_directives;
pub use invalidate::{maybe_invalidate, purge_cache_key};
pub use key::normalize_authority;
pub use lookup_ops::{
    attach_revalidation_headers, build_hot_hit_response, build_only_if_cached_miss_response,
    lookup, lookup_after_collapse, maybe_build_stale_if_error_response,
};
pub use metrics::register_writeback_admission_rejections;
pub use store::{
    CacheRevalidationTiming, CacheStoreContext, CacheStoreTiming, maybe_store, maybe_store_at,
    refresh_at, revalidate_not_modified, revalidate_not_modified_at,
};
pub use types::{
    CacheBackend, CacheRequestKey, CacheWritebackAdmission, CommitLease, LookupOutcome,
    RevalidationState,
};
pub use types::{
    CachedBody, CachedBodyStream, InFlightLookups, InFlightRevalidations, RequestCollapseGuard,
    RequestCollapseJoin, RequestCollapseWaitResult,
};
pub use util::cache_namespace;

#[cfg(test)]
mod tests;
