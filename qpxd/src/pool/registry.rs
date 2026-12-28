//! Per-runtime registry of connection pools.
//!
//! Pools are process-lived connection caches that must survive config reloads, but
//! they are owned by [`crate::runtime::RuntimeState`] (not process-global statics)
//! so they are explicit, test-isolatable, and reconfigurable. The registry instance
//! is carried across reloads by [`crate::runtime::Runtime::swap`]; only the
//! configured limits are re-applied on reload.

use crate::http::codec::h2::H2TransportTuning;
use crate::ipc_client::IpcConnectionPool;
use crate::upstream::origin::DirectOriginPools;
use crate::upstream::pool::UpstreamProxyPool;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Shared by all origin protocols across reloads. Configured milliseconds
/// are strictly positive, so zero alone represents an unset limit.
#[derive(Default)]
pub(crate) struct OriginAgeLimit(AtomicU64);

impl OriginAgeLimit {
    pub(crate) fn load(&self) -> Option<Duration> {
        let ms = self.0.load(Ordering::Relaxed);
        (ms != 0).then(|| Duration::from_millis(ms))
    }

    pub(crate) fn store(&self, age: Option<Duration>) {
        let ms = age.map_or(0, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
        });
        self.0.store(ms, Ordering::Relaxed);
    }
}

/// Holds the runtime's connection pools.
pub(crate) struct PoolRegistry {
    /// HTTP/1 upstream-proxy sender pool (forward proxy chaining).
    pub(crate) upstream_proxy: UpstreamProxyPool,
    /// Direct origin connection pools (plain HTTP/1 + HTTPS H1/H2).
    pub(crate) direct_origin: DirectOriginPools,
    /// IPC connection pool (reverse `ipc:` routes / function executor). `Arc` so
    /// the response-relay task can retain it to check the connection back in.
    pub(crate) ipc: Arc<IpcConnectionPool>,
    /// HTTP/3 origin connection pool (upstream `h3://` and Alt-Svc).
    #[cfg(feature = "http3")]
    pub(crate) h3_origin: crate::upstream::origin::H3OriginPool,
    /// qpx-h3 upstream CONNECT session pool (datagram relay).
    #[cfg(feature = "http3")]
    pub(crate) qpx_h3: crate::forward::h3::QpxH3UpstreamSessionPool,
}

/// Pool limits sourced from runtime configuration.
#[derive(Clone, Copy)]
pub(crate) struct PoolLimits {
    pub(crate) upstream_proxy_max_concurrent_per_endpoint: usize,
    pub(crate) http1_max_header_bytes: usize,
    pub(crate) direct_origin_http1_max_idle_per_origin: usize,
    pub(crate) direct_origin_h2_tuning: H2TransportTuning,
    pub(crate) upstream_max_connection_age: Option<Duration>,
    pub(crate) h3_origin_max_connections_per_origin: usize,
    pub(crate) h3_origin_max_inflight_streams_per_connection: usize,
    pub(crate) h3_max_field_section_size_bytes: u64,
}

impl Default for PoolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PoolRegistry {
    pub(crate) fn new() -> Self {
        let direct_origin = DirectOriginPools::new();
        Self {
            upstream_proxy: UpstreamProxyPool::new(),
            ipc: Arc::new(IpcConnectionPool::new()),
            #[cfg(feature = "http3")]
            h3_origin: crate::upstream::origin::H3OriginPool::new(
                direct_origin.max_connection_age.clone(),
            ),
            direct_origin,
            #[cfg(feature = "http3")]
            qpx_h3: crate::forward::h3::QpxH3UpstreamSessionPool::new(),
        }
    }

    /// Applies pool limits from runtime configuration. Called on initial build and,
    /// via [`PoolRegistry::copy_limits_from`], on reload.
    pub(crate) fn apply_limits(&self, limits: PoolLimits) {
        self.upstream_proxy
            .set_max_concurrent_per_endpoint(limits.upstream_proxy_max_concurrent_per_endpoint);
        self.direct_origin
            .set_http1_max_header_bytes(limits.http1_max_header_bytes);
        self.direct_origin
            .set_http1_max_idle_per_origin(limits.direct_origin_http1_max_idle_per_origin);
        self.direct_origin
            .max_connection_age
            .store(limits.upstream_max_connection_age);
        self.direct_origin
            .set_h2_tuning(limits.direct_origin_h2_tuning);
        #[cfg(feature = "http3")]
        {
            self.h3_origin.set_limits(
                limits.h3_origin_max_connections_per_origin,
                limits.h3_origin_max_inflight_streams_per_connection,
                limits.h3_max_field_section_size_bytes,
            );
        }
        #[cfg(not(feature = "http3"))]
        {
            let _ = (
                limits.h3_origin_max_connections_per_origin,
                limits.h3_origin_max_inflight_streams_per_connection,
                limits.h3_max_field_section_size_bytes,
            );
        }
    }

    /// Copies the configured limits from a freshly-built registry into this carried-over
    /// one, so a reload adopts new limits without discarding live pooled connections.
    pub(crate) fn copy_limits_from(&self, other: &PoolRegistry) {
        self.upstream_proxy
            .set_max_concurrent_per_endpoint(other.upstream_proxy.max_concurrent_per_endpoint());
        self.direct_origin
            .set_http1_max_header_bytes(other.direct_origin.http1_max_header_bytes());
        self.direct_origin
            .set_http1_max_idle_per_origin(other.direct_origin.http1_max_idle_per_origin());
        self.direct_origin
            .max_connection_age
            .store(other.direct_origin.max_connection_age.load());
        self.direct_origin
            .set_h2_tuning(other.direct_origin.h2_tuning());
        #[cfg(feature = "http3")]
        {
            self.h3_origin.set_limits(
                other.h3_origin.max_connections_per_origin(),
                other.h3_origin.max_inflight_streams_per_connection(),
                other.h3_origin.max_field_section_size(),
            );
        }
    }
}
