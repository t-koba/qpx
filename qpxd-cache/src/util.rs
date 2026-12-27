use super::types::{CacheBackend, MAX_VARIANTS_PER_PRIMARY, VariantIndex};
use super::vary::index_storage_key;
use anyhow::{Result, anyhow};
#[cfg(test)]
use http::header::TRANSFER_ENCODING;
use qpx_core::config::CachePolicyConfig;
#[cfg(test)]
use qpx_core::http_message::Headers as OwnedHeaders;
#[cfg(not(test))]
pub use qpx_http::now_millis;
use std::time::Duration;
use tracing::warn;

#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_WALL_CLOCK: (u64, tokio::time::Instant);
}

#[cfg(test)]
pub fn now_millis() -> u64 {
    TEST_WALL_CLOCK
        .try_with(|(epoch_ms, started)| epoch_ms + started.elapsed().as_millis() as u64)
        .unwrap_or_else(|_| qpx_http::now_millis())
}

/// Timer resolution we can reliably schedule for a heartbeat. A one-third
/// cadence needs at least three such ticks in the TTL, so 30 ms is the
/// smallest accepted writer lease; shorter ones are rejected rather than
/// silently allowed to expire before their first renewal.
pub const MIN_WRITER_LEASE_TTL_MS: u64 = 30;
const LEASE_TIMER_TICK_MS: u64 = 10;

pub(crate) fn writer_lease_renewal_interval(ttl_ms: u64) -> Result<Duration> {
    if ttl_ms < MIN_WRITER_LEASE_TTL_MS {
        return Err(anyhow!(
            "writer_lease_ttl_ms must be at least {} (one third of the TTL must be a schedulable {} ms heartbeat tick); got {}",
            MIN_WRITER_LEASE_TTL_MS,
            LEASE_TIMER_TICK_MS,
            ttl_ms
        ));
    }
    Ok(Duration::from_millis(ttl_ms / 3))
}

/// Renews a writer lease in the background until the lease is released or a
/// renewal fails. A failed renewal marks the lease revoked so writers fail
/// closed instead of committing under a lease they no longer hold.
pub(crate) fn spawn_lease_heartbeat<F, Fut>(
    ttl: Duration,
    interval: Duration,
    revoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stop: std::sync::Arc<tokio::sync::Notify>,
    renew: F,
) where
    F: Fn(Duration) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<()>> + Send,
{
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {
                    if renew(ttl).await.is_err() {
                        revoked.store(true, std::sync::atomic::Ordering::Release);
                        break;
                    }
                }
                _ = stop.notified() => break,
            }
        }
    });
}

#[cfg(test)]
pub fn cacheable_content_length(headers: &OwnedHeaders) -> Option<u64> {
    if headers.contains_key(&ord(TRANSFER_ENCODING.as_str())) {
        return None;
    }
    headers.declared_content_length().ok().flatten()
}

pub fn upsert_variant_with_cap(index: &mut VariantIndex, variant_key: &str) -> Vec<String> {
    // Superseded generations are no longer discoverable. Do not delete their
    // objects here: an already-open remote body producer may still need them.
    // They retain the TTL assigned by their writer.
    index
        .variants
        .retain(|v| super::vary::variant_identity(v) != super::vary::variant_identity(variant_key));
    index.variants.push(variant_key.to_string());
    let mut evicted = Vec::new();
    while index.variants.len() > MAX_VARIANTS_PER_PRIMARY {
        if index.variants.is_empty() {
            break;
        }
        evicted.push(index.variants.remove(0));
    }
    evicted
}

pub async fn load_variant_index(
    backend: &dyn CacheBackend,
    namespace: &str,
    primary: &str,
) -> Result<VariantIndex> {
    let raw = backend
        .get(namespace, index_storage_key(primary).as_str())
        .await?;
    let Some(raw) = raw else {
        return Ok(VariantIndex::default());
    };
    let parsed = match serde_json::from_slice::<VariantIndex>(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            warn!(
                error = ?err,
                namespace = %namespace,
                primary = %primary,
                "cache variant index parse failed"
            );
            return Err(err.into());
        }
    };
    Ok(parsed)
}

/// Returns the effective storage namespace for a cache policy.
///
/// Uses the policy's trimmed non-empty `namespace`, otherwise `fallback`, and
/// appends internal generation markers for enabled Cache Groups, targeted
/// `CDN-Cache-Control` mode, and the current cache-control capture semantics, so
/// incompatible entries never share a namespace.
pub fn cache_namespace(policy: &CachePolicyConfig, fallback: &str) -> String {
    let namespace = policy
        .namespace
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback);
    let groups = if policy.enable_cache_groups {
        ":cache-groups-v1"
    } else {
        ""
    };
    let cdn = if policy.target_cdn_cache_control {
        ":cdn-cache-control-v1"
    } else {
        ""
    };
    // Prior metadata could have omitted a non-ASCII Cache-Control field line,
    // or excluded the governing Cache-Control field itself, so never reuse
    // entries captured under an older header policy. The colon is rejected by
    // cache.namespace validation, keeping this marker disjoint from valid
    // configured base namespaces.
    let cache_control_capture = ":cache-control-opaque-v2";
    format!("{namespace}{groups}{cdn}{cache_control_capture}")
}

#[cfg(test)]
fn ord(name: &str) -> qpx_core::http_message::OrdinaryHeaderName {
    qpx_core::http_message::OrdinaryHeaderName::try_from(name).expect("ordinary header name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_renewal_interval_has_headroom_for_every_accepted_ttl() {
        assert_eq!(
            writer_lease_renewal_interval(MIN_WRITER_LEASE_TTL_MS).unwrap(),
            Duration::from_millis(10)
        );
        assert_eq!(
            writer_lease_renewal_interval(5_000).unwrap(),
            Duration::from_millis(1_666)
        );
        for ttl in MIN_WRITER_LEASE_TTL_MS..2_000 {
            let interval = writer_lease_renewal_interval(ttl).unwrap();
            assert!(interval >= Duration::from_millis(10));
            assert!(interval * 3 <= Duration::from_millis(ttl));
        }
        let err = writer_lease_renewal_interval(MIN_WRITER_LEASE_TTL_MS - 1)
            .expect_err("sub-resolution lease must be rejected");
        assert!(err.to_string().contains("at least 30"), "{err}");
    }
}

#[cfg(test)]
mod cache_namespace_tests {
    use super::*;

    #[test]
    fn cache_policy_modes_use_isolated_versioned_namespaces() {
        let base: CachePolicyConfig =
            serde_json::from_str(r#"{"namespace":"tenant-a"}"#).expect("default cache policy");
        let groups: CachePolicyConfig =
            serde_json::from_str(r#"{"namespace":"tenant-a","enable_cache_groups":true}"#)
                .expect("group-enabled cache policy");
        let cdn: CachePolicyConfig =
            serde_json::from_str(r#"{"namespace":"tenant-a","target_cdn_cache_control":true}"#)
                .expect("CDN-targeted cache policy");
        assert_eq!(
            cache_namespace(&base, "default"),
            "tenant-a:cache-control-opaque-v2"
        );
        assert_eq!(
            cache_namespace(&groups, "default"),
            "tenant-a:cache-groups-v1:cache-control-opaque-v2"
        );
        assert_eq!(
            cache_namespace(&cdn, "default"),
            "tenant-a:cdn-cache-control-v1:cache-control-opaque-v2"
        );
    }
}
