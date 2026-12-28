use super::{
    DEFAULT_MAX_CONNECTIONS_PER_ORIGIN, DEFAULT_MAX_INFLIGHT_STREAMS_PER_CONNECTION,
    H3_ORIGIN_POOL_SHARDS, H3OriginEntry, H3OriginPool, H3OriginPoolShard, H3PooledConnection,
    InflightStreamGuard, MAX_H3_ORIGIN_POOL_KEYS, OriginKey, connect_h3_origin,
    h3_connection_expired,
};
use anyhow::{Result, anyhow};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant, timeout_at};

impl H3OriginPool {
    pub(crate) fn new(max_connection_age: Arc<crate::pool::OriginAgeLimit>) -> Self {
        let shards = (0..H3_ORIGIN_POOL_SHARDS)
            .map(|_| H3OriginPoolShard {
                connections: Mutex::new(HashMap::new()),
                connecting: crate::pool::SingleFlight::new(),
            })
            .collect();
        Self {
            shards,
            max_connections_per_origin: AtomicUsize::new(DEFAULT_MAX_CONNECTIONS_PER_ORIGIN),
            max_inflight_streams_per_connection: AtomicUsize::new(
                DEFAULT_MAX_INFLIGHT_STREAMS_PER_CONNECTION,
            ),
            max_field_section_size: AtomicU64::new(
                qpx_h3::Settings::default().max_field_section_size,
            ),
            max_connection_age,
            pooled_connection_count: AtomicUsize::new(0),
        }
    }

    fn shard_for(&self, key: &OriginKey) -> &H3OriginPoolShard {
        &self.shards[qpx_http::sharding::modulo(key, self.shards.len())]
    }

    pub(super) async fn acquire(
        &self,
        key: OriginKey,
        trust: Option<&CompiledUpstreamTlsTrust>,
        timeout_dur: Duration,
    ) -> Result<InflightStreamGuard> {
        // Overall checkout deadline: every wait below (capacity or dial
        // rendezvous) is bounded by what remains of it, so retries never
        // extend the caller's timeout.
        let overall_deadline = crate::runtime::tokio_deadline_after(timeout_dur);
        let shard = self.shard_for(&key);
        let connecting_guard = loop {
            let max_connections_per_origin =
                self.max_connections_per_origin.load(Ordering::Relaxed);
            let max_inflight_streams_per_connection = self
                .max_inflight_streams_per_connection
                .load(Ordering::Relaxed);
            {
                let mut connections = shard.connections.lock().await;
                if let Some(entry) = connections.get_mut(&key) {
                    self.pooled_connections_removed(entry.prune(
                        self.max_connection_age.load(),
                        self.max_field_section_size(),
                    ));
                    if entry.connections.is_empty() {
                        connections.remove(&key);
                    } else if let Some(existing) =
                        entry.next_available(max_inflight_streams_per_connection)
                    {
                        super::metrics::reuse();
                        return Ok(InflightStreamGuard::reserve(existing));
                    }
                }
                if let Some(entry) = connections.get(&key)
                    && entry.connections.len() >= max_connections_per_origin
                {
                    let sessions: Vec<_> = entry
                        .connections
                        .iter()
                        .map(|c| (c.created_at, c.clone()))
                        .collect();
                    drop(connections);
                    let waited = Instant::now();
                    let retry = crate::pool::wait_for_capacity(
                        sessions,
                        self.max_connection_age.load(),
                        overall_deadline,
                        |connection, duration| async move {
                            connection
                                .wait_for_inflight_below(
                                    max_inflight_streams_per_connection,
                                    duration,
                                )
                                .await
                        },
                    )
                    .await;
                    super::metrics::wait(waited.elapsed());
                    if retry {
                        continue;
                    }
                    super::metrics::saturation_rejection();
                    return Err(anyhow!(
                        "HTTP/3 origin pool is saturated for {}",
                        key.connect_authority
                    ));
                }
            }

            match shard.connecting.join(&key).await {
                crate::pool::FlightRole::Follower(notified) => {
                    timeout_at(overall_deadline, notified).await.map_err(|_| {
                        anyhow!(
                            "HTTP/3 origin pool connect wait timed out for {}",
                            key.connect_authority
                        )
                    })?;
                    continue;
                }
                crate::pool::FlightRole::Leader(guard) => break guard,
            }
        };

        // Pass the absolute checkout deadline itself, not a fresh duration:
        // every dial phase (DNS, QUIC handshake, H3 setup) derives what
        // remains from it, so time spent waiting or in earlier phases is
        // never re-granted to later phases.
        let max_field_section_size = self.max_field_section_size();
        let connection =
            match connect_h3_origin(&key, trust, max_field_section_size, overall_deadline).await {
                Ok(connection) => Arc::new(connection),
                Err(err) => {
                    connecting_guard.finish().await;
                    super::metrics::connection_error("connect");
                    return Err(err);
                }
            };
        let mut connections = shard.connections.lock().await;
        // Reclaim stale peers before capacity eviction, not on every reuse.
        let max_age = self.max_connection_age.load();
        let mut removed = 0;
        connections.retain(|_, entry| {
            removed += entry.prune(max_age, max_field_section_size);
            !entry.connections.is_empty()
        });
        removed += evict_h3_origin_pool_if_full(&mut connections, &key, self.max_keys_per_shard());
        self.pooled_connections_removed(removed);
        let entry = connections.entry(key).or_default();
        if entry.connections.len() < self.max_connections_per_origin.load(Ordering::Relaxed) {
            entry.connections.push(connection.clone());
            self.pooled_connection_count.fetch_add(1, Ordering::Relaxed);
            super::metrics::connection_opened();
        }
        // Reserve before publishing to followers; cancellation during finish
        // must give the capacity back. Never overload a saturated sibling.
        let reserved = InflightStreamGuard::reserve(connection);
        drop(connections);
        connecting_guard.finish().await;
        Ok(reserved)
    }

    fn max_keys_per_shard(&self) -> usize {
        MAX_H3_ORIGIN_POOL_KEYS
            .div_ceil(self.shards.len().max(1))
            .max(1)
    }
}

impl H3OriginEntry {
    fn prune(&mut self, max_age: Option<Duration>, max_field_section_size: u64) -> usize {
        let before = self.connections.len();
        self.connections.retain(|conn| {
            !h3_connection_expired(conn.created_at, max_age)
                && conn.max_field_section_size == max_field_section_size
                && !conn.session.is_closed()
                && !conn.session.is_draining()
        });
        if self.cursor >= self.connections.len() {
            self.cursor = 0;
        }
        before - self.connections.len()
    }

    fn next_available(
        &mut self,
        max_inflight_streams_per_connection: usize,
    ) -> Option<Arc<H3PooledConnection>> {
        let len = self.connections.len();
        for offset in 0..len {
            let idx = (self.cursor + offset) % len;
            let conn = &self.connections[idx];
            if conn.inflight_streams.load(Ordering::Relaxed) < max_inflight_streams_per_connection {
                self.cursor = (idx + 1) % len;
                return Some(conn.clone());
            }
        }
        None
    }
}

fn evict_h3_origin_pool_if_full(
    connections: &mut HashMap<OriginKey, H3OriginEntry>,
    inserting_key: &OriginKey,
    max_keys: usize,
) -> usize {
    if let Some((_, entry)) =
        crate::pool::evict_oldest_if_full(connections, inserting_key, max_keys, |entry| {
            entry.connections.iter().map(|conn| conn.created_at).min()
        })
    {
        super::metrics::eviction("capacity");
        entry.connections.len()
    } else {
        0
    }
}

#[cfg(test)]
mod tests;
