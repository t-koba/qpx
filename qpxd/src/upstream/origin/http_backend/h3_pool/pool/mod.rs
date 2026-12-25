use super::{
    DEFAULT_MAX_CONNECTIONS_PER_ORIGIN, DEFAULT_MAX_INFLIGHT_STREAMS_PER_CONNECTION,
    H3_ORIGIN_POOL_SHARDS, H3OriginEntry, H3OriginPool, H3OriginPoolShard, H3PooledConnection,
    MAX_H3_ORIGIN_POOL_KEYS, OriginKey, connect_h3_origin, h3_connection_expired,
    h3_max_connection_age, h3_saturated_wait_duration,
};
use anyhow::{Result, anyhow};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant, timeout_at};

impl H3OriginPool {
    pub(crate) fn new() -> Self {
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
            max_connection_age_ms: std::sync::atomic::AtomicU64::new(
                super::H3_MAX_CONNECTION_AGE_UNSET_MILLIS,
            ),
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
    ) -> Result<Arc<H3PooledConnection>> {
        // Overall checkout deadline: every wait below (capacity or dial
        // rendezvous) is bounded by what remains of it, so retries never
        // extend the caller's timeout.
        let overall_deadline = Instant::now() + timeout_dur;
        let connecting_guard = loop {
            let max_connections_per_origin =
                self.max_connections_per_origin.load(Ordering::Relaxed);
            let max_inflight_streams_per_connection = self
                .max_inflight_streams_per_connection
                .load(Ordering::Relaxed);
            let shard = self.shard_for(&key);
            {
                let mut connections = shard.connections.lock().await;
                let removed = prune_h3_origin_pool(&mut connections)
                    + prune_expired_h3_connections(
                        &mut connections,
                        &key,
                        h3_max_connection_age(self),
                    );
                self.pooled_connections_removed(removed);
                if let Some(existing) = connections
                    .get_mut(&key)
                    .and_then(|entry| entry.next_available(max_inflight_streams_per_connection))
                {
                    super::metrics::reuse();
                    return Ok(reserve_h3_origin_connection(existing));
                }
                let saturated = connections.get_mut(&key).and_then(|entry| {
                    (entry.connections.len() >= max_connections_per_origin)
                        .then(|| entry.least_loaded())
                        .flatten()
                });
                if let Some(saturated) = saturated {
                    drop(connections);
                    let waited = tokio::time::Instant::now();
                    let wait_threshold =
                        h3_connection_stream_capacity(max_inflight_streams_per_connection);
                    // Bound the wait by what remains of the overall checkout
                    // deadline and by the remaining age of the waited
                    // connection: it may expire while capacity is still
                    // full. On an age-bounded wake the loop prunes it and
                    // dials a replacement instead of failing saturation.
                    let now = Instant::now();
                    let remaining_checkout = overall_deadline.saturating_duration_since(now);
                    if remaining_checkout.is_zero() {
                        super::metrics::wait(waited.elapsed());
                        super::metrics::saturation_rejection();
                        return Err(anyhow!(
                            "HTTP/3 origin pool is saturated for {}",
                            key.connect_authority
                        ));
                    }
                    let wait_dur = h3_saturated_wait_duration(
                        &saturated,
                        h3_max_connection_age(self),
                        overall_deadline,
                        now,
                    );
                    if wait_dur.is_zero() {
                        // Already aged out: prune on the next loop iteration
                        // without waiting.
                        continue;
                    }
                    let capacity_ready = saturated
                        .wait_for_inflight_below(wait_threshold, wait_dur)
                        .await;
                    super::metrics::wait(waited.elapsed());
                    if capacity_ready {
                        continue;
                    }
                    if wait_dur < remaining_checkout && Instant::now() < overall_deadline {
                        // Age-bounded wake with overall time left: the waited
                        // connection just expired; prune/select again instead
                        // of failing saturation.
                        continue;
                    }
                    super::metrics::saturation_rejection();
                    return Err(anyhow!(
                        "HTTP/3 origin pool is saturated for {}",
                        key.connect_authority
                    ));
                }
            }

            match self.shard_for(&key).connecting.join(&key).await {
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
        let connection = match connect_h3_origin(&key, trust, overall_deadline).await {
            Ok(connection) => Arc::new(connection),
            Err(err) => {
                connecting_guard.finish().await;
                super::metrics::connection_error("connect");
                return Err(err);
            }
        };
        let shard = self.shard_for(&key);
        let mut connections = shard.connections.lock().await;
        let removed = prune_h3_origin_pool(&mut connections)
            + prune_expired_h3_connections(&mut connections, &key, h3_max_connection_age(self))
            + evict_h3_origin_pool_if_full(&mut connections, &key, self.max_keys_per_shard());
        self.pooled_connections_removed(removed);
        let entry = connections.entry(key.clone()).or_default();
        if entry.connections.len() < self.max_connections_per_origin.load(Ordering::Relaxed) {
            entry.connections.push(connection.clone());
            self.pooled_connection_count.fetch_add(1, Ordering::Relaxed);
            super::metrics::connection_opened();
            drop(connections);
            connecting_guard.finish().await;
            return Ok(reserve_h3_origin_connection(connection));
        }
        let selected = entry.least_loaded().unwrap_or(connection);
        drop(connections);
        connecting_guard.finish().await;
        Ok(reserve_h3_origin_connection(selected))
    }

    fn max_keys_per_shard(&self) -> usize {
        MAX_H3_ORIGIN_POOL_KEYS
            .div_ceil(self.shards.len().max(1))
            .max(1)
    }
}

fn reserve_h3_origin_connection(connection: Arc<H3PooledConnection>) -> Arc<H3PooledConnection> {
    connection.inflight_streams.fetch_add(1, Ordering::Relaxed);
    super::metrics::inflight_opened();
    connection
}

impl H3OriginEntry {
    fn next_available(
        &mut self,
        max_inflight_streams_per_connection: usize,
    ) -> Option<Arc<H3PooledConnection>> {
        if self.connections.is_empty() {
            self.cursor = 0;
            return None;
        }
        let len = self.connections.len();
        for offset in 0..len {
            let idx = (self.cursor + offset) % len;
            let conn = &self.connections[idx];
            let stream_capacity =
                h3_connection_stream_capacity(max_inflight_streams_per_connection);
            let effective_load = h3_connection_effective_load(conn);
            if effective_load < stream_capacity {
                self.cursor = (idx + 1) % len;
                return Some(conn.clone());
            }
        }
        None
    }

    fn least_loaded(&mut self) -> Option<Arc<H3PooledConnection>> {
        let selected = self
            .connections
            .iter()
            .enumerate()
            .min_by_key(|(_, conn)| (h3_connection_effective_load(conn), conn.created_at))
            .map(|(idx, conn)| (idx, conn.clone()));
        if let Some((idx, conn)) = selected {
            self.cursor = (idx + 1) % self.connections.len();
            Some(conn)
        } else {
            self.cursor = 0;
            None
        }
    }
}

fn h3_connection_stream_capacity(max_inflight_streams_per_connection: usize) -> usize {
    max_inflight_streams_per_connection
}

fn h3_connection_effective_load(conn: &H3PooledConnection) -> usize {
    conn.inflight_streams.load(Ordering::Relaxed)
}

fn prune_h3_origin_pool(connections: &mut HashMap<OriginKey, H3OriginEntry>) -> usize {
    let mut removed = 0;
    connections.retain(|_, entry| {
        let before = entry.connections.len();
        entry
            .connections
            .retain(|conn| !conn.session.is_closed() && !conn.session.is_draining());
        removed += before - entry.connections.len();
        if entry.cursor >= entry.connections.len() {
            entry.cursor = 0;
        }
        !entry.connections.is_empty()
    });
    removed
}

fn prune_expired_h3_connections(
    connections: &mut HashMap<OriginKey, H3OriginEntry>,
    key: &OriginKey,
    max_age: Option<Duration>,
) -> usize {
    let Some(max) = max_age else {
        return 0;
    };
    let Some(entry) = connections.get_mut(key) else {
        return 0;
    };
    let before = entry.connections.len();
    entry
        .connections
        .retain(|conn| !h3_connection_expired(conn.created_at, Some(max)));
    let removed = before - entry.connections.len();
    if entry.cursor >= entry.connections.len() {
        entry.cursor = 0;
    }
    if !entry.connections.is_empty() {
        return removed;
    }
    connections.remove(key);
    removed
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
