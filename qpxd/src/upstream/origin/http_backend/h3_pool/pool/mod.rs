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
                prune_h3_origin_pool(&mut connections);
                let max_age = h3_max_connection_age(self);
                prune_expired_h3_connections(&mut connections, &key, max_age);
                if let Some(existing) = connections
                    .get_mut(&key)
                    .and_then(|entry| entry.next_available(max_inflight_streams_per_connection))
                {
                    super::metrics::reuse(&key);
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
                    let wait_threshold = h3_connection_stream_capacity(
                        max_inflight_streams_per_connection,
                        &saturated,
                    );
                    // Bound the wait by what remains of the overall checkout
                    // deadline and by the remaining age of the waited
                    // connection: it may expire while capacity is still
                    // full. On an age-bounded wake the loop prunes it and
                    // dials a replacement instead of failing saturation.
                    let now = Instant::now();
                    let remaining_checkout = overall_deadline.saturating_duration_since(now);
                    if remaining_checkout.is_zero() {
                        super::metrics::wait(&key, waited.elapsed());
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
                    super::metrics::wait(&key, waited.elapsed());
                    if capacity_ready {
                        continue;
                    }
                    if wait_dur < remaining_checkout && Instant::now() < overall_deadline {
                        // Age-bounded wake with overall time left: the waited
                        // connection just expired; prune/select again instead
                        // of failing saturation.
                        continue;
                    }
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

        let open_queue_capacity = self
            .max_inflight_streams_per_connection
            .load(Ordering::Relaxed)
            .max(1);
        // Pass the absolute checkout deadline itself, not a fresh duration:
        // every dial phase (DNS, QUIC handshake, H3 setup) derives what
        // remains from it, so time spent waiting or in earlier phases is
        // never re-granted to later phases.
        let connection =
            match connect_h3_origin(&key, trust, overall_deadline, open_queue_capacity).await {
                Ok(connection) => Arc::new(connection),
                Err(err) => {
                    connecting_guard.finish().await;
                    super::metrics::connection_error(&key, "connect");
                    return Err(err);
                }
            };
        let shard = self.shard_for(&key);
        let mut connections = shard.connections.lock().await;
        prune_h3_origin_pool(&mut connections);
        prune_expired_h3_connections(&mut connections, &key, h3_max_connection_age(self));
        evict_h3_origin_pool_if_full(&mut connections, &key, self.max_keys_per_shard());
        let entry = connections.entry(key.clone()).or_default();
        if entry.connections.len() < self.max_connections_per_origin.load(Ordering::Relaxed) {
            entry.connections.push(connection.clone());
            super::metrics::connections(&key, entry.connections.len());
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
    let inflight = connection.inflight_streams.fetch_add(1, Ordering::Relaxed) + 1;
    super::metrics::inflight(connection.origin_label.as_str(), inflight);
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
                h3_connection_stream_capacity(max_inflight_streams_per_connection, conn);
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

fn h3_connection_stream_capacity(
    max_inflight_streams_per_connection: usize,
    conn: &H3PooledConnection,
) -> usize {
    h3_connection_stream_capacity_for_limits(
        max_inflight_streams_per_connection,
        conn.open_queue_capacity,
    )
}

fn h3_connection_effective_load(conn: &H3PooledConnection) -> usize {
    conn.inflight_streams.load(Ordering::Relaxed)
}

fn h3_connection_stream_capacity_for_limits(
    max_inflight_streams_per_connection: usize,
    open_queue_capacity: usize,
) -> usize {
    max_inflight_streams_per_connection.min(open_queue_capacity)
}

fn prune_h3_origin_pool(connections: &mut HashMap<OriginKey, H3OriginEntry>) {
    connections.retain(|_, entry| {
        entry
            .connections
            .retain(|conn| !conn.driver.is_finished() && !conn.open_driver.is_finished());
        if entry.cursor >= entry.connections.len() {
            entry.cursor = 0;
        }
        !entry.connections.is_empty()
    });
}

fn prune_expired_h3_connections(
    connections: &mut HashMap<OriginKey, H3OriginEntry>,
    key: &OriginKey,
    max_age: Option<Duration>,
) {
    let Some(max) = max_age else {
        return;
    };
    let Some(entry) = connections.get_mut(key) else {
        return;
    };
    let before = entry.connections.len();
    entry
        .connections
        .retain(|conn| !h3_connection_expired(conn.created_at, Some(max)));
    if entry.cursor >= entry.connections.len() {
        entry.cursor = 0;
    }
    if entry.connections.len() != before && entry.connections.is_empty() {
        connections.remove(key);
    }
}

fn evict_h3_origin_pool_if_full(
    connections: &mut HashMap<OriginKey, H3OriginEntry>,
    inserting_key: &OriginKey,
    max_keys: usize,
) {
    if let Some(oldest_key) =
        crate::pool::evict_oldest_if_full(connections, inserting_key, max_keys, |entry| {
            entry.connections.iter().map(|conn| conn.created_at).min()
        })
    {
        super::metrics::eviction(&oldest_key, "capacity");
    }
}

#[cfg(test)]
mod tests {
    use super::{H3OriginEntry, H3PooledConnection, OriginKey};
    use super::{h3_connection_expired, prune_expired_h3_connections};
    use qpx_core::tls::UpstreamCertificateInfo;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::{Notify, mpsc};
    use tokio::time::{Duration, Instant};

    fn dummy_h3_connection(created_at: Instant) -> Arc<H3PooledConnection> {
        let (tx, _rx) = mpsc::channel(1);
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("loopback bind"))
            .expect("quinn client endpoint");
        Arc::new(H3PooledConnection {
            request_open_tx: tx,
            open_queue_depth: Arc::new(AtomicUsize::new(0)),
            open_queue_capacity: 128,
            inflight_streams: AtomicUsize::new(0),
            inflight_below_threshold: Notify::new(),
            origin_label: String::from("test"),
            created_at,
            upstream_cert: UpstreamCertificateInfo::default(),
            _endpoint: endpoint,
            driver: tokio::spawn(std::future::pending::<()>()),
            open_driver: tokio::spawn(std::future::pending::<()>()),
        })
    }

    fn test_origin_key() -> OriginKey {
        OriginKey {
            connect_authority: String::from("127.0.0.1:443"),
            server_name: String::from("example.test"),
            trust_key: None,
        }
    }

    #[test]
    fn h3_connection_expiry_matches_configured_age_cap() {
        let fresh = Instant::now();
        let old = Instant::now() - Duration::from_secs(60);
        assert!(!h3_connection_expired(fresh, None));
        assert!(!h3_connection_expired(old, None));
        assert!(!h3_connection_expired(fresh, Some(Duration::from_secs(60))));
        assert!(h3_connection_expired(old, Some(Duration::from_millis(50))));
    }

    #[tokio::test]
    async fn h3_origin_checkout_prunes_age_expired_connection() {
        let key = test_origin_key();
        let mut connections: HashMap<OriginKey, H3OriginEntry> = HashMap::new();
        connections.insert(
            key.clone(),
            H3OriginEntry {
                connections: vec![
                    dummy_h3_connection(Instant::now() - Duration::from_secs(60)),
                    dummy_h3_connection(Instant::now()),
                ],
                cursor: 0,
            },
        );

        prune_expired_h3_connections(&mut connections, &key, Some(Duration::from_millis(50)));

        let entry = connections.get(&key).expect("fresh connection survives");
        assert_eq!(entry.connections.len(), 1);
        assert!(!h3_connection_expired(
            entry.connections[0].created_at,
            Some(Duration::from_millis(50))
        ));
    }

    #[tokio::test]
    async fn h3_origin_checkout_keeps_fresh_connections_below_age_cap() {
        let key = test_origin_key();
        let mut connections: HashMap<OriginKey, H3OriginEntry> = HashMap::new();
        connections.insert(
            key.clone(),
            H3OriginEntry {
                connections: vec![dummy_h3_connection(Instant::now())],
                cursor: 0,
            },
        );

        prune_expired_h3_connections(&mut connections, &key, Some(Duration::from_secs(60)));

        assert_eq!(
            connections
                .get(&key)
                .expect("entry survives")
                .connections
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn h3_origin_checkout_uses_inflight_load_and_open_queue_capacity() {
        let conn = dummy_h3_connection(Instant::now());
        conn.open_queue_depth
            .store(127, std::sync::atomic::Ordering::Relaxed);
        conn.inflight_streams
            .store(63, std::sync::atomic::Ordering::Relaxed);
        let mut entry = H3OriginEntry {
            connections: vec![conn.clone()],
            cursor: 0,
        };

        assert!(Arc::ptr_eq(
            &entry
                .next_available(64)
                .expect("reserved-stream limit still has one slot"),
            &conn
        ));
        conn.inflight_streams
            .store(64, std::sync::atomic::Ordering::Relaxed);
        assert!(entry.next_available(64).is_none());

        conn.inflight_streams
            .store(127, std::sync::atomic::Ordering::Relaxed);
        assert!(Arc::ptr_eq(
            &entry
                .next_available(512)
                .expect("open-queue limit still has one slot"),
            &conn
        ));
        conn.inflight_streams
            .store(128, std::sync::atomic::Ordering::Relaxed);
        assert!(entry.next_available(512).is_none());
    }

    // Needs a runtime: dummy connections bind a real quinn UDP endpoint.
    #[tokio::test]
    async fn h3_saturated_wait_bound_is_min_of_checkout_and_age() {
        use super::super::h3_saturated_wait_duration;

        let now = Instant::now();
        let fresh = dummy_h3_connection(now);
        // Unset max age reduces to the remaining checkout timeout.
        assert_eq!(
            h3_saturated_wait_duration(&fresh, None, now + Duration::from_secs(5), now),
            Duration::from_secs(5)
        );
        // A fresh connection with a generous cap waits out the checkout.
        assert_eq!(
            h3_saturated_wait_duration(
                &fresh,
                Some(Duration::from_secs(60)),
                now + Duration::from_millis(200),
                now,
            ),
            Duration::from_millis(200)
        );
        // A connection expiring before the checkout ends wakes at the age
        // boundary.
        let aging = dummy_h3_connection(now - Duration::from_millis(900));
        assert_eq!(
            h3_saturated_wait_duration(
                &aging,
                Some(Duration::from_secs(1)),
                now + Duration::from_secs(5),
                now,
            ),
            Duration::from_millis(100)
        );
        // An already-expired connection (or a spent checkout) waits zero.
        let expired = dummy_h3_connection(now - Duration::from_secs(60));
        assert!(
            h3_saturated_wait_duration(
                &expired,
                Some(Duration::from_millis(50)),
                now + Duration::from_secs(5),
                now,
            )
            .is_zero()
        );
        assert!(
            h3_saturated_wait_duration(
                &fresh,
                Some(Duration::from_secs(60)),
                now - Duration::from_secs(1),
                now,
            )
            .is_zero()
        );
    }

    fn saturated_h3_connection(created_at: Instant) -> Arc<H3PooledConnection> {
        let conn = dummy_h3_connection(created_at);
        conn.inflight_streams
            .store(1, std::sync::atomic::Ordering::Relaxed);
        conn
    }

    async fn insert_h3_test_connection(
        pool: &super::super::H3OriginPool,
        key: &OriginKey,
        conn: Arc<H3PooledConnection>,
    ) {
        let shard = pool.shard_for(key);
        let mut connections = shard.connections.lock().await;
        connections
            .entry(key.clone())
            .or_default()
            .connections
            .push(conn);
    }

    // A waiter stuck on a saturated connection whose age expires mid-wait
    // must wake at the age boundary, prune it, and use a replacement that
    // appears meanwhile — well before the overall checkout timeout.
    // Pre-fix the wait spans the whole checkout timeout and the checkout
    // fails with saturation.
    #[tokio::test]
    async fn h3_origin_checkout_wakes_at_age_boundary_for_replacement() {
        use super::super::H3OriginPool;

        let pool = Arc::new(H3OriginPool::new());
        pool.set_limits(1, 1);
        pool.set_max_connection_age(Some(Duration::from_millis(1000)));
        let key = test_origin_key();
        // Expires ~200 ms after the test starts; stays saturated forever.
        let expiring = saturated_h3_connection(Instant::now() - Duration::from_millis(800));
        insert_h3_test_connection(&pool, &key, expiring).await;

        let started = Instant::now();
        let checkout = tokio::spawn({
            let pool = pool.clone();
            let key = key.clone();
            async move { pool.acquire(key, None, Duration::from_secs(15)).await }
        });
        // Replacement arrives while the waiter sleeps. It is saturated on
        // arrival so the first loop iteration still waits; it frees capacity
        // only after the aged-out connection's boundary has passed.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let replacement = saturated_h3_connection(Instant::now());
        insert_h3_test_connection(&pool, &key, replacement.clone()).await;
        tokio::time::sleep(Duration::from_millis(450)).await;
        replacement
            .inflight_streams
            .store(0, std::sync::atomic::Ordering::Relaxed);
        replacement.inflight_below_threshold.notify_waiters();

        let acquired = tokio::time::timeout(Duration::from_secs(10), checkout)
            .await
            .expect("checkout must finish before the overall timeout")
            .expect("checkout task must not panic")
            .expect("waiter must wake at the age boundary and use the replacement");
        assert!(
            Arc::ptr_eq(&acquired, &replacement),
            "expired connection must be pruned, replacement checked out"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "age-bounded wake must not span the checkout timeout"
        );
    }

    // The age wake never extends the checkout: with no replacement the
    // waiter still fails with saturation once the overall deadline passes.
    #[tokio::test]
    async fn h3_origin_checkout_honors_overall_timeout() {
        use super::super::H3OriginPool;

        let pool = H3OriginPool::new();
        pool.set_limits(1, 1);
        pool.set_max_connection_age(Some(Duration::from_secs(60)));
        let key = test_origin_key();
        insert_h3_test_connection(&pool, &key, saturated_h3_connection(Instant::now())).await;

        let started = Instant::now();
        let err = match pool.acquire(key, None, Duration::from_millis(300)).await {
            Ok(_) => panic!("saturated pool with no replacement must fail"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("saturated"),
            "unexpected checkout error: {err:?}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200),
            "checkout must wait out its budget, not fail instantly: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "overall timeout must still be honored: {elapsed:?}"
        );
    }
}
