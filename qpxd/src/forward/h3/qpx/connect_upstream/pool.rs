use anyhow::{Result, anyhow};
use std::collections::HashMap;
use std::hash::Hash;
use tokio::net::lookup_host;
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant, timeout_at};

const QPX_H3_UPSTREAM_SESSION_POOL_SHARDS: usize = 64;
const MAX_QPX_H3_UPSTREAM_SESSIONS: usize = 1024;

/// Per-runtime pool of upstream qpx-h3 CONNECT sessions (datagram relay).
/// Uses the same live limits as the ordinary HTTP/3 origin pool.
pub(crate) struct QpxH3UpstreamSessionPool {
    shards: Vec<QpxH3UpstreamSessionPoolShard>,
}

struct QpxH3UpstreamSessionPoolShard {
    sessions: Mutex<HashMap<QpxH3UpstreamSessionKey, Vec<PooledQpxH3Session>>>,
    connecting: crate::pool::SingleFlight<QpxH3UpstreamSessionKey>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub(super) struct QpxH3UpstreamSessionKey {
    pub(super) address: Option<std::net::SocketAddr>,
    pub(super) connect_host: String,
    pub(super) connect_port: u16,
    pub(super) verify_upstream: bool,
    pub(super) trust_key: Option<String>,
    pub(super) enable_datagram: bool,
}

struct PooledQpxH3Session {
    session: qpx_h3::ClientSession,
    created_at: Instant,
}

impl QpxH3UpstreamSessionPool {
    pub(crate) fn new() -> Self {
        let shards = (0..QPX_H3_UPSTREAM_SESSION_POOL_SHARDS)
            .map(|_| QpxH3UpstreamSessionPoolShard {
                sessions: Mutex::new(HashMap::new()),
                connecting: crate::pool::SingleFlight::new(),
            })
            .collect();
        Self { shards }
    }

    fn shard_for(&self, key: &QpxH3UpstreamSessionKey) -> &QpxH3UpstreamSessionPoolShard {
        &self.shards[qpx_http::sharding::modulo(key, self.shards.len())]
    }

    fn max_keys_per_shard(&self) -> usize {
        MAX_QPX_H3_UPSTREAM_SESSIONS
            .div_ceil(self.shards.len().max(1))
            .max(1)
    }

    async fn acquire(
        &self,
        limits: &crate::upstream::origin::H3OriginPool,
        key: QpxH3UpstreamSessionKey,
        trust: Option<&qpx_core::tls::CompiledUpstreamTlsTrust>,
        timeout_dur: Duration,
        deadline: Instant,
    ) -> Result<qpx_h3::ClientSession> {
        let connecting_guard = loop {
            let max_streams = limits.max_inflight_streams_per_connection();
            let saturated = {
                let shard = self.shard_for(&key);
                let mut sessions = shard.sessions.lock().await;
                let max_age = limits.max_connection_age();
                prune_qpx_h3_upstream_sessions(&mut sessions, max_age);
                let entries = sessions.get(&key).map(Vec::as_slice).unwrap_or_default();
                if let Some(session) = least_loaded_qpx_h3_session(entries, max_streams) {
                    return Ok(session);
                }
                if entries.len() >= limits.max_connections_per_origin() {
                    // Any retiring session frees a slot for a new connection.
                    let wake = max_age
                        .and_then(|age| oldest_session(entries)?.checked_add(age))
                        .unwrap_or(deadline)
                        .min(deadline);
                    least_busy_qpx_h3_session(entries).map(|session| (session, wake))
                } else {
                    None
                }
            };
            if let Some((session, wake)) = saturated {
                let available = session
                    .wait_for_inflight_below(
                        max_streams,
                        wake.saturating_duration_since(Instant::now()),
                    )
                    .await;
                if available || wake < deadline {
                    continue;
                }
                return Err(anyhow!(
                    "qpx-h3 upstream session pool is saturated for {}:{}",
                    key.connect_host,
                    key.connect_port
                ));
            }

            match self.shard_for(&key).connecting.join(&key).await {
                crate::pool::FlightRole::Follower(notified) => {
                    let _ = notified.await;
                    continue;
                }
                crate::pool::FlightRole::Leader(guard) => break guard,
            }
        };

        let max_inflight_streams_per_session = limits.max_inflight_streams_per_connection();
        let session = match connect_qpx_h3_upstream_session(
            &key,
            trust,
            timeout_dur,
            deadline,
            max_inflight_streams_per_session,
        )
        .await
        {
            Ok(session) => session,
            Err(err) => {
                connecting_guard.finish().await;
                return Err(err);
            }
        };
        let shard = self.shard_for(&key);
        let mut sessions = shard.sessions.lock().await;
        prune_qpx_h3_upstream_sessions(&mut sessions, limits.max_connection_age());
        evict_qpx_h3_upstream_session_if_full(&mut sessions, &key, self.max_keys_per_shard());
        let entry = sessions.entry(key.clone()).or_default();
        if entry.len() < limits.max_connections_per_origin() {
            entry.push(PooledQpxH3Session {
                session: session.clone(),
                created_at: Instant::now(),
            });
        }
        let session =
            least_loaded_qpx_h3_session(entry.as_slice(), max_inflight_streams_per_session)
                .unwrap_or(session);
        drop(sessions);
        connecting_guard.finish().await;
        Ok(session)
    }
}

async fn connect_qpx_h3_upstream_at(
    key: &QpxH3UpstreamSessionKey,
    trust: Option<&qpx_core::tls::CompiledUpstreamTlsTrust>,
    upstream_addr: std::net::SocketAddr,
    deadline: Instant,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let bind_addr = crate::http3::quic::upstream_client_bind_addr(upstream_addr);
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(crate::http3::quic::build_h3_client_config(
        key.verify_upstream,
        trust,
    )?);
    let connection = timeout_at(
        deadline,
        endpoint.connect(upstream_addr, &key.connect_host)?,
    )
    .await
    .map_err(|_| anyhow!("qpx-h3 upstream connect timed out"))??;
    Ok((endpoint, connection))
}

async fn connect_qpx_h3_upstream_session(
    key: &QpxH3UpstreamSessionKey,
    trust: Option<&qpx_core::tls::CompiledUpstreamTlsTrust>,
    timeout_dur: Duration,
    deadline: Instant,
    max_inflight_streams_per_session: usize,
) -> Result<qpx_h3::ClientSession> {
    let addresses: Vec<std::net::SocketAddr> = if let Some(address) = key.address {
        vec![address]
    } else {
        lookup_host((key.connect_host.as_str(), key.connect_port))
            .await?
            .collect()
    };
    if addresses.is_empty() {
        return Err(anyhow!("failed to resolve qpx-h3 upstream"));
    }
    let (endpoint, connection) = match qpx_core::dial::connect_first_staggered(
        addresses,
        qpx_core::dial::CONNECTION_ATTEMPT_DELAY,
        deadline,
        |upstream_addr| connect_qpx_h3_upstream_at(key, trust, upstream_addr, deadline),
    )
    .await
    {
        Ok(connection) => connection,
        Err(qpx_core::dial::DialError::Failed(error)) => return Err(error),
        Err(qpx_core::dial::DialError::TimedOut(error)) => {
            return Err(anyhow::Error::new(error));
        }
        Err(qpx_core::dial::DialError::NoAddress) => {
            return Err(anyhow!("no address to connect to"));
        }
    };
    crate::http3::quic::enforce_h3_connection_trust(&connection, &key.connect_host, trust)?;
    qpx_h3::ClientSession::new(
        endpoint,
        connection,
        qpx_h3_upstream_session_settings(key, timeout_dur, max_inflight_streams_per_session),
        timeout_dur,
    )
    .await
    .map_err(Into::into)
}

fn qpx_h3_upstream_session_settings(
    key: &QpxH3UpstreamSessionKey,
    timeout_dur: Duration,
    max_inflight_streams_per_session: usize,
) -> qpx_h3::Settings {
    qpx_h3::Settings {
        enable_extended_connect: true,
        enable_datagram: key.enable_datagram,
        max_request_body_bytes: 16 * 1024 * 1024,
        max_concurrent_streams_per_connection: max_inflight_streams_per_session,
        read_timeout: timeout_dur,
        ..Default::default()
    }
}

fn prune_qpx_h3_upstream_sessions(
    sessions: &mut HashMap<QpxH3UpstreamSessionKey, Vec<PooledQpxH3Session>>,
    max_age: Option<Duration>,
) {
    let now = Instant::now();
    sessions.retain(|_, entries| {
        entries.retain(|entry| {
            !entry.session.is_closed()
                && !entry.session.is_draining()
                && max_age.is_none_or(|age| now.duration_since(entry.created_at) < age)
        });
        !entries.is_empty()
    });
}

fn evict_qpx_h3_upstream_session_if_full(
    sessions: &mut HashMap<QpxH3UpstreamSessionKey, Vec<PooledQpxH3Session>>,
    inserting_key: &QpxH3UpstreamSessionKey,
    max_keys: usize,
) {
    crate::pool::evict_oldest_if_full(sessions, inserting_key, max_keys, |entries| {
        oldest_session(entries)
    });
}

fn oldest_session(entries: &[PooledQpxH3Session]) -> Option<Instant> {
    entries.iter().map(|entry| entry.created_at).min()
}

fn least_loaded_qpx_h3_session(
    entries: &[PooledQpxH3Session],
    max_inflight_streams_per_session: usize,
) -> Option<qpx_h3::ClientSession> {
    entries
        .iter()
        .filter(|entry| entry.session.inflight_streams() < max_inflight_streams_per_session)
        .min_by_key(|entry| (entry.session.inflight_streams(), entry.created_at))
        .map(|entry| entry.session.clone())
}

fn least_busy_qpx_h3_session(entries: &[PooledQpxH3Session]) -> Option<qpx_h3::ClientSession> {
    entries
        .iter()
        .min_by_key(|entry| (entry.session.inflight_streams(), entry.created_at))
        .map(|entry| entry.session.clone())
}

pub(super) async fn open_pooled_qpx_h3_extended_connect_stream(
    pools: &crate::pool::PoolRegistry,
    key: QpxH3UpstreamSessionKey,
    trust: Option<&qpx_core::tls::CompiledUpstreamTlsTrust>,
    request: qpx_core::http_message::Request<()>,
    protocol: Option<qpx_h3::Protocol>,
    timeout_dur: Duration,
) -> Result<qpx_h3::ExtendedConnectStream> {
    // Setup has one budget across contention, QUIC, SETTINGS and response
    // headers. Keep the configured read timeout for the established stream.
    let timeout_dur = crate::runtime::clamp_timer_duration(timeout_dur);
    let deadline = Instant::now() + timeout_dur;
    timeout_at(deadline, async {
        let mut retry = true;
        loop {
            let session = pools
                .qpx_h3
                .acquire(&pools.h3_origin, key.clone(), trust, timeout_dur, deadline)
                .await?;
            match session
                .open_extended_connect_stream(
                    request.clone().into_http_for_codec()?,
                    protocol.clone(),
                    timeout_dur,
                )
                .await
            {
                Ok(stream) => return Ok(stream),
                // Acquire prunes the unusable session without discarding healthy siblings.
                Err(_) if retry && (session.is_closed() || session.is_draining()) => retry = false,
                Err(err) => return Err(err.into()),
            }
        }
    })
    .await
    .map_err(|_| anyhow!("HTTP/3 extended CONNECT establishment timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::FlightRole;

    fn test_key() -> QpxH3UpstreamSessionKey {
        QpxH3UpstreamSessionKey {
            address: None,
            connect_host: "proxy.invalid".into(),
            connect_port: 443,
            verify_upstream: true,
            trust_key: None,
            enable_datagram: true,
        }
    }

    #[tokio::test]
    async fn saturated_checkout_reconsiders_at_session_expiry() -> Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        let mut connect = async || {
            let (endpoint, connection, requests) =
                crate::http3::qpx_stream::test_support::qpx_loopback(&mut tasks, None).await?;
            let session = qpx_h3::ClientSession::new(
                endpoint,
                connection,
                Default::default(),
                Duration::from_secs(5),
            )
            .await?;
            Ok::<_, anyhow::Error>((session, requests))
        };
        let (old, _requests) = connect().await?;
        let (fresh, _replacement_requests) = connect().await?;
        let _active = old
            .open_request_stream(
                http::Request::builder()
                    .uri("https://localhost/")
                    .body(())?,
                Duration::from_secs(5),
            )
            .await?;
        let pools = crate::pool::PoolRegistry::new();
        let key = test_key();
        let shard = pools.qpx_h3.shard_for(&key);
        pools.h3_origin.set_limits(1, 1);
        let age = Duration::from_secs(1);
        pools.h3_origin.set_max_connection_age(Some(age));
        tokio::time::pause();
        let start = Instant::now();
        shard.sessions.lock().await.insert(
            key.clone(),
            vec![PooledQpxH3Session {
                session: old,
                created_at: start,
            }],
        );
        let timeout = Duration::from_secs(10);
        let checkout = pools.qpx_h3.acquire(
            &pools.h3_origin,
            key.clone(),
            None,
            timeout,
            start + timeout,
        );
        tokio::pin!(checkout);
        assert!(tokio::time::timeout(age / 2, &mut checkout).await.is_err());
        // The limit increases and another dial completes during the wait.
        pools.h3_origin.set_limits(2, 1);
        shard
            .sessions
            .lock()
            .await
            .get_mut(&key)
            .unwrap()
            .push(PooledQpxH3Session {
                session: fresh,
                created_at: Instant::now(),
            });
        tokio::time::timeout(age * 3 / 4, checkout).await??;
        assert!(start.elapsed() >= age);
        assert_eq!(
            shard.sessions.lock().await[&key].len(),
            1,
            "expired session must leave the pool"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn successive_connect_leaders_do_not_restart_the_open_timeout() {
        let pool = crate::pool::PoolRegistry::new();
        let key = test_key();
        let connecting = &pool.qpx_h3.shard_for(&key).connecting;
        let FlightRole::Leader(first) = connecting.join(&key).await else {
            panic!()
        };
        let open = open_pooled_qpx_h3_extended_connect_stream(
            &pool,
            key.clone(),
            None,
            qpx_core::http_message::Request::new(()),
            Some(qpx_h3::Protocol::ConnectUdp),
            Duration::from_secs(10),
        );
        tokio::pin!(open);
        assert!(
            tokio::time::timeout(Duration::from_secs(7), &mut open)
                .await
                .is_err()
        );
        first.finish().await;
        let FlightRole::Leader(second) = connecting.join(&key).await else {
            panic!()
        };
        let result = tokio::time::timeout(Duration::from_secs(4), open)
            .await
            .expect("original deadline");
        assert!(result.is_err());
        second.finish().await;
    }
}
