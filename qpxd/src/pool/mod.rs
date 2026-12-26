//! Orthogonal, reusable connection-pool building blocks.
//!
//! These primitives are deliberately small and composable rather than a single
//! `Pool<T>` trait: pooled connections have fundamentally different lifecycles
//! (HTTP/1 exclusive checkout vs HTTP/2 / HTTP/3 multiplexed sharing), so each
//! pool keeps its connection-specific logic and only shares the cross-cutting
//! coordination concerns implemented here.

#[cfg(feature = "http3")]
mod evict;
mod registry;
mod single_flight;

#[cfg(feature = "http3")]
pub(crate) use evict::evict_oldest_if_full;
pub(crate) use registry::{OriginAgeLimit, PoolLimits, PoolRegistry};
pub(crate) use single_flight::{FlightRole, SingleFlight};

/// On saturation, a release on any connection for this key or the first age
/// boundary warrants another checkout attempt. Drop all losing waits together.
#[cfg(feature = "http3")]
pub(crate) async fn wait_for_capacity<T, F>(
    connections: Vec<(tokio::time::Instant, T)>,
    max_age: Option<std::time::Duration>,
    deadline: tokio::time::Instant,
    wait: impl Fn(T, std::time::Duration) -> F,
) -> bool
where
    F: Future<Output = bool>,
{
    use futures_util::{StreamExt, stream::FuturesUnordered};
    use tokio::time::Instant;

    let wake = max_age
        .and_then(|age| {
            connections
                .iter()
                .map(|(birth, _)| *birth)
                .min()?
                .checked_add(age)
        })
        .unwrap_or(deadline)
        .min(deadline);
    let mut waits = connections
        .into_iter()
        .map(|(_, connection)| wait(connection, wake.saturating_duration_since(Instant::now())))
        .collect::<FuturesUnordered<_>>();
    let released = waits.next().await == Some(true);
    (released || wake < deadline) && Instant::now() < deadline
}
