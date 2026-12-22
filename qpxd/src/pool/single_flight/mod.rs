//! Per-key single-flight coordination.
//!
//! When several callers concurrently miss for the same key, only one should
//! perform the work while the others wait. This is implemented with a per-key
//! [`Notify`]: the first caller for a key becomes the *leader* and receives a
//! [`FlightGuard`]; later callers become *followers* and await the leader's
//! notification.
//!
//! A leader can publish a value to its concurrent followers with
//! [`FlightGuard::finish_with`], or finish without a value via
//! [`FlightGuard::finish`]. Connection pools use the result-less form and retry
//! their lookup after waking; authority caches share a fetched value directly.
//!
//! The leader's guard removes the key and wakes all waiters when it is finished
//! (explicitly or implicitly on drop), so a leader that errors or panics cannot
//! strand followers.
//!
//! A leader can finish in the gap between `join` returning and the caller first
//! awaiting its wait. To close that gap, `join` returns a pre-constructed future
//! whose notification is created under the map lock; a wakeup after `join` is
//! therefore still observed on the first poll.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

struct FlightSlot<V> {
    notify: Arc<Notify>,
    result: parking_lot::Mutex<Option<Arc<V>>>,
}

type InflightMap<K, V> = Arc<Mutex<HashMap<K, Arc<FlightSlot<V>>>>>;

/// Follower wait future resolving to the leader's published value, if any.
pub(crate) type FollowerFuture<V> = Pin<Box<dyn Future<Output = Option<Arc<V>>> + Send>>;

/// Coordinates at-most-one in-flight operation per key.
pub(crate) struct SingleFlight<K, V = ()> {
    inflight: InflightMap<K, V>,
}

impl<K, V> fmt::Debug for SingleFlight<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SingleFlight").finish_non_exhaustive()
    }
}

impl<K, V> SingleFlight<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<K, V> Default for SingleFlight<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SingleFlight<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    /// Join the in-flight group for `key`.
    ///
    /// Returns [`FlightRole::Leader`] for the first caller (which must perform
    /// the work and keep the returned guard until done), or
    /// [`FlightRole::Follower`] with an owned future the caller should await
    /// before retrying its lookup or using the leader's published value. The
    /// notification is created here under the map lock so it cannot miss the
    /// leader's wakeup.
    pub(crate) async fn join(&self, key: &K) -> FlightRole<K, V> {
        let mut map = self.inflight.lock().await;
        if let Some(slot) = map.get(key) {
            FlightRole::Follower(follower_future(slot))
        } else {
            let slot = Arc::new(FlightSlot {
                notify: Arc::new(Notify::new()),
                result: parking_lot::Mutex::new(None),
            });
            map.insert(key.clone(), Arc::clone(&slot));
            FlightRole::Leader(FlightGuard {
                inflight: Arc::clone(&self.inflight),
                key: key.clone(),
                slot,
                active: true,
            })
        }
    }

    /// Join an already in-flight group for `key` without becoming its leader.
    ///
    /// This lets a caller that would otherwise fast-fail (for example, during
    /// a rate-limit cooldown) wait for an already-running operation and share
    /// its result, while still refusing to start a new operation itself.
    pub(crate) async fn join_existing(&self, key: &K) -> Option<FollowerFuture<V>> {
        let map = self.inflight.lock().await;
        map.get(key).map(follower_future)
    }
}

fn follower_future<V>(slot: &Arc<FlightSlot<V>>) -> FollowerFuture<V>
where
    V: Send + Sync + 'static,
{
    let slot = Arc::clone(slot);
    let notified = Arc::clone(&slot.notify).notified_owned();
    Box::pin(async move {
        notified.await;
        slot.result.lock().clone()
    })
}

/// Outcome of [`SingleFlight::join`].
pub(crate) enum FlightRole<K, V = ()>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    /// This caller won the race and must perform the work, holding the guard
    /// until the work completes (success or failure).
    Leader(FlightGuard<K, V>),
    /// Another caller is already working for this key. Await this owned future
    /// (with the caller's own timeout) to wake when the leader finishes and
    /// optionally receive its published value.
    Follower(FollowerFuture<V>),
}

/// RAII leader guard. Removes the key and wakes all waiters on [`finish`],
/// [`finish_with`], or drop.
///
/// [`finish`]: FlightGuard::finish
/// [`finish_with`]: FlightGuard::finish_with
pub(crate) struct FlightGuard<K, V = ()>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    inflight: InflightMap<K, V>,
    key: K,
    slot: Arc<FlightSlot<V>>,
    active: bool,
}

impl<K, V> FlightGuard<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    /// Promptly release the key and wake waiters without publishing a value.
    /// Prefer this over relying on drop so waiters are released without an
    /// extra task hop.
    pub(crate) async fn finish(mut self) {
        // Keep the Drop cleanup armed until the key is actually released: if
        // this future is canceled while waiting for the lock, Drop must still
        // finish the key and wake followers.
        finish_key(&self.inflight, &self.key).await;
        self.active = false;
    }

    /// Publish `value` to concurrent followers, then release the key and wake
    /// waiters.
    pub(crate) async fn finish_with(mut self, value: V) {
        *self.slot.result.lock() = Some(Arc::new(value));
        finish_key(&self.inflight, &self.key).await;
        self.active = false;
    }
}

impl<K, V> Drop for FlightGuard<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        // The guard was dropped without an explicit `finish()` (e.g. an early
        // return or panic on the leader path). Clean up asynchronously so waiters
        // are not stranded.
        let inflight = Arc::clone(&self.inflight);
        let key = self.key.clone();
        tokio::spawn(async move {
            finish_key(&inflight, &key).await;
        });
    }
}

async fn finish_key<K, V>(inflight: &Mutex<HashMap<K, Arc<FlightSlot<V>>>>, key: &K)
where
    K: Eq + Hash,
{
    if let Some(slot) = inflight.lock().await.remove(key) {
        slot.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests;
