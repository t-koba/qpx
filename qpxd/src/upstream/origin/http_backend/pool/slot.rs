//! Per-origin pool slots: idle HTTP/1 entries, shared HTTP/2 senders and limits.

use anyhow::Result;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};

use super::connection::{
    PlainHttp1OriginConnection, SharedTlsH2OriginConnection, TlsHttp1OriginConnection,
    connection_birth_expired, max_connection_age_from_millis,
};
use super::idle::{Http1IdleShards, current_http1_idle_shard, trim_recycled_http1_buffers};

pub(crate) const MAX_ACTIVE_HTTP1_CONNECTIONS_PER_ORIGIN: usize = 128;

pub(super) const MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN: usize = 4;

pub(crate) struct PlainHttpOriginSlot {
    pub(crate) idle: Http1IdleShards<PlainHttp1OriginConnection>,
    pub(crate) max_header_bytes: Arc<AtomicUsize>,
    pub(crate) max_http1_idle: Arc<AtomicUsize>,
    pub(crate) max_connection_age: Arc<AtomicU64>,
    pub(crate) active: Arc<Semaphore>,
}

#[derive(Default)]
pub(crate) struct H2PoolState {
    pub(super) connections: Vec<Arc<SharedTlsH2OriginConnection>>,
    pub(super) connecting: usize,
}

pub(crate) struct HttpsOriginSlot {
    pub(crate) http1_idle: Http1IdleShards<TlsHttp1OriginConnection>,
    pub(crate) max_header_bytes: Arc<AtomicUsize>,
    pub(crate) max_http1_idle: Arc<AtomicUsize>,
    pub(crate) max_connection_age: Arc<AtomicU64>,
    pub(crate) h2: Mutex<H2PoolState>,
    pub(crate) h2_ready: Arc<Notify>,
    pub(crate) h2_rr: AtomicUsize,
}

pub(crate) struct H2ConnectionReservation<'a> {
    slot: Option<&'a HttpsOriginSlot>,
}

impl HttpsOriginSlot {
    pub(crate) fn max_header_bytes(&self) -> usize {
        self.max_header_bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn max_connection_age(&self) -> Option<Duration> {
        max_connection_age_from_millis(&self.max_connection_age)
    }

    fn http1_expired(&self, entry: &TlsHttp1OriginConnection) -> bool {
        connection_birth_expired(entry.birth, self.max_connection_age())
    }

    fn h2_expired(&self, shared: &SharedTlsH2OriginConnection) -> bool {
        connection_birth_expired(shared.created_at, self.max_connection_age())
    }

    pub(crate) fn pop_http1_idle(&self) -> Option<TlsHttp1OriginConnection> {
        loop {
            let entry = self.http1_idle.pop()?;
            if self.http1_expired(&entry) {
                continue;
            }
            return Some(entry);
        }
    }

    pub(crate) fn recycle_http1_idle(&self, mut entry: TlsHttp1OriginConnection) {
        if self.http1_expired(&entry) {
            return;
        }
        trim_recycled_http1_buffers(&mut entry.read_buf, &mut entry.write_buf);
        self.http1_idle.push(entry, &self.max_http1_idle);
    }

    pub(crate) fn prune_expired_h2_connections(&self) {
        if self.max_connection_age().is_none() {
            return;
        }
        let expired: Vec<Arc<SharedTlsH2OriginConnection>> = {
            let guard = self.h2.lock();
            guard
                .connections
                .iter()
                .filter(|shared| self.h2_expired(shared))
                .cloned()
                .collect()
        };
        for shared in expired {
            self.remove_h2_connection(&shared);
        }
    }

    pub(crate) fn has_h2_connections(&self) -> bool {
        !self.h2.lock().connections.is_empty()
    }

    pub(crate) fn has_h2_connecting(&self) -> bool {
        self.h2.lock().connecting > 0
    }

    pub(crate) fn h2_snapshot(&self) -> Vec<Arc<SharedTlsH2OriginConnection>> {
        self.h2.lock().connections.clone()
    }

    pub(crate) fn try_reserve_h2_connection(&self) -> Option<H2ConnectionReservation<'_>> {
        let mut guard = self.h2.lock();
        if guard.connections.len() + guard.connecting >= MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN {
            return None;
        }
        guard.connecting += 1;
        Some(H2ConnectionReservation { slot: Some(self) })
    }

    pub(crate) fn can_open_additional_h2_connection(&self) -> bool {
        let guard = self.h2.lock();
        guard.connections.len() + guard.connecting < MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN
    }

    pub(crate) fn add_h2_connection(&self, connection: Arc<SharedTlsH2OriginConnection>) {
        let mut guard = self.h2.lock();
        guard.connecting = guard.connecting.saturating_sub(1);
        if guard
            .connections
            .iter()
            .any(|current| Arc::ptr_eq(current, &connection))
        {
            self.h2_ready.notify_waiters();
            return;
        }
        guard.connections.push(connection);
        self.h2_ready.notify_waiters();
    }

    fn release_h2_connection_reservation(&self) {
        let mut guard = self.h2.lock();
        guard.connecting = guard.connecting.saturating_sub(1);
        self.h2_ready.notify_waiters();
    }

    pub(crate) fn remove_h2_connection(&self, connection: &Arc<SharedTlsH2OriginConnection>) {
        let mut guard = self.h2.lock();
        guard
            .connections
            .retain(|current| !Arc::ptr_eq(current, connection));
        self.h2_ready.notify_waiters();
    }
}

impl PlainHttpOriginSlot {
    pub(crate) fn max_header_bytes(&self) -> usize {
        self.max_header_bytes.load(Ordering::Relaxed)
    }

    pub(crate) async fn acquire_active(&self) -> Result<OwnedSemaphorePermit> {
        match self.active.clone().try_acquire_owned() {
            Ok(permit) => Ok(permit),
            Err(TryAcquireError::NoPermits) => self
                .active
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| anyhow::anyhow!("direct origin connection limiter closed")),
            Err(TryAcquireError::Closed) => {
                Err(anyhow::anyhow!("direct origin connection limiter closed"))
            }
        }
    }

    pub(crate) fn max_connection_age(&self) -> Option<Duration> {
        max_connection_age_from_millis(&self.max_connection_age)
    }

    fn http1_expired(&self, connection: &PlainHttp1OriginConnection) -> bool {
        connection_birth_expired(connection.birth, self.max_connection_age())
    }

    pub(crate) fn pop_idle(&self) -> Option<PlainHttp1OriginConnection> {
        let preferred = current_http1_idle_shard();
        loop {
            let connection = self
                .idle
                .pop_matching(preferred, |connection| connection.idle_affinity.is_none())?;
            if self.http1_expired(&connection) {
                continue;
            }
            return Some(connection);
        }
    }

    pub(crate) fn pop_idle_affinity(&self, affinity: u64) -> Option<PlainHttp1OriginConnection> {
        loop {
            let connection = self.idle.pop_matching(affinity as usize, |connection| {
                connection.idle_affinity == Some(affinity)
            })?;
            if self.http1_expired(&connection) {
                continue;
            }
            return Some(connection);
        }
    }

    pub(crate) fn remove_idle_affinity(&self, affinity: u64) {
        self.idle
            .remove_matching(|connection| connection.idle_affinity == Some(affinity));
    }

    #[cfg(test)]
    pub(crate) fn idle_connection_count(&self) -> usize {
        self.idle.len.load(Ordering::Relaxed)
    }

    pub(crate) fn recycle_idle(&self, mut connection: PlainHttp1OriginConnection) {
        if self.http1_expired(&connection) {
            return;
        }
        trim_recycled_http1_buffers(&mut connection.read_buf, &mut connection.write_buf);
        connection.mark_idle();
        connection.idle_affinity = None;
        self.idle.push(connection, &self.max_http1_idle);
    }

    pub(crate) fn recycle_idle_preferred(
        &self,
        mut connection: PlainHttp1OriginConnection,
        affinity: u64,
    ) {
        if self.http1_expired(&connection) {
            return;
        }
        trim_recycled_http1_buffers(&mut connection.read_buf, &mut connection.write_buf);
        connection.mark_idle();
        connection.idle_affinity = Some(affinity);
        self.idle
            .push_preferred(connection, &self.max_http1_idle, affinity as usize);
    }
}

impl<'a> H2ConnectionReservation<'a> {
    pub(crate) fn complete(mut self, connection: Arc<SharedTlsH2OriginConnection>) {
        if let Some(slot) = self.slot.take() {
            slot.add_h2_connection(connection);
        }
    }
}

impl Drop for H2ConnectionReservation<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            slot.release_h2_connection_reservation();
        }
    }
}
