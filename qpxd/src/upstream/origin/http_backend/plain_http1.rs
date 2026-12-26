//! Plain HTTP/1 origin connection affinity and session preparation.

use super::*;

#[derive(Clone, Default)]
pub(crate) struct PreparedPlainHttp1ConnectionAffinity {
    pub(super) target: Arc<ArcSwapOption<PreparedPlainHttp1ConnectionAffinityTarget>>,
}

pub(crate) struct PreparedPlainHttp1ConnectionAffinityTarget {
    pub(super) slot: Arc<pool::PlainHttpOriginSlot>,
    pub(super) idle_affinity: u64,
}

impl PreparedPlainHttp1ConnectionAffinity {
    pub(super) fn target_for(
        &self,
        slot: &Arc<pool::PlainHttpOriginSlot>,
    ) -> Arc<PreparedPlainHttp1ConnectionAffinityTarget> {
        let current = self.target.load();
        if let Some(current) = current.as_ref()
            && Arc::ptr_eq(&current.slot, slot)
        {
            return Arc::clone(current);
        }
        let next = Arc::new(PreparedPlainHttp1ConnectionAffinityTarget {
            slot: Arc::clone(slot),
            idle_affinity: pool::next_http1_idle_affinity(),
        });
        self.target.store(Some(Arc::clone(&next)));
        next
    }
}

pub(super) async fn take_plain_http1_connection(
    slot: &pool::PlainHttpOriginSlot,
    local: Option<&PreparedPlainHttp1ConnectionAffinityTarget>,
) -> Option<pool::PlainHttp1OriginConnection> {
    take_reusable_plain_http_stream(|| match local {
        Some(target) => slot.pop_idle_affinity(target.idle_affinity),
        None => slot.pop_idle(),
    })
    .await
}

impl Drop for PreparedPlainHttp1ConnectionAffinityTarget {
    fn drop(&mut self) {
        self.slot.remove_idle_affinity(self.idle_affinity);
    }
}

#[derive(Clone)]
pub(crate) struct PreparedPlainHttp1Origin {
    pub(super) slot: Arc<pool::PlainHttpOriginSlot>,
    pub(super) connect_authority: Arc<str>,
}

#[derive(Default)]
pub(crate) struct PreparedPlainHttp1Session {
    target: Option<PreparedPlainHttp1SessionTarget>,
}

pub(super) struct PreparedPlainHttp1SessionTarget {
    slot: Arc<pool::PlainHttpOriginSlot>,
    connection: Option<pool::PlainHttp1OriginConnection>,
    active_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    pending_birth: Option<std::time::Instant>,
}

impl PreparedPlainHttp1Session {
    pub(super) async fn prepare_for(&mut self, origin: &PreparedPlainHttp1Origin) -> Result<()> {
        if let Some(target) = self
            .target
            .as_mut()
            .filter(|target| Arc::ptr_eq(&target.slot, &origin.slot))
        {
            if target.active_permit.is_none() {
                target.active_permit = Some(origin.slot.acquire_active().await?);
            }
            return Ok(());
        }
        // Never await a new origin permit while retaining a permit for the old
        // origin. Concurrent route changes must not create cross-origin lock order.
        self.target = None;
        let active_permit = origin.slot.acquire_active().await?;
        self.target = Some(PreparedPlainHttp1SessionTarget {
            slot: Arc::clone(&origin.slot),
            connection: None,
            active_permit: Some(active_permit),
            pending_birth: None,
        });
        Ok(())
    }

    pub(crate) fn release(&mut self) {
        if let Some(target) = self.target.as_mut() {
            target.active_permit.take();
            target.pending_birth.take();
        }
    }

    pub(super) fn set_pending_birth(&mut self, birth: std::time::Instant) {
        if let Some(target) = self.target.as_mut() {
            target.pending_birth = Some(birth);
        }
    }

    pub(super) fn take_connection(&mut self) -> Option<pool::PlainHttp1OriginConnection> {
        self.target.as_mut()?.connection.take()
    }

    pub(crate) fn recycle_connection(&mut self, connection: ReusableRawHttp1Connection<TcpStream>) {
        let Some(target) = self.target.as_mut() else {
            return;
        };
        debug_assert!(target.connection.is_none());
        let ReusableRawHttp1Connection {
            stream,
            read_buf,
            write_buf,
        } = connection;
        let birth = target
            .pending_birth
            .take()
            .unwrap_or_else(std::time::Instant::now);
        target.connection = Some(pool::PlainHttp1OriginConnection::recycled(
            stream, read_buf, write_buf, birth,
        ));
    }

    pub(crate) fn recycle_response_globally(
        &self,
        response: &mut RawHttp1ResponseRelay<TcpStream>,
    ) {
        let Some(target) = self.target.as_ref() else {
            return;
        };
        debug_assert!(response.recycler.is_none());
        let slot = Arc::clone(&target.slot);
        let birth = target.pending_birth.unwrap_or_else(std::time::Instant::now);
        response.recycler = Some(super::direct_plain_http1::plain_http1_recycler_for_slot(
            slot, birth,
        ));
    }
}

impl Drop for PreparedPlainHttp1SessionTarget {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            self.slot.recycle_idle(connection);
        }
    }
}
