use crate::server::control::TcpShutdown;
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tracing::warn;

/// Accept the next TCP stream, then acquire one connection permit for it.
///
/// An idle listener must not hold a shared permit while waiting for a client,
/// or it can starve other acceptors sharing the same semaphore. Shutdown stops
/// the wait for a new stream. A stream the kernel already handed us is only
/// given up when the stop path does not drain it: on a binary upgrade it must
/// be served, because the upgraded child can no longer receive it, while a
/// plain stop must not outlive a permit held by a long-lived connection.
pub(crate) async fn accept_tcp_with_connection_permit(
    listener: &TcpListener,
    semaphore: &Arc<Semaphore>,
    shutdown: &mut watch::Receiver<TcpShutdown>,
    accept_error_message: &'static str,
) -> Result<Option<(OwnedSemaphorePermit, TcpStream, SocketAddr)>> {
    loop {
        // A shutdown observed while a previous stream waited for capacity was
        // already marked seen by `changed()`; read the current value so the
        // acceptor stops instead of waiting for another change.
        if shutdown.borrow_and_update().should_stop() {
            return Ok(None);
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || shutdown.borrow().should_stop() {
                    return Ok(None);
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, remote_addr)) => {
                    let Some(permit) = acquire_connection_permit(semaphore, shutdown).await? else {
                        return Ok(None);
                    };
                    return Ok(Some((permit, stream, remote_addr)));
                }
                Err(err) => {
                    warn!(error = ?err, "{accept_error_message}");
                }
            }
        }
    }
}

/// Wait for connection capacity for a stream already accepted.
///
/// Returns `None` when shutdown does not drain accepted streams, so the caller
/// drops the stream instead of holding the acceptor open.
async fn acquire_connection_permit(
    semaphore: &Arc<Semaphore>,
    shutdown: &mut watch::Receiver<TcpShutdown>,
) -> Result<Option<OwnedSemaphorePermit>> {
    tokio::select! {
        permit = semaphore.clone().acquire_owned() => Ok(Some(permit?)),
        changed = shutdown.changed() => {
            let drains = changed.is_ok() && shutdown.borrow().drains_accepted();
            if drains {
                Ok(Some(semaphore.clone().acquire_owned().await?))
            } else {
                Ok(None)
            }
        }
    }
}

pub(crate) fn prepare_accepted_stream(stream: &TcpStream, acceptor: &'static str) -> Option<u16> {
    let _ = stream.set_nodelay(true);
    match stream.local_addr() {
        Ok(addr) => Some(addr.port()),
        Err(err) => {
            warn!(error = ?err, "failed to resolve {acceptor} local addr");
            None
        }
    }
}

#[cfg(test)]
mod tests;
