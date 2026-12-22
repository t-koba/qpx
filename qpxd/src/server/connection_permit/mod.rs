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
mod tests {
    use super::*;
    use futures_util::poll;

    #[tokio::test]
    async fn accepted_stream_carries_its_connection_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let (_sender, mut shutdown) = watch::channel(TcpShutdown::Running);
        let client = tokio::spawn(TcpStream::connect(address));

        let accepted = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "test accept failed",
        )
        .await
        .unwrap()
        .unwrap();
        let (permit, stream, remote_addr) = accepted;
        assert_eq!(
            remote_addr,
            client.await.unwrap().unwrap().local_addr().unwrap()
        );
        assert_eq!(stream.peer_addr().unwrap(), remote_addr);
        assert_eq!(
            prepare_accepted_stream(&stream, "test"),
            Some(listener.local_addr().unwrap().port())
        );
        assert!(stream.nodelay().unwrap());
        assert_eq!(semaphore.available_permits(), 0);
        drop(permit);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn shutdown_while_waiting_to_accept_stops_without_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let (sender, mut shutdown) = watch::channel(TcpShutdown::Running);
        sender.send(TcpShutdown::Stop).unwrap();

        let accepted = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "test accept failed",
        )
        .await
        .unwrap();
        assert!(accepted.is_none());
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn idle_listener_does_not_hold_connection_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let (_sender, mut shutdown) = watch::channel(TcpShutdown::Running);

        let accept = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "test accept failed",
        );
        tokio::pin!(accept);
        assert!(poll!(&mut accept).is_pending());
        assert!(semaphore.clone().try_acquire_owned().is_ok());
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn stop_after_accept_drops_the_accepted_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().acquire_owned().await.unwrap();
        let (sender, mut shutdown) = watch::channel(TcpShutdown::Running);
        let client = tokio::spawn(TcpStream::connect(address));

        let accept = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "test accept failed",
        );
        tokio::pin!(accept);
        client.await.unwrap().unwrap();
        assert!(poll!(&mut accept).is_pending());
        // A plain stop must not wait for a permit a long-lived connection holds.
        sender.send(TcpShutdown::Stop).unwrap();
        assert!(matches!(
            poll!(&mut accept),
            std::task::Poll::Ready(Ok(None))
        ));
        drop(held);
    }

    #[tokio::test]
    async fn drain_observed_while_waiting_stops_the_next_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().acquire_owned().await.unwrap();
        let (sender, mut shutdown) = watch::channel(TcpShutdown::Running);
        let first = tokio::spawn(TcpStream::connect(address));

        let (permit, stream, _) = {
            let accept = accept_tcp_with_connection_permit(
                &listener,
                &semaphore,
                &mut shutdown,
                "test accept failed",
            );
            tokio::pin!(accept);
            first.await.unwrap().unwrap();
            assert!(poll!(&mut accept).is_pending());
            sender.send(TcpShutdown::DrainForUpgrade).unwrap();
            drop(held);
            accept.await.unwrap().unwrap()
        };
        drop(permit);
        drop(stream);

        // The caller's loop asks again: the drain was already observed, so a
        // pending connection must not be accepted.
        let second = TcpStream::connect(address).await.unwrap();
        let next = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "test accept failed",
        );
        assert!(next.await.unwrap().is_none());
        drop(second);
    }

    #[tokio::test]
    async fn shutdown_after_accept_keeps_the_accepted_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().acquire_owned().await.unwrap();
        let (sender, mut shutdown) = watch::channel(TcpShutdown::Running);
        let client = tokio::spawn(TcpStream::connect(address));

        let accept = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "test accept failed",
        );
        tokio::pin!(accept);
        // The stream is accepted first; capacity is still held by `held`.
        client.await.unwrap().unwrap();
        assert!(poll!(&mut accept).is_pending());
        // An upgrade drain must not turn the already accepted stream into a reset.
        sender.send(TcpShutdown::DrainForUpgrade).unwrap();
        assert!(poll!(&mut accept).is_pending());
        drop(held);
        let (permit, stream, remote_addr) = accept.await.unwrap().unwrap();
        assert_eq!(stream.peer_addr().unwrap(), remote_addr);
        drop(permit);
    }
}
