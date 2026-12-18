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
/// the wait for a new stream, never the handling of one the kernel already
/// handed us: dropping it would reset a request that the upgraded child can no
/// longer receive. Once accepted, the stream waits for capacity like any other
/// connection, and the connection drain covers its permit.
pub(crate) async fn accept_tcp_with_connection_permit(
    listener: &TcpListener,
    semaphore: &Arc<Semaphore>,
    shutdown: &mut watch::Receiver<bool>,
    accept_error_message: &'static str,
) -> Result<Option<(OwnedSemaphorePermit, TcpStream, SocketAddr)>> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(None);
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, remote_addr)) => {
                    let permit = semaphore.clone().acquire_owned().await?;
                    return Ok(Some((permit, stream, remote_addr)));
                }
                Err(err) => {
                    warn!(error = ?err, "{accept_error_message}");
                }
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
        let (_sender, mut shutdown) = watch::channel(false);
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
        let (sender, mut shutdown) = watch::channel(false);
        sender.send(true).unwrap();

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
        let (_sender, mut shutdown) = watch::channel(false);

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
    async fn shutdown_after_accept_keeps_the_accepted_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let held = semaphore.clone().acquire_owned().await.unwrap();
        let (sender, mut shutdown) = watch::channel(false);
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
        // Shutdown must not turn the already accepted stream into a reset.
        sender.send(true).unwrap();
        assert!(poll!(&mut accept).is_pending());
        drop(held);
        let (permit, stream, remote_addr) = accept.await.unwrap().unwrap();
        assert_eq!(stream.peer_addr().unwrap(), remote_addr);
        drop(permit);
    }
}
