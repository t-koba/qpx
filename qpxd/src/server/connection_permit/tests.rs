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

    // Accept explicitly before testing the permit wait. A pending poll of the
    // combined accept helper does not prove which branch is still pending.
    let first_client = first.await.unwrap().unwrap();
    let (first_stream, _) = listener.accept().await.unwrap();
    let permit = {
        let wait_for_permit = acquire_connection_permit(&semaphore, &mut shutdown);
        tokio::pin!(wait_for_permit);
        assert!(poll!(&mut wait_for_permit).is_pending());
        sender.send(TcpShutdown::DrainForUpgrade).unwrap();
        drop(held);
        wait_for_permit.await.unwrap().unwrap()
    };
    drop(permit);
    drop(first_stream);
    drop(first_client);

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
