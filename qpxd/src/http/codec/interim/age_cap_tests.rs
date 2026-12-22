use super::super::conn_age::ConnectionAgeLimit;
use super::*;
use qpx_observability::handler_fn;
use std::convert::Infallible;
use tokio::io::duplex;

/// The age cap drains an H2 connection the Envoy way: a graceful GOAWAY
/// stops new streams while the in-flight stream runs to completion, then
/// the connection closes instead of lingering for the idle timeout.
#[tokio::test]
async fn h2_connection_age_cap_drains_gracefully_after_expiry() {
    let service = handler_fn(|req: Request<Body>| async move {
        if req.uri().path() == "/slow" {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Ok::<_, Infallible>(OwnerResponse::new(Body::from("done")))
    });
    let (client_io, server_io) = duplex(1024 * 1024);
    let server = tokio::spawn(serve_h2_with_interim_and_capacity_and_tuning(
        server_io,
        service,
        false,
        Duration::from_secs(5),
        H2ServerTuning::default(),
        Some(ConnectionAgeLimit {
            started: std::time::Instant::now(),
            max_duration: Duration::from_millis(100),
        }),
    ));
    let (mut client, connection) = h2::client::handshake(client_io).await.expect("handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });

    // In flight when the 100 ms cap passes: still completes normally.
    client = client.ready().await.expect("ready");
    let slow = ::http::Request::builder()
        .method("GET")
        .uri("https://age.test/slow")
        .body(())
        .expect("slow request");
    let (slow_response, _) = client.send_request(slow, true).expect("send slow");
    assert_eq!(
        slow_response.await.expect("slow response").status(),
        ::http::StatusCode::OK
    );

    // Past the cap no new stream is processed: the peer either sees the
    // closed connection or its stream is refused/never answered. The only
    // failure is a real response, which would mean the cap did not bite.
    match client.ready().await {
        Err(_) => {}
        Ok(mut client) => {
            let next = ::http::Request::builder()
                .method("GET")
                .uri("https://age.test/next")
                .body(())
                .expect("next request");
            match client.send_request(next, true) {
                Err(_) => {}
                Ok((response, _)) => match timeout(Duration::from_secs(2), response).await {
                    Err(_) | Ok(Err(_)) => {}
                    Ok(Ok(response)) => panic!(
                        "expired H2 connection processed a new stream: {}",
                        response.status()
                    ),
                },
            }
        }
    }

    // The drain closes promptly once the in-flight stream finishes; it
    // must not wait out the 5 s idle timeout.
    timeout(Duration::from_secs(3), server)
        .await
        .expect("server must close after the drain")
        .expect("server task")
        .expect("serve h2");
}
