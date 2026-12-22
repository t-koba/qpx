use super::{
    H3ConnInfo, H3ConnectKind, H3DatagramDispatch, H3RequestHandler, ScheduledH3Stream,
    classify_h3_connect_kind, request_priority, run_priority_scheduler,
};
use crate::server::control::SidecarControl;
use anyhow::Result;
use bytes::Bytes;
use std::future::pending;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::sleep;
use tracing::{info, warn};

// Bound pre-decode field-section buffering at the transport. Keep the HTTP/3
// default aligned with the HTTP/1 default and HTTP/2 cap; HTTP/1 runtime
// overrides do not affect HTTP/3. The h3 crate defaults to VarInt::MAX when
// unset, so keep an explicit HTTP/3 cap.

pub(crate) async fn serve_endpoint<H: H3RequestHandler>(
    endpoint: quinn::Endpoint,
    dst_port: u16,
    handler: H,
    label: &str,
    connection_semaphore: Arc<Semaphore>,
    mut shutdown: watch::Receiver<SidecarControl>,
) -> Result<()> {
    info!(label = %label, "HTTP/3 listener starting");
    loop {
        let connecting = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || shutdown.borrow().should_stop() {
                    None
                } else {
                    continue;
                }
            }
            connecting = endpoint.accept() => connecting
        };
        let Some(connecting) = connecting else {
            break;
        };
        let handler = handler.clone();
        let label = label.to_string();
        let permit = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || shutdown.borrow().should_stop() {
                    None
                } else {
                    continue;
                }
            }
            permit = connection_semaphore.clone().acquire_owned() => Some(permit?),
        };
        let Some(permit) = permit else {
            break;
        };
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = serve_connection(connecting, dst_port, handler).await {
                warn!(label = %label, error = ?err, "HTTP/3 connection failed");
            }
        });
    }
    Ok(())
}

fn extract_tls_sni(conn: &quinn::Connection) -> Option<Arc<str>> {
    conn.handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|hs| hs.server_name.clone())
        .map(Arc::<str>::from)
}

#[cfg(feature = "tls-rustls")]
fn extract_peer_certificates(conn: &quinn::Connection) -> Option<Arc<Vec<Vec<u8>>>> {
    let identity = conn.peer_identity()?;
    let certs = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .ok()?;
    Some(Arc::new(
        certs
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect::<Vec<_>>(),
    ))
}

async fn serve_connection<H: H3RequestHandler>(
    connecting: quinn::Incoming,
    dst_port: u16,
    handler: H,
) -> Result<()> {
    // Accept-side capture: start the age clock at entry, before the
    // `connecting.await` handshake completes, so pre-handshake waits count
    // toward the cap (mirrors the TCP accept-clock pattern). Unset stays
    // byte-for-byte current behavior: no timers are armed.
    let connection_started = Instant::now();
    let limits = handler.limits();
    let age_limit = limits.max_connection_duration.map(|max_duration| {
        crate::http::codec::conn_age::ConnectionAgeLimit {
            started: connection_started,
            max_duration,
        }
    });
    let stream_semaphore = Arc::new(Semaphore::new(
        limits.max_concurrent_streams_per_connection.max(1),
    ));
    // The age deadline is armed here at accept and reused for the
    // post-handshake waits below, so a slow handshake plus setup never
    // grants a second full cap. A handshake stalled past the cap drops the
    // pending handshake and returns without serving anything (permit
    // released by the caller on return, same as the expiry path below).
    // Unset arms nothing: the handshake is awaited exactly as before.
    let mut age_deadline = age_limit.map(|limit| Box::pin(sleep(limit.remaining())));
    // Race the accept-side handshake against the same deadline pin: a
    // handshake stalled past the cap drops the pending `connecting` future,
    // returns without serving anything, and releases the connection permit
    // (caller-side) exactly like the post-handshake expiry path. Unset
    // leaves the await untouched.
    let connection = match age_deadline.as_mut() {
        Some(deadline) => tokio::select! {
            biased;
            () = deadline.as_mut() => return Ok(()),
            conn = connecting => conn?,
        },
        None => connecting.await?,
    };

    let conn_info = H3ConnInfo {
        remote_addr: connection.remote_address(),
        dst_port,
        connection_age_limit: age_limit,
        tls_sni: extract_tls_sni(&connection),
        #[cfg(feature = "tls-rustls")]
        peer_certificates: extract_peer_certificates(&connection),
    };
    let mut builder = ::h3::server::builder();
    builder
        // Keep response trailer/FIN sequencing deterministic. GREASE frames are
        // optional, and sending one after trailers has exposed platform-specific
        // trailer-drain flakes in the h3 client used by the e2e tests.
        .send_grease(false)
        .max_field_section_size(crate::http3::H3_MAX_FIELD_SECTION_SIZE)
        .enable_extended_connect(handler.enable_extended_connect())
        .enable_datagram(handler.enable_datagram());
    // Kept for the age-cap draining close below; the adapter above holds its
    // own clone, so this handle only observes state and closes gracefully.
    let quinn_conn = connection.clone();
    let build = builder.build::<_, Bytes>(crate::http3::quinn_adapter::Connection::new(connection));
    // Same pin races the H3 setup await for the same reason as the
    // handshake; expiry drops the pending setup and serves nothing.
    let mut h3_conn = match age_deadline.as_mut() {
        Some(deadline) => tokio::select! {
            biased;
            () = deadline.as_mut() => return Ok(()),
            built = build => built?,
        },
        None => build.await?,
    };

    let datagram_dispatch = if handler.enable_datagram() {
        use h3_datagram::datagram_handler::HandleDatagramsExt as _;

        let dispatch = Arc::new(H3DatagramDispatch::new(limits.datagram_channel_capacity));
        let reader = h3_conn.get_datagram_reader();
        let dispatch_task = dispatch.clone();
        tokio::spawn(async move {
            dispatch_task.run(reader).await;
        });
        Some(dispatch)
    } else {
        None
    };

    let scheduler_capacity =
        crate::http3::quic::h3_pending_request_budget(limits.max_concurrent_streams_per_connection);
    let (scheduler_tx, scheduler_rx) = mpsc::channel(scheduler_capacity);
    let scheduler = tokio::spawn(run_priority_scheduler(
        scheduler_rx,
        stream_semaphore.clone(),
        handler.clone(),
        conn_info.clone(),
        limits.clone(),
    ));

    // The age cap is a one-shot deadline, mirroring the H2 GOAWAY drain:
    // nothing is armed when unset. Firing once sends GOAWAY (no new streams);
    // the loop then breaks and the drain below lets in-flight handlers finish
    // before the connection is dropped (h3 closes QUIC with H3_NO_ERROR).
    // In-flight streams run to completion; idle connections close at expiry.
    // Note: the h3 crate only reports `accept() -> None` after shutdown once
    // a rejected post-shutdown stream arrives or the peer closes, so expiry
    // must not wait for it. Datagram/streaming handlers are independent quinn
    // streams and are not awaited here; the close below ends them.
    // Reuses the absolute deadline armed before the handshake above: the
    // post-handshake wait counts toward the same cap, not a fresh one.
    let age_armed = age_deadline.is_some();
    let mut age_expired = false;
    loop {
        tokio::select! {
            biased;
            () = async {
                match age_deadline.as_mut() {
                    Some(deadline) => deadline.as_mut().await,
                    None => pending::<()>().await,
                }
            }, if age_armed && age_deadline.is_some() => {
                age_expired = true;
                // Graceful GOAWAY: the peer stops opening streams; post-shutdown
                // streams are rejected with H3_REQUEST_REJECTED by the h3 crate.
                h3_conn.shutdown(0).await?;
                break;
            }
            accepted = h3_conn.accept() => {
                let Some(resolver) = accepted? else {
                    break;
                };
                // Resolution reads the request HEADERS and stalls when the
                // client withholds bytes; race it against the same age
                // deadline so a stalled header takes the expiry path instead
                // of hanging the loop. Requests already handed to the
                // scheduler are unaffected: only this resolution waits here.
                let (req_head, req_stream) = tokio::select! {
                    biased;
                    () = async {
                        match age_deadline.as_mut() {
                            Some(deadline) => deadline.as_mut().await,
                            None => pending::<()>().await,
                        }
                    }, if age_armed && age_deadline.is_some() => {
                        age_expired = true;
                        // Same expiry path as the loop's AgeExpired arm:
                        // GOAWAY, stop accepting, drain in-flight, close.
                        h3_conn.shutdown(0).await?;
                        break;
                    }
                    resolved = resolver.resolve_request() => resolved?,
                };
        let connect_kind = (req_head.method() == ::http::Method::CONNECT)
            .then(|| classify_h3_connect_kind(req_head.extensions().get().cloned()));
        let stream_id = req_stream.id();
        let (datagrams, disabled_datagram_registration) =
            match (datagram_dispatch.as_ref(), connect_kind) {
                (Some(dispatch), Some(H3ConnectKind::ConnectUdp))
                | (
                    Some(dispatch),
                    Some(H3ConnectKind::Extended(::h3::ext::Protocol::WEB_TRANSPORT)),
                ) => {
                    use h3_datagram::datagram_handler::HandleDatagramsExt as _;
                    let sender = h3_conn.get_datagram_sender(stream_id);
                    (
                        Some(dispatch.register_stream(stream_id, sender).await),
                        None,
                    )
                }
                (Some(dispatch), _) => (
                    None,
                    Some(dispatch.register_stream_without_datagrams(stream_id).await),
                ),
                (None, _) => (None, None),
            };
        let priority = request_priority(req_head.headers());
                if scheduler_tx
                    .send(ScheduledH3Stream {
                        req_head,
                        req_stream,
                        datagrams,
                        disabled_datagram_registration,
                        priority,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    drop(scheduler_tx);
    if age_expired {
        // Expired-only drain: unset or peer-closed paths keep prior behavior
        // exactly. Keep driving the h3 connection (control/QPACK progress for
        // in-flight streams) while the scheduler queue and handler slots
        // drain, then return so the h3 `Drop` closes QUIC with H3_NO_ERROR.
        // Idle expiry reaches here with slots free and closes promptly.
        let drain = async {
            let _ = scheduler.await;
            let permits = limits
                .max_concurrent_streams_per_connection
                .max(1)
                .min(usize::try_from(u32::MAX).unwrap_or(usize::MAX))
                as u32;
            let _ = stream_semaphore.acquire_many_owned(permits).await;
        };
        let drive = async {
            loop {
                match h3_conn.accept().await {
                    Ok(None) => break,
                    Ok(Some(_)) => continue,
                    Err(_) => break,
                }
            }
        };
        tokio::select! {
            _ = drain => {}
            _ = drive => {}
        }
        // Draining close: the immediate `Drop` close below may drop buffered
        // stream data the peer has not delivered yet, so give in-flight
        // responses time to arrive first. A peer close ends the wait; the
        // bounded linger keeps idle expiry prompt either way.
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), quinn_conn.closed()).await;
    } else {
        let _ = scheduler.await;
    }
    Ok(())
}

#[cfg(test)]
mod handshake_age_tests;
