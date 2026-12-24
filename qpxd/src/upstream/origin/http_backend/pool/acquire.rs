//! HTTPS origin acquisition: reuse a pooled HTTP/2 sender or negotiate a new stream.

use anyhow::Result;
use bytes::BytesMut;
use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Instant;
use tracing::warn;

use crate::http::codec::h2::H2TransportTuning;
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use qpx_http::tls::builder::{BoxTlsStream, connect_client_h2_h1};

use super::connection::{
    HttpsConnectionAcquisition, SharedOriginH2Sender, SharedTlsH2OriginConnection,
    TlsHttp1OriginConnection,
};
use super::slot::{H2ConnectionReservation, HttpsOriginSlot};

pub(super) enum H2SlotWaitOutcome<'a> {
    Reserve(H2ConnectionReservation<'a>),
    ReuseH2(Arc<SharedTlsH2OriginConnection>, SharedOriginH2Sender),
    ReuseH1(TlsHttp1OriginConnection),
}

async fn sender_ready_now(sender: &mut SharedOriginH2Sender) -> Option<Result<(), h2::Error>> {
    poll_fn(|cx| match sender.poll_ready(cx) {
        Poll::Ready(result) => Poll::Ready(Some(result)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}

fn h2_connection_scale_out_threshold(sender: &SharedOriginH2Sender) -> usize {
    sender.current_max_send_streams().max(1)
}

pub(super) fn spawn_origin_h2_connection_task(
    connection: impl Future<Output = Result<(), h2::Error>> + Send + 'static,
) {
    tokio::spawn(async move {
        if let Err(err) = connection.await {
            warn!(error = ?err, "reverse_edges upstream h2 connection closed");
        }
    });
}

pub(super) async fn try_take_ready_h2_sender(
    slot: &HttpsOriginSlot,
    upstream: &str,
) -> Option<(Arc<SharedTlsH2OriginConnection>, SharedOriginH2Sender)> {
    slot.prune_expired_h2_connections();
    let snapshot = slot.h2_snapshot();
    if snapshot.is_empty() {
        return None;
    }
    let start = slot.h2_rr.fetch_add(1, Ordering::Relaxed);
    let mut best_reusable = None::<(
        Arc<SharedTlsH2OriginConnection>,
        SharedOriginH2Sender,
        usize,
        usize,
    )>;
    let mut best_saturated = None::<(
        Arc<SharedTlsH2OriginConnection>,
        SharedOriginH2Sender,
        usize,
        usize,
    )>;
    for offset in 0..snapshot.len() {
        let shared = snapshot[(start + offset) % snapshot.len()].clone();
        let mut sender = shared.sender.clone();
        match sender_ready_now(&mut sender).await {
            Some(Ok(())) => {
                let inflight = shared.inflight_streams.load(Ordering::Relaxed);
                let threshold = h2_connection_scale_out_threshold(&sender);
                if inflight < threshold {
                    let headroom = threshold - inflight;
                    match &best_reusable {
                        Some((_, _, best_inflight, best_headroom))
                            if headroom < *best_headroom
                                || (headroom == *best_headroom && inflight >= *best_inflight) => {}
                        _ => best_reusable = Some((shared, sender, inflight, headroom)),
                    }
                } else {
                    match &best_saturated {
                        Some((_, _, best_inflight, best_threshold))
                            if inflight > *best_inflight
                                || (inflight == *best_inflight && threshold >= *best_threshold) => {
                        }
                        _ => best_saturated = Some((shared, sender, inflight, threshold)),
                    }
                }
            }
            Some(Err(err)) => {
                slot.remove_h2_connection(&shared);
                warn!(
                    error = ?err,
                    upstream = %upstream,
                    "reverse_edges upstream pooled h2 connection closed"
                );
            }
            None => {}
        }
    }
    if let Some((shared, sender, _, _)) = best_reusable {
        return Some((shared, sender));
    }
    if !slot.can_open_additional_h2_connection() {
        return best_saturated.map(|(shared, sender, _, _)| (shared, sender));
    }
    None
}

pub(super) async fn wait_for_h2_sender(
    slot: &HttpsOriginSlot,
    upstream: &str,
) -> Option<(Arc<SharedTlsH2OriginConnection>, SharedOriginH2Sender)> {
    loop {
        slot.prune_expired_h2_connections();
        let snapshot = slot.h2_snapshot();
        if snapshot.is_empty() {
            return None;
        }
        let shared = snapshot
            .into_iter()
            .min_by_key(|connection| connection.inflight_streams.load(Ordering::Relaxed))?;
        // Bound the readiness wait by the waited connection's remaining
        // age (same class as the H3 saturated-checkout wake): on expiry,
        // loop back so prune_expired_h2_connections drops it and the
        // caller dials a replacement instead of assigning a stream to an
        // aged-out connection. Unset max age waits exactly as before.
        let remaining_age = slot
            .max_connection_age()
            .map(|max_age| (shared.created_at + max_age).saturating_duration_since(Instant::now()));
        if matches!(remaining_age, Some(remaining) if remaining.is_zero()) {
            continue;
        }
        let ready_result = match remaining_age {
            Some(remaining) => tokio::select! {
                biased;
                _ = tokio::time::sleep(remaining) => continue,
                ready = shared.sender.clone().ready() => ready,
            },
            None => shared.sender.clone().ready().await,
        };
        match ready_result {
            Ok(ready) => return Some((shared, ready)),
            Err(err) => {
                slot.remove_h2_connection(&shared);
                warn!(
                    error = ?err,
                    upstream = %upstream,
                    "reverse_edges upstream pooled h2 connection closed"
                );
            }
        }
    }
}

pub(super) async fn open_https_origin_stream(
    pinned_addrs: Option<&[std::net::SocketAddr]>,
    connect_authority: &str,
    server_name: &str,
    verify_upstream_cert: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
) -> Result<(BoxTlsStream, bool, UpstreamCertificateInfo)> {
    let tcp = match pinned_addrs {
        Some(addrs) if !addrs.is_empty() => {
            qpx_core::dial::connect_tcp_staggered(addrs.iter().copied(), None).await?
        }
        _ => qpx_core::dial::connect_authority_staggered(connect_authority, None).await?,
    };
    let _ = tcp.set_nodelay(true);
    connect_client_h2_h1(server_name, tcp, verify_upstream_cert, trust).await
}

pub(crate) async fn acquire_https_connection(
    slot: &HttpsOriginSlot,
    connect_authority: &str,
    pinned_addrs: Option<&[std::net::SocketAddr]>,
    server_name: &str,
    verify_upstream_cert: bool,
    trust: Option<&CompiledUpstreamTlsTrust>,
    h2_tuning: H2TransportTuning,
) -> Result<HttpsConnectionAcquisition> {
    if let Some((shared, ready)) = try_take_ready_h2_sender(slot, connect_authority).await {
        return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
    }

    if slot.has_h2_connections()
        && let Some(reservation) = slot.try_reserve_h2_connection()
    {
        match open_https_origin_stream(
            pinned_addrs,
            connect_authority,
            server_name,
            verify_upstream_cert,
            trust,
        )
        .await
        {
            Ok((tls, negotiated_h2, upstream_cert)) => {
                if negotiated_h2 {
                    let (sender, connection) =
                        crate::http::codec::h2::tuned_h2_client_builder_with(h2_tuning)
                            .handshake(tls)
                            .await?;
                    spawn_origin_h2_connection_task(connection);
                    let shared = Arc::new(SharedTlsH2OriginConnection::new(
                        sender.clone(),
                        upstream_cert.clone(),
                        Arc::new(AtomicUsize::new(0)),
                    ));
                    reservation.complete(shared.clone());
                    let ready = match sender.ready().await {
                        Ok(ready) => ready,
                        Err(err) => {
                            slot.remove_h2_connection(&shared);
                            return Err(err.into());
                        }
                    };
                    return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
                }
                drop(reservation);
                return Ok(HttpsConnectionAcquisition::H1(
                    TlsHttp1OriginConnection::new(
                        tls,
                        BytesMut::new(),
                        BytesMut::new(),
                        upstream_cert,
                    ),
                ));
            }
            Err(err) => {
                drop(reservation);
                if let Some((shared, ready)) = wait_for_h2_sender(slot, connect_authority).await {
                    return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
                }
                return Err(err);
            }
        }
    }

    if let Some((shared, ready)) = wait_for_h2_sender(slot, connect_authority).await {
        return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
    }

    if let Some(entry) = take_reusable_tls_http1_connection(slot).await {
        return Ok(HttpsConnectionAcquisition::H1(entry));
    }

    loop {
        let notified = slot.h2_ready.notified();
        if !slot.has_h2_connecting() {
            break;
        }
        notified.await;
        if let Some((shared, ready)) = wait_for_h2_sender(slot, connect_authority).await {
            return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
        }
        if let Some(entry) = take_reusable_tls_http1_connection(slot).await {
            return Ok(HttpsConnectionAcquisition::H1(entry));
        }
    }

    let reservation = match reserve_h2_slot_after_wait(slot, connect_authority).await {
        H2SlotWaitOutcome::Reserve(reservation) => reservation,
        H2SlotWaitOutcome::ReuseH2(shared, ready) => {
            return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
        }
        H2SlotWaitOutcome::ReuseH1(entry) => return Ok(HttpsConnectionAcquisition::H1(entry)),
    };
    let (tls, negotiated_h2, upstream_cert) = open_https_origin_stream(
        pinned_addrs,
        connect_authority,
        server_name,
        verify_upstream_cert,
        trust,
    )
    .await?;
    if negotiated_h2 {
        let (sender, connection) = crate::http::codec::h2::tuned_h2_client_builder_with(h2_tuning)
            .handshake(tls)
            .await?;
        spawn_origin_h2_connection_task(connection);
        let shared = Arc::new(SharedTlsH2OriginConnection::new(
            sender.clone(),
            upstream_cert.clone(),
            Arc::new(AtomicUsize::new(0)),
        ));
        reservation.complete(shared.clone());
        let ready = match sender.ready().await {
            Ok(ready) => ready,
            Err(err) => {
                slot.remove_h2_connection(&shared);
                return Err(err.into());
            }
        };
        return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
    }

    drop(reservation);
    Ok(HttpsConnectionAcquisition::H1(
        TlsHttp1OriginConnection::new(tls, BytesMut::new(), BytesMut::new(), upstream_cert),
    ))
}

pub(super) async fn reserve_h2_slot_after_wait<'a>(
    slot: &'a HttpsOriginSlot,
    connect_authority: &str,
) -> H2SlotWaitOutcome<'a> {
    loop {
        // Install the wait before checking pool state so a concurrent publish
        // cannot fall into the gap between a failed reservation and the wait.
        let notified = slot.h2_ready.notified();
        if let Some(reservation) = slot.try_reserve_h2_connection() {
            return H2SlotWaitOutcome::Reserve(reservation);
        }
        // A publication can also precede this call. Recheck before sleeping so
        // ready connections are never left waiting for another notification.
        if let Some((shared, ready)) = try_take_ready_h2_sender(slot, connect_authority).await {
            return H2SlotWaitOutcome::ReuseH2(shared, ready);
        }
        if let Some(entry) = take_reusable_tls_http1_connection(slot).await {
            return H2SlotWaitOutcome::ReuseH1(entry);
        }
        notified.await;
        if let Some((shared, ready)) = wait_for_h2_sender(slot, connect_authority).await {
            return H2SlotWaitOutcome::ReuseH2(shared, ready);
        }
        if let Some(entry) = take_reusable_tls_http1_connection(slot).await {
            return H2SlotWaitOutcome::ReuseH1(entry);
        }
    }
}

async fn take_reusable_tls_http1_connection(
    slot: &HttpsOriginSlot,
) -> Option<TlsHttp1OriginConnection> {
    loop {
        let mut entry = slot.pop_http1_idle()?;
        if crate::upstream::raw_http1::idle_connection_closed_or_dirty(&mut entry.stream).await {
            continue;
        }
        return Some(entry);
    }
}
