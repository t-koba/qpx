//! HTTPS origin acquisition: reuse a pooled HTTP/2 sender or negotiate a new stream.

use anyhow::Result;
use bytes::BytesMut;
use std::cmp::Reverse;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tracing::warn;

use smallvec::SmallVec;

use crate::http::codec::h2::{H2TransportTuning, InflightCounterGuard};
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use qpx_http::tls::builder::{BoxTlsStream, connect_client_h2_h1};

use super::connection::{
    HttpsConnectionAcquisition, SharedOriginH2Sender, SharedTlsH2OriginConnection,
    TlsHttp1OriginConnection,
};
use super::slot::{H2ConnectionReservation, HttpsOriginSlot, MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN};

pub(super) enum HttpsCheckout<'a> {
    Dial(H2ConnectionReservation<'a>),
    ReuseH1(TlsHttp1OriginConnection),
    ReuseH2(H2Candidate),
}

pub(super) struct H2Candidate {
    pub(super) shared: Arc<SharedTlsH2OriginConnection>,
    ready: SharedOriginH2Sender,
    stream_reservation: InflightCounterGuard,
}

impl H2Candidate {
    fn acquire(self) -> HttpsConnectionAcquisition {
        HttpsConnectionAcquisition::H2Ready {
            shared: self.shared,
            ready: self.ready,
            stream_reservation: self.stream_reservation,
        }
    }
}

async fn select_h2_sender(slot: &HttpsOriginSlot, upstream: &str) -> (Option<H2Candidate>, bool) {
    let connections = slot.h2_snapshot();
    let has_connections = !connections.is_empty();
    type RankedCandidate = (
        (usize, Reverse<usize>, Reverse<usize>),
        Arc<SharedTlsH2OriginConnection>,
        SharedOriginH2Sender,
        usize,
    );
    let mut candidates: SmallVec<[RankedCandidate; MAX_POOLED_H2_CONNECTIONS_PER_ORIGIN]> =
        SmallVec::new();
    for shared in connections {
        // A cloned h2 sender has no pending stream. Readiness checks the
        // connection, not peer capacity; reserve local headroom separately.
        let ready = match shared.sender.clone().ready().await {
            Ok(sender) => sender,
            Err(err) => {
                slot.remove_h2_connection(&shared);
                warn!(error = ?err, upstream = %upstream, "upstream pooled h2 connection closed");
                continue;
            }
        };
        let inflight = shared.inflight_streams.load(Ordering::Relaxed);
        let limit = ready.current_max_send_streams().max(1);
        let headroom = limit.saturating_sub(inflight);
        let rank = (headroom, Reverse(inflight), Reverse(limit));
        candidates.push((rank, shared, ready, limit));
    }
    candidates.sort_by_key(|candidate| Reverse(candidate.0));
    for (_, shared, ready, limit) in candidates {
        if let Some(stream_reservation) = InflightCounterGuard::try_reserve(
            shared.inflight_streams.clone(),
            limit,
            slot.changed.clone(),
        ) {
            return (
                Some(H2Candidate {
                    shared,
                    ready,
                    stream_reservation,
                }),
                has_connections,
            );
        }
    }
    (None, has_connections)
}

async fn wait_for_h2_sender(slot: &HttpsOriginSlot, upstream: &str) -> Option<H2Candidate> {
    loop {
        let changed = slot.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let (candidate, has_connections) = select_h2_sender(slot, upstream).await;
        if candidate.is_some() {
            return candidate;
        }
        if !has_connections && slot.h2.lock().connecting == 0 {
            return None;
        }
        changed.await;
    }
}

pub(super) async fn checkout_https<'a>(
    slot: &'a HttpsOriginSlot,
    upstream: &str,
) -> HttpsCheckout<'a> {
    loop {
        // Register before observing pool state so capacity changes cannot be lost.
        let changed = slot.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let (candidate, has_h2_connections) = select_h2_sender(slot, upstream).await;
        if let Some(candidate) = candidate {
            return HttpsCheckout::ReuseH2(candidate);
        }
        if let Some(entry) = take_reusable_tls_http1_connection(slot).await {
            return HttpsCheckout::ReuseH1(entry);
        }
        if let Some(reservation) = slot.try_reserve_h2_connection(has_h2_connections) {
            return HttpsCheckout::Dial(reservation);
        }
        changed.await;
    }
}

async fn open_https_origin_stream(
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
    let reservation = match checkout_https(slot, connect_authority).await {
        HttpsCheckout::ReuseH1(entry) => return Ok(HttpsConnectionAcquisition::H1(entry)),
        HttpsCheckout::ReuseH2(candidate) => return Ok(candidate.acquire()),
        HttpsCheckout::Dial(reservation) => reservation,
    };
    let (tls, negotiated_h2, upstream_cert) = match open_https_origin_stream(
        pinned_addrs,
        connect_authority,
        server_name,
        verify_upstream_cert,
        trust,
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            drop(reservation);
            return wait_for_h2_sender(slot, connect_authority)
                .await
                .map(H2Candidate::acquire)
                .ok_or(err);
        }
    };
    if negotiated_h2 {
        let (sender, connection) = crate::http::codec::h2::tuned_h2_client_builder_with(h2_tuning)
            .handshake(tls)
            .await?;
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                warn!(error = ?err, "upstream h2 connection closed");
            }
        });
        let ready = sender.ready().await?;
        let shared = Arc::new(SharedTlsH2OriginConnection::new(
            ready.clone(),
            upstream_cert,
            Arc::new(AtomicUsize::new(0)),
        ));
        let stream_reservation = InflightCounterGuard::reserve_with_notify(
            shared.inflight_streams.clone(),
            slot.changed.clone(),
        );
        reservation.complete(shared.clone());
        return Ok(HttpsConnectionAcquisition::H2Ready {
            shared,
            ready,
            stream_reservation,
        });
    }

    drop(reservation);
    Ok(HttpsConnectionAcquisition::H1(
        TlsHttp1OriginConnection::new(tls, BytesMut::new(), BytesMut::new(), upstream_cert),
    ))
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
