//! HTTPS origin acquisition: reuse a pooled HTTP/2 sender or negotiate a new stream.

use anyhow::Result;
use bytes::BytesMut;
use std::cmp::Reverse;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tracing::warn;

use crate::http::codec::h2::H2TransportTuning;
use qpx_core::tls::{CompiledUpstreamTlsTrust, UpstreamCertificateInfo};
use qpx_http::tls::builder::{BoxTlsStream, connect_client_h2_h1};

use super::connection::{
    HttpsConnectionAcquisition, SharedOriginH2Sender, SharedTlsH2OriginConnection,
    TlsHttp1OriginConnection,
};
use super::slot::{H2ConnectionReservation, HttpsOriginSlot};

pub(super) enum HttpsCheckout<'a> {
    Dial(H2ConnectionReservation<'a>),
    ReuseH1(TlsHttp1OriginConnection),
    ReuseH2(H2Candidate),
}

pub(super) struct H2Candidate {
    pub(super) shared: Arc<SharedTlsH2OriginConnection>,
    ready: SharedOriginH2Sender,
    headroom: usize,
}

impl H2Candidate {
    fn acquire(self) -> HttpsConnectionAcquisition {
        HttpsConnectionAcquisition::H2Ready {
            shared: self.shared,
            ready: self.ready,
        }
    }
}

async fn select_h2_sender(slot: &HttpsOriginSlot, upstream: &str) -> Option<H2Candidate> {
    let mut snapshot = slot.h2_snapshot();
    let len = snapshot.len();
    if len > 1 {
        snapshot.rotate_left(slot.h2_rr.fetch_add(1, Ordering::Relaxed) % len);
    }
    let mut best = None;
    let mut best_rank = None;
    for shared in snapshot {
        // A cloned h2 sender has no pending stream. Readiness checks the
        // connection, not peer capacity; use the peer limit for scale-out.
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
        if best_rank.is_none_or(|previous| rank > previous) {
            best_rank = Some(rank);
            best = Some(H2Candidate {
                shared,
                ready,
                headroom,
            });
        }
    }
    best
}

pub(super) async fn checkout_https<'a>(
    slot: &'a HttpsOriginSlot,
    upstream: &str,
) -> HttpsCheckout<'a> {
    loop {
        // Observe publications and cancellations even between the snapshot
        // and the locked reservation decision.
        let changed = slot.changed.notified();
        if let Some(candidate) = select_h2_sender(slot, upstream).await {
            if candidate.headroom == 0
                && let Some(reservation) = slot.try_reserve_h2_connection(true)
            {
                return HttpsCheckout::Dial(reservation);
            }
            return HttpsCheckout::ReuseH2(candidate);
        }
        if let Some(entry) = take_reusable_tls_http1_connection(slot).await {
            return HttpsCheckout::ReuseH1(entry);
        }
        if let Some(reservation) = slot.try_reserve_h2_connection(false) {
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
            return select_h2_sender(slot, connect_authority)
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
        reservation.complete(shared.clone());
        return Ok(HttpsConnectionAcquisition::H2Ready { shared, ready });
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
