//! Pooled origin connection types and their birth-age bookkeeping.

use bytes::{Bytes, BytesMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

use qpx_core::tls::UpstreamCertificateInfo;

pub(crate) type SharedOriginH2Sender = h2::client::SendRequest<Bytes>;

pub(crate) const MAX_CONNECTION_AGE_UNSET_MILLIS: u64 = u64::MAX;

pub(crate) fn max_connection_age_from_millis(stored: &AtomicU64) -> Option<Duration> {
    let millis = stored.load(Ordering::Relaxed);
    (millis != MAX_CONNECTION_AGE_UNSET_MILLIS).then(|| Duration::from_millis(millis))
}

pub(crate) fn store_max_connection_age(stored: &AtomicU64, max_age: Option<Duration>) {
    let millis = max_age
        .map(|age| u64::try_from(age.as_millis()).unwrap_or(MAX_CONNECTION_AGE_UNSET_MILLIS - 1));
    stored.store(
        millis.unwrap_or(MAX_CONNECTION_AGE_UNSET_MILLIS),
        Ordering::Relaxed,
    );
}

pub(crate) fn connection_birth_expired(birth: Instant, max_age: Option<Duration>) -> bool {
    max_age.is_some_and(|max| birth.elapsed() >= max)
}

const LOCAL_HTTP1_IDLE_PROBE_AFTER_SECONDS: u64 = 5;

pub(crate) struct PlainHttp1OriginConnection {
    pub(crate) stream: TcpStream,
    pub(crate) read_buf: BytesMut,
    pub(crate) write_buf: BytesMut,
    pub(crate) birth: Instant,
    idle_epoch_second: u64,
    pub(crate) idle_affinity: Option<u64>,
}

impl PlainHttp1OriginConnection {
    pub(crate) fn new(stream: TcpStream, read_buf: BytesMut, write_buf: BytesMut) -> Self {
        Self::recycled(stream, read_buf, write_buf, Instant::now())
    }

    pub(crate) fn recycled(
        stream: TcpStream,
        read_buf: BytesMut,
        write_buf: BytesMut,
        birth: Instant,
    ) -> Self {
        Self {
            stream,
            read_buf,
            write_buf,
            birth,
            idle_epoch_second: crate::http::protocol::l7::cached_epoch_second(),
            idle_affinity: None,
        }
    }

    pub(crate) fn mark_idle(&mut self) {
        self.idle_epoch_second = crate::http::protocol::l7::cached_epoch_second();
    }

    pub(crate) fn requires_idle_probe(&self) -> bool {
        crate::http::protocol::l7::cached_epoch_second().saturating_sub(self.idle_epoch_second)
            >= LOCAL_HTTP1_IDLE_PROBE_AFTER_SECONDS
    }
}

pub(crate) struct TlsHttp1OriginConnection {
    pub(crate) stream: qpx_http::tls::builder::BoxTlsStream,
    pub(crate) read_buf: BytesMut,
    pub(crate) write_buf: BytesMut,
    pub(crate) upstream_cert: UpstreamCertificateInfo,
    pub(crate) birth: Instant,
}

impl TlsHttp1OriginConnection {
    pub(crate) fn new(
        stream: qpx_http::tls::builder::BoxTlsStream,
        read_buf: BytesMut,
        write_buf: BytesMut,
        upstream_cert: UpstreamCertificateInfo,
    ) -> Self {
        Self {
            stream,
            read_buf,
            write_buf,
            upstream_cert,
            birth: Instant::now(),
        }
    }
}

pub(crate) struct SharedTlsH2OriginConnection {
    pub(crate) sender: SharedOriginH2Sender,
    pub(crate) upstream_cert: UpstreamCertificateInfo,
    pub(crate) inflight_streams: Arc<AtomicUsize>,
    pub(crate) created_at: Instant,
}

impl SharedTlsH2OriginConnection {
    pub(crate) fn new(
        sender: SharedOriginH2Sender,
        upstream_cert: UpstreamCertificateInfo,
        inflight_streams: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            sender,
            upstream_cert,
            inflight_streams,
            created_at: Instant::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_created_at(
        sender: SharedOriginH2Sender,
        upstream_cert: UpstreamCertificateInfo,
        inflight_streams: Arc<AtomicUsize>,
        created_at: Instant,
    ) -> Self {
        Self {
            sender,
            upstream_cert,
            inflight_streams,
            created_at,
        }
    }
}

pub(crate) enum HttpsConnectionAcquisition {
    H2Ready {
        shared: Arc<SharedTlsH2OriginConnection>,
        ready: SharedOriginH2Sender,
    },
    H1(TlsHttp1OriginConnection),
}
