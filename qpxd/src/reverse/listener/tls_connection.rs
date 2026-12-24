use super::{
    ReverseInterimService, prepare_reverse_accepted_stream, reverse_body_channel_capacity,
};
use crate::http::codec::h1::serve_http1_with_interim_and_capacity;
use crate::http::codec::interim::serve_h2_with_interim_and_capacity_and_tuning;
use crate::http::protocol::io_prefix::PrefixedIo;
use crate::reverse::transport::ReverseConnInfo;
use crate::reverse::{
    ReloadableReverse, record_reverse_connection_filter_block, reverse_connection_filter_match,
    reverse_tls_fingerprints_required,
};
use crate::server::connection_permit::{
    accept_tcp_with_connection_permit, prepare_accepted_stream,
};
use crate::server::control::TcpShutdown;
use crate::tcp_bindings::filter::ConnectionFilterStage;
use crate::tls::{extract_client_hello_info_with_fingerprints, read_client_hello_with_timeout};
use anyhow::Result;
use bytes::Bytes;
use http::Request;
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_observability::RequestHandler;
use qpx_observability::access_log::{
    AccessLogContext, AccessLogService, access_log_service_required,
};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Duration, timeout};
use tracing::{debug, warn};

fn record_reverse_tls_connection_error(
    error: &anyhow::Error,
    reverse_name: &str,
    remote_addr: std::net::SocketAddr,
) {
    if crate::http::codec::is_expected_peer_disconnect(error) {
        debug!(error = ?error, "reverse TLS peer disconnected");
        return;
    }
    warn!(error = ?error, "reverse TLS connection failed");
    if tracing::enabled!(target: "audit_log", tracing::Level::WARN) {
        tracing::warn!(
            target: "audit_log",
            event = "tls_error",
            reverse = %reverse_name,
            remote = %remote_addr,
            error = ?error,
        );
    }
}

async fn serve_terminated_http<I, S>(
    io: I,
    service: S,
    negotiated_h2: bool,
    reverse: &ReloadableReverse,
    age_limit: Option<crate::http::codec::conn_age::ConnectionAgeLimit>,
) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: RequestHandler<Request<Body>, Response = OwnerResponse<Body>, Error = Infallible>
        + Clone
        + Send
        + Sync
        + 'static,
{
    let limits = reverse.runtime.state().plan.limits;
    let header_read_timeout = limits.timeouts.http_header_read_timeout();
    if negotiated_h2 {
        serve_h2_with_interim_and_capacity_and_tuning(
            io,
            service,
            false,
            header_read_timeout,
            limits.h2.into(),
            age_limit,
        )
        .await
    } else {
        serve_http1_with_interim_and_capacity(
            io,
            service,
            crate::http::codec::h1_common::Http1ReadLimits::new(
                header_read_timeout,
                limits.http1_max_header_bytes,
            ),
            limits.timeouts.idle_timeout(),
            reverse_body_channel_capacity(reverse),
            age_limit,
        )
        .await
    }
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
struct ReverseTlsContext {
    reverse: ReloadableReverse,
    connection_started: std::time::Instant,
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
pub(crate) async fn run_reverse_tls_acceptor(
    listener: crate::tcp_bindings::SharedListener,
    xdp_cfg: Option<crate::xdp::CompiledXdpConfig>,
    reverse: ReloadableReverse,
    mut shutdown: watch::Receiver<TcpShutdown>,
) -> Result<()> {
    let semaphore = reverse.runtime.state().connection_semaphore.clone();
    loop {
        let Some((permit, stream, remote_addr)) = accept_tcp_with_connection_permit(
            &listener,
            &semaphore,
            &mut shutdown,
            "reverse TLS accept failed",
        )
        .await?
        else {
            break;
        };
        let Some(local_port) = prepare_accepted_stream(&stream, "reverse") else {
            continue;
        };
        let reverse = reverse.clone();
        let xdp_cfg = xdp_cfg.clone();
        let reverse_name = reverse.name.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let connection_started = std::time::Instant::now();
            let Some((stream, remote_addr, direct_remote, _header_read_timeout)) =
                prepare_reverse_accepted_stream(
                    &reverse,
                    stream,
                    remote_addr,
                    xdp_cfg.as_ref(),
                    local_port,
                )
                .await
            else {
                return;
            };
            let reverse_name_for_log = reverse_name.clone();
            let ctx = ReverseTlsContext {
                reverse,
                connection_started,
            };
            if let Err(err) =
                handle_tls_connection(stream, remote_addr, direct_remote, local_port, ctx).await
            {
                record_reverse_tls_connection_error(
                    &err,
                    reverse_name_for_log.as_ref(),
                    remote_addr,
                );
            }
        });
    }
    Ok(())
}

struct PreparedReverseTlsConnection {
    reverse: ReloadableReverse,
    stream: PrefixedIo<PrefixedIo<TcpStream>>,
    remote_addr: std::net::SocketAddr,
    local_port: u16,
    sni: Option<Arc<str>>,
    acceptor: crate::reverse::tls::ReverseTlsAcceptor,
    tls_accept_timeout: Duration,
}

async fn prepare_reverse_tls_connection(
    stream: PrefixedIo<TcpStream>,
    remote_addr: std::net::SocketAddr,
    local_port: u16,
    ctx: ReverseTlsContext,
) -> Result<Option<PreparedReverseTlsConnection>> {
    let ReverseTlsContext { reverse, .. } = ctx;
    let mut stream = stream;
    let peek_timeout = Duration::from_millis(
        reverse
            .runtime
            .state()
            .plan
            .limits
            .timeouts
            .tls_peek_timeout_ms,
    );
    let peek = read_client_hello_with_timeout(&mut stream, peek_timeout).await?;
    let client_hello = extract_client_hello_info_with_fingerprints(
        &peek,
        reverse_tls_fingerprints_required(&reverse),
    );
    let sni = client_hello
        .as_ref()
        .and_then(|hello| hello.sni.clone())
        .map(Arc::<str>::from);
    if let Some(matched_rule) =
        reverse_connection_filter_match(&reverse, remote_addr, local_port, client_hello.as_ref())
    {
        record_reverse_connection_filter_block(
            &reverse,
            remote_addr,
            local_port,
            ConnectionFilterStage::ClientHello,
            matched_rule.as_str(),
            client_hello.as_ref().and_then(|hello| hello.sni.as_deref()),
        );
        return Ok(None);
    }
    let stream = PrefixedIo::new(stream, Bytes::from(peek));

    let compiled = reverse.compiled().await;
    if let Some(upstream) = compiled.router.select_tls_passthrough_upstream(
        remote_addr.ip(),
        local_port,
        sni.as_deref(),
    ) {
        let upstream_timeout = Duration::from_millis(
            reverse
                .runtime
                .state()
                .plan
                .limits
                .timeouts
                .upstream_http_timeout_ms,
        );
        let upstream_stream = upstream.connect(upstream_timeout).await?;
        let _ = upstream_stream.set_nodelay(true);
        let export = upstream_stream.peer_addr().ok().and_then(|server_addr| {
            reverse
                .runtime
                .state()
                .export_session(remote_addr, server_addr)
        });
        let idle_timeout = Duration::from_millis(
            reverse
                .runtime
                .state()
                .plan
                .limits
                .timeouts
                .tunnel_idle_timeout_ms,
        );
        crate::tunnel::relay_tcp_tunnel(
            stream,
            upstream_stream,
            crate::tunnel::TunnelPolicy::tcp(Some(idle_timeout), None, export),
        )
        .await?;
        return Ok(None);
    }

    let tls_accept_timeout = Duration::from_millis(
        reverse
            .runtime
            .state()
            .plan
            .limits
            .timeouts
            .upstream_http_timeout_ms,
    );
    let acceptor = compiled
        .tls_acceptor
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("reverse tls acceptor missing"))?
        .clone();
    Ok(Some(PreparedReverseTlsConnection {
        reverse,
        stream,
        remote_addr,
        local_port,
        sni,
        acceptor,
        tls_accept_timeout,
    }))
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
async fn prepare_reverse_tls_handshake(
    stream: PrefixedIo<TcpStream>,
    remote_addr: std::net::SocketAddr,
    local_port: u16,
    ctx: ReverseTlsContext,
) -> Result<
    Option<(
        PreparedReverseTlsConnection,
        Option<crate::http::codec::conn_age::ConnectionAgeLimit>,
    )>,
> {
    let age_limit = ctx
        .reverse
        .runtime
        .state()
        .plan
        .limits
        .timeouts
        .max_connection_age_limit(ctx.connection_started);
    Ok(
        prepare_reverse_tls_connection(stream, remote_addr, local_port, ctx)
            .await?
            .map(|prepared| (prepared, age_limit)),
    )
}

/// A TLS-terminated stream together with what the handshake negotiated on it.
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
struct TerminatedTls<I> {
    stream: I,
    negotiated_h2: bool,
    peer_certificates: Option<Arc<Vec<Vec<u8>>>>,
}

/// What a terminated TLS connection serves once its handshake is done.
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
struct ReverseTlsServeContext {
    reverse: ReloadableReverse,
    remote_addr: std::net::SocketAddr,
    direct_remote: std::net::SocketAddr,
    local_port: u16,
    sni: Option<Arc<str>>,
    age_limit: Option<crate::http::codec::conn_age::ConnectionAgeLimit>,
}

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
async fn serve_terminated_tls<I>(
    terminated: TerminatedTls<I>,
    ctx: ReverseTlsServeContext,
) -> Result<()>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let TerminatedTls {
        stream,
        negotiated_h2,
        peer_certificates,
    } = terminated;
    let ReverseTlsServeContext {
        reverse,
        remote_addr,
        direct_remote,
        local_port,
        sni,
        age_limit,
    } = ctx;
    let conn = ReverseConnInfo::terminated(remote_addr, local_port, sni, peer_certificates)
        .with_direct_remote(direct_remote);
    let access_cfg = reverse.runtime.state().resources.access_log.clone();
    let reverse_name = reverse.name.clone();
    let service = ReverseInterimService::new(reverse.clone(), conn);
    if access_log_service_required(&access_cfg) {
        serve_terminated_http(
            stream,
            AccessLogService::new(
                service,
                remote_addr,
                AccessLogContext {
                    kind: crate::http::dispatch::ProxyKind::Reverse.as_str(),
                    name: reverse_name,
                },
                &access_cfg,
            ),
            negotiated_h2,
            &reverse,
            age_limit,
        )
        .await
    } else {
        serve_terminated_http(stream, service, negotiated_h2, &reverse, age_limit).await
    }
}

/// True when the peer already closed behind the buffered ClientHello, so
/// the TLS handshake below would only spend crypto on a departed client.
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
async fn peer_already_closed(stream: &PrefixedIo<PrefixedIo<TcpStream>>) -> bool {
    stream.inner().peer_already_closed().await
}

#[cfg(feature = "tls-rustls")]
async fn handle_tls_connection(
    stream: PrefixedIo<TcpStream>,
    remote_addr: std::net::SocketAddr,
    direct_remote: std::net::SocketAddr,
    local_port: u16,
    ctx: ReverseTlsContext,
) -> Result<()> {
    let Some((prepared, age_limit)) =
        prepare_reverse_tls_handshake(stream, remote_addr, local_port, ctx).await?
    else {
        return Ok(());
    };
    let PreparedReverseTlsConnection {
        reverse,
        stream,
        remote_addr,
        local_port,
        sni,
        acceptor,
        tls_accept_timeout,
    } = prepared;
    if peer_already_closed(&stream).await {
        return Ok(());
    }
    let tls_stream = timeout(tls_accept_timeout, acceptor.accept(stream)).await??;
    let negotiated_h2 = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|alpn| alpn == b"h2")
        .unwrap_or(false);
    let peer_certificates = tls_stream.get_ref().1.peer_certificates().map(|certs| {
        Arc::new(
            certs
                .iter()
                .map(|cert| cert.as_ref().to_vec())
                .collect::<Vec<_>>(),
        )
    });
    // Coalesce plaintext protocol frames after the handshake so rustls can
    // encrypt adjacent small writes as one record. Wrapping the TCP stream
    // below rustls would only combine already-encrypted records and would not
    // avoid their per-record encryption and allocation costs.
    let tls_stream = crate::reverse::tls::AdaptiveWriteCoalescer::new(tls_stream);
    serve_terminated_tls(
        TerminatedTls {
            stream: tls_stream,
            negotiated_h2,
            peer_certificates,
        },
        ReverseTlsServeContext {
            reverse,
            remote_addr,
            direct_remote,
            local_port,
            sni,
            age_limit,
        },
    )
    .await
}

#[cfg(all(not(feature = "tls-rustls"), feature = "tls-native"))]
async fn handle_tls_connection(
    stream: PrefixedIo<TcpStream>,
    remote_addr: std::net::SocketAddr,
    direct_remote: std::net::SocketAddr,
    local_port: u16,
    ctx: ReverseTlsContext,
) -> Result<()> {
    let Some((prepared, age_limit)) =
        prepare_reverse_tls_handshake(stream, remote_addr, local_port, ctx).await?
    else {
        return Ok(());
    };
    let PreparedReverseTlsConnection {
        reverse,
        stream,
        remote_addr,
        local_port,
        sni,
        acceptor,
        tls_accept_timeout,
    } = prepared;
    if peer_already_closed(&stream).await {
        return Ok(());
    }
    let tls_stream = timeout(tls_accept_timeout, acceptor.accept(stream, sni.as_deref())).await??;
    let negotiated_alpn = tls_stream
        .get_ref()
        .negotiated_alpn()
        .ok()
        .flatten()
        .map(|alpn| alpn.to_vec());
    if negotiated_alpn.as_deref() == Some(b"acme-tls/1".as_slice()) {
        return Ok(());
    }
    let negotiated_h2 = negotiated_alpn.as_deref() == Some(b"h2".as_slice());
    serve_terminated_tls(
        TerminatedTls {
            stream: tls_stream,
            negotiated_h2,
            peer_certificates: None,
        },
        ReverseTlsServeContext {
            reverse,
            remote_addr,
            direct_remote,
            local_port,
            sni,
            age_limit,
        },
    )
    .await
}
