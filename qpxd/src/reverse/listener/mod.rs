use super::transport::{ReverseConnInfo, handle_request_with_interim_and_origin_pool_ref};
use super::{
    ReloadableReverse, record_reverse_connection_filter_block, reverse_connection_filter_match,
};
use crate::http::codec::interim::{
    H2_PREFACE, serve_h2_with_interim_and_capacity_and_tuning, sniff_h2_preface,
};
use crate::server::connection_permit::{
    accept_tcp_with_connection_permit, prepare_accepted_stream,
};
use crate::server::control::TcpShutdown;
use crate::tcp_bindings::filter::ConnectionFilterStage;
use crate::upstream::origin::PreparedPlainHttp1ConnectionAffinity;
use crate::xdp::remote::resolve_remote_addr_with_xdp;
use anyhow::Result;
use http::Request;
use qpx_core::http_message::Response as OwnerResponse;
use qpx_http::body::Body;
use qpx_observability::RequestHandler;
use qpx_observability::access_log::{
    AccessLogContext, AccessLogService, access_log_service_required,
};
use qpx_observability::handler::BoxRequestFuture;
use std::convert::Infallible;
use std::future::Future;
use tokio::sync::watch;
use tokio::time::Duration;
use tracing::{debug, warn};

#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
mod tls_connection;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
pub(super) use tls_connection::run_reverse_tls_acceptor;
mod raw_http1;

fn reverse_body_channel_capacity(reverse: &ReloadableReverse) -> usize {
    let state = reverse.runtime.state();
    state
        .plan
        .reverse_edge(reverse.name.as_ref())
        .map(|edge| edge.streaming.body_channel_capacity)
        .unwrap_or(state.plan.limits.body.body_channel_capacity)
}

async fn prepare_reverse_accepted_stream(
    reverse: &ReloadableReverse,
    stream: tokio::net::TcpStream,
    remote_addr: std::net::SocketAddr,
    xdp_cfg: Option<&crate::xdp::CompiledXdpConfig>,
    local_port: u16,
) -> Option<(
    crate::http::protocol::io_prefix::PrefixedIo<tokio::net::TcpStream>,
    std::net::SocketAddr,
    std::net::SocketAddr,
    Duration,
)> {
    let header_read_timeout = reverse
        .runtime
        .state()
        .plan
        .limits
        .timeouts
        .http_header_read_timeout();
    let resolved =
        match resolve_remote_addr_with_xdp(stream, remote_addr, xdp_cfg, header_read_timeout).await
        {
            Ok(resolved) => resolved,
            Err(err) => {
                warn!(error = ?err, "failed to resolve xdp remote metadata");
                return None;
            }
        };
    let stream = resolved.stream;
    let remote_addr = resolved.effective_remote;
    let direct_remote = resolved.direct_remote;
    if let Some(matched_rule) =
        reverse_connection_filter_match(reverse, remote_addr, local_port, None)
    {
        record_reverse_connection_filter_block(
            reverse,
            remote_addr,
            local_port,
            ConnectionFilterStage::Accept,
            matched_rule.as_str(),
            None,
        );
        return None;
    }
    Some((stream, remote_addr, direct_remote, header_read_timeout))
}

#[derive(Clone)]
struct ReverseInterimService {
    reverse: ReloadableReverse,
    conn: ReverseConnInfo,
    origin_pool: PreparedPlainHttp1ConnectionAffinity,
}

impl ReverseInterimService {
    fn new(reverse: ReloadableReverse, conn: ReverseConnInfo) -> Self {
        Self {
            reverse,
            conn,
            origin_pool: PreparedPlainHttp1ConnectionAffinity::default(),
        }
    }
}

impl RequestHandler<Request<Body>> for ReverseInterimService {
    type Response = OwnerResponse<Body>;
    type Error = Infallible;

    fn call(
        &self,
        req: Request<Body>,
    ) -> impl Future<Output = Result<OwnerResponse<Body>, Infallible>> + Send {
        let reverse = &self.reverse;
        let conn = &self.conn;
        let origin_pool = &self.origin_pool;
        // H1 awaits this state machine in place. Multiplexed transports choose
        // their own allocation boundary rather than imposing it on every caller.
        async move {
            let (interim, mut response) =
                handle_request_with_interim_and_origin_pool_ref::<OwnerResponse<Body>>(
                    qpx_core::http_message::Request::from_http(req),
                    reverse,
                    conn,
                    Some(origin_pool),
                )
                .await?;
            if !interim.is_empty() {
                response.extensions_mut().insert(interim);
            }
            Ok(response)
        }
    }

    fn call_pinned<'a>(
        &'a self,
        req: Request<Body>,
    ) -> BoxRequestFuture<'a, OwnerResponse<Body>, Infallible>
    where
        Request<Body>: 'a,
    {
        let reverse = &self.reverse;
        let conn = &self.conn;
        let origin_pool = &self.origin_pool;
        Box::into_pin(Box::write(Box::new_uninit(), async move {
            let (interim, mut response) =
                handle_request_with_interim_and_origin_pool_ref::<OwnerResponse<Body>>(
                    qpx_core::http_message::Request::from_http(req),
                    reverse,
                    conn,
                    Some(origin_pool),
                )
                .await?;
            if !interim.is_empty() {
                response.extensions_mut().insert(interim);
            }
            Ok(response)
        }))
    }
}

pub(super) async fn run_reverse_http_acceptor(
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
            "reverse accept failed",
        )
        .await?
        else {
            break;
        };
        let Some(local_port) = prepare_accepted_stream(&stream, "reverse") else {
            continue;
        };
        let xdp_cfg = xdp_cfg.clone();
        let reverse = reverse.clone();
        let reverse_name = reverse.name.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let connection_started = std::time::Instant::now();
            let Some((stream, remote_addr, direct_remote, header_read_timeout)) =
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
            let mut stream = stream;
            let preface = match sniff_h2_preface(&mut stream, header_read_timeout).await {
                Ok(preface) => preface,
                Err(err) => {
                    warn!(error = ?err, "reverse protocol sniff failed");
                    return;
                }
            };
            let (stream, preface) = stream.into_inner_with_leading_prefix(preface);
            let conn =
                ReverseConnInfo::plain(remote_addr, local_port).with_direct_remote(direct_remote);
            let age_limit = reverse
                .runtime
                .state()
                .plan
                .limits
                .timeouts
                .max_connection_age_limit(connection_started);
            if preface.as_ref() == H2_PREFACE {
                let stream = crate::http::protocol::io_prefix::PrefixedIo::new(stream, preface);
                let access_cfg = reverse.runtime.state().resources.access_log.clone();
                let h2_limits = reverse.runtime.state().plan.limits.h2;
                let h2_tuning = crate::http::codec::h2::H2ServerTuning::from(h2_limits);
                let result = if access_log_service_required(&access_cfg) {
                    let service = AccessLogService::new(
                        ReverseInterimService::new(reverse, conn),
                        remote_addr,
                        AccessLogContext {
                            kind: crate::http::dispatch::ProxyKind::Reverse.as_str(),
                            name: reverse_name,
                        },
                        &access_cfg,
                    );
                    serve_h2_with_interim_and_capacity_and_tuning(
                        stream,
                        service,
                        false,
                        header_read_timeout,
                        h2_tuning,
                        age_limit,
                    )
                    .await
                } else {
                    serve_h2_with_interim_and_capacity_and_tuning(
                        stream,
                        ReverseInterimService::new(reverse, conn),
                        false,
                        header_read_timeout,
                        h2_tuning,
                        age_limit,
                    )
                    .await
                };
                if let Err(err) = result {
                    if crate::http::codec::is_expected_peer_disconnect(&err) {
                        debug!(error = ?err, "reverse HTTP/2 peer disconnected");
                    } else {
                        warn!(error = ?err, "reverse HTTP/2 connection failed");
                    }
                }
            } else {
                let result = raw_http1::serve_raw_or_fallback(
                    stream,
                    preface,
                    reverse,
                    conn,
                    header_read_timeout,
                    age_limit,
                )
                .await;
                if let Err(err) = result {
                    if crate::http::codec::is_expected_peer_disconnect(&err) {
                        debug!(error = ?err, "reverse peer disconnected");
                    } else {
                        warn!(error = ?err, "reverse connection failed");
                    }
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
