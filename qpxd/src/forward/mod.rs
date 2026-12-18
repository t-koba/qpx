use crate::http::codec::h1::serve_http1_tcp_with_interim_and_capacity;
use crate::http::codec::interim::{
    H2_PREFACE, serve_h2_with_interim_and_capacity_and_tuning, sniff_h2_preface,
};
use crate::http::metrics as http_metrics;
use crate::http::protocol::l7::finalize_response_for_request;
use crate::runtime::Runtime;
use crate::server::acceptors::join_acceptor_tasks;
use crate::server::connection_permit::{
    accept_tcp_with_connection_permit, prepare_accepted_stream,
};
#[cfg(feature = "http3")]
use crate::server::control::SidecarControl;
use crate::server::control::TcpShutdown;
use crate::tcp_bindings::filter::{
    ConnectionFilterStage, emit_connection_filter_audit, evaluate_connection_filter,
};
use crate::xdp::remote::resolve_remote_addr_with_xdp;
use anyhow::Result;
#[cfg(feature = "http3")]
use anyhow::anyhow;
use hyper::{Request, StatusCode};
use qpx_core::config::IngressEdgeConfig;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_core::http_message::Response as OwnerResponse;
use qpx_core::rules::RuleMatchContext;
use qpx_http::body::Body;
use qpx_observability::access_log::{AccessLogContext, AccessLogService};
use qpx_observability::handler_fn;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

mod connect;
#[cfg(feature = "http3")]
pub(crate) mod h3;
mod policy;
mod request;

#[cfg(feature = "mitm")]
pub(crate) use policy::evaluate_forward_policy_staged;
#[cfg(any(feature = "mitm", all(feature = "http3", feature = "http3-backend-h3")))]
pub(crate) use policy::{ForwardPolicyDecision, evaluate_forward_policy};
pub(crate) use request::handle_request_inner;
#[cfg(feature = "mitm")]
#[cfg(feature = "auth-basic")]
pub(crate) use request::proxy_auth_required;

pub(crate) async fn run_tcp(
    listener: IngressEdgeConfig,
    runtime: Runtime,
    shutdown: watch::Receiver<TcpShutdown>,
    tcp_listeners: Vec<crate::tcp_bindings::SharedListener>,
) -> Result<()> {
    let addr: SocketAddr = listener.listen.parse()?;
    info!(
        listener = %listener.name,
        addr = %addr,
        acceptors = tcp_listeners.len(),
        "forward listener starting"
    );
    let listener_name = listener.name.clone();
    let xdp_cfg = crate::xdp::compile_xdp_config(listener.xdp.as_ref())?;

    let mut accept_tasks = Vec::with_capacity(tcp_listeners.len());
    for tcp_listener in tcp_listeners {
        let runtime = runtime.clone();
        let listener_name = listener_name.clone();
        let xdp_cfg = xdp_cfg.clone();
        let acceptor_shutdown = shutdown.clone();
        accept_tasks.push(tokio::spawn(async move {
            run_forward_acceptor(
                tcp_listener,
                runtime,
                listener_name,
                xdp_cfg,
                acceptor_shutdown,
            )
            .await
        }));
    }
    join_acceptor_tasks(accept_tasks, "forward").await
}

#[cfg(feature = "http3")]
pub(crate) async fn run_h3(
    listener: IngressEdgeConfig,
    runtime: Runtime,
    shutdown: watch::Receiver<SidecarControl>,
    endpoint_socket: crate::http3::quinn_socket::QuinnEndpointSocket,
) -> Result<()> {
    let http3 = listener.http3.clone().ok_or_else(|| {
        anyhow!(
            "listener {} enables http3 sidecar without http3 config",
            listener.name
        )
    })?;
    crate::forward::h3::run_http3_listener(listener, runtime, http3, shutdown, endpoint_socket)
        .await
}

async fn run_forward_acceptor(
    tcp_listener: crate::tcp_bindings::SharedListener,
    runtime: Runtime,
    listener_name: String,
    xdp_cfg: Option<crate::xdp::CompiledXdpConfig>,
    mut shutdown: watch::Receiver<TcpShutdown>,
) -> Result<()> {
    let semaphore = runtime.state().connection_semaphore.clone();
    loop {
        let Some((permit, stream, remote_addr)) = accept_tcp_with_connection_permit(
            &tcp_listener,
            &semaphore,
            &mut shutdown,
            "forward accept failed",
        )
        .await?
        else {
            break;
        };
        let Some(local_port) = prepare_accepted_stream(&stream, "forward") else {
            continue;
        };
        let runtime = runtime.clone();
        let listener_name = listener_name.clone();
        let xdp_cfg = xdp_cfg.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // Start the age clock at accept, before any awaited
            // preparation/sniff, so pre-request waits count toward the cap.
            let connection_started = std::time::Instant::now();
            let header_read_timeout = runtime
                .state()
                .plan
                .limits
                .timeouts
                .http_header_read_timeout();
            let resolved = match resolve_remote_addr_with_xdp(
                stream,
                remote_addr,
                xdp_cfg.as_ref(),
                header_read_timeout,
            )
            .await
            {
                Ok(resolved) => resolved,
                Err(err) => {
                    warn!(error = ?err, "failed to resolve xdp remote metadata");
                    return;
                }
            };
            let stream = resolved.stream;
            let effective_remote_addr = resolved.effective_remote;
            // Header trust is anchored to the immediate TCP peer, not to an
            // address asserted by the trusted L4 PROXY sender.
            let direct_remote_addr = resolved.direct_remote;
            let block_rule = {
                let state = runtime.state();
                evaluate_connection_filter(
                    state
                        .policy
                        .connection_filters_by_listener
                        .get(listener_name.as_str()),
                    &RuleMatchContext {
                        src_ip: Some(effective_remote_addr.ip()),
                        dst_port: Some(local_port),
                        ..Default::default()
                    },
                )
                .map(str::to_string)
            };
            if let Some(matched_rule) = block_rule {
                http_metrics::forward_request(crate::runtime::metric_names(), "blocked");
                emit_connection_filter_audit(
                    "listener",
                    listener_name.as_str(),
                    effective_remote_addr,
                    local_port,
                    ConnectionFilterStage::Accept,
                    matched_rule.as_str(),
                    None,
                );
                return;
            }
            let mut stream = stream;
            let preface = match sniff_h2_preface(&mut stream, header_read_timeout).await {
                Ok(preface) => preface,
                Err(err) => {
                    warn!(error = ?err, "forward protocol sniff failed");
                    return;
                }
            };
            let (stream, preface) = stream.into_inner_with_leading_prefix(preface);
            let access_cfg = runtime.state().resources.access_log.clone();
            let limits = runtime.state().plan.limits;
            let idle_timeout = limits.timeouts.idle_timeout();
            let body_channel_capacity = limits.body.body_channel_capacity;
            let h2_tuning = crate::http::codec::h2::H2ServerTuning::from(limits.h2);
            let age_limit = limits.timeouts.max_connection_age_limit(connection_started);
            let access_name = Arc::<str>::from(listener_name.as_str());
            let request_runtime = runtime.clone();
            // Stash the outer age limit for forward-MITM inner chains: the
            // CONNECT tunnel hijack below ends this keep-alive loop, so the
            // decrypted inner re-serve enforces the same outer cap instead of
            // running uncapped. Opaque CONNECT tunnels ignore it.
            let service = handler_fn(move |mut req: Request<Body>| {
                if let Some(limit) = age_limit {
                    req.extensions_mut().insert(limit);
                }
                handle_request(
                    req,
                    request_runtime.clone(),
                    listener_name.clone(),
                    effective_remote_addr,
                    direct_remote_addr,
                )
            });
            let service = AccessLogService::new(
                service,
                effective_remote_addr,
                AccessLogContext {
                    kind: crate::http::dispatch::ProxyKind::Forward.as_str(),
                    name: access_name,
                },
                &access_cfg,
            );
            let result = if preface.as_ref() == H2_PREFACE {
                let stream = crate::http::protocol::io_prefix::PrefixedIo::new(stream, preface);
                serve_h2_with_interim_and_capacity_and_tuning(
                    stream,
                    service,
                    true,
                    header_read_timeout,
                    h2_tuning,
                    age_limit,
                )
                .await
            } else {
                serve_http1_tcp_with_interim_and_capacity(
                    stream,
                    preface,
                    service,
                    crate::http::codec::h1_common::Http1ReadLimits::new(
                        header_read_timeout,
                        limits.http1_max_header_bytes,
                    ),
                    idle_timeout,
                    body_channel_capacity,
                    age_limit,
                )
                .await
            };
            if let Err(err) = result {
                if crate::http::codec::is_expected_peer_disconnect(&err) {
                    debug!(error = ?err, "forward peer disconnected");
                } else {
                    warn!(error = ?err, "forward connection failed");
                }
            }
        });
    }
    Ok(())
}

async fn handle_request(
    req: Request<Body>,
    runtime: Runtime,
    listener_name: String,
    remote_addr: SocketAddr,
    direct_addr: SocketAddr,
) -> Result<OwnerResponse<Body>, Infallible> {
    let started = Instant::now();
    let state = runtime.state();
    // Single decoded-ingress import for the H1/H2 codec path; H3 callers migrate separately.
    let req = OwnerRequest::from_http(req);
    let request_method = req.method().clone();
    let request_version = req.version();
    let result = handle_request_inner(req, runtime, &listener_name, remote_addr, direct_addr).await;
    match result {
        Ok(response) => {
            http_metrics::forward_request_with_latency(
                &state.observability.metric_names,
                "ok",
                started.elapsed(),
            );
            Ok(response)
        }
        Err(err) => {
            http_metrics::forward_request(&state.observability.metric_names, "error");
            error!(error = ?err, "request handling failed");
            let mut response = OwnerResponse::new(Body::from(state.messages.proxy_error.clone()));
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            Ok(finalize_response_for_request(
                &request_method,
                request_version,
                state.plan.identity.proxy_name.as_ref(),
                response,
                false,
            ))
        }
    }
}

// HTTP/3 integration lives in `forward/h3*.rs`, protocol mechanics in `http3/*`.
