use crate::http::metrics as http_metrics;
use crate::runtime::Runtime;
use crate::server::acceptors::join_acceptor_tasks;
use crate::server::connection_permit::accept_tcp_with_connection_permit;
#[cfg(feature = "http3")]
use crate::server::control::SidecarControl;
use crate::server::control::TcpShutdown;
use crate::tls::{
    extract_client_hello_info_with_fingerprints, looks_like_tls_client_hello,
    read_client_hello_with_timeout,
};
use crate::{
    runtime::{PlanFlags, metric_names},
    tcp_bindings::filter::{
        ConnectionFilterStage, emit_connection_filter_audit, evaluate_connection_filter,
    },
};
use anyhow::{Context, Result};
use bytes::Bytes;
use qpx_core::config::IngressEdgeConfig;
use qpx_core::rules::RuleMatchContext;
use std::net::SocketAddr;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Duration;
use tracing::{info, warn};

mod destination;
mod http;
#[cfg(feature = "http3")]
pub(crate) mod quic;
#[cfg(all(test, feature = "http3"))]
mod tests_support;
mod tls_path;
#[cfg(feature = "http3")]
mod udp;
#[cfg(feature = "http3")]
pub(crate) mod udp_socket;

use self::destination::{DestinationResolver, destination_resolver_for_listener};

fn transparent_tls_fingerprints_required(runtime: &Runtime, listener_name: &str) -> bool {
    let state = runtime.state();
    state
        .plan
        .transparent_edge(listener_name)
        .map(|edge| edge.flags.contains(PlanFlags::TLS_FINGERPRINT))
        .unwrap_or(false)
        || state
            .policy
            .connection_filters_by_listener
            .get(listener_name)
            .map(|engine| engine.any_rule_requires_tls_fingerprint())
            .unwrap_or(false)
}

pub(crate) async fn run_tcp(
    listener: IngressEdgeConfig,
    runtime: Runtime,
    shutdown: watch::Receiver<TcpShutdown>,
    forward_edges: Vec<crate::tcp_bindings::SharedListener>,
) -> Result<()> {
    let addr: SocketAddr = listener.listen.parse()?;
    let listener_name = listener.name.clone();
    let resolver = destination_resolver_for_listener(&listener)?;
    info!(
        addr = %addr,
        listener = %listener.name,
        acceptors = forward_edges.len(),
        "transparent listener starting"
    );

    let mut accept_tasks = Vec::with_capacity(forward_edges.len() + 1);
    for tcp_listener in forward_edges {
        let runtime = runtime.clone();
        let listener_name = listener_name.clone();
        let resolver = resolver.clone();
        let acceptor_shutdown = shutdown.clone();
        accept_tasks.push(tokio::spawn(async move {
            run_transparent_acceptor(
                tcp_listener,
                listener_name,
                runtime,
                resolver,
                acceptor_shutdown,
            )
            .await
        }));
    }

    join_acceptor_tasks(accept_tasks, "transparent").await
}

#[cfg(feature = "http3")]
pub(crate) async fn run_udp(
    listener: IngressEdgeConfig,
    runtime: Runtime,
    shutdown: watch::Receiver<SidecarControl>,
    udp_socket: std::net::UdpSocket,
    restore: Option<crate::udp_session_handoff::TransparentUdpListenerRestore>,
    export_sink: std::sync::Arc<
        std::sync::Mutex<crate::udp_session_handoff::UdpSessionRestoreState>,
    >,
) -> Result<()> {
    udp::run_transparent_udp_listener(
        listener,
        runtime,
        shutdown,
        Some(udp_socket),
        restore,
        export_sink,
    )
    .await
}

async fn run_transparent_acceptor(
    tcp_listener: crate::tcp_bindings::SharedListener,
    listener_name: String,
    runtime: Runtime,
    resolver: DestinationResolver,
    mut shutdown: watch::Receiver<TcpShutdown>,
) -> Result<()> {
    let semaphore = runtime.state().connection_semaphore.clone();
    loop {
        let Some((permit, stream, remote_addr)) = accept_tcp_with_connection_permit(
            &tcp_listener,
            &semaphore,
            &mut shutdown,
            "transparent accept failed",
        )
        .await?
        else {
            break;
        };
        let local_port = match stream.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => {
                warn!(error = ?err, "failed to resolve transparent local addr");
                continue;
            }
        };
        let runtime = runtime.clone();
        let listener_name = listener_name.clone();
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = handle_connection(
                stream,
                remote_addr,
                local_port,
                &listener_name,
                runtime,
                resolver,
            )
            .await
            {
                warn!(error = ?err, "transparent connection failed");
            }
        });
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    remote_addr: SocketAddr,
    local_port: u16,
    listener_name: &str,
    runtime: Runtime,
    resolver: DestinationResolver,
) -> Result<()> {
    let started = Instant::now();
    let _ = stream.set_nodelay(true);
    let metadata_timeout = runtime
        .state()
        .plan
        .limits
        .timeouts
        .http_header_read_timeout();
    let (mut stream, remote_addr, direct_remote, original_target) = resolver
        .resolve_original_target(stream, remote_addr, metadata_timeout)
        .await?;
    let accept_stage_block = {
        let state = runtime.state();
        evaluate_connection_filter(
            state
                .policy
                .connection_filters_by_listener
                .get(listener_name),
            &RuleMatchContext {
                src_ip: Some(remote_addr.ip()),
                dst_port: Some(local_port),
                ..Default::default()
            },
        )
        .map(str::to_string)
    };
    if let Some(matched_rule) = accept_stage_block {
        http_metrics::transparent_request(metric_names(), "blocked", started.elapsed());
        emit_connection_filter_audit(
            "listener",
            listener_name,
            remote_addr,
            local_port,
            ConnectionFilterStage::Accept,
            matched_rule.as_str(),
            None,
        );
        return Ok(());
    }
    let state = runtime.state();
    let peek_timeout = Duration::from_millis(state.plan.limits.timeouts.tls_peek_timeout_ms);
    let sniff = read_client_hello_with_timeout(&mut stream, peek_timeout)
        .await
        .context("transparent TLS peek timed out")?;
    let is_tls = looks_like_tls_client_hello(&sniff);
    let include_fingerprints = transparent_tls_fingerprints_required(&runtime, listener_name);
    let client_hello = is_tls
        .then(|| extract_client_hello_info_with_fingerprints(&sniff, include_fingerprints))
        .flatten();
    if let Some(client_hello) = client_hello.as_ref() {
        let client_hello_stage_block = {
            let state = runtime.state();
            evaluate_connection_filter(
                state
                    .policy
                    .connection_filters_by_listener
                    .get(listener_name),
                &RuleMatchContext {
                    src_ip: Some(remote_addr.ip()),
                    dst_port: Some(local_port),
                    sni: client_hello.sni.as_deref(),
                    alpn: client_hello.alpn.as_deref(),
                    tls_version: client_hello.tls_version.as_deref(),
                    ja3: client_hello.ja3.as_deref(),
                    ja4: client_hello.ja4.as_deref(),
                    ..Default::default()
                },
            )
            .map(str::to_string)
        };
        if let Some(matched_rule) = client_hello_stage_block {
            http_metrics::transparent_request(metric_names(), "blocked", started.elapsed());
            emit_connection_filter_audit(
                "listener",
                listener_name,
                remote_addr,
                local_port,
                ConnectionFilterStage::ClientHello,
                matched_rule.as_str(),
                client_hello.sni.as_deref(),
            );
            return Ok(());
        }
    }
    let stream = crate::http::protocol::io_prefix::PrefixedIo::new(stream, Bytes::from(sniff));

    if is_tls {
        let result = tls_path::handle_tls_connection(
            stream,
            (remote_addr, direct_remote),
            original_target,
            listener_name,
            runtime.clone(),
            client_hello,
            started,
        )
        .await;
        match result {
            Ok(outcome) => {
                let state = runtime.state();
                http_metrics::transparent_request(
                    &state.observability.metric_names,
                    outcome.metric_result(),
                    started.elapsed(),
                );
                return Ok(());
            }
            Err(err) => {
                let state = runtime.state();
                http_metrics::transparent_request(
                    &state.observability.metric_names,
                    "error",
                    started.elapsed(),
                );
                return Err(err);
            }
        }
    }

    let result = http::handle_http_connection(
        stream,
        remote_addr,
        direct_remote,
        original_target,
        listener_name,
        runtime.clone(),
        started,
    )
    .await;
    if result.is_ok() {
        let state = runtime.state();
        http_metrics::transparent_request(
            &state.observability.metric_names,
            "ok",
            started.elapsed(),
        );
    } else {
        let state = runtime.state();
        http_metrics::transparent_request(
            &state.observability.metric_names,
            "error",
            started.elapsed(),
        );
    }
    result
}
