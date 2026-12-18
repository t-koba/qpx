use super::{resolve_connect_udp, resolve_h3_connect_tcp, server_tls::build_forward_tls_config};
use crate::http3::qpx_listener::serve_qpx_h3_endpoint;
use crate::http3::quinn_socket::{QuinnEndpointSocket, build_server_endpoint};
use crate::runtime::Runtime;
use crate::server::control::SidecarControl;
use anyhow::Result;
use bytes::Bytes;
use qpx_core::config::{ConnectIpConfig, Http3IngressEdgeConfig, IngressEdgeConfig};
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

mod connect;
mod connect_upstream;
mod handler;
mod relay;
mod response;
mod webtransport;
mod webtransport_dispatch;

async fn recv_stream_datagram(datagrams: &mut Option<qpx_h3::StreamDatagrams>) -> Option<Bytes> {
    if let Some(datagrams) = datagrams.as_mut() {
        datagrams.receiver.recv().await
    } else {
        std::future::pending::<Option<Bytes>>().await
    }
}

async fn abort_owned_h3_driver_tasks(
    datagram_task: Option<tokio::task::JoinHandle<()>>,
    driver: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(task) = datagram_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(driver) = driver {
        driver.abort();
        let _ = driver.await;
    }
}

pub(crate) use self::connect_upstream::QpxH3UpstreamSessionPool;
pub(super) use self::handler::{ForwardQpxHandler, h3_body_read_timeout};

pub(crate) async fn run_http3_listener(
    listener: IngressEdgeConfig,
    runtime: Runtime,
    http3_cfg: Http3IngressEdgeConfig,
    shutdown: watch::Receiver<SidecarControl>,
    endpoint_socket: QuinnEndpointSocket,
) -> Result<()> {
    let listen_addr = http3_cfg
        .listen
        .as_deref()
        .unwrap_or(&listener.listen)
        .parse()?;
    let connect_udp = resolve_connect_udp(http3_cfg.connect_udp);
    let connect_tcp =
        resolve_h3_connect_tcp(listener.connect_tcp.clone(), http3_cfg.connect_tcp_enabled);
    let connect_ip = http3_cfg.connect_ip.unwrap_or(ConnectIpConfig {
        enabled: false,
        uri_template: "https://invalid/.well-known/masque/ip/{target}/{ipproto}/".to_owned(),
        allowed_source_cidrs: Vec::new(),
        allowed_destination_cidrs: Vec::new(),
        mtu: 1280,
        idle_timeout_secs: 30,
        max_capsule_buffer_bytes: 256 * 1024,
        device: None,
        wintun_dll: None,
    });

    let tls_config = build_forward_tls_config(&listener, &runtime, listen_addr)?;
    let h3_limits = runtime.state().plan.limits.h3;
    let quic_config = crate::http3::quic::build_h3_server_config_from_tls(tls_config, &h3_limits)?;
    let endpoint = build_server_endpoint(endpoint_socket, quic_config)?;

    let handler = ForwardQpxHandler {
        runtime,
        listener_name: Arc::<str>::from(listener.name.as_str()),
        connect_udp,
        connect_tcp,
        connect_ip,
    };
    let connection_semaphore = handler.runtime.state().connection_semaphore.clone();

    info!(
        listener = %listener.name,
        addr = %listen_addr,
        connect_udp = handler.connect_udp.enabled,
        connect_tcp = handler.connect_tcp.enabled,
        connect_ip = handler.connect_ip.enabled,
        "forward HTTP/3 listener starting (qpx-h3)"
    );
    // The h3 backend logs this same line when its listener starts, with the
    // same field, so a reader can compare the two backends.
    info!(label = "forward", "HTTP/3 listener starting");

    serve_qpx_h3_endpoint(
        endpoint,
        listen_addr,
        handler,
        connection_semaphore,
        shutdown,
        "forward HTTP/3 qpx-h3 connection failed",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::abort_owned_h3_driver_tasks;

    #[tokio::test]
    async fn cleanup_skips_session_driver_and_aborts_owned_tasks() {
        abort_owned_h3_driver_tasks(None, None).await;

        let (driver_tx, driver_rx) = tokio::sync::oneshot::channel::<()>();
        let driver = tokio::spawn(async move {
            let _ = driver_rx.await;
        });
        let driver_abort = driver.abort_handle();
        let (datagram_tx, datagram_rx) = tokio::sync::oneshot::channel::<()>();
        let datagram_task = tokio::spawn(async move {
            let _ = datagram_rx.await;
        });
        let datagram_abort = datagram_task.abort_handle();
        abort_owned_h3_driver_tasks(Some(datagram_task), Some(driver)).await;
        assert!(driver_abort.is_finished());
        assert!(datagram_abort.is_finished());
        assert!(driver_tx.is_closed());
        assert!(datagram_tx.is_closed());
    }
}
