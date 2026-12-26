use super::control::{SidecarControl, TcpShutdown};
use crate::{forward, reverse, runtime, transparent, udp_session_handoff};
use anyhow::{Context, Result};
use tokio::sync::watch;
use tokio::task::JoinSet;

pub(super) struct ExportableSidecarServerSet {
    pub(super) ingress_edge_configs: Vec<qpx_core::config::IngressEdgeConfig>,
    pub(super) reverse_edge_configs: Vec<qpx_core::config::ReverseEdgeConfig>,
    pub(super) runtime: runtime::Runtime,
    pub(super) reverse_runtimes: std::collections::HashMap<String, reverse::ReloadableReverse>,
    pub(super) listener_udp_bindings: std::collections::HashMap<String, std::net::UdpSocket>,
    pub(super) reverse_udp_bindings: std::collections::HashMap<String, std::net::UdpSocket>,
    pub(super) control: watch::Receiver<SidecarControl>,
    pub(super) sidecar_restore: Option<udp_session_handoff::UdpSessionRestoreState>,
    pub(super) sidecar_export:
        std::sync::Arc<std::sync::Mutex<udp_session_handoff::UdpSessionRestoreState>>,
}

pub(super) fn spawn_exportable_sidecar_server_set(
    args: ExportableSidecarServerSet,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move { run_exportable_sidecar_server_set(args).await })
}

#[cfg(feature = "http3")]
pub(super) fn spawn_brokered_h3_server_set(
    ingress_edge_configs: Vec<qpx_core::config::IngressEdgeConfig>,
    reverse_edge_configs: Vec<qpx_core::config::ReverseEdgeConfig>,
    runtime: runtime::Runtime,
    reverse_runtimes: std::collections::HashMap<String, reverse::ReloadableReverse>,
    listener_h3_sockets: std::collections::HashMap<
        String,
        crate::http3::quinn_socket::QuinnEndpointSocket,
    >,
    reverse_h3_sockets: std::collections::HashMap<
        String,
        crate::http3::quinn_socket::QuinnEndpointSocket,
    >,
    control: watch::Receiver<SidecarControl>,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        run_brokered_h3_server_set(
            ingress_edge_configs,
            reverse_edge_configs,
            runtime,
            reverse_runtimes,
            listener_h3_sockets,
            reverse_h3_sockets,
            control,
        )
        .await
    })
}

#[cfg(not(feature = "http3"))]
pub(super) fn spawn_empty_sidecar_server_set(
    mut control: watch::Receiver<SidecarControl>,
) -> tokio::task::JoinHandle<Result<()>> {
    tokio::spawn(async move {
        wait_for_empty_server_set_stop(&mut control, |mode| mode.should_stop()).await;
        Ok(())
    })
}

pub(super) async fn run_tcp_server_set(
    ingress_edge_configs: Vec<qpx_core::config::IngressEdgeConfig>,
    reverse_edge_configs: Vec<qpx_core::config::ReverseEdgeConfig>,
    runtime: runtime::Runtime,
    mut listener_bindings: std::collections::HashMap<
        String,
        Vec<crate::tcp_bindings::SharedListener>,
    >,
    mut reverse_bindings: std::collections::HashMap<
        String,
        Vec<crate::tcp_bindings::SharedListener>,
    >,
    reverse_runtimes: std::collections::HashMap<String, reverse::ReloadableReverse>,
    shutdown: watch::Receiver<TcpShutdown>,
) -> Result<()> {
    let mut tasks: JoinSet<(String, Result<()>)> = JoinSet::new();

    for listener in ingress_edge_configs {
        let rt = runtime.clone();
        let name = listener.name.clone();
        let tcp_listeners = listener_bindings
            .remove(name.as_str())
            .ok_or_else(|| anyhow::anyhow!("listener binding missing for {}", name))?;
        let task_shutdown = shutdown.clone();
        tasks.spawn(async move {
            let res = match listener.mode {
                qpx_core::config::IngressEdgeMode::Forward => {
                    forward::run_tcp(listener, rt, task_shutdown, tcp_listeners).await
                }
                qpx_core::config::IngressEdgeMode::Transparent => {
                    transparent::run_tcp(listener, rt, task_shutdown, tcp_listeners).await
                }
            };
            (format!("listener {}", name), res)
        });
    }

    for reverse_cfg in reverse_edge_configs {
        if !reverse::requires_tcp_listener(&reverse_cfg) {
            continue;
        }
        let rt = reverse_runtimes
            .get(reverse_cfg.name.as_str())
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!("reloadable reverse missing for {}", reverse_cfg.name)
            })?;
        let tcp_listeners = reverse_bindings
            .remove(reverse_cfg.name.as_str())
            .ok_or_else(|| anyhow::anyhow!("reverse binding missing for {}", reverse_cfg.name))?;
        let name = reverse_cfg.name.clone();
        let task_shutdown = shutdown.clone();
        tasks.spawn(async move {
            (
                format!("reverse {}", name),
                reverse::run_tcp(reverse_cfg, rt, task_shutdown, tcp_listeners).await,
            )
        });
    }

    await_server_tasks(
        tasks,
        shutdown,
        |stop| stop.should_stop(),
        "no tcp listener/reverse tasks running",
    )
    .await
}

async fn run_exportable_sidecar_server_set(args: ExportableSidecarServerSet) -> Result<()> {
    let ExportableSidecarServerSet {
        ingress_edge_configs,
        reverse_edge_configs,
        runtime,
        reverse_runtimes,
        mut listener_udp_bindings,
        mut reverse_udp_bindings,
        control,
        sidecar_restore,
        sidecar_export,
    } = args;
    let mut tasks: JoinSet<(String, Result<()>)> = JoinSet::new();
    let mut restore = sidecar_restore.unwrap_or_default();

    for listener in ingress_edge_configs {
        if !matches!(
            listener.mode,
            qpx_core::config::IngressEdgeMode::Transparent
        ) || !listener
            .http3
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
        {
            continue;
        }
        let rt = runtime.clone();
        let name = listener.name.clone();
        let listen = listener
            .http3
            .as_ref()
            .and_then(|cfg| cfg.listen.clone())
            .unwrap_or_else(|| listener.listen.clone());
        let udp_socket = listener_udp_bindings
            .remove(name.as_str())
            .ok_or_else(|| anyhow::anyhow!("udp listener binding missing for {}", name))?;
        let task_control = control.clone();
        let transparent_restore = restore.take_transparent(name.as_str(), listen.as_str())?;
        let export_sink = sidecar_export.clone();
        tasks.spawn(async move {
            let res = {
                #[cfg(feature = "http3")]
                {
                    transparent::run_udp(
                        listener,
                        rt,
                        task_control,
                        udp_socket,
                        transparent_restore,
                        export_sink,
                    )
                    .await
                }
                #[cfg(not(feature = "http3"))]
                {
                    let _ = rt;
                    let _ = task_control;
                    let _ = transparent_restore;
                    let _ = export_sink;
                    let _ = udp_socket;
                    let _ = listener;
                    Err(anyhow::anyhow!(
                        "transparent UDP sidecar requires http3 feature"
                    ))
                }
            };
            (format!("transparent-sidecar {}", name), res)
        });
    }

    for reverse_cfg in reverse_edge_configs {
        if !reverse_cfg
            .http3
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
            || reverse::requires_tcp_listener(&reverse_cfg)
        {
            continue;
        }
        let reverse_rt = reverse_runtimes
            .get(reverse_cfg.name.as_str())
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!("reloadable reverse missing for {}", reverse_cfg.name)
            })?;
        let name = reverse_cfg.name.clone();
        let h3_cfg = reverse_cfg.http3.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "reverse {} enables http3 sidecar without http3 config",
                reverse_cfg.name
            )
        })?;
        let listen = reverse_cfg
            .http3
            .as_ref()
            .and_then(|cfg| cfg.listen.clone())
            .unwrap_or_else(|| reverse_cfg.listen.clone());
        let listen_addr: std::net::SocketAddr = listen.parse()?;
        let resolve_timeout = std::time::Duration::from_millis(
            runtime
                .state()
                .plan
                .limits
                .timeouts
                .upstream_http_timeout_ms,
        );
        let udp_socket = reverse_udp_bindings
            .remove(reverse_cfg.name.as_str())
            .ok_or_else(|| {
                anyhow::anyhow!("udp reverse binding missing for {}", reverse_cfg.name)
            })?;
        let task_control = control.clone();
        let passthrough_restore =
            restore.take_reverse_passthrough(name.as_str(), listen.as_str())?;
        let export_sink = sidecar_export.clone();
        #[cfg(feature = "http3")]
        let passthrough_targets = reverse::passthrough_targets(
            &h3_cfg.passthrough_upstreams,
            &runtime.state().resources.operational.upstreams,
        )?;
        tasks.spawn(async move {
            let res = {
                #[cfg(feature = "http3")]
                {
                    reverse::h3::passthrough::run_http3_passthrough(
                        listen_addr,
                        passthrough_targets,
                        &h3_cfg,
                        reverse::h3::passthrough::Http3PassthroughRuntime {
                            reverse: reverse_rt,
                            upstream_resolve_timeout: resolve_timeout,
                            shutdown: task_control,
                            listener_socket: udp_socket,
                            restore: passthrough_restore,
                            export_sink,
                        },
                    )
                    .await
                }
                #[cfg(not(feature = "http3"))]
                {
                    let _ = h3_cfg;
                    let _ = listen_addr;
                    let _ = resolve_timeout;
                    let _ = passthrough_restore;
                    let _ = export_sink;
                    let _ = reverse_rt;
                    let _ = task_control;
                    let _ = udp_socket;
                    Err(anyhow::anyhow!(
                        "reverse HTTP/3 sidecar requires http3 feature"
                    ))
                }
            };
            (format!("reverse-passthrough-sidecar {}", name), res)
        });
    }

    restore.ensure_consumed()?;
    await_exportable_sidecar_tasks(tasks, control).await
}

async fn await_exportable_sidecar_tasks(
    mut tasks: JoinSet<(String, Result<()>)>,
    mut control: watch::Receiver<SidecarControl>,
) -> Result<()> {
    if tasks.is_empty() {
        wait_for_empty_server_set_stop(&mut control, |mode| mode.should_stop()).await;
        return Ok(());
    }

    let mut stop_mode = SidecarControl::Running;
    loop {
        tokio::select! {
            changed = control.changed(), if !stop_mode.should_stop() => {
                if changed.is_err() {
                    stop_mode = SidecarControl::Stop;
                } else {
                    stop_mode = *control.borrow();
                }
                if tasks.is_empty() {
                    return Ok(());
                }
            }
            joined = tasks.join_next() => {
                match joined {
                    Some(Ok((label, Ok(())))) => {
                        return finish_server_tasks_after_success(
                            tasks, &label, &control,
                            |mode| stop_mode.should_stop() || mode.should_stop(),
                        ).await;
                    }
                    Some(Ok((label, Err(err)))) => {
                        return Err(err).with_context(|| format!("{label} failed"));
                    }
                    Some(Err(err)) => {
                        return Err(anyhow::anyhow!("task join failed: {err}"));
                    }
                    None => {
                        if stop_mode.should_stop() {
                            return Ok(());
                        }
                        return Err(anyhow::anyhow!("no udp/http3 sidecar tasks running"));
                    }
                }
            }
        }
    }
}

#[cfg(feature = "http3")]
async fn run_brokered_h3_server_set(
    ingress_edge_configs: Vec<qpx_core::config::IngressEdgeConfig>,
    reverse_edge_configs: Vec<qpx_core::config::ReverseEdgeConfig>,
    runtime: runtime::Runtime,
    reverse_runtimes: std::collections::HashMap<String, reverse::ReloadableReverse>,
    mut listener_h3_sockets: std::collections::HashMap<
        String,
        crate::http3::quinn_socket::QuinnEndpointSocket,
    >,
    mut reverse_h3_sockets: std::collections::HashMap<
        String,
        crate::http3::quinn_socket::QuinnEndpointSocket,
    >,
    control: watch::Receiver<SidecarControl>,
) -> Result<()> {
    let mut tasks: JoinSet<(String, Result<()>)> = JoinSet::new();

    for listener in ingress_edge_configs {
        if !matches!(listener.mode, qpx_core::config::IngressEdgeMode::Forward)
            || !listener
                .http3
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false)
        {
            continue;
        }
        let rt = runtime.clone();
        let name = listener.name.clone();
        let endpoint_socket = listener_h3_sockets
            .remove(name.as_str())
            .ok_or_else(|| anyhow::anyhow!("forward HTTP/3 endpoint missing for {}", name))?;
        let task_control = control.clone();
        tasks.spawn(async move {
            (
                format!("forward-h3-sidecar {}", name),
                forward::run_h3(listener, rt, task_control, endpoint_socket).await,
            )
        });
    }

    for reverse_cfg in reverse_edge_configs {
        if !reverse_cfg
            .http3
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
            || !reverse::requires_tcp_listener(&reverse_cfg)
        {
            continue;
        }
        let reverse_rt = reverse_runtimes
            .get(reverse_cfg.name.as_str())
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!("reloadable reverse missing for {}", reverse_cfg.name)
            })?;
        let name = reverse_cfg.name.clone();
        let listen_addr: std::net::SocketAddr = reverse_cfg
            .http3
            .as_ref()
            .and_then(|cfg| cfg.listen.clone())
            .unwrap_or_else(|| reverse_cfg.listen.clone())
            .parse()?;
        let endpoint_socket = reverse_h3_sockets
            .remove(name.as_str())
            .ok_or_else(|| anyhow::anyhow!("reverse HTTP/3 endpoint missing for {}", name))?;
        let task_control = control.clone();
        tasks.spawn(async move {
            (
                format!("reverse-terminate-h3-sidecar {}", name),
                reverse::h3::terminate::run_http3_terminate(
                    reverse_cfg,
                    listen_addr,
                    reverse_rt,
                    task_control,
                    endpoint_socket,
                )
                .await,
            )
        });
    }

    await_server_tasks(
        tasks,
        control,
        |mode| mode.should_stop(),
        "no brokered HTTP/3 sidecar tasks running",
    )
    .await
}

// TCP and brokered HTTP/3 share stop-and-drain supervision. Exportable
// sidecars keep their separate lifecycle in await_exportable_sidecar_tasks.
async fn await_server_tasks<T>(
    mut tasks: JoinSet<(String, Result<()>)>,
    mut control: watch::Receiver<T>,
    should_stop: impl Fn(&T) -> bool,
    no_tasks_error: &str,
) -> Result<()> {
    if tasks.is_empty() {
        wait_for_empty_server_set_stop(&mut control, should_stop).await;
        return Ok(());
    }

    loop {
        tokio::select! {
            changed = control.changed() => {
                if changed.is_err() || should_stop(&control.borrow()) {
                    break;
                }
            }
            joined = tasks.join_next() => {
                match joined {
                    Some(Ok((label, Ok(())))) => {
                        return finish_server_tasks_after_success(
                            tasks, &label, &control, should_stop,
                        ).await;
                    }
                    Some(Ok((label, Err(err)))) => {
                        tasks.abort_all();
                        return Err(err).with_context(|| format!("{label} failed"));
                    }
                    Some(Err(err)) => {
                        tasks.abort_all();
                        return Err(anyhow::anyhow!("task join failed: {err}"));
                    }
                    None => return Err(anyhow::anyhow!("{no_tasks_error}")),
                }
            }
        }
    }

    drain_server_tasks(tasks).await
}

/// Wait for stop when a server set has no tasks to supervise.
///
/// Returns once the watch sender closes or the caller-provided stop
/// predicate observes the current value.
async fn wait_for_empty_server_set_stop<T>(
    control: &mut watch::Receiver<T>,
    should_stop: impl Fn(&T) -> bool,
) {
    loop {
        if control.changed().await.is_err() || should_stop(&control.borrow()) {
            return;
        }
    }
}

// A child can observe stop and finish before the supervisor selects changed().
// Inspect the current request (or sender closure), not just the selected branch.
async fn finish_server_tasks_after_success<T>(
    mut tasks: JoinSet<(String, Result<()>)>,
    label: &str,
    control: &watch::Receiver<T>,
    should_stop: impl FnOnce(&T) -> bool,
) -> Result<()> {
    let stopping = should_stop(&control.borrow()) || control.has_changed().is_err();
    if !stopping {
        tasks.abort_all();
        return Err(anyhow::anyhow!("{label} exited"));
    }
    drain_server_tasks(tasks).await
}

async fn drain_server_tasks(mut tasks: JoinSet<(String, Result<()>)>) -> Result<()> {
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((_label, Ok(()))) => {}
            Ok((label, Err(err))) => return Err(err).with_context(|| format!("{label} failed")),
            Err(err) => return Err(anyhow::anyhow!("task join failed: {err}")),
        }
    }
    Ok(())
}

pub(crate) async fn wait_for_connection_drain(
    runtime: &runtime::Runtime,
    deadline: Option<std::time::Duration>,
) -> bool {
    let drain = async {
        loop {
            // Snapshot the registry under its lock, check outside it, and
            // re-snapshot every poll so generations swapped in during the
            // drain are included. (The upgrade path stops listeners first,
            // so a reload racing this window cannot add holders to an
            // already-idle older generation -- swap-time pruning stays sound.)
            // No pruning here: surplus idle entries still report all-idle, so swap-time pruning suffices.
            if runtime.connection_drain_idle() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    match deadline {
        None => {
            drain.await;
            true
        }
        Some(bound) => tokio::time::timeout(bound, drain).await.is_ok(),
    }
}

#[cfg(test)]
mod tests;
