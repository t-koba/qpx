use crate::server::{AdminTasks, ProxyTasks};
use anyhow::Result;
use qpx_core::config::Config as ProxyConfig;
use qpx_observability::init_logging;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

mod config_commands;
mod config_watch;
mod inherited_fds;
mod logging;
mod runtime;
mod termination;

struct ControlSignals {
    upgrade: Option<crate::upgrade::UpgradeTrigger>,
    termination: termination::TerminationTrigger,
}

pub(crate) use self::config_commands::*;
use self::config_watch::*;
pub(crate) use self::logging::*;
pub(crate) use self::runtime::*;

pub(crate) async fn run(
    config_paths: Vec<PathBuf>,
    (config, sources): (ProxyConfig, Vec<PathBuf>),
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    let _log_guards = init_logging(
        &config.telemetry.system_log,
        &config.telemetry.access_log,
        &config.telemetry.audit_log,
        config.telemetry.otel.as_ref(),
    )?;
    crate::http::protocol::l7::start_cached_date_updater();
    // Connection pools are owned per-runtime by `PoolRegistry`; a freshly built
    // `RuntimeState` starts with empty pools, so no global reset is needed here.
    info!(
        worker_threads = crate::tcp_bindings::net::worker_threads(&config.runtime),
        max_blocking_threads = crate::tcp_bindings::net::max_blocking_threads(&config.runtime),
        acceptor_tasks_per_listener =
            crate::tcp_bindings::net::acceptor_tasks_per_listener(&config.runtime),
        reuse_port = config.runtime.reuse_port,
        tcp_backlog = config.runtime.tcp_backlog,
        upstream_proxy_max_concurrent_per_endpoint =
            config.runtime.upstream_proxy_max_concurrent_per_endpoint,
        upstream_max_idle_connections_per_origin =
            config.runtime.upstream_max_idle_connections_per_origin,
        h2_server_max_header_list_size_bytes = config.runtime.h2_server_max_header_list_size_bytes,
        h2_server_max_concurrent_streams = config.runtime.h2_server_max_concurrent_streams,
        h2_initial_stream_window_size_bytes = config.runtime.h2_initial_stream_window_size_bytes,
        h2_initial_connection_window_size_bytes =
            config.runtime.h2_initial_connection_window_size_bytes,
        "runtime tuning"
    );
    log_binary_upgrade_capabilities(&config);
    let ready_notifier = crate::upgrade::take_ready_notifier_from_env()?;
    let sidecar_restore = crate::udp_session_handoff::UdpSessionRestoreState::take_from_env()?;
    #[cfg(feature = "http3")]
    let quic_broker_restore = crate::http3::quinn_socket::QuinnBrokerRestoreSet::take_from_env()?;
    let tcp_bindings = match crate::tcp_bindings::PendingTcpBindings::from_env(&config)? {
        Some(bindings) => bindings,
        None => crate::tcp_bindings::PendingTcpBindings::bind(&config)?,
    };
    let udp_bindings = match crate::udp_bindings::UdpBindings::from_env(&config)? {
        Some(bindings) => bindings,
        None => crate::udp_bindings::UdpBindings::bind(&config)?,
    };
    let mut runtime = crate::runtime::Runtime::with_http_module_registry(
        config.clone(),
        http_module_registry.clone(),
    )?;
    validate_runtime_state(runtime.state().as_ref())?;
    log_runtime_ready(&runtime);
    // Arm termination before listeners become visible so SIGTERM cannot leave
    // accepted work outside the graceful shutdown path.
    let termination_trigger = termination::TerminationTrigger::install()?;
    let proxy = ProxyTasks::start(
        &config,
        runtime.clone(),
        tcp_bindings,
        udp_bindings,
        sidecar_restore,
        #[cfg(feature = "http3")]
        quic_broker_restore,
    )?;
    let admin = AdminTasks::start(&config, runtime.clone(), proxy.tcp_bindings())?;

    let reload_handler =
        crate::config_reload::ConfigReloadHandler::new(config_paths, http_module_registry);
    let active_watches = ActiveWatches::new(&config, sources)?;
    let mut control_signals = ControlSignals {
        upgrade: crate::upgrade::install_upgrade_trigger()?,
        termination: termination_trigger,
    };

    info!("qpxd started");
    if let Some(notifier) = ready_notifier {
        notifier.notify()?;
    }

    run_control_loop(
        config,
        &mut runtime,
        proxy,
        admin,
        &reload_handler,
        active_watches,
        &mut control_signals,
    )
    .await
}

#[cfg(test)]
mod tests;
