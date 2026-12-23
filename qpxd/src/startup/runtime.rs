use anyhow::Result;
use qpx_core::config::{load_configs, load_configs_with_sources};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;

pub(super) fn build_runtime(worker_threads: usize, max_blocking_threads: usize) -> Result<Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.worker_threads(worker_threads);
    builder
        .max_blocking_threads(max_blocking_threads)
        .enable_all();
    Ok(builder.build()?)
}

/// Process-wide startup hygiene for the `qpxd` binary entry point only.
///
/// Blocks the upgrade signal before any runtime thread exists so all threads
/// inherit the mask, then sweeps launcher fds before anything opens new ones.
/// Library embedders calling `run_with_runtime` (see docs/http-modules.md) must
/// not inherit this: their threads are already running, so sweeping or changing
/// the process signal mask here would be unsound.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_process_startup() {
    crate::upgrade::block_upgrade_signal();
    super::inherited_fds::close_unlisted_inherited_fds();
}

/// No-op on non-Linux so the binary entry point can call this unconditionally.
#[cfg(not(target_os = "linux"))]
pub(crate) fn prepare_process_startup() {}

pub(crate) fn run_with_runtime(
    config_paths: Vec<PathBuf>,
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    // NOTE: no signal blocking or fd sweep here; the binary entry point runs
    // `prepare_process_startup()` before this so embedded users of
    // `Daemon::run_with_runtime` keep their own threads and signal mask.
    let loaded = load_configs_with_sources(&config_paths)?;
    let config = &loaded.0;
    let worker_threads = crate::tcp_bindings::net::worker_threads(&config.runtime);
    let max_blocking_threads = crate::tcp_bindings::net::max_blocking_threads(&config.runtime);

    let runtime = build_runtime(worker_threads, max_blocking_threads)?;
    runtime.block_on(super::run(config_paths, loaded, http_module_registry))
}

pub(crate) fn check_with_runtime(
    config_paths: Vec<PathBuf>,
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    let config = load_configs(&config_paths)?;
    let worker_threads = crate::tcp_bindings::net::worker_threads(&config.runtime);
    let max_blocking_threads = crate::tcp_bindings::net::max_blocking_threads(&config.runtime);

    let runtime = build_runtime(worker_threads, max_blocking_threads)?;
    runtime.block_on(async move {
        let state = crate::runtime::RuntimeState::build_with_http_module_registry(
            config,
            http_module_registry,
        )?;
        for reverse in state.resources.operational.reverse_edge_configs().iter() {
            crate::reverse::check_reverse_runtime(
                reverse,
                state.resources.operational.upstreams.as_slice(),
                state.resources.operational.http.origins.webdav.as_slice(),
                state.http_module_registry().as_ref(),
                state
                    .plan
                    .reverse_edge(reverse.name.as_str())
                    .ok_or_else(|| {
                        anyhow::anyhow!("compiled reverse edge missing for {}", reverse.name)
                    })?,
            )?;
        }
        Ok::<(), anyhow::Error>(())
    })?;
    println!("config ok");
    Ok(())
}

pub(crate) fn validate_runtime_state(state: &crate::runtime::RuntimeState) -> Result<()> {
    for reverse in state.resources.operational.reverse_edge_configs().iter() {
        crate::reverse::check_reverse_runtime(
            reverse,
            state.resources.operational.upstreams.as_slice(),
            state.resources.operational.http.origins.webdav.as_slice(),
            state.http_module_registry().as_ref(),
            state
                .plan
                .reverse_edge(reverse.name.as_str())
                .ok_or_else(|| {
                    anyhow::anyhow!("compiled reverse edge missing for {}", reverse.name)
                })?,
        )?;
    }
    Ok(())
}
