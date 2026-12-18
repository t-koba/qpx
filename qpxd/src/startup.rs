use crate::cli::{ExplainFormat, InitTemplate, MatchConfigRequest, SchemaFormat};
use crate::server::sets::wait_for_connection_drain;
use crate::server::{AdminTasks, ProxyTasks};
use anyhow::{Context, Result};
use qpx_core::config::{
    Config as ProxyConfig, ConfigLoadError, load_configs, load_configs_with_sources,
};
use qpx_observability::init_logging;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tracing::{info, warn};

fn build_runtime(worker_threads: usize, max_blocking_threads: usize) -> Result<Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.worker_threads(worker_threads);
    builder
        .max_blocking_threads(max_blocking_threads)
        .enable_all();
    Ok(builder.build()?)
}

/// Inherited-fd hygiene (Linux sweep; pure allowlist parsing everywhere).
///
/// File descriptors a launcher leaves open that are not part of a sanctioned
/// upgrade handoff must not leak into listeners, child processes or accepted
/// sockets. The allowlist is the union of fd numbers named by the handoff env
/// channels, read without consuming them (adoption later takes and removes
/// the vars):
/// - `QPX_UPGRADE_READY_FD` (decimal; see upgrade/unix.rs),
/// - `QPX_INHERITED_QUIC_BROKERS` (`{forward: [{fd}], reverse_edges: [{fd}]}`;
///   see http3/quinn_socket/handoff.rs),
/// - `QPX_INHERITED_TCP_BINDINGS` (per-group `fds`, single `fd`s; see
///   tcp_bindings/mod.rs),
/// - `QPX_INHERITED_UDP_BINDINGS` (per-socket `fd`; see udp_bindings/mod.rs),
/// - `QPX_INHERITED_UDP_SESSIONS` (handoff file; see below).
///
/// `QPX_INHERITED_UDP_SESSIONS` names a handoff *file* listing duplicated
/// session socket fds; see udp_session_handoff/types.rs
/// `PersistedUdpSessionHandoff` with `transparent`/`reverse_passthrough`
/// listener `sessions` each naming an `fd`.
///
/// Malformed values contribute nothing here; adoption still fails later
/// exactly as today.
mod inherited_fds {
    #[cfg(any(target_os = "linux", test))]
    use serde::Deserialize;
    #[cfg(any(target_os = "linux", test))]
    use std::collections::HashSet;
    #[cfg(any(target_os = "linux", test))]
    use std::ffi::OsStr;
    #[cfg(test)]
    use std::ffi::OsString;

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize)]
    struct FdEntry {
        fd: i32,
    }

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize)]
    struct FdGroup {
        fds: Vec<i32>,
    }

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize)]
    struct QuicBrokerManifest {
        forward: Vec<FdEntry>,
        reverse_edges: Vec<FdEntry>,
    }

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize)]
    struct TcpBindingsManifest {
        forward_edges: Vec<FdGroup>,
        reverse_edge: Vec<FdGroup>,
        metrics: Option<FdEntry>,
        acme_http01: Option<FdEntry>,
    }

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize)]
    struct UdpBindingsManifest {
        forward_edges: Vec<FdEntry>,
        reverse_edge: Vec<FdEntry>,
    }

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize)]
    struct UdpSessionListener {
        #[serde(default)]
        sessions: Vec<FdEntry>,
    }

    #[cfg(any(target_os = "linux", test))]
    #[derive(Deserialize, Default)]
    struct UdpSessionHandoffManifest {
        #[serde(default)]
        transparent: Vec<UdpSessionListener>,
        #[serde(default)]
        reverse_passthrough: Vec<UdpSessionListener>,
    }

    /// Union of fd numbers named by the handoff env channels. `None` means
    /// the channel is absent; malformed values are ignored so adoption can
    /// still report them later.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn parse_allowlist(
        ready_fd: Option<&OsStr>,
        quic_brokers: Option<&OsStr>,
        tcp_bindings: Option<&OsStr>,
        udp_bindings: Option<&OsStr>,
    ) -> HashSet<i32> {
        let mut allowlisted = HashSet::new();
        if let Some(raw) = ready_fd
            && let Ok(fd) = raw.to_string_lossy().parse::<i32>()
        {
            allowlisted.insert(fd);
        }
        if let Some(raw) = quic_brokers
            && let Ok(manifest) =
                serde_json::from_str::<QuicBrokerManifest>(raw.to_string_lossy().as_ref())
        {
            allowlisted.extend(
                manifest
                    .forward
                    .iter()
                    .chain(&manifest.reverse_edges)
                    .map(|entry| entry.fd),
            );
        }
        if let Some(raw) = tcp_bindings
            && let Ok(manifest) =
                serde_json::from_str::<TcpBindingsManifest>(raw.to_string_lossy().as_ref())
        {
            allowlisted.extend(
                manifest
                    .forward_edges
                    .iter()
                    .chain(&manifest.reverse_edge)
                    .flat_map(|group| &group.fds)
                    .copied(),
            );
            allowlisted.extend(
                manifest
                    .metrics
                    .iter()
                    .chain(manifest.acme_http01.iter())
                    .map(|single| single.fd),
            );
        }
        if let Some(raw) = udp_bindings
            && let Ok(manifest) =
                serde_json::from_str::<UdpBindingsManifest>(raw.to_string_lossy().as_ref())
        {
            allowlisted.extend(
                manifest
                    .forward_edges
                    .iter()
                    .chain(&manifest.reverse_edge)
                    .map(|socket| socket.fd),
            );
        }
        allowlisted
    }

    /// Fds named by UDP session handoff file contents. Read errors and
    /// malformed JSON contribute nothing so adoption can still report them.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn parse_udp_session_handoff_fds(contents: &str) -> HashSet<i32> {
        let Ok(manifest) = serde_json::from_str::<UdpSessionHandoffManifest>(contents) else {
            return HashSet::new();
        };
        manifest
            .transparent
            .iter()
            .chain(&manifest.reverse_passthrough)
            .flat_map(|listener| &listener.sessions)
            .map(|session| session.fd)
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn allowlisted_fds() -> HashSet<i32> {
        let mut allowlisted = parse_allowlist(
            std::env::var_os("QPX_UPGRADE_READY_FD").as_deref(),
            std::env::var_os("QPX_INHERITED_QUIC_BROKERS").as_deref(),
            std::env::var_os("QPX_INHERITED_TCP_BINDINGS").as_deref(),
            std::env::var_os("QPX_INHERITED_UDP_BINDINGS").as_deref(),
        );
        if let Some(path) = std::env::var_os("QPX_INHERITED_UDP_SESSIONS")
            && let Ok(contents) = std::fs::read_to_string(std::path::Path::new(&path))
        {
            allowlisted.extend(parse_udp_session_handoff_fds(&contents));
        }
        allowlisted
    }

    /// Close every fd above stderr that is not in the handoff allowlist.
    /// Best effort; runs once before anything else opens descriptors.
    #[cfg(target_os = "linux")]
    pub(super) fn close_unlisted_inherited_fds() {
        let allowlisted = allowlisted_fds();
        let mut closed = 0u32;
        // SAFETY: opendir/readdir/closedir bracket a live directory stream for
        // /proc/self/fd; dirfd identifies the listing fd so it is never closed
        // mid-iteration; only fds > 2 outside the allowlist are closed.
        unsafe {
            let dir = libc::opendir(c"/proc/self/fd".as_ptr());
            if dir.is_null() {
                return;
            }
            let listing = libc::dirfd(dir);
            loop {
                let entry = libc::readdir(dir);
                if entry.is_null() {
                    break;
                }
                let Ok(name) = std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()).to_str() else {
                    continue;
                };
                if name == "." || name == ".." {
                    continue;
                }
                let Ok(fd) = name.parse::<i32>() else {
                    continue;
                };
                if fd <= 2 || fd == listing || allowlisted.contains(&fd) {
                    continue;
                }
                if libc::close(fd) == 0 {
                    closed += 1;
                }
            }
            libc::closedir(dir);
        }
        tracing::debug!(closed, "closed unlisted inherited fds");
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ready_fd_decimal_is_allowlisted() {
            let allowlisted = parse_allowlist(Some(OsStr::new("7")), None, None, None);
            assert_eq!(allowlisted, HashSet::from([7]));
        }

        #[test]
        fn malformed_sources_contribute_nothing() {
            let allowlisted = parse_allowlist(
                Some(OsStr::new("not-a-fd")),
                Some(OsStr::new("{oops")),
                Some(OsStr::new("[]")),
                Some(OsStr::new(r#"{"forward_edges": "nope"}"#)),
            );
            assert!(allowlisted.is_empty());
        }

        #[test]
        fn broker_and_binding_manifests_contribute_fds() {
            let brokers = r#"{"forward": [{"name": "a", "fd": 11}], "reverse_edges": [{"name": "b", "fd": 12}]}"#;
            let tcp = r#"{"forward_edges": [{"name": "f", "listen": "127.0.0.1:1", "fds": [13, 14]}], "reverse_edge": [], "metrics": {"listen": "127.0.0.1:2", "fd": 15}}"#;
            let udp = r#"{"forward_edges": [{"name": "u", "listen": "127.0.0.1:3", "fd": 16}], "reverse_edge": [{"name": "v", "listen": "127.0.0.1:4", "fd": 17}]}"#;
            let allowlisted = parse_allowlist(
                None,
                Some(OsStr::new(brokers)),
                Some(OsStr::new(tcp)),
                Some(OsStr::new(udp)),
            );
            assert_eq!(allowlisted, HashSet::from([11, 12, 13, 14, 15, 16, 17]));
        }

        #[test]
        fn tcp_acme_single_is_allowlisted_when_present() {
            let tcp = r#"{"forward_edges": [], "reverse_edge": [], "acme_http01": {"listen": "127.0.0.1:5", "fd": 21}}"#;
            let allowlisted = parse_allowlist(None, None, Some(OsStr::new(tcp)), None);
            assert_eq!(allowlisted, HashSet::from([21]));
        }

        #[test]
        fn os_string_ready_value_is_allowlisted() {
            let ready = OsString::from("9");
            let allowlisted = parse_allowlist(Some(&ready), None, None, None);
            assert_eq!(allowlisted, HashSet::from([9]));
        }

        #[test]
        fn udp_session_handoff_file_contributes_session_fds() {
            let contents = r#"{"transparent": [{"name": "t", "listen": "127.0.0.1:1", "sessions": [{"fd": 31}, {"fd": 32}]}], "reverse_passthrough": [{"name": "r", "listen": "127.0.0.1:2", "sessions": [{"fd": 33}]}]}"#;
            assert_eq!(
                parse_udp_session_handoff_fds(contents),
                HashSet::from([31, 32, 33])
            );
        }

        #[test]
        fn udp_session_handoff_malformed_contributes_nothing() {
            assert!(parse_udp_session_handoff_fds("{oops").is_empty());
            assert!(parse_udp_session_handoff_fds("[]").is_empty());
            assert!(parse_udp_session_handoff_fds("{}").is_empty());
        }
    }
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
    inherited_fds::close_unlisted_inherited_fds();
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
    runtime.block_on(run(config_paths, loaded, http_module_registry))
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

pub(crate) fn init_template_yaml(template: InitTemplate) -> &'static str {
    match template {
        InitTemplate::ReverseBasic => include_str!("../config-templates/reverse-basic.yaml"),
        InitTemplate::ForwardEgress => include_str!("../config-templates/forward-egress.yaml"),
        InitTemplate::TransparentLinux => {
            include_str!("../config-templates/transparent-linux.yaml")
        }
        InitTemplate::IpcGateway => include_str!("../config-templates/ipc-gateway.yaml"),
        InitTemplate::DecisionService => {
            include_str!("../config-templates/decision-service.yaml")
        }
    }
}

pub(crate) fn print_config_schema(format: SchemaFormat) -> Result<()> {
    let schema = qpx_core::config::canonical_schema_value();
    match format {
        SchemaFormat::Json => println!("{}", serde_json::to_string_pretty(&schema)?),
        SchemaFormat::Yaml => println!("{}", serde_yaml::to_string(&schema)?),
    }
    Ok(())
}

pub(crate) fn explain_config(
    config_paths: Vec<PathBuf>,
    format: ExplainFormat,
    edge_filter: Option<String>,
    route_filter: Option<String>,
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    let config = load_configs(&config_paths)?;
    let plan = crate::runtime::RuntimeState::compile_plan_with_http_module_registry(
        config,
        http_module_registry,
    )?;
    if crate::cli_render::explain_plan_match_count(
        &plan,
        edge_filter.as_deref(),
        route_filter.as_deref(),
    ) == 0
    {
        anyhow::bail!("no explain target matched the requested edge/route filter");
    }
    match format {
        ExplainFormat::Text => {
            let rendered = crate::cli_render::render_explain_plan(
                &plan,
                edge_filter.as_deref(),
                route_filter.as_deref(),
            );
            print!("{rendered}");
        }
        ExplainFormat::Json => {
            let rendered = crate::cli_render::render_explain_plan_json(
                &plan,
                edge_filter.as_deref(),
                route_filter.as_deref(),
            )?;
            println!("{rendered}");
        }
    }
    Ok(())
}

pub(crate) fn match_config(
    config_paths: Vec<PathBuf>,
    request: MatchConfigRequest,
    http_module_registry: Arc<crate::http::modules::HttpModuleRegistry>,
) -> Result<()> {
    let config = load_configs(&config_paths)?;
    let plan = crate::runtime::RuntimeState::compile_plan_with_http_module_registry(
        config,
        http_module_registry,
    )?;
    print!(
        "{}",
        crate::cli_render::render_match_plan(
            &plan,
            crate::cli_render::MatchPlanRequest {
                edge: &request.edge,
                tls: request.tls,
                ctx: qpx_core::rules::RuleMatchContext {
                    src_ip: request.src_ip,
                    dst_port: request.dst_port,
                    sni: request.sni.as_deref(),
                    host: request.host.as_deref(),
                    method: request.method.as_deref(),
                    path: request.path.as_deref(),
                    ..Default::default()
                },
            },
        )?
    );
    Ok(())
}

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
    let mut upgrade_trigger = crate::upgrade::install_upgrade_trigger()?;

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
        &mut upgrade_trigger,
    )
    .await
}

// Watch directory entries, not file inodes, so a rejected replacement never
// has to reload successfully before we can see the next edit.
#[cfg(target_os = "linux")]
mod config_watch {
    use super::*;
    use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
    use std::os::fd::AsRawFd;
    use tokio::io::unix::AsyncFd;

    pub(super) struct ConfigWatcher {
        fd: AsyncFd<Inotify>,
        names: HashMap<WatchDescriptor, HashSet<OsString>>,
        buffer: Box<[u8]>,
    }

    impl ConfigWatcher {
        pub(super) fn new() -> Result<Self> {
            Ok(Self {
                // SAFETY: Inotify owns one open, stable descriptor until drop.
                // We only change watches and read events, never replace the inner handle.
                fd: unsafe { AsyncFd::register(Inotify::init()?) }.map_err(std::io::Error::from)?,
                names: HashMap::new(),
                buffer: vec![0; 4096].into_boxed_slice(),
            })
        }

        pub(super) fn watch(&mut self, sources: WatchPlan) -> Result<()> {
            let mask = WatchMask::CREATE
                | WatchMask::DELETE
                | WatchMask::MOVE
                | WatchMask::ATTRIB
                | WatchMask::MODIFY
                | WatchMask::CLOSE_WRITE
                | WatchMask::ONLYDIR;
            let mut next = HashMap::<_, HashSet<_>>::new();
            let fd = self.fd.get_mut();
            let result = sources.install(|dir, names| {
                // add_watch reuses an existing descriptor, even for directory
                // aliases. Merge their basenames before retiring stale watches.
                next.entry(fd.add_watch(dir, mask)?)
                    .or_default()
                    .extend(names);
                Ok(())
            });
            for wd in self.names.keys().filter(|wd| !next.contains_key(wd)) {
                let _ = fd.rm_watch(wd.clone());
            }
            self.names = next;
            result
        }

        pub(super) async fn recv(&mut self) -> Result<()> {
            loop {
                let mut ready = self.fd.readable_mut().await?;
                // Size one read for the current backlog, not a drain loop that
                // could delay reload indefinitely while writers stay active.
                let fd = ready.get_inner_mut();
                let mut queued: libc::c_int = 0;
                // SAFETY: fd is live and FIONREAD writes one int to queued.
                if unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &mut queued) } < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                // inotify discards any unaligned prefix of the byte slice.
                let needed = usize::try_from(queued)? + align_of::<libc::inotify_event>() - 1;
                let mut burst;
                let buffer = if needed > self.buffer.len() {
                    burst = vec![0; needed];
                    &mut burst[..]
                } else {
                    &mut self.buffer[..]
                };
                let mut events = match fd.read_events(buffer) {
                    Ok(events) => events.peekable(),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                };
                // inotify 0.9 reports WouldBlock as an empty iterator.
                if events.peek().is_none() {
                    ready.clear_ready();
                } else if events.any(|event| {
                    event.mask.contains(EventMask::Q_OVERFLOW)
                        || event.name.is_some_and(|name| {
                            self.names
                                .get(&event.wd)
                                .is_some_and(|names| names.contains(name))
                        })
                }) {
                    // Coalesce a batch without awaiting after consuming a change.
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(any(not(target_os = "linux"), test))]
type Registrations = HashMap<PathBuf, Option<(u64, u64)>>;

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
fn directory_identity(dir: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    dir.metadata().ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(windows)]
fn directory_identity(dir: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, GetFileInformationByHandle,
    };

    let handle = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle stays open and info is writable for the duration of the call.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    (index != 0).then_some((u64::from(info.dwVolumeSerialNumber), index))
}

#[cfg(not(any(unix, windows)))]
fn directory_identity(_: &std::path::Path) -> Option<(u64, u64)> {
    None
}

#[cfg(any(not(target_os = "linux"), test))]
impl WatchPlan {
    // FSEvents unwatch can resolve an obsolete spelling or symlink to a
    // retained directory. Never remove individual paths from a live stream.
    #[cfg(any(target_os = "macos", all(unix, test)))]
    fn needs_new_stream(&self, active: &Registrations) -> bool {
        active.iter().any(|(dir, identity)| {
            !self.0.contains_key(dir) || identity.is_none() || directory_identity(dir) != *identity
        })
    }

    #[cfg(any(not(target_os = "macos"), test))]
    fn refresh(
        self,
        active: &mut Registrations,
        mut register: impl FnMut(&std::path::Path, bool) -> Result<()>,
    ) -> Result<()> {
        active.retain(|dir, _| {
            let keep = self.0.contains_key(dir);
            if !keep {
                let _ = register(dir, false);
            }
            keep
        });
        self.install(|dir, _| {
            // Rearm if we cannot rule out a replacement at the same path.
            let identity = directory_identity(dir);
            if identity.is_some() && active.get(dir) == Some(&identity) {
                return Ok(());
            }
            if active.remove(dir).is_some() {
                let _ = register(dir, false);
            }
            register(dir, true)?;
            active.insert(dir.to_owned(), identity);
            Ok(())
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod config_watch {
    use super::*;
    use arc_swap::ArcSwap;
    use notify::Watcher;

    pub(super) struct ConfigWatcher {
        rx: tokio::sync::mpsc::Receiver<()>,
        #[cfg(target_os = "macos")]
        tx: tokio::sync::mpsc::WeakSender<()>,
        watcher: notify::RecommendedWatcher,
        active: Registrations,
        pub(super) sources: Arc<ArcSwap<HashSet<PathBuf>>>,
    }

    impl ConfigWatcher {
        pub(super) async fn recv(&mut self) -> Result<()> {
            self.rx.recv().await.context("config watcher stopped")
        }

        pub(super) fn new() -> Result<Self> {
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let sources = Arc::new(ArcSwap::from_pointee(HashSet::new()));
            Ok(Self {
                rx,
                #[cfg(target_os = "macos")]
                tx: tx.downgrade(),
                watcher: Self::backend(tx, sources.clone())?,
                active: Registrations::new(),
                sources,
            })
        }

        fn backend(
            tx: tokio::sync::mpsc::Sender<()>,
            filter: Arc<ArcSwap<HashSet<PathBuf>>>,
        ) -> notify::Result<notify::RecommendedWatcher> {
            use notify::event::{AccessKind, AccessMode};
            notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
                let event = match res {
                    Ok(event) => event,
                    Err(err) => {
                        warn!(error = ?err, "watch error");
                        return;
                    }
                };
                // Do not reload on reads of the config itself; keep close-after-write.
                let changed = !event.kind.is_access()
                    || event.kind
                        == notify::EventKind::Access(AccessKind::Close(AccessMode::Write));
                let sources = filter.load();
                if event.need_rescan()
                    || (changed && event.paths.iter().any(|path| sources.contains(path)))
                {
                    // A queued notification already asks the loop to read the latest files.
                    let _ = tx.try_send(());
                }
            })
        }

        pub(super) fn watch(&mut self, plan: WatchPlan) -> Result<()> {
            // FSEvents reports canonical paths and restarts its stream on
            // every watch/unwatch. Merge aliases before computing the delta.
            #[cfg(target_os = "macos")]
            let plan = {
                let mut merged = WatchPlan::default();
                for (dir, entries) in plan.0 {
                    let entry = merged
                        .0
                        .entry(dir.canonicalize().unwrap_or(dir))
                        .or_default();
                    entry.required |= entries.required;
                    entry.names.extend(entries.names);
                }
                merged
            };
            self.sources.store(Arc::new(
                plan.0
                    .iter()
                    .flat_map(|(dir, entries)| entries.names.iter().map(move |name| dir.join(name)))
                    .collect(),
            ));
            #[cfg(target_os = "macos")]
            {
                if plan.needs_new_stream(&self.active) {
                    // Overlap streams on the same queue until the new watches are live.
                    let tx = self.tx.upgrade().context("config watcher stopped")?;
                    let mut watcher = Self::backend(tx, self.sources.clone())?;
                    let mut active = Registrations::new();
                    let result = Self::extend(plan, &mut watcher, &mut active);
                    self.watcher = watcher;
                    self.active = active;
                    return result;
                }
                Self::extend(plan, &mut self.watcher, &mut self.active)
            }
            #[cfg(not(target_os = "macos"))]
            plan.refresh(&mut self.active, |dir, add| {
                if add {
                    self.watcher
                        .watch(dir, notify::RecursiveMode::NonRecursive)?;
                } else {
                    self.watcher.unwatch(dir)?;
                }
                Ok(())
            })
        }

        #[cfg(target_os = "macos")]
        fn extend(
            plan: WatchPlan,
            watcher: &mut notify::RecommendedWatcher,
            active: &mut Registrations,
        ) -> Result<()> {
            plan.install(|dir, _| {
                if !active.contains_key(dir) {
                    let identity = directory_identity(dir);
                    watcher.watch(dir, notify::RecursiveMode::NonRecursive)?;
                    active.insert(dir.to_owned(), identity);
                }
                Ok(())
            })
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    #[test]
    fn partial_stream_replacement_keeps_intermediate_watch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let mut watcher = ConfigWatcher::new()?;
        watcher.watch(WatchPlan::sources(&[root.join("old")]))?;
        let middle = root.join("middle");
        std::fs::create_dir(&middle)?;
        let mut plan = WatchPlan::default();
        plan.add(&root.join("missing/set"), true);
        plan.add(&middle.join("link"), false);
        assert!(watcher.watch(plan).is_err());
        assert!(watcher.active.contains_key(&middle));
        Ok(())
    }
}

use config_watch::ConfigWatcher;

struct ActiveWatches {
    watcher: ConfigWatcher,
    config_sources: Vec<PathBuf>,
    attempted: Vec<PathBuf>,
}

impl ActiveWatches {
    fn new(config: &ProxyConfig, config_sources: Vec<PathBuf>) -> Result<Self> {
        let mut watcher = ConfigWatcher::new()?;
        watcher.watch(WatchPlan::new(&config_sources, config))?;
        Ok(Self {
            watcher,
            config_sources,
            attempted: Vec::new(),
        })
    }

    fn load_reload(
        &mut self,
        current: &ProxyConfig,
        load: impl FnOnce(&mut Vec<PathBuf>) -> Result<ProxyConfig, ConfigLoadError>,
    ) -> Option<Result<ProxyConfig, ConfigLoadError>> {
        // Follow active symlinks before reading, including previously rejected targets.
        self.refresh(current);
        let mut sources = Vec::new();
        let loaded = load(&mut sources);
        let watched: HashSet<_> = self.config_sources.iter().chain(&self.attempted).collect();
        let discovered = sources.iter().any(|path| !watched.contains(path));
        self.attempted = sources;
        // Even a successful read can go stale before a new watch is installed.
        (!discovered).then_some(loaded)
    }

    fn finish_reload(&mut self, config: &ProxyConfig, applied: bool) {
        if applied {
            self.config_sources = std::mem::take(&mut self.attempted);
        }
        self.refresh(config);
    }

    fn refresh(&mut self, config: &ProxyConfig) {
        let mut sources = WatchPlan::new(&self.config_sources, config);
        for path in &self.attempted {
            sources.add_source(path.clone());
        }
        if let Err(err) = self.watcher.watch(sources) {
            warn!(error = ?err, "failed to refresh config watches");
        }
    }
}

async fn run_control_loop(
    mut current: ProxyConfig,
    runtime: &mut crate::runtime::Runtime,
    mut proxy: ProxyTasks,
    mut admin: AdminTasks,
    reload_handler: &crate::config_reload::ConfigReloadHandler,
    mut active_watches: ActiveWatches,
    upgrade_trigger: &mut Option<crate::upgrade::UpgradeTrigger>,
) -> Result<()> {
    let mut recheck = false;
    loop {
        let tcp_task = &mut proxy.tcp_task;
        let Some(exportable_sidecar_task) = proxy.exportable_sidecar_task.as_mut() else {
            return Err(anyhow::anyhow!(
                "exportable sidecar task must exist while event loop is active"
            ));
        };
        let brokered_h3_task = &mut proxy.brokered_h3_task;
        tokio::select! {
            joined = tcp_task => {
                return match joined {
                    Ok(Ok(())) => Err(anyhow::anyhow!("tcp listener/reverse set exited")),
                    Ok(Err(err)) => Err(err).context("tcp listener/reverse set failed"),
                    Err(err) => Err(anyhow::anyhow!("tcp listener/reverse join failed: {err}")),
                };
            },
            joined = exportable_sidecar_task => {
                return match joined {
                    Ok(Ok(())) => Err(anyhow::anyhow!("exportable UDP sidecar set exited")),
                    Ok(Err(err)) => Err(err).context("exportable UDP sidecar set failed"),
                    Err(err) => Err(anyhow::anyhow!("exportable UDP sidecar join failed: {err}")),
                };
            },
            joined = brokered_h3_task => {
                return match joined {
                    Ok(Ok(())) => Err(anyhow::anyhow!("brokered HTTP/3 sidecar set exited")),
                    Ok(Err(err)) => Err(err).context("brokered HTTP/3 sidecar set failed"),
                    Err(err) => Err(anyhow::anyhow!("brokered HTTP/3 sidecar join failed: {err}")),
                };
            },
            event = async {
                if recheck {
                    tokio::task::yield_now().await;
                    Ok(())
                } else {
                    active_watches.watcher.recv().await
                }
            } => {
                event.context("config watch failed")?;
                let Some(loaded) = active_watches.load_reload(&current, |sources| reload_handler.load(sources)) else {
                    recheck = true;
                    continue;
                };
                recheck = false;
                let applied = reload_handler
                    .handle_config_event(&mut current, runtime, &mut proxy, loaded)
                    .await;
                active_watches.finish_reload(&current, applied);
            },
            upgrade_requested = async {
                if let Some(trigger) = upgrade_trigger {
                    trigger.recv().await
                } else {
                    std::future::pending::<Result<()>>().await
                }
            } => {
                upgrade_requested?;
                if crate::config_reload::handle_upgrade_request(
                    upgrade_trigger,
                    &mut proxy,
                    &mut admin,
                    runtime,
                    &current,
                )
                .await?
                {
                    let deadline_secs = current.runtime.upgrade_drain_deadline_secs;
                    let drain_deadline = deadline_secs
                        .map(std::time::Duration::from_secs)
                        .map(|bound| tokio::time::Instant::now() + bound);
                    // One deadline bounds the whole drain. Stopping the
                    // acceptors can wait for capacity an already accepted
                    // connection still needs, so it must not outlive the
                    // operator's bound.
                    let shutdown = proxy.shutdown_tcp();
                    tokio::pin!(shutdown);
                    let stopped = match drain_deadline {
                        Some(at) => tokio::time::timeout_at(at, &mut shutdown).await,
                        None => Ok(shutdown.await),
                    };
                    if let Ok(result) = stopped {
                        result?;
                    }
                    let remaining = drain_deadline
                        .map(|at| at.saturating_duration_since(tokio::time::Instant::now()));
                    if wait_for_connection_drain(runtime, remaining).await {
                        info!("binary upgrade drain completed; parent exiting");
                    } else {
                        warn!(
                            deadline_secs,
                            "binary upgrade drain deadline expired; parent exiting with connections still held"
                        );
                    }
                    return Ok(());
                }
            },
        }
    }
}

pub(crate) fn log_runtime_ready(runtime: &crate::runtime::Runtime) {
    let state = runtime.state();
    if let Some(ca_path) = state.ca_cert_path() {
        info!(ca_cert = %ca_path.display(), "tls inspection ca ready");
    }
}

fn log_binary_upgrade_capabilities(config: &ProxyConfig) {
    let udp_listener_count = config
        .ingress_edge_configs()
        .iter()
        .filter(|listener| {
            listener
                .http3
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false)
        })
        .count()
        + config
            .reverse_edge_configs()
            .iter()
            .filter(|reverse| {
                reverse
                    .http3
                    .as_ref()
                    .map(|cfg| cfg.enabled)
                    .unwrap_or(false)
            })
            .count();
    let udp_session_handoff_count = config
        .ingress_edge_configs()
        .iter()
        .filter(|listener| {
            listener
                .http3
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false)
                && matches!(
                    listener.mode,
                    qpx_core::config::IngressEdgeMode::Transparent
                )
        })
        .count()
        + config
            .reverse_edge_configs()
            .iter()
            .filter(|reverse| {
                reverse
                    .http3
                    .as_ref()
                    .map(|cfg| cfg.enabled)
                    .unwrap_or(false)
                    && !crate::reverse::requires_tcp_listener(reverse)
            })
            .count();
    let quic_broker_count = config
        .ingress_edge_configs()
        .iter()
        .filter(|listener| {
            listener
                .http3
                .as_ref()
                .map(|cfg| cfg.enabled)
                .unwrap_or(false)
                && matches!(listener.mode, qpx_core::config::IngressEdgeMode::Forward)
        })
        .count()
        + config
            .reverse_edge_configs()
            .iter()
            .filter(|reverse| {
                reverse
                    .http3
                    .as_ref()
                    .map(|cfg| cfg.enabled)
                    .unwrap_or(false)
                    && crate::reverse::requires_tcp_listener(reverse)
            })
            .count();
    let xdp_enabled = config.ingress_edges().any(|listener| {
        listener
            .xdp
            .as_ref()
            .map(|cfg| cfg.enabled)
            .unwrap_or(false)
    }) || config
        .reverse_edge_configs()
        .iter()
        .any(|reverse| reverse.xdp.as_ref().map(|cfg| cfg.enabled).unwrap_or(false));

    #[cfg(any(unix, windows))]
    {
        if udp_listener_count > 0 {
            info!(
                udp_listener_count,
                "binary upgrade inherits UDP listener sockets across process replacement"
            );
        }
        if udp_session_handoff_count > 0 {
            info!(
                udp_session_handoff_count,
                "binary upgrade preserves transparent UDP and reverse HTTP/3 passthrough session sockets"
            );
        }
        if quic_broker_count > 0 {
            info!(
                quic_broker_count,
                "binary upgrade preserves forward HTTP/3 and reverse HTTP/3 terminate sessions via parent-child QUIC broker handoff"
            );
        }
        if xdp_enabled {
            info!("xdp metadata handling stays on the TCP accept path across binary upgrade");
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let has_listeners =
            !config.ingress_edge_configs().is_empty() || !config.reverse_edge_configs().is_empty();
        if has_listeners {
            warn!("binary upgrade is unsupported on this platform; use restart instead");
        }
        let _ = (udp_listener_count, xdp_enabled);
    }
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

#[derive(Default)]
struct WatchEntries {
    required: bool,
    names: HashSet<OsString>,
}

#[derive(Default)]
struct WatchPlan(HashMap<PathBuf, WatchEntries>);

impl WatchPlan {
    fn sources(sources: &[PathBuf]) -> Self {
        let mut plan = Self::default();
        for source in sources {
            plan.add_source(source.clone());
        }
        plan
    }

    fn new(sources: &[PathBuf], config: &ProxyConfig) -> Self {
        let mut plan = Self::sources(sources);
        for set in &config.security.named_sets {
            if let Some(file) = &set.file {
                plan.add_source(std::path::absolute(file).unwrap_or_else(|_| PathBuf::from(file)));
            }
        }
        plan
    }

    fn add(&mut self, path: &std::path::Path, required: bool) {
        if let (Some(dir), Some(name)) = (path.parent(), path.file_name()) {
            let entries = self.0.entry(dir.to_owned()).or_default();
            entries.required |= required;
            entries.names.insert(name.to_owned());
        }
    }

    fn add_source(&mut self, mut path: PathBuf) {
        use std::path::Component;
        // A dangling directory link can leave the configured parent absent.
        // Keep the entry mandatory unless we know it cannot yet be watched.
        if !path
            .parent()
            .is_some_and(|dir| matches!(dir.try_exists(), Ok(false)))
        {
            self.add(&path, true);
        }
        // Expand links before processing `..`. Watch each link in its own
        // parent, even when it redirects a directory rather than the leaf.
        // Bound cycles and concurrent retargeting to Linux's lookup depth.
        const MAX_LINKS: usize = 40;
        'resolve: for _ in 0..=MAX_LINKS {
            let mut resolved = PathBuf::new();
            let mut parts = path.components();
            while let Some(part) = parts.next() {
                match part {
                    Component::ParentDir => {
                        resolved.pop();
                    }
                    Component::Normal(name) => {
                        resolved.push(name);
                        match resolved.read_link() {
                            Ok(target) => {
                                self.add(&resolved, false);
                                resolved.pop();
                                path = resolved.join(target).join(parts.as_path());
                                continue 'resolve;
                            }
                            // Watch only as far as lookup can reach. Each repair
                            // triggers a refresh that advances toward the leaf.
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                            Err(_) => {}
                        }
                    }
                    _ => resolved.push(part),
                }
            }
            self.add(&resolved, true);
            break;
        }
    }

    fn install(
        self,
        mut watch: impl FnMut(&std::path::Path, HashSet<OsString>) -> Result<()>,
    ) -> Result<()> {
        // Do not spend the last available watches on optional links.
        let (required, optional): (Vec<_>, Vec<_>) =
            self.0.into_iter().partition(|(_, e)| e.required);
        let mut result = Ok(());
        for (dir, entries) in required.into_iter().chain(optional) {
            if let Err(err) = watch(&dir, entries.names) {
                if entries.required {
                    result = Err(err);
                } else {
                    warn!(directory = ?dir, error = ?err, "cannot watch intermediate source link");
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::runtime::RuntimeFlavor;

    #[cfg(unix)]
    #[test]
    fn fsevents_rebuilds_only_when_retiring_registrations() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        std::fs::create_dir(&a)?;
        std::fs::create_dir(&b)?;
        let both = WatchPlan::sources(&[a.join("config"), b.join("set")]);
        let mut active = Registrations::from([(b.clone(), directory_identity(&b))]);
        assert!(!both.needs_new_stream(&active));
        active.insert(a.clone(), directory_identity(&a));
        assert!(!both.needs_new_stream(&active));
        assert!(WatchPlan::sources(&[b.join("set")]).needs_new_stream(&active));
        std::fs::remove_dir(&a)?;
        std::os::unix::fs::symlink(&b, &a)?;
        assert!(both.needs_new_stream(&active));
        assert!(WatchPlan::sources(&[b.join("set")]).needs_new_stream(&active));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refresh_changes_only_stale_and_new_registrations() -> Result<()> {
        use std::fs;
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let link = root.join("current");
        let old = root.join("old");
        let new = root.join("new");
        fs::create_dir(&old)?;
        fs::create_dir(&new)?;
        std::os::unix::fs::symlink(&old, &link)?;
        let mut active = Registrations::new();
        let mut refresh = |name: &str| {
            let mut changes = Vec::new();
            let mut plan = WatchPlan::sources(&[root.join(name)]);
            plan.add_source(link.join("set"));
            plan.refresh(&mut active, |dir, add| {
                changes.push((dir.to_owned(), add));
                Ok(())
            })?;
            Ok::<_, anyhow::Error>(changes)
        };
        assert_eq!(refresh("config")?.len(), 3);
        assert!(refresh("other")?.is_empty());
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&new, &link)?;
        let changes = refresh("other")?;
        assert_eq!(changes.len(), 4);
        assert_eq!(
            HashSet::from_iter(changes),
            HashSet::from([
                (old, false),
                (new, true),
                (link.clone(), false),
                (link.clone(), true)
            ])
        );
        assert!(refresh("other")?.is_empty());
        Ok(())
    }

    const EDGE: &str = "edges: [{kind: forward, name: test, listen: '127.0.0.1:18080', default_action: {type: direct}}]";

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reload_rechecks_new_include_after_watch_install() -> Result<()> {
        use qpx_core::config::load_configs_tracking_sources;
        use std::fs;
        use tokio::time::{Duration, timeout};

        for initially_valid in [false, true] {
            let temp = tempfile::tempdir()?;
            let root = temp.path().join("root.yaml");
            let paths = std::slice::from_ref(&root);
            let one = temp.path().join("a/one.yaml");
            let two = temp.path().join("b/two.yaml");
            for file in [&one, &two] {
                fs::create_dir(file.parent().unwrap())?;
            }
            if initially_valid {
                fs::write(&one, "{}")?;
                fs::write(&two, EDGE)?;
            }
            fs::write(&root, EDGE)?;
            let (config, sources) = load_configs_with_sources(paths)?;
            let mut active = ActiveWatches::new(&config, sources)?;
            fs::write(&root, "include: [a/one.yaml, b/two.yaml]")?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;

            let load = |sources: &mut Vec<PathBuf>| load_configs_tracking_sources(paths, sources);
            assert!(
                active
                    .load_reload(&config, |sources| {
                        let result = load(sources);
                        assert_eq!(result.is_ok(), initially_valid);
                        result
                    })
                    .is_none()
            );
            // Change each newly discovered file before the next watch refresh.
            if initially_valid {
                fs::write(&two, "[")?;
            } else {
                fs::write(&one, "{}")?;
                assert!(
                    active
                        .load_reload(&config, |sources| {
                            let result = load(sources);
                            assert!(result.is_err());
                            result
                        })
                        .is_none()
                );
                fs::write(&two, EDGE)?;
            }
            let loaded = active.load_reload(&config, load).expect("stable sources");
            assert_eq!(loaded.is_ok(), !initially_valid);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn config_directory_swap_tracks_missing_target_and_repair() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};
        use tokio::time::{Duration, timeout};

        use qpx_core::config::load_configs_tracking_sources;

        for path in ["current/edge.yaml", "root.yaml", "current/root.yaml"] {
            let temp = tempfile::tempdir()?;
            let dir = temp.path();
            fs::create_dir(dir.join("old"))?;
            fs::write(dir.join("old/edge.yaml"), EDGE)?;
            symlink("old", dir.join("current"))?;
            let root = dir.join(path);
            let relative = path == "current/root.yaml";
            if relative {
                fs::create_dir(dir.join("new"))?;
                for generation in ["old", "new"] {
                    fs::write(
                        dir.join(generation).join("root.yaml"),
                        "include: [edge.yaml]",
                    )?;
                }
            } else if path == "root.yaml" {
                fs::write(&root, "include: [current/edge.yaml]")?;
            }
            let paths = &[root];
            let (config, sources) = load_configs_with_sources(paths)?;
            let mut active = ActiveWatches::new(&config, sources)?;
            symlink("new", dir.join("staged"))?;
            fs::rename(dir.join("staged"), dir.join("current"))?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;
            active.refresh(&config);
            let reject = |active: &mut ActiveWatches| {
                assert!(load_configs_tracking_sources(paths, &mut active.attempted).is_err());
                active.finish_reload(&config, false);
            };
            reject(&mut active);
            let repaired = dir.join("new/edge.yaml");
            if relative {
                // Only the failed load visited new/edge.yaml. Its creation and
                // subsequent repairs must wake the watcher without a root edit.
                for invalid in ["[", "edges: []"] {
                    fs::write(&repaired, invalid)?;
                    timeout(Duration::from_secs(2), active.watcher.recv()).await??;
                    reject(&mut active);
                }
            } else {
                fs::create_dir(dir.join("new"))?;
                timeout(Duration::from_secs(2), active.watcher.recv()).await??;
                reject(&mut active);
            }
            fs::write(&repaired, EDGE)?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;
            let updated = load_configs_tracking_sources(paths, &mut active.attempted)?;
            active.finish_reload(&updated, true);
            fs::write(dir.join("old/edge.yaml"), "stale")?;
            assert!(
                timeout(Duration::from_millis(20), active.watcher.recv())
                    .await
                    .is_err()
            );
            fs::write(repaired, format!("{EDGE}\n"))?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn initial_cli_watches_match_loaded_config() -> Result<()> {
        use std::fs;

        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let root = dir.join("root.yaml");
        let include = dir.join("security.yaml");
        let set = dir.join("domains.txt");
        fs::write(&set, "example.org\n")?;
        fs::write(
            &include,
            format!(
                r#"security:
  named_sets:
  - name: domains
    type: domain
    file: {:?}
"#,
                set
            ),
        )?;
        fs::write(&root, format!("include: [security.yaml]\n{EDGE}"))?;

        let (config, sources) = load_configs_with_sources(std::slice::from_ref(&root))?;
        fs::write(&root, EDGE)?;
        let watcher = ActiveWatches::new(&config, sources)?.watcher;
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            **watcher.sources.load(),
            HashSet::from([root, include, set])
        );
        #[cfg(target_os = "linux")]
        {
            let mut watcher = watcher;
            for path in [root, include, set] {
                fs::write(path, "changed")?;
                tokio::time::timeout(std::time::Duration::from_secs(2), watcher.recv()).await??;
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn set_config(entry: &std::path::Path) -> Result<ProxyConfig> {
        serde_json::from_value(serde_json::json!({
            "edges": [],
            "security": {"named_sets": [{"name": "domains", "type": "domain", "file": entry}]}
        }))
        .map_err(Into::into)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn intermediate_link_watch_is_optional_unless_also_a_config_source() -> Result<()> {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
        };
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let middle = dir.join("middle");
        let entry = dir.join("set");
        let target = dir.join("final/set");
        fs::create_dir(&middle)?;
        fs::create_dir(dir.join("final"))?;
        fs::write(&target, "example.org")?;
        symlink("../final/set", middle.join("link"))?;
        symlink("middle/link", &entry)?;
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o111))?;
        assert_eq!(fs::read_to_string(&entry)?, "example.org");
        let config = set_config(&entry)?;
        let mut active = ActiveWatches::new(&config, vec![])?;
        if fs::read_dir(&middle).is_err() {
            assert!(ActiveWatches::new(&config, vec![middle.join("link")]).is_err());
        }
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o700))?;
        fs::write(target, "example.net")?;
        tokio::time::timeout(std::time::Duration::from_secs(2), active.watcher.recv()).await??;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn named_set_follows_directory_link_rotations_and_missing_leaf() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};
        use tokio::time::{Duration, timeout};
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let entry = dir.join("set");
        let current = dir.join("current");
        let staged = dir.join("staged");
        symlink("current/set", &entry)?;
        symlink("first", &current)?;
        fs::create_dir(dir.join("first"))?;
        let mut old = dir.join("first/set");
        fs::write(&old, "example.org")?;
        let config = set_config(&entry)?;
        let mut active = ActiveWatches::new(&config, vec![])?;
        for generation in ["second", "third"] {
            fs::create_dir(dir.join(generation))?;
            symlink(generation, &staged)?;
            fs::rename(&staged, &current)?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;
            active.refresh(&config);
            fs::write(old, "ignored")?;
            assert!(
                timeout(Duration::from_millis(20), active.watcher.recv())
                    .await
                    .is_err()
            );
            old = dir.join(generation).join("set");
            fs::write(&old, "example.net")?;
            timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn named_set_watches_follow_atomic_symlink_replacement() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};
        use tokio::time::{Duration, timeout};

        let temp = tempfile::tempdir()?;
        let dir = temp.path().canonicalize()?;
        let entry = dir.join("domains.txt ");
        let staged = dir.join("staged");
        let old = dir.join("old");
        let new = dir.join("new");
        fs::write(&old, "example.org")?;
        fs::write(&new, "example.net")?;
        symlink(&old, &entry)?;
        symlink(&new, &staged)?;
        let config = set_config(&entry)?;
        let mut active = ActiveWatches::new(&config, vec![])?;
        fs::rename(&staged, &entry)?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        active.refresh(&config);
        fs::write(old, "example.com")?;
        assert!(
            timeout(Duration::from_millis(20), active.watcher.recv())
                .await
                .is_err()
        );
        fs::write(new, "example.com")?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;

        // A dangling configured parent must not become a mandatory watch.
        let current = dir.join("current");
        symlink("next", &current)?;
        let mut direct = ActiveWatches::new(&set_config(&current.join("set"))?, vec![])?;

        symlink("next/set", &staged)?;
        fs::rename(&staged, &entry)?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        active.refresh(&config);
        assert!(!entry.try_exists()?);
        fs::create_dir(&staged)?;
        fs::write(staged.join("set"), "example.org")?;
        assert!(
            timeout(Duration::from_millis(20), active.watcher.recv())
                .await
                .is_err()
        );
        fs::rename(staged, dir.join("next"))?;
        timeout(Duration::from_secs(2), direct.watcher.recv()).await??;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        active.refresh(&config);
        fs::write(entry, "example.net")?;
        timeout(Duration::from_secs(2), active.watcher.recv()).await??;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn refreshed_watches_filter_entries_and_observe_close_write() -> Result<()> {
        use std::fs;
        use tokio::time::{Duration, timeout};

        let temp = tempfile::tempdir()?;
        let old = temp.path().join("config");
        let dir = temp.path().join("next");
        fs::create_dir(&dir)?;
        let current = dir.join("config");
        let file = fs::File::create(&current)?;
        let mut watcher = ConfigWatcher::new()?;
        watcher.watch(WatchPlan::sources(std::slice::from_ref(&old)))?;
        fs::write(old, "stale")?;
        watcher.watch(WatchPlan::sources(std::slice::from_ref(&current)))?;
        fs::write(dir.join("config.bak"), "unrelated")?;
        fs::read(current)?;
        assert!(
            timeout(Duration::from_millis(20), watcher.recv())
                .await
                .is_err()
        );
        drop(file);
        timeout(Duration::from_secs(2), watcher.recv()).await??;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn queued_config_burst_triggers_one_reload_then_accepts_new_edits() -> Result<()> {
        use tokio::time::{Duration, timeout};

        let temp = tempfile::tempdir()?;
        let files: Vec<_> = (0..64)
            .map(|i| temp.path().join(format!("{i}.yaml")))
            .collect();
        let mut watcher = ConfigWatcher::new()?;
        watcher.watch(WatchPlan::sources(&files))?;
        // CREATE, MODIFY and CLOSE_WRITE at 32 bytes each exceed 4096 bytes.
        for file in &files {
            std::fs::write(file, "first")?;
        }
        timeout(Duration::from_secs(2), watcher.recv()).await??;
        assert!(
            timeout(Duration::from_millis(20), watcher.recv())
                .await
                .is_err()
        );
        std::fs::write(&files[0], "next")?;
        timeout(Duration::from_secs(2), watcher.recv()).await??;
        Ok(())
    }

    #[test]
    fn single_worker_uses_multi_thread_scheduler() {
        let runtime = build_runtime(1, 4).expect("build single-worker runtime");

        assert_eq!(
            runtime.handle().runtime_flavor(),
            RuntimeFlavor::MultiThread
        );
    }

    #[test]
    fn multiple_workers_use_multi_thread_scheduler() {
        let runtime = build_runtime(2, 4).expect("build multi-worker runtime");

        assert_eq!(
            runtime.handle().runtime_flavor(),
            RuntimeFlavor::MultiThread
        );
    }
}
