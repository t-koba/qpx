use crate::server::sets::wait_for_connection_drain;
use crate::server::{AdminTasks, ProxyTasks};
use anyhow::{Context, Result};
use qpx_core::config::{Config as ProxyConfig, ConfigLoadError};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::PathBuf;
use tracing::{info, warn};

// Watch directory entries, not file inodes, so a rejected replacement never
// has to reload successfully before we can see the next edit.
#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
    use std::os::fd::AsRawFd;
    use tokio::io::unix::AsyncFd;

    pub(in crate::startup) struct ConfigWatcher {
        fd: AsyncFd<Inotify>,
        names: HashMap<WatchDescriptor, HashSet<OsString>>,
        buffer: Box<[u8]>,
    }

    impl ConfigWatcher {
        pub(in crate::startup) fn new() -> Result<Self> {
            Ok(Self {
                // SAFETY: Inotify owns one open, stable descriptor until drop.
                // We only change watches and read events, never replace the inner handle.
                fd: unsafe { AsyncFd::register(Inotify::init()?) }.map_err(std::io::Error::from)?,
                names: HashMap::new(),
                buffer: vec![0; 4096].into_boxed_slice(),
            })
        }

        pub(in crate::startup) fn watch(&mut self, sources: WatchPlan) -> Result<()> {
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

        pub(in crate::startup) async fn recv(&mut self) -> Result<()> {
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
pub(super) type Registrations = HashMap<PathBuf, Option<(u64, u64)>>;

#[cfg(all(unix, any(not(target_os = "linux"), test)))]
pub(super) fn directory_identity(dir: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    dir.metadata().ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(windows)]
pub(super) fn directory_identity(dir: &std::path::Path) -> Option<(u64, u64)> {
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
pub(super) fn directory_identity(_: &std::path::Path) -> Option<(u64, u64)> {
    None
}

#[cfg(any(not(target_os = "linux"), test))]
impl WatchPlan {
    // FSEvents unwatch can resolve an obsolete spelling or symlink to a
    // retained directory. Never remove individual paths from a live stream.
    #[cfg(any(target_os = "macos", all(unix, test)))]
    pub(super) fn needs_new_stream(&self, active: &Registrations) -> bool {
        active.iter().any(|(dir, identity)| {
            !self.0.contains_key(dir) || identity.is_none() || directory_identity(dir) != *identity
        })
    }

    #[cfg(any(not(target_os = "macos"), test))]
    pub(super) fn refresh(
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
mod platform {
    use super::*;
    use arc_swap::ArcSwap;
    use notify::Watcher;
    use std::sync::Arc;

    pub(in crate::startup) struct ConfigWatcher {
        rx: tokio::sync::mpsc::Receiver<()>,
        #[cfg(target_os = "macos")]
        tx: tokio::sync::mpsc::WeakSender<()>,
        watcher: notify::RecommendedWatcher,
        active: Registrations,
        pub(in crate::startup) sources: Arc<ArcSwap<HashSet<PathBuf>>>,
    }

    impl ConfigWatcher {
        pub(in crate::startup) async fn recv(&mut self) -> Result<()> {
            self.rx.recv().await.context("config watcher stopped")
        }

        pub(in crate::startup) fn new() -> Result<Self> {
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

        pub(in crate::startup) fn watch(&mut self, plan: WatchPlan) -> Result<()> {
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

pub(super) use platform::ConfigWatcher;

pub(super) struct ActiveWatches {
    pub(super) watcher: ConfigWatcher,
    pub(super) config_sources: Vec<PathBuf>,
    pub(super) attempted: Vec<PathBuf>,
}

impl ActiveWatches {
    pub(super) fn new(config: &ProxyConfig, config_sources: Vec<PathBuf>) -> Result<Self> {
        let mut watcher = ConfigWatcher::new()?;
        watcher.watch(WatchPlan::new(&config_sources, config))?;
        Ok(Self {
            watcher,
            config_sources,
            attempted: Vec::new(),
        })
    }

    pub(super) fn load_reload(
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

    pub(super) fn finish_reload(&mut self, config: &ProxyConfig, applied: bool) {
        if applied {
            self.config_sources = std::mem::take(&mut self.attempted);
        }
        self.refresh(config);
    }

    pub(super) fn refresh(&mut self, config: &ProxyConfig) {
        let mut sources = WatchPlan::new(&self.config_sources, config);
        for path in &self.attempted {
            sources.add_source(path.clone());
        }
        if let Err(err) = self.watcher.watch(sources) {
            warn!(error = ?err, "failed to refresh config watches");
        }
    }
}

pub(super) async fn run_control_loop(
    mut current: ProxyConfig,
    runtime: &mut crate::runtime::Runtime,
    mut proxy: ProxyTasks,
    mut admin: AdminTasks,
    reload_handler: &crate::config_reload::ConfigReloadHandler,
    mut active_watches: ActiveWatches,
    control_signals: &mut super::ControlSignals,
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
            termination_requested = control_signals.termination.recv() => {
                termination_requested?;
                let deadline_secs = current.runtime.shutdown_drain_deadline_secs;
                info!(deadline_secs, "SIGTERM received; stopping listeners and draining traffic");
                admin.abort_all();
                drain_process_connections(
                    runtime,
                    Some(deadline_secs),
                    proxy.stop_all(),
                    "SIGTERM shutdown",
                )
                .await?;
                return Ok(());
            },
            upgrade_requested = async {
                if let Some(trigger) = &mut control_signals.upgrade {
                    trigger.recv().await
                } else {
                    std::future::pending::<Result<()>>().await
                }
            } => {
                upgrade_requested?;
                if crate::config_reload::handle_upgrade_request(
                    &control_signals.upgrade,
                    &mut proxy,
                    &mut admin,
                    runtime,
                    &current,
                )
                .await?
                {
                    drain_process_connections(
                        runtime,
                        current.runtime.upgrade_drain_deadline_secs,
                        proxy.shutdown_tcp(),
                        "binary upgrade",
                    )
                    .await?;
                    return Ok(());
                }
            },
        }
    }
}

async fn drain_process_connections(
    runtime: &crate::runtime::Runtime,
    deadline_secs: Option<u64>,
    shutdown: impl std::future::Future<Output = Result<()>>,
    reason: &'static str,
) -> Result<()> {
    let deadline = deadline_secs
        .map(std::time::Duration::from_secs)
        .map(|bound| tokio::time::Instant::now() + bound);
    tokio::pin!(shutdown);
    let stopped = match deadline {
        Some(at) => tokio::time::timeout_at(at, &mut shutdown).await,
        None => Ok(shutdown.await),
    };
    if let Ok(result) = stopped {
        result?;
    }
    let remaining = deadline.map(|at| at.saturating_duration_since(tokio::time::Instant::now()));
    if wait_for_connection_drain(runtime, remaining).await {
        info!(%reason, "connection drain completed; process exiting");
    } else {
        warn!(%reason, deadline_secs, "connection drain deadline expired; process exiting with connections still held");
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct WatchEntries {
    required: bool,
    names: HashSet<OsString>,
}

#[derive(Default)]
pub(super) struct WatchPlan(HashMap<PathBuf, WatchEntries>);

impl WatchPlan {
    pub(super) fn sources(sources: &[PathBuf]) -> Self {
        let mut plan = Self::default();
        for source in sources {
            plan.add_source(source.clone());
        }
        plan
    }

    pub(super) fn new(sources: &[PathBuf], config: &ProxyConfig) -> Self {
        let mut plan = Self::sources(sources);
        for set in &config.security.named_sets {
            if let Some(file) = &set.file {
                plan.add_source(std::path::absolute(file).unwrap_or_else(|_| PathBuf::from(file)));
            }
        }
        plan
    }

    pub(super) fn add(&mut self, path: &std::path::Path, required: bool) {
        if let (Some(dir), Some(name)) = (path.parent(), path.file_name()) {
            let entries = self.0.entry(dir.to_owned()).or_default();
            entries.required |= required;
            entries.names.insert(name.to_owned());
        }
    }

    pub(super) fn add_source(&mut self, mut path: PathBuf) {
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
