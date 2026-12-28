use crate::http::modules::{HttpModuleRegistry, default_http_module_registry};
use anyhow::Result;
use arc_swap::ArcSwap;
use qpx_core::config::{Config, ReverseEdgeConfig};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant as TokioInstant;

pub(crate) mod auth;
mod cache_rt;
mod capabilities;
mod config_rt;
mod obs_rt;
mod plan;
mod policy_rt;
mod reload;
mod security_rt;

pub use cache_rt::CacheRuntime;
pub(crate) use capabilities::{BuildCapabilities, validate_build_capabilities};
pub use config_rt::{MessageTexts, RuntimeResources};
pub use obs_rt::ObsRuntime;
pub(crate) use obs_rt::{MetricNames, metric_names};
#[cfg(test)]
pub(crate) use plan::CompiledPlaintextCapturePlan;
#[cfg(any(feature = "tls-rustls", feature = "tls-native"))]
pub(crate) use plan::CompiledTlsPassthroughRoute;
#[cfg(feature = "http3")]
pub(crate) use plan::H3ChannelLimits;
pub(crate) use plan::{
    CompiledCapturePlan, CompiledEdge, CompiledForwardedHop, CompiledForwardedHopCache,
    CompiledForwardedPolicy, CompiledListenerSettings, CompiledReverseEdge, CompiledReverseRoute,
    CompiledReverseRouteTarget, CompiledRuntimeLimits, CompiledTransparentEdge, ExecutionPlan,
    PlanFlags, ResolvedStreamingLimits,
};
pub(crate) use plan::{PlanCompiler, RuntimePlan};
pub use policy_rt::PolicyRuntime;
pub(crate) use reload::{ensure_hot_reload_compatible, requires_server_restart};
pub use security_rt::SecurityRuntime;

#[cfg(test)]
use config_rt::{expand_named_sets_in_config, expand_upstream_trust_profiles_in_config};

/// Intrinsic idle bound for body, tunnel and trailer I/O when no deployment
/// timeout is configured. Deployment policy lives in `plan.limits.timeouts` and
/// the runtime configuration; this is only the fallback for paths that have no
/// plan, so it is not a setting in disguise.
pub(crate) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_TIMER_DURATION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub(crate) fn clamp_timer_duration(duration: Duration) -> Duration {
    duration.min(MAX_TIMER_DURATION)
}

/// Convert a configured whole-second interval into the effective duration used by
/// runtime timers: nonzero and clamped to the maximum timer span. A timer that
/// resets on activity must use this value for both its initial sleep and resets.
#[cfg(feature = "http3")]
pub(crate) fn clamped_seconds_duration(secs: u64) -> Duration {
    clamp_timer_duration(Duration::from_secs(secs.max(1)))
}

pub(crate) fn tokio_deadline_after(duration: Duration) -> TokioInstant {
    let now = TokioInstant::now();
    now.checked_add(clamp_timer_duration(duration))
        .unwrap_or(now)
}

pub(crate) use qpx_http::now_millis;

/// Cloneable handle to the active proxy state across hot reloads.
#[derive(Clone)]
pub struct Runtime {
    state: Arc<ArcSwap<RuntimeState>>,
    /// Connection semaphore of every generation, oldest first. Each in-place
    /// reload installs a fresh full semaphore while pre-reload connections
    /// still hold permits from older ones, so the binary-upgrade drain must
    /// wait for all of these, not just the current generation's.
    connection_drain: Arc<Mutex<Vec<TrackedConnectionSemaphore>>>,
}

/// One generation's connection semaphore as tracked for the upgrade drain.
///
/// The stored `max_permits` is the generation's own connection limit, so
/// capacity changes across reloads are honored per generation: an old
/// semaphore stays tracked until its own remaining holders release it.
#[derive(Clone, Debug)]
pub(crate) struct TrackedConnectionSemaphore {
    pub(crate) semaphore: Arc<Semaphore>,
    pub(crate) max_permits: usize,
}

impl TrackedConnectionSemaphore {
    fn for_state(state: &RuntimeState) -> Self {
        Self {
            semaphore: state.connection_semaphore.clone(),
            max_permits: state.plan.limits.general.max_concurrent_connections,
        }
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.semaphore.available_permits() >= self.max_permits
    }
}

/// True when every tracked generation has released all its permits.
pub(crate) fn all_generations_drained(entries: &[TrackedConnectionSemaphore]) -> bool {
    entries.iter().all(TrackedConnectionSemaphore::is_idle)
}

/// One compiled generation of proxy configuration and runtime components.
#[derive(Clone)]
pub struct RuntimeState {
    /// Loaded configuration resources for this generation.
    pub resources: RuntimeResources,
    /// Compiled routing, policy, and execution plan.
    pub plan: Arc<RuntimePlan>,
    /// Configured response message texts.
    pub messages: MessageTexts,
    /// Semaphore limiting concurrent FTP sessions.
    pub ftp_semaphore: Arc<Semaphore>,
    /// Semaphore limiting concurrent client connections.
    pub connection_semaphore: Arc<Semaphore>,
    /// Semaphore limiting concurrent HTTP/3 request-body drains.
    pub h3_request_body_drain_semaphore: Arc<Semaphore>,
    /// Compiled authentication, identity, decision, and destination security
    /// state.
    pub security: SecurityRuntime,
    /// Compiled rules, connection filters, rate limiters, and destination
    /// policy.
    pub policy: PolicyRuntime,
    /// Cache backends and runtime cache coordination state.
    pub cache: CacheRuntime,
    /// Metric names and optional capture exporter.
    pub observability: ObsRuntime,
    /// Per-runtime connection pools (carried across reloads by [`Runtime::swap`]).
    pub(crate) pools: Arc<crate::pool::PoolRegistry>,
}

impl Runtime {
    /// Builds a runtime from `config` using the default HTTP module registry.
    pub fn new(config: Config) -> Result<Self> {
        Self::with_http_module_registry(config, default_http_module_registry())
    }

    /// Builds a runtime from `config` using the supplied HTTP module registry.
    pub fn with_http_module_registry(
        config: Config,
        http_module_registry: Arc<HttpModuleRegistry>,
    ) -> Result<Self> {
        let state = Arc::new(RuntimeState::build_with_http_module_registry(
            config,
            http_module_registry,
        )?);
        state.resources.start_proxy_discovery();
        let connection_drain = Arc::new(Mutex::new(vec![TrackedConnectionSemaphore::for_state(
            &state,
        )]));
        Ok(Self {
            state: Arc::new(ArcSwap::from(state)),
            connection_drain,
        })
    }

    /// Returns the current runtime state snapshot.
    pub fn state(&self) -> Arc<RuntimeState> {
        self.state.load_full()
    }

    pub(crate) fn is_current_state(&self, state: &Arc<RuntimeState>) -> bool {
        Arc::ptr_eq(&self.state.load(), state)
    }

    /// Snapshot of every tracked connection-semaphore generation, oldest
    /// first. Cloned under the registry lock so the drain check runs lock-free:
    /// a reload racing the drain cannot block it.
    pub(crate) fn connection_drain_snapshot(&self) -> Vec<TrackedConnectionSemaphore> {
        self.connection_drain
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// True when every tracked generation's semaphore is fully released.
    pub(crate) fn connection_drain_idle(&self) -> bool {
        all_generations_drained(&self.connection_drain_snapshot())
    }

    /// Atomically installs `new_state` for subsequent requests.
    ///
    /// Carries the process-lived connection pools into the new generation and
    /// tracks the incoming connection semaphore for the upgrade drain.
    pub fn swap(&self, mut new_state: RuntimeState) {
        // Connection pools are process-lived caches: carry the existing registry across
        // the reload so pooled connections survive, but adopt the new config's limits.
        let carried = self.state().pools.clone();
        carried.copy_limits_from(&new_state.pools);
        new_state.pools = carried;
        new_state.resources.start_proxy_discovery();
        // Track the incoming generation's connection semaphore: pre-reload
        // connections hold permits from older semaphores that a fresh full
        // semaphore would otherwise hide from the upgrade drain.
        let incoming = TrackedConnectionSemaphore::for_state(&new_state);
        let mut drain = self
            .connection_drain
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        // Publish the incoming generation before pruning: the replaced state's
        // semaphore clone is released by the store, so afterwards the registry
        // holds the last reference of a truly dead generation, while a
        // generation that gains its first holder via the new state is already
        // tracked (no untracked window between push and store).
        drain.push(incoming);
        self.state.store(Arc::new(new_state));
        // Prune here, at swap time only: drop an entry only when it is idle
        // AND the registry holds its last strong reference
        // (`strong_count == 1`). Every live acceptor clones its generation's
        // semaphore for its whole lifetime (forward/transparent/reverse/H3
        // accept loops) and every held connection permit owns one too, so a
        // still-referenced semaphore can admit new permits -- even one that
        // looks idle right now -- and must stay tracked for the upgrade drain.
        // An unreferenced idle semaphore can never become busy again
        // (acquiring needs an `Arc` clone nobody still holds), so dropping it
        // is safe. (A reload racing the drain window re-prunes here as well,
        // and the drain re-snapshots every poll, so generations swapped in
        // mid-drain are still waited on.)
        drain.retain(|entry| !(entry.is_idle() && Arc::strong_count(&entry.semaphore) == 1));
        drop(drain);
    }
}

#[cfg(feature = "acme")]
impl qpx_acme::ConfigProvider for Runtime {
    fn current_operational_config(&self) -> Arc<Config> {
        self.state().resources.operational.clone()
    }
}

impl RuntimeState {
    /// Compiles the execution plan for `config` using the default HTTP module
    /// registry.
    pub fn compile_plan(config: Config) -> Result<RuntimePlan> {
        Self::compile_plan_with_http_module_registry(config, default_http_module_registry())
    }

    /// Compiles the execution plan for `config` using the supplied HTTP module
    /// registry.
    pub fn compile_plan_with_http_module_registry(
        config: Config,
        http_module_registry: Arc<HttpModuleRegistry>,
    ) -> Result<RuntimePlan> {
        let resources =
            RuntimeResources::build_with_http_module_registry(config, http_module_registry)?;
        PlanCompiler { config: &resources }.compile()
    }

    /// Builds a runtime state for `config` using the default HTTP module
    /// registry.
    pub fn build(config: Config) -> Result<Self> {
        Self::build_with_http_module_registry(config, default_http_module_registry())
    }

    /// Builds a runtime state for `config` using the supplied HTTP module
    /// registry.
    pub fn build_with_http_module_registry(
        config: Config,
        http_module_registry: Arc<HttpModuleRegistry>,
    ) -> Result<Self> {
        let resources =
            RuntimeResources::build_with_http_module_registry(config, http_module_registry)?;
        let plan = Arc::new(PlanCompiler { config: &resources }.compile()?);
        let security = SecurityRuntime::build(&resources)?;
        let policy = PolicyRuntime::build(&resources)?;
        let cache = CacheRuntime::build(&resources)?;
        let observability = ObsRuntime::build(&resources)?;
        let pools = Arc::new(crate::pool::PoolRegistry::new());
        pools.apply_limits(crate::pool::PoolLimits {
            upstream_proxy_max_concurrent_per_endpoint: resources
                .operational
                .runtime
                .upstream_proxy_max_concurrent_per_endpoint,
            http1_max_header_bytes: resources.operational.runtime.http1_max_header_bytes,
            direct_origin_http1_max_idle_per_origin: resources
                .operational
                .runtime
                .upstream_max_idle_connections_per_origin,
            upstream_max_connection_age: resources
                .operational
                .runtime
                .max_upstream_connection_duration_ms
                .map(Duration::from_millis),
            direct_origin_h2_tuning: crate::http::codec::h2::H2TransportTuning {
                initial_stream_window_size: resources
                    .operational
                    .runtime
                    .h2_initial_stream_window_size_bytes,
                initial_connection_window_size: resources
                    .operational
                    .runtime
                    .h2_initial_connection_window_size_bytes,
            },
            h3_origin_max_connections_per_origin: resources
                .operational
                .runtime
                .h3_origin_pool_max_connections_per_origin,
            h3_origin_max_inflight_streams_per_connection: resources
                .operational
                .runtime
                .h3_origin_pool_max_inflight_streams_per_connection,
            h3_max_field_section_size_bytes: resources
                .operational
                .runtime
                .h3_max_field_section_size_bytes,
        });
        Ok(Self {
            plan,
            messages: resources.messages.clone(),
            ftp_semaphore: resources.ftp_semaphore.clone(),
            connection_semaphore: resources.connection_semaphore.clone(),
            h3_request_body_drain_semaphore: Arc::new(Semaphore::new(
                resources
                    .operational
                    .runtime
                    .h3_request_body_drain
                    .max_concurrent
                    .max(1),
            )),
            resources,
            security,
            policy,
            cache,
            observability,
            pools,
        })
    }

    /// Starts a capture export session when the observability exporter is
    /// enabled.
    pub fn export_session(
        &self,
        client: impl ToString,
        server: impl ToString,
    ) -> Option<crate::exporter::ExportSession> {
        Some(
            self.observability
                .exporter
                .as_ref()?
                .session(client, server),
        )
    }

    /// Starts a capture export session for `plan` when capture is enabled for
    /// the plan and an exporter is configured.
    pub fn export_session_for_plan(
        &self,
        plan: &ExecutionPlan,
        client: impl ToString,
        server: impl ToString,
    ) -> Option<crate::exporter::ExportSession> {
        let flags = plan.flags;
        if !flags.contains(PlanFlags::CAPTURE_ENCRYPTED)
            && !flags.contains(PlanFlags::CAPTURE_PLAINTEXT)
        {
            return None;
        }
        Some(self.observability.exporter.as_ref()?.session_with_capture(
            client,
            server,
            &plan.capture,
        ))
    }

    /// Returns the configured CA certificate path, when a CA store is present.
    pub fn ca_cert_path(&self) -> Option<PathBuf> {
        self.security
            .destination
            .tls
            .ca
            .as_ref()
            .map(|ca| ca.cert_path())
    }

    /// Returns compiled listener settings for the named forward or transparent
    /// ingress edge.
    pub fn ingress_edge_settings(&self, name: &str) -> Option<&CompiledListenerSettings> {
        if let Some(edge) = self.plan.forward_edge(name) {
            return Some(&edge.listener);
        }
        self.plan.transparent_edge(name).map(|edge| &edge.listener)
    }

    /// Returns the configured reverse edge for `name`, if present.
    pub fn reverse_config(&self, name: &str) -> Option<&ReverseEdgeConfig> {
        self.resources.reverse_config(name)
    }

    /// Returns the HTTP module registry used by this runtime state.
    pub fn http_module_registry(&self) -> &Arc<HttpModuleRegistry> {
        self.resources.http_module_registry()
    }

    pub(crate) fn classify_destination(
        &self,
        inputs: &crate::destination::DestinationInputs<'_>,
        resolution_override: Option<&qpx_core::config::DestinationResolutionOverrideConfig>,
    ) -> crate::destination::DestinationMetadata {
        let policy = self
            .policy
            .destination_resolution_defaults
            .with_override(resolution_override);
        let include_trace = self.destination_trace_enabled();
        self.policy
            .destination_classifier
            .classify(inputs, policy.as_ref(), include_trace)
    }

    pub(crate) fn destination_trace_enabled(&self) -> bool {
        self.plan.limits.general.trace_enabled
            || self.plan.response_observability_required
            || qpx_observability::otel_enabled()
    }

    /// Returns whether `host` matches a TLS verification exception configured
    /// for `listener`.
    pub fn tls_verify_exception_matches(&self, listener: &str, host: &str) -> bool {
        #[cfg(feature = "mitm")]
        {
            self.security.tls_verify_exception_matches(listener, host)
        }
        #[cfg(not(feature = "mitm"))]
        {
            let _ = (listener, host);
            false
        }
    }

    pub(crate) fn tls_verify_upstream(
        &self,
        listener_cfg: Option<&CompiledListenerSettings>,
        listener_name: &str,
        host: &str,
    ) -> bool {
        listener_cfg
            .and_then(|l| l.tls_inspection.as_ref())
            .map(|cfg| {
                cfg.verify_upstream && !self.tls_verify_exception_matches(listener_name, host)
            })
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests;
