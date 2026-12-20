use super::{
    AccessLogConfig, AcmeConfig, AuditLogConfig, AuthConfig, CacheBackendConfig, CachePolicyConfig,
    CapturePolicyConfig, DecisionServiceConfig, DestinationResolutionConfig,
    DestinationResolutionOverrideConfig, EdgeConfig, ExporterConfig, FtpConfig, GrpcConfig,
    HeaderControl, HealthCheckConfig, Http3IngressEdgeConfig, HttpGuardProfileConfig,
    HttpModuleConfig, HttpPolicyConfig, IdentityConfig, IdentitySourceConfig, IngressEdgeConfig,
    IngressEdgeMode, IpcBodyLimitConfig, IpcMode, IpcUpstreamConfig, LocalResponseConfig,
    MatchConfig, MessagesConfig, NamedSetConfig, OriginConfig, OriginalDstConfig, RateLimitConfig,
    RateLimitProfileConfig, ResilienceConfig, ReverseAffinityConfig, ReverseEdgeConfig,
    ReverseHttp3Config, ReverseRouteBackendConfig, ReverseRouteConfig, ReverseRouteMirrorConfig,
    ReverseRouteTargetConfig, ReverseTlsConfig, ReverseTlsPassthroughRouteConfig, RuleConfig,
    SseStreamingPolicy, StreamingConfig, StreamingRequirement, TlsInspectionConfig,
    TlsPassthroughMatchConfig, UpstreamConfig, UpstreamTlsTrustConfig,
    UpstreamTlsTrustProfileConfig, XdpConfig,
};
use super::{Config, RuntimeConfig};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ConfigInputFields {
    #[serde(default)]
    state_dir: Option<String>,
    #[serde(default)]
    identity: IdentityConfig,
    #[serde(default)]
    messages: MessagesConfig,
    #[serde(default)]
    runtime: RuntimeConfig,
    #[serde(default)]
    telemetry: TelemetryConfig,
    #[serde(default)]
    security: SecurityConfig,
    #[serde(default)]
    http: HttpGlobalConfig,
    #[serde(default)]
    origins: OriginConfig,
    #[serde(default)]
    traffic: TrafficConfig,
    #[serde(default)]
    upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    caches: Vec<CacheBackendConfig>,
    #[serde(default)]
    acme: Option<AcmeConfig>,
    #[serde(default)]
    edges: Vec<EdgeInputConfig>,
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let fields = ConfigInputFields::deserialize(deserializer)?;
        let mut edges = Vec::new();
        let module_chains = build_module_chain_registry(&fields.http.module_chains)
            .map_err(serde::de::Error::custom)?;
        for edge in fields.edges {
            match edge {
                EdgeInputConfig::Forward(edge) => {
                    edges.push(EdgeConfig::Forward(
                        edge.load(&module_chains)
                            .map_err(serde::de::Error::custom)?,
                    ));
                }
                EdgeInputConfig::Transparent(edge) => {
                    edges.push(EdgeConfig::Transparent(
                        edge.load(&module_chains)
                            .map_err(serde::de::Error::custom)?,
                    ));
                }
                EdgeInputConfig::Reverse(edge) => {
                    edges.push(EdgeConfig::Reverse(
                        edge.load(&module_chains)
                            .map_err(serde::de::Error::custom)?,
                    ));
                }
            }
        }

        let mut http = fields.http;
        http.origins = fields.origins;
        Ok(Config {
            state_dir: fields.state_dir,
            identity: fields.identity,
            messages: fields.messages,
            runtime: fields.runtime,
            telemetry: fields.telemetry,
            security: fields.security,
            http,
            traffic: fields.traffic,
            acme: fields.acme,
            edges,
            upstreams: fields.upstreams,
            caches: fields.caches,
        })
    }
}

mod schema;

pub use schema::canonical_schema_value;

type ModuleChainRegistry = HashMap<String, Vec<HttpModuleConfig>>;

fn build_module_chain_registry(chains: &[HttpModuleChainConfig]) -> Result<ModuleChainRegistry> {
    let mut registry = HashMap::new();
    for chain in chains {
        if chain.name.trim().is_empty() {
            return Err(anyhow!("http.module_chains[].name must not be empty"));
        }
        if registry
            .insert(chain.name.clone(), chain.modules.clone())
            .is_some()
        {
            return Err(anyhow!("duplicate http.module_chains name: {}", chain.name));
        }
    }
    Ok(registry)
}

fn expand_module_refs(
    refs: &[String],
    inline: Vec<HttpModuleConfig>,
    chains: &ModuleChainRegistry,
    context: &str,
) -> Result<Vec<HttpModuleConfig>> {
    let mut modules = Vec::new();
    for name in refs {
        let chain = chains.get(name).ok_or_else(|| {
            anyhow!("{context} references unknown http.module_chains entry: {name}")
        })?;
        modules.extend(chain.iter().cloned());
    }
    modules.extend(inline);
    Ok(modules)
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub system_log: super::SystemLogConfig,
    #[serde(default)]
    pub access_log: AccessLogConfig,
    #[serde(default)]
    pub audit_log: AuditLogConfig,
    #[serde(default)]
    pub metrics: Option<super::MetricsConfig>,
    #[serde(default)]
    pub otel: Option<super::OtelConfig>,
    #[serde(default)]
    pub exporter: Option<ExporterConfig>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub identity_sources: Vec<IdentitySourceConfig>,
    #[serde(default)]
    pub decisions: DecisionConfig,
    #[serde(default)]
    pub destination: DestinationResolutionConfig,
    #[serde(default)]
    pub named_sets: Vec<NamedSetConfig>,
    #[serde(default)]
    pub upstream_trust_profiles: Vec<UpstreamTlsTrustProfileConfig>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecisionConfig {
    #[serde(default)]
    pub services: Vec<DecisionServiceConfig>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpGlobalConfig {
    #[serde(skip)]
    pub origins: OriginConfig,
    #[serde(default)]
    pub guard_profiles: Vec<HttpGuardProfileConfig>,
    #[serde(default)]
    pub module_chains: Vec<HttpModuleChainConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpModuleChainConfig {
    pub name: String,
    #[serde(default)]
    pub modules: Vec<HttpModuleConfig>,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrafficConfig {
    #[serde(default)]
    pub rate_limit_profiles: Vec<RateLimitProfileConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum EdgeInputConfig {
    Forward(ForwardEdgeInputConfig),
    Reverse(ReverseEdgeInputConfig),
    Transparent(TransparentEdgeInputConfig),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ForwardEdgeInputConfig {
    pub name: String,
    pub listen: String,
    pub default_action: super::ActionConfig,
    #[serde(default)]
    pub tls_inspection: Option<TlsInspectionConfig>,
    #[serde(default)]
    pub connection_filter: Vec<RuleConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    #[serde(default)]
    pub http3: Option<Http3IngressEdgeConfig>,
    #[serde(default)]
    pub connect_tcp: Option<super::ConnectTcpConfig>,
    #[serde(default)]
    pub ftp: FtpConfig,
    #[serde(default)]
    pub xdp: Option<XdpConfig>,
    #[serde(default)]
    pub cache: Option<CachePolicyConfig>,
    #[serde(default)]
    pub capture: Option<CapturePolicyConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub policy_context: Option<super::PolicyContextConfig>,
    #[serde(default)]
    pub destination_resolution: Option<DestinationResolutionOverrideConfig>,
    #[serde(default)]
    pub http: Option<HttpPolicyConfig>,
    #[serde(default)]
    pub http_guard_profile: Option<String>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub http_modules: Vec<HttpModuleConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcConfig>,
    #[serde(default)]
    pub sse: Option<SseStreamingPolicy>,
    #[serde(default)]
    pub streaming_requirement: Option<StreamingRequirement>,
}

impl ForwardEdgeInputConfig {
    fn load(self, chains: &ModuleChainRegistry) -> Result<IngressEdgeConfig> {
        let context = format!("edge {}", self.name);
        let http_modules =
            expand_module_refs(&self.modules, self.http_modules, chains, context.as_str())?;
        Ok(IngressEdgeConfig {
            name: self.name,
            mode: IngressEdgeMode::Forward,
            listen: self.listen,
            default_action: self.default_action,
            original_dst: None,
            tls_inspection: self.tls_inspection,
            rules: self.rules,
            connection_filter: self.connection_filter,
            upstream_proxy: self.upstream_proxy,
            http3: self.http3,
            connect_tcp: self.connect_tcp,
            ftp: self.ftp,
            xdp: self.xdp,
            cache: self.cache,
            capture: self.capture,
            rate_limit: self.rate_limit,
            policy_context: self.policy_context,
            destination_resolution: self.destination_resolution,
            http: self.http,
            http_guard_profile: self.http_guard_profile,
            http_modules,
            streaming: self.streaming,
            grpc: self.grpc,
            sse: self.sse,
            streaming_requirement: self.streaming_requirement,
        })
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TransparentEdgeInputConfig {
    pub name: String,
    pub listen: String,
    pub default_action: super::ActionConfig,
    #[serde(default)]
    pub original_dst: Option<OriginalDstConfig>,
    #[serde(default)]
    pub connection_filter: Vec<RuleConfig>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub tls_inspection: Option<TlsInspectionConfig>,
    #[serde(default)]
    pub http3: Option<Http3IngressEdgeConfig>,
    #[serde(default)]
    pub connect_tcp: Option<super::ConnectTcpConfig>,
    #[serde(default)]
    pub ftp: FtpConfig,
    #[serde(default)]
    pub xdp: Option<XdpConfig>,
    #[serde(default)]
    pub cache: Option<CachePolicyConfig>,
    #[serde(default)]
    pub capture: Option<CapturePolicyConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub policy_context: Option<super::PolicyContextConfig>,
    #[serde(default)]
    pub destination_resolution: Option<DestinationResolutionOverrideConfig>,
    #[serde(default)]
    pub http: Option<HttpPolicyConfig>,
    #[serde(default)]
    pub http_guard_profile: Option<String>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub http_modules: Vec<HttpModuleConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcConfig>,
    #[serde(default)]
    pub sse: Option<SseStreamingPolicy>,
    #[serde(default)]
    pub streaming_requirement: Option<StreamingRequirement>,
}

impl TransparentEdgeInputConfig {
    fn load(self, chains: &ModuleChainRegistry) -> Result<IngressEdgeConfig> {
        let context = format!("edge {}", self.name);
        let http_modules =
            expand_module_refs(&self.modules, self.http_modules, chains, context.as_str())?;
        Ok(IngressEdgeConfig {
            name: self.name,
            mode: IngressEdgeMode::Transparent,
            listen: self.listen,
            default_action: self.default_action,
            original_dst: self.original_dst,
            tls_inspection: self.tls_inspection,
            rules: self.rules,
            connection_filter: self.connection_filter,
            upstream_proxy: None,
            http3: self.http3,
            connect_tcp: self.connect_tcp,
            ftp: self.ftp,
            xdp: self.xdp,
            cache: self.cache,
            capture: self.capture,
            rate_limit: self.rate_limit,
            policy_context: self.policy_context,
            destination_resolution: self.destination_resolution,
            http: self.http,
            http_guard_profile: self.http_guard_profile,
            http_modules,
            streaming: self.streaming,
            grpc: self.grpc,
            sse: self.sse,
            streaming_requirement: self.streaming_requirement,
        })
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReverseEdgeInputConfig {
    pub name: String,
    pub listen: String,
    #[serde(default)]
    pub tls: Option<ReverseTlsConfig>,
    #[serde(default)]
    pub http3: Option<ReverseHttp3Config>,
    #[serde(default)]
    pub xdp: Option<XdpConfig>,
    #[serde(default = "super::super::defaults::default_reverse_enforce_sni_host_match")]
    pub enforce_sni_host_match: bool,
    #[serde(default)]
    pub sni_host_exceptions: Vec<String>,
    #[serde(default)]
    pub policy_context: Option<super::PolicyContextConfig>,
    #[serde(default)]
    pub destination_resolution: Option<DestinationResolutionOverrideConfig>,
    #[serde(default)]
    pub connection_filter: Vec<RuleConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcConfig>,
    #[serde(default)]
    pub sse: Option<SseStreamingPolicy>,
    #[serde(default)]
    pub routes: Vec<ReverseRouteInputConfig>,
    #[serde(default)]
    pub tls_passthrough_routes: Vec<ReverseTlsPassthroughRouteConfig>,
}

impl ReverseEdgeInputConfig {
    fn load(self, chains: &ModuleChainRegistry) -> Result<ReverseEdgeConfig> {
        let mut routes = Vec::new();
        let mut tls_passthrough_routes = self.tls_passthrough_routes;
        for route in self.routes {
            match route.into_route_or_passthrough(chains, self.name.as_str())? {
                LoadedReverseRoute::Http(route) => routes.push(*route),
                LoadedReverseRoute::TlsPassthrough(route) => tls_passthrough_routes.push(*route),
            }
        }
        Ok(ReverseEdgeConfig {
            name: self.name,
            listen: self.listen,
            tls: self.tls,
            http3: self.http3,
            xdp: self.xdp,
            enforce_sni_host_match: self.enforce_sni_host_match,
            sni_host_exceptions: self.sni_host_exceptions,
            policy_context: self.policy_context,
            destination_resolution: self.destination_resolution,
            connection_filter: self.connection_filter,
            streaming: self.streaming,
            grpc: self.grpc,
            sse: self.sse,
            routes,
            tls_passthrough_routes,
        })
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReverseRouteInputConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub r#match: MatchConfig,
    pub target: RouteTargetConfig,
    #[serde(default)]
    pub mirrors: Vec<ReverseRouteMirrorConfig>,
    #[serde(default)]
    pub headers: Option<HeaderControl>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub resilience: Option<ResilienceConfig>,
    #[serde(default)]
    pub cache: Option<CachePolicyConfig>,
    #[serde(default)]
    pub capture: Option<CapturePolicyConfig>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    #[serde(default)]
    pub path_rewrite: Option<super::PathRewriteConfig>,
    #[serde(default)]
    pub upstream_trust_profile: Option<String>,
    #[serde(default)]
    pub upstream_trust: Option<UpstreamTlsTrustConfig>,
    #[serde(default)]
    pub lifecycle: Option<super::EndpointLifecycleConfig>,
    #[serde(default)]
    pub affinity: Option<ReverseAffinityConfig>,
    #[serde(default)]
    pub policy_context: Option<super::PolicyContextConfig>,
    #[serde(default)]
    pub destination_resolution: Option<DestinationResolutionOverrideConfig>,
    #[serde(default)]
    pub http: Option<HttpPolicyConfig>,
    #[serde(default)]
    pub http_guard_profile: Option<String>,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub http_modules: Vec<HttpModuleConfig>,
    #[serde(default)]
    pub streaming: Option<StreamingConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcConfig>,
    #[serde(default)]
    pub sse: Option<SseStreamingPolicy>,
    #[serde(default)]
    pub streaming_requirement: Option<StreamingRequirement>,
}

impl ReverseRouteInputConfig {
    fn into_route_or_passthrough(
        self,
        chains: &ModuleChainRegistry,
        edge_name: &str,
    ) -> Result<LoadedReverseRoute> {
        let route_context = self
            .name
            .as_deref()
            .map(|name| format!("edge {edge_name} route {name}"))
            .unwrap_or_else(|| format!("edge {edge_name} route <unnamed>"));
        let target = match self.target {
            RouteTargetConfig::TlsPassthrough { upstreams, lb } => {
                return Ok(LoadedReverseRoute::TlsPassthrough(Box::new(
                    ReverseTlsPassthroughRouteConfig {
                        r#match: TlsPassthroughMatchConfig {
                            src_ip: self.r#match.src_ip,
                            dst_port: self.r#match.dst_port,
                            sni: self.r#match.sni,
                        },
                        upstreams,
                        lb,
                        timeout_ms: self.timeout_ms,
                        health_check: self.health_check,
                        resilience: self.resilience,
                        lifecycle: self.lifecycle,
                        affinity: self.affinity,
                    },
                )));
            }
            RouteTargetConfig::Upstream { upstreams, lb } => {
                ReverseRouteTargetConfig::Upstream { upstreams, lb }
            }
            RouteTargetConfig::Weighted { backends } => ReverseRouteTargetConfig::Weighted {
                backends,
                lb: super::super::defaults::default_lb(),
            },
            RouteTargetConfig::Ipc {
                endpoint,
                mode,
                timeout_ms,
                body,
            } => ReverseRouteTargetConfig::Ipc {
                config: IpcUpstreamConfig {
                    mode,
                    address: endpoint,
                    timeout_ms,
                    body,
                },
            },
            RouteTargetConfig::LocalResponse { response } => {
                ReverseRouteTargetConfig::LocalResponse { response }
            }
            RouteTargetConfig::Webdav { origin } => ReverseRouteTargetConfig::Webdav { origin },
        };
        let http_modules = expand_module_refs(
            &self.modules,
            self.http_modules,
            chains,
            route_context.as_str(),
        )?;
        Ok(LoadedReverseRoute::Http(Box::new(ReverseRouteConfig {
            name: self.name,
            r#match: self.r#match,
            target,
            mirrors: self.mirrors,
            headers: self.headers,
            timeout_ms: self.timeout_ms,
            health_check: self.health_check,
            resilience: self.resilience,
            cache: self.cache,
            capture: self.capture,
            rate_limit: self.rate_limit,
            path_rewrite: self.path_rewrite,
            upstream_trust_profile: self.upstream_trust_profile,
            upstream_trust: self.upstream_trust,
            lifecycle: self.lifecycle,
            affinity: self.affinity,
            policy_context: self.policy_context,
            destination_resolution: self.destination_resolution,
            http: self.http,
            http_guard_profile: self.http_guard_profile,
            http_modules,
            streaming: self.streaming,
            grpc: self.grpc,
            sse: self.sse,
            streaming_requirement: self.streaming_requirement,
        })))
    }
}

enum LoadedReverseRoute {
    Http(Box<ReverseRouteConfig>),
    TlsPassthrough(Box<ReverseTlsPassthroughRouteConfig>),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RouteTargetConfig {
    Upstream {
        upstreams: Vec<String>,
        #[serde(default = "super::super::defaults::default_lb")]
        lb: String,
    },
    Weighted {
        backends: Vec<ReverseRouteBackendConfig>,
    },
    Ipc {
        endpoint: String,
        #[serde(default)]
        mode: IpcMode,
        #[serde(default = "super::super::defaults::default_ipc_timeout_ms")]
        timeout_ms: u64,
        #[serde(default)]
        body: IpcBodyLimitConfig,
    },
    LocalResponse {
        response: Box<LocalResponseConfig>,
    },
    Webdav {
        origin: String,
    },
    TlsPassthrough {
        upstreams: Vec<String>,
        #[serde(default = "super::super::defaults::default_lb")]
        lb: String,
    },
}

#[cfg(test)]
pub(crate) fn derived_schema_for_test() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(ConfigInputFields))
        .expect("the config input schema is a JSON value")
}

#[cfg(test)]
mod input_schema_parity {
    //! `canonical_schema_value` is still hand-written while the schema is migrated to
    //! being derived from the input types. This ratchet compares the property trees of
    //! both so the hand-written schema cannot drift from what the input types accept.
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeSet;

    fn resolve<'a>(doc: &'a Value, mut node: &'a Value) -> &'a Value {
        for _ in 0..16 {
            let Some(reference) = node.get("$ref").and_then(|v| v.as_str()) else {
                return node;
            };
            let name = reference.strip_prefix("#/$defs/").expect("local refs only");
            node = &doc["$defs"][name];
        }
        panic!("$ref cycle");
    }

    fn property_keys(doc: &Value, node: &Value, out: &mut BTreeSet<String>) {
        let node = resolve(doc, node);
        if let Some(properties) = node.get("properties").and_then(|v| v.as_object()) {
            out.extend(properties.keys().cloned());
        }
        for key in ["anyOf", "allOf", "oneOf"] {
            if let Some(branches) = node.get(key).and_then(|v| v.as_array()) {
                for branch in branches {
                    property_keys(doc, branch, out);
                }
            }
        }
    }

    fn first_properties(doc: &Value, node: &Value) -> Option<serde_json::Map<String, Value>> {
        let node = resolve(doc, node);
        if let Some(properties) = node.get("properties").and_then(|v| v.as_object()) {
            return Some(properties.clone());
        }
        for key in ["anyOf", "allOf", "oneOf"] {
            if let Some(branches) = node.get(key).and_then(|v| v.as_array()) {
                for branch in branches {
                    if let Some(properties) = first_properties(doc, branch) {
                        return Some(properties);
                    }
                }
            }
        }
        None
    }

    /// Constraints the hand-written schema states that the derived schema does not
    /// carry yet. Entries are removed as the constraint moves onto the input types,
    /// never added: the list only shrinks.
    const KNOWN_DRIFT: &[&str] = &[
        ".acme.challenge:enum hand=[\"http-01\",\"tls-alpn-01\",\"dns-01\"]",
        ".acme.dns_hook.timeout_secs:minimum hand=1 derived=0",
        ".acme.failure_backoff_initial_secs:minimum hand=1 derived=0",
        ".acme.failure_backoff_max_secs:minimum hand=1 derived=0",
        ".acme.renew_before_days:minimum hand=1 derived=0",
        ".runtime.acceptor_tasks_per_listener:maximum hand=18446744073709551615",
        ".runtime.acceptor_tasks_per_listener:minimum hand=1 derived=0",
        ".runtime.body_channel_capacity:maximum hand=18446744073709551615",
        ".runtime.body_channel_capacity:minimum hand=1 derived=0",
        ".runtime.cache_writeback_concurrency:maximum hand=2305843009213693951",
        ".runtime.cache_writeback_concurrency:minimum hand=1 derived=0",
        ".runtime.connect_handshake_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.connect_handshake_timeout_ms:minimum hand=1 derived=0",
        ".runtime.datagram_channel_capacity:maximum hand=18446744073709551615",
        ".runtime.datagram_channel_capacity:minimum hand=1 derived=0",
        ".runtime.dns_query_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.dns_query_timeout_ms:minimum hand=1 derived=0",
        ".runtime.dns_ttl_fallback_secs:maximum hand=18446744073709551615",
        ".runtime.dns_ttl_fallback_secs:minimum hand=1 derived=0",
        ".runtime.h2_initial_connection_window_size_bytes:maximum hand=2147483647",
        ".runtime.h2_initial_connection_window_size_bytes:minimum hand=1 derived=0",
        ".runtime.h2_initial_stream_window_size_bytes:maximum hand=2147483647",
        ".runtime.h2_initial_stream_window_size_bytes:minimum hand=1 derived=0",
        ".runtime.h2_server_max_concurrent_streams:maximum hand=4294967295",
        ".runtime.h2_server_max_concurrent_streams:minimum hand=1 derived=0",
        ".runtime.h2_server_max_header_list_size_bytes:maximum hand=4294967295",
        ".runtime.h2_server_max_header_list_size_bytes:minimum hand=1 derived=0",
        ".runtime.h3_connection_receive_window_bytes:maximum hand=4611686018427387903",
        ".runtime.h3_connection_receive_window_bytes:minimum hand=1 derived=0",
        ".runtime.h3_max_uni_streams:maximum hand=4294967295",
        ".runtime.h3_max_uni_streams:minimum hand=3 derived=0",
        ".runtime.h3_origin_pool_max_connections_per_origin:maximum hand=18446744073709551615",
        ".runtime.h3_origin_pool_max_connections_per_origin:minimum hand=1 derived=0",
        ".runtime.h3_origin_pool_max_inflight_streams_per_connection:maximum hand=18446744073709551615",
        ".runtime.h3_origin_pool_max_inflight_streams_per_connection:minimum hand=1 derived=0",
        ".runtime.h3_read_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.h3_read_timeout_ms:minimum hand=1 derived=0",
        ".runtime.h3_request_body_drain.max_concurrent:maximum hand=18446744073709551615",
        ".runtime.h3_request_body_drain.max_concurrent:minimum hand=1 derived=0",
        ".runtime.h3_request_body_drain.timeout_ms:maximum hand=18446744073709551615",
        ".runtime.h3_request_body_drain.timeout_ms:minimum hand=1 derived=0",
        ".runtime.h3_send_window_bytes:maximum hand=18446744073709551615",
        ".runtime.h3_send_window_bytes:minimum hand=1 derived=0",
        ".runtime.h3_stream_receive_window_bytes:maximum hand=4611686018427387903",
        ".runtime.h3_stream_receive_window_bytes:minimum hand=1 derived=0",
        ".runtime.http1_max_header_bytes:maximum hand=18446744073709551615",
        ".runtime.http1_max_header_bytes:minimum hand=1 derived=0",
        ".runtime.http_header_read_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.http_header_read_timeout_ms:minimum hand=1 derived=0",
        ".runtime.idle_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.idle_timeout_ms:minimum hand=1 derived=0",
        ".runtime.max_blocking_threads:maximum hand=18446744073709551615",
        ".runtime.max_blocking_threads:minimum hand=1 derived=0",
        ".runtime.max_concurrent_connections:maximum hand=18446744073709551615",
        ".runtime.max_concurrent_connections:minimum hand=1 derived=0",
        ".runtime.max_connection_duration_ms:maximum hand=18446744073709551615",
        ".runtime.max_connection_duration_ms:minimum hand=1 derived=0",
        ".runtime.max_ftp_concurrency:maximum hand=18446744073709551615",
        ".runtime.max_ftp_concurrency:minimum hand=1 derived=0",
        ".runtime.max_grpc_message_bytes:maximum hand=18446744073709551615",
        ".runtime.max_grpc_message_bytes:minimum hand=1 derived=0",
        ".runtime.max_grpc_stream_duration_ms:maximum hand=2592000000",
        ".runtime.max_grpc_stream_duration_ms:minimum hand=1 derived=0",
        ".runtime.max_grpc_web_trailer_bytes:maximum hand=1048576",
        ".runtime.max_grpc_web_trailer_bytes:minimum hand=1 derived=0",
        ".runtime.max_h3_request_body_bytes:maximum hand=18446744073709551615",
        ".runtime.max_h3_request_body_bytes:minimum hand=1 derived=0",
        ".runtime.max_h3_response_body_bytes:maximum hand=18446744073709551615",
        ".runtime.max_h3_response_body_bytes:minimum hand=1 derived=0",
        ".runtime.max_h3_streams_per_connection:maximum hand=18446744073709551615",
        ".runtime.max_h3_streams_per_connection:minimum hand=1 derived=0",
        ".runtime.max_observed_request_body_bytes:maximum hand=67108864",
        ".runtime.max_observed_request_body_bytes:minimum hand=1 derived=0",
        ".runtime.max_observed_response_body_bytes:maximum hand=67108864",
        ".runtime.max_observed_response_body_bytes:minimum hand=1 derived=0",
        ".runtime.max_reverse_retry_template_body_bytes:maximum hand=67108864",
        ".runtime.max_reverse_retry_template_body_bytes:minimum hand=1 derived=0",
        ".runtime.max_upstream_connection_duration_ms:maximum hand=18446744073709551615",
        ".runtime.max_upstream_connection_duration_ms:minimum hand=1 derived=0",
        ".runtime.nameserver_cache_ttl_secs:maximum hand=18446744073709551615",
        ".runtime.nameserver_cache_ttl_secs:minimum hand=1 derived=0",
        ".runtime.rate_limit_entry_ttl_secs:maximum hand=18446744073709551615",
        ".runtime.rate_limit_entry_ttl_secs:minimum hand=1 derived=0",
        ".runtime.sse.idle_timeout_ms:minimum hand=1 derived=0",
        ".runtime.sse.max_event_id_bytes:maximum hand=4096",
        ".runtime.sse.max_event_id_bytes:minimum hand=1 derived=0",
        ".runtime.sse.max_line_bytes:maximum hand=65536",
        ".runtime.sse.max_line_bytes:minimum hand=1 derived=0",
        ".runtime.sse.max_stream_duration_ms:maximum hand=2592000000",
        ".runtime.sse.max_stream_duration_ms:minimum hand=1 derived=0",
        ".runtime.tcp_backlog:maximum hand=2147483647",
        ".runtime.tcp_backlog:minimum hand=1",
        ".runtime.tls_peek_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.tls_peek_timeout_ms:minimum hand=1 derived=0",
        ".runtime.tunnel_idle_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.tunnel_idle_timeout_ms:minimum hand=1 derived=0",
        ".runtime.upgrade_drain_deadline_secs:maximum hand=18446744073709551615",
        ".runtime.upgrade_drain_deadline_secs:minimum hand=1 derived=0",
        ".runtime.upgrade_wait_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.upgrade_wait_timeout_ms:minimum hand=1 derived=0",
        ".runtime.upstream_http_timeout_ms:maximum hand=18446744073709551615",
        ".runtime.upstream_http_timeout_ms:minimum hand=1 derived=0",
        ".runtime.upstream_max_idle_connections_per_origin:maximum hand=18446744073709551615",
        ".runtime.upstream_max_idle_connections_per_origin:minimum hand=1 derived=0",
        ".runtime.upstream_proxy_max_concurrent_per_endpoint:maximum hand=18446744073709551615",
        ".runtime.upstream_proxy_max_concurrent_per_endpoint:minimum hand=1 derived=0",
        ".runtime.worker_threads:maximum hand=18446744073709551615",
        ".runtime.worker_threads:minimum hand=1 derived=0",
        ".security.destination.defaults.min_confidence.application:maximum hand=100 derived=255",
        ".security.destination.defaults.min_confidence.category:maximum hand=100 derived=255",
        ".security.destination.defaults.min_confidence.reputation:maximum hand=100 derived=255",
        ".telemetry.access_log.rotation_count:minimum hand=1 derived=0",
        ".telemetry.audit_log.rotation_count:minimum hand=1 derived=0",
        ".telemetry.metrics.io_timeout_ms:maximum hand=18446744073709551615",
        ".telemetry.metrics.io_timeout_ms:minimum hand=1 derived=0",
        ".telemetry.metrics.max_concurrent_connections:minimum hand=1 derived=0",
        ".telemetry.otel.sample_percent:maximum hand=100",
    ];

    const CONSTRAINT_KEYS: [&str; 11] = [
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "pattern",
        "const",
        "enum",
    ];

    fn constraints_agree(hand: &Value, derived: &Value) -> bool {
        fn sorted(value: &Value) -> Value {
            match value {
                Value::Array(items) => {
                    let mut items = items.iter().map(sorted).collect::<Vec<_>>();
                    items.sort_by_key(ToString::to_string);
                    Value::Array(items)
                }
                other => other.clone(),
            }
        }
        sorted(hand) == sorted(derived)
    }

    fn walk(
        hand_doc: &Value,
        derived_doc: &Value,
        hand: &Value,
        derived: &Value,
        path: &str,
        mismatches: &mut Vec<String>,
    ) {
        let mut hand_keys = BTreeSet::new();
        property_keys(hand_doc, hand, &mut hand_keys);
        let mut derived_keys = BTreeSet::new();
        property_keys(derived_doc, derived, &mut derived_keys);
        for key in hand_keys.difference(&derived_keys) {
            mismatches.push(format!("hand-only {path}.{key}"));
        }
        for key in derived_keys.difference(&hand_keys) {
            mismatches.push(format!("derived-only {path}.{key}"));
        }
        for key in CONSTRAINT_KEYS {
            let hand_node = resolve(hand_doc, hand);
            let derived_node = resolve(derived_doc, derived);
            match (hand_node.get(key), derived_node.get(key)) {
                (Some(h), Some(d)) if constraints_agree(h, d) => {}
                (Some(h), Some(d)) => {
                    mismatches.push(format!("{path}:{key} hand={h} derived={d}"));
                }
                (Some(h), None) => mismatches.push(format!("{path}:{key} hand={h}")),
                _ => {}
            }
        }
        let (Some(hand_properties), Some(derived_properties)) = (
            first_properties(hand_doc, hand),
            first_properties(derived_doc, derived),
        ) else {
            return;
        };
        for (key, hand_child) in &hand_properties {
            if let Some(derived_child) = derived_properties.get(key) {
                walk(
                    hand_doc,
                    derived_doc,
                    hand_child,
                    derived_child,
                    &format!("{path}.{key}"),
                    mismatches,
                );
            }
        }
        if let (Some(hand_child), Some(derived_child)) = (hand.get("items"), derived.get("items")) {
            walk(
                hand_doc,
                derived_doc,
                hand_child,
                derived_child,
                &format!("{path}[]"),
                mismatches,
            );
        }
    }

    #[test]
    fn derived_input_schema_matches_the_hand_written_one() {
        let hand = super::schema::canonical_schema_value();
        let derived = serde_json::to_value(schemars::schema_for!(ConfigInputFields)).unwrap();
        let mut mismatches = Vec::new();
        walk(&hand, &derived, &hand, &derived, "", &mut mismatches);
        mismatches.sort();
        mismatches.dedup();
        assert_eq!(mismatches, KNOWN_DRIFT);
    }
}
