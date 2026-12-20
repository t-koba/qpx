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
        ".caches[].max_object_bytes:minimum hand=1 derived=0",
        ".caches[].timeout_ms:minimum hand=1 derived=0",
        ".edges[].capture.plaintext.body_sample_bytes:maximum hand=1048576",
        ".edges[].capture.plaintext.body_sample_bytes:minimum hand=1 derived=0",
        ".edges[].capture.plaintext.body_sample_bytes:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].capture.plaintext.max_body_bytes:minimum hand=1 derived=0",
        ".edges[].capture.plaintext.max_body_bytes:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].capture.plaintext.sample_percent:maximum hand=100",
        ".edges[].capture.plaintext.sample_percent:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].connect_tcp.idle_timeout_secs:minimum hand=1 derived=0",
        ".edges[].connection_filter[].match:type hand=[\"object\"] derived=[\"null\",\"object\"]",
        ".edges[].ftp.max_download_bytes:minimum hand=1 derived=0",
        ".edges[].ftp.max_request_body_bytes:minimum hand=1 derived=0",
        ".edges[].ftp.timeout_ms:minimum hand=1 derived=0",
        ".edges[].grpc.max_message_bytes:minimum hand=1 derived=0",
        ".edges[].grpc.max_message_bytes:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].grpc.max_stream_duration_ms:maximum hand=2592000000",
        ".edges[].grpc.max_stream_duration_ms:minimum hand=1 derived=0",
        ".edges[].grpc.max_stream_duration_ms:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].grpc.max_web_trailer_bytes:maximum hand=1048576",
        ".edges[].grpc.max_web_trailer_bytes:minimum hand=1 derived=0",
        ".edges[].grpc.max_web_trailer_bytes:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].grpc.observe_messages:type hand=[\"boolean\"] derived=[\"boolean\",\"null\"]",
        ".edges[].http.api_metadata.links[].media_type:minLength hand=1",
        ".edges[].http.api_metadata.links[].relation:minLength hand=1",
        ".edges[].http.api_metadata.links[].target:minLength hand=1",
        ".edges[].http.browser_security.accept_ch:minLength hand=1",
        ".edges[].http.browser_security.clear_site_data:minLength hand=1",
        ".edges[].http.browser_security.content_security_policy:minLength hand=1",
        ".edges[].http.browser_security.content_security_policy_report_only:minLength hand=1",
        ".edges[].http.browser_security.critical_ch:minLength hand=1",
        ".edges[].http.browser_security.cross_origin_embedder_policy:minLength hand=1",
        ".edges[].http.browser_security.cross_origin_embedder_policy_report_only:minLength hand=1",
        ".edges[].http.browser_security.cross_origin_opener_policy:minLength hand=1",
        ".edges[].http.browser_security.cross_origin_opener_policy_report_only:minLength hand=1",
        ".edges[].http.browser_security.cross_origin_resource_policy:minLength hand=1",
        ".edges[].http.browser_security.origin_agent_cluster:minLength hand=1",
        ".edges[].http.browser_security.permissions_policy:minLength hand=1",
        ".edges[].http.browser_security.permissions_policy_report_only:minLength hand=1",
        ".edges[].http.browser_security.referrer_policy:minLength hand=1",
        ".edges[].http.browser_security.reporting_endpoints:minLength hand=1",
        ".edges[].http.browser_security.timing_allow_origin:minLength hand=1",
        ".edges[].http.browser_security.x_content_type_options:minLength hand=1",
        ".edges[].http.client_certificate.max_certificate_bytes:minimum hand=1 derived=0",
        ".edges[].http.client_certificate.max_chain_certificates:minimum hand=1 derived=0",
        ".edges[].http.client_certificate.max_field_bytes:minimum hand=1 derived=0",
        ".edges[].http.client_certificate.max_total_field_bytes:minimum hand=1 derived=0",
        ".edges[].http.cookies.max_field_bytes:minimum hand=1 derived=0",
        ".edges[].http.cookies.same_site:enum hand=[\"strict\",\"lax\",\"none\",null] derived=[\"strict\",\"lax\",\"none\"]",
        ".edges[].http.cors.allowed_headers[]:minLength hand=1",
        ".edges[].http.cors.allowed_methods:minItems hand=1",
        ".edges[].http.cors.allowed_methods[]:minLength hand=1",
        ".edges[].http.cors.allowed_origins:minItems hand=1",
        ".edges[].http.cors.allowed_origins[]:minLength hand=1",
        ".edges[].http.cors.expose_headers[]:minLength hand=1",
        ".edges[].http.cors.max_age_seconds:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].http.fetch_metadata.allowed_destinations[]:minLength hand=1",
        ".edges[].http.fetch_metadata.allowed_modes[]:enum hand=[\"navigate\",\"same-origin\",\"cors\",\"no-cors\",\"websocket\"]",
        ".edges[].http.fetch_metadata.allowed_sites:minItems hand=1",
        ".edges[].http.fetch_metadata.allowed_sites[]:enum hand=[\"same-origin\",\"same-site\",\"cross-site\",\"none\"]",
        ".edges[].http.forwarded.by:minLength hand=1",
        ".edges[].http.forwarded.trusted_peers:minItems hand=1",
        ".edges[].http.reporting_collector.max_body_bytes:minimum hand=1 derived=0",
        ".edges[].http.reporting_collector.max_reports:minimum hand=1 derived=0",
        ".edges[].http.response_rules[].match:type hand=[\"object\"] derived=[\"null\",\"object\"]",
        ".edges[].http3.connect_ip.idle_timeout_secs:minimum hand=1 derived=0",
        ".edges[].http3.connect_ip.max_capsule_buffer_bytes:minimum hand=1 derived=0",
        ".edges[].http3.connect_ip.mtu:minimum hand=1280 derived=0",
        ".edges[].http3.connect_udp.idle_timeout_secs:minimum hand=1 derived=0",
        ".edges[].http3.connect_udp.max_capsule_buffer_bytes:minimum hand=1 derived=0",
        ".edges[].rate_limit.requests.burst:minimum hand=1 derived=0",
        ".edges[].rate_limit.requests.quota.amount:maximum hand=999999999999999",
        ".edges[].rate_limit.requests.quota.amount:minimum hand=1 derived=0",
        ".edges[].rate_limit.requests.quota.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].rate_limit.requests.quota.interval_secs:maximum hand=999999999999999",
        ".edges[].rate_limit.requests.quota.interval_secs:minimum hand=1 derived=0",
        ".edges[].rate_limit.requests.quota:required hand=[\"amount\"]",
        ".edges[].rate_limit.requests.rps:minimum hand=1 derived=0",
        ".edges[].rate_limit.sessions.max_concurrency:minimum hand=1 derived=0",
        ".edges[].rate_limit.sessions.quota_sessions.amount:maximum hand=999999999999999",
        ".edges[].rate_limit.sessions.quota_sessions.amount:minimum hand=1 derived=0",
        ".edges[].rate_limit.sessions.quota_sessions.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].rate_limit.sessions.quota_sessions.interval_secs:maximum hand=999999999999999",
        ".edges[].rate_limit.sessions.quota_sessions.interval_secs:minimum hand=1 derived=0",
        ".edges[].rate_limit.sessions.quota_sessions:required hand=[\"amount\"]",
        ".edges[].rate_limit.traffic.burst_bytes:minimum hand=1 derived=0",
        ".edges[].rate_limit.traffic.bytes_per_sec:minimum hand=1 derived=0",
        ".edges[].rate_limit.traffic.quota_bytes.amount:maximum hand=999999999999999",
        ".edges[].rate_limit.traffic.quota_bytes.amount:minimum hand=1 derived=0",
        ".edges[].rate_limit.traffic.quota_bytes.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].rate_limit.traffic.quota_bytes.interval_secs:maximum hand=999999999999999",
        ".edges[].rate_limit.traffic.quota_bytes.interval_secs:minimum hand=1 derived=0",
        ".edges[].rate_limit.traffic.quota_bytes:required hand=[\"amount\"]",
        ".edges[].rules[].auth.require[]:const hand=\"local\"",
        ".edges[].rules[].match:type hand=[\"object\"] derived=[\"null\",\"object\"]",
        ".edges[].rules[].rate_limit.requests.burst:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.requests.quota.amount:maximum hand=999999999999999",
        ".edges[].rules[].rate_limit.requests.quota.amount:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.requests.quota.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].rules[].rate_limit.requests.quota.interval_secs:maximum hand=999999999999999",
        ".edges[].rules[].rate_limit.requests.quota.interval_secs:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.requests.quota:required hand=[\"amount\"]",
        ".edges[].rules[].rate_limit.requests.rps:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.sessions.max_concurrency:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.sessions.quota_sessions.amount:maximum hand=999999999999999",
        ".edges[].rules[].rate_limit.sessions.quota_sessions.amount:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.sessions.quota_sessions.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].rules[].rate_limit.sessions.quota_sessions.interval_secs:maximum hand=999999999999999",
        ".edges[].rules[].rate_limit.sessions.quota_sessions.interval_secs:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.sessions.quota_sessions:required hand=[\"amount\"]",
        ".edges[].rules[].rate_limit.traffic.burst_bytes:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.traffic.bytes_per_sec:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.traffic.quota_bytes.amount:maximum hand=999999999999999",
        ".edges[].rules[].rate_limit.traffic.quota_bytes.amount:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.traffic.quota_bytes.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].rules[].rate_limit.traffic.quota_bytes.interval_secs:maximum hand=999999999999999",
        ".edges[].rules[].rate_limit.traffic.quota_bytes.interval_secs:minimum hand=1 derived=0",
        ".edges[].rules[].rate_limit.traffic.quota_bytes:required hand=[\"amount\"]",
        ".edges[].streaming.body_channel_capacity:minimum hand=1 derived=0",
        ".edges[].streaming.body_channel_capacity:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].streaming.body_read_timeout_ms:minimum hand=1 derived=0",
        ".edges[].streaming.body_read_timeout_ms:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].streaming.body_send_timeout_ms:minimum hand=1 derived=0",
        ".edges[].streaming.body_send_timeout_ms:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].streaming.max_request_body_bytes:minimum hand=1 derived=0",
        ".edges[].streaming.max_request_body_bytes:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".edges[].streaming.max_response_body_bytes:minimum hand=1 derived=0",
        ".edges[].streaming.max_response_body_bytes:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".http.guard_profiles[].json.max_depth:minimum hand=1 derived=0",
        ".http.guard_profiles[].json.max_fields:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.body_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.header_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.header_count:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.path_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.query_key_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.query_pairs:minimum hand=1 derived=0",
        ".http.guard_profiles[].limits.query_value_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].multipart.max_filename_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].multipart.max_name_bytes:minimum hand=1 derived=0",
        ".http.guard_profiles[].multipart.max_parts:minimum hand=1 derived=0",
        ".origins.webdav[].max_depth:minimum hand=1 derived=0",
        ".origins.webdav[].max_lock_timeout_seconds:minimum hand=1 derived=0",
        ".origins.webdav[].max_multistatus_entries:minimum hand=1 derived=0",
        ".origins.webdav[].metadata:minLength hand=1",
        ".origins.webdav[].name:minLength hand=1",
        ".origins.webdav[].root:minLength hand=1",
        ".security.auth.users[].password:minLength hand=1",
        ".security.auth.users[].password:pattern hand=\"\\\\S\"",
        ".security.auth.users[].username:minLength hand=1",
        ".security.auth.users[].username:pattern hand=\"\\\\S\"",
        ".security.decisions.services[].cache.max_entries:minimum hand=1 derived=0",
        ".security.decisions.services[].cache.ttl_ms:minimum hand=1 derived=0",
        ".security.decisions.services[].capability.constraints.max_timeout_override_ms:minimum hand=1 derived=0",
        ".security.decisions.services[].max_response_bytes:minimum hand=1 derived=0",
        ".security.decisions.services[].timeout_ms:minimum hand=1 derived=0",
        ".security.identity_sources[].assertion.algorithms[]:enum hand=[\"HS256\",\"HS384\",\"HS512\",\"RS256\",\"RS384\",\"RS512\",\"ES256\",\"ES384\",\"EdDSA\"]",
        ".security.identity_sources[].assertion.audience:minLength hand=1",
        ".security.identity_sources[].assertion.audience:pattern hand=\"\\\\S\"",
        ".security.identity_sources[].assertion.header:minLength hand=1",
        ".security.identity_sources[].assertion.header:pattern hand=\"\\\\S\"",
        ".security.identity_sources[].assertion.issuer:minLength hand=1",
        ".security.identity_sources[].assertion.issuer:pattern hand=\"\\\\S\"",
        ".security.identity_sources[].assertion.prefix:minLength hand=1",
        ".security.identity_sources[].assertion.prefix:pattern hand=\"\\\\S\"",
        ".security.identity_sources[].bearer.authority_timeout_ms:minimum hand=1 derived=0",
        ".security.identity_sources[].bearer.dpop.algorithms:minItems hand=1",
        ".security.identity_sources[].bearer.dpop.algorithms[]:enum hand=[\"ES256\",\"ES384\",\"RS256\",\"RS384\",\"RS512\",\"EdDSA\"]",
        ".security.identity_sources[].bearer.dpop.max_age_seconds:minimum hand=1 derived=0",
        ".security.identity_sources[].bearer.dpop.nonce:maxLength hand=512",
        ".security.identity_sources[].bearer.dpop.nonce:minLength hand=1",
        ".security.identity_sources[].bearer.dpop.replay_cache_capacity:minimum hand=1 derived=0",
        ".security.identity_sources[].bearer.source.algorithms[]:enum hand=[\"RS256\",\"RS384\",\"RS512\",\"ES256\",\"ES384\",\"EdDSA\"]",
        ".security.identity_sources[].bearer.source.audience:minLength hand=1",
        ".security.identity_sources[].bearer.source.audience:pattern hand=\"\\\\S\"",
        ".security.identity_sources[].bearer.source.issuer:minLength hand=1",
        ".security.identity_sources[].bearer.source.issuer:pattern hand=\"\\\\S\"",
        ".security.identity_sources[].bearer.source.jwks_refresh_cooldown_seconds:minimum hand=1 derived=0",
        ".security.identity_sources[].bearer.source.jwks_url:minLength hand=1",
        ".traffic.rate_limit_profiles[].requests.burst:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].requests.quota.amount:maximum hand=999999999999999",
        ".traffic.rate_limit_profiles[].requests.quota.amount:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].requests.quota.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".traffic.rate_limit_profiles[].requests.quota.interval_secs:maximum hand=999999999999999",
        ".traffic.rate_limit_profiles[].requests.quota.interval_secs:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].requests.quota:required hand=[\"amount\"]",
        ".traffic.rate_limit_profiles[].requests.rps:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].sessions.max_concurrency:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].sessions.quota_sessions.amount:maximum hand=999999999999999",
        ".traffic.rate_limit_profiles[].sessions.quota_sessions.amount:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].sessions.quota_sessions.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".traffic.rate_limit_profiles[].sessions.quota_sessions.interval_secs:maximum hand=999999999999999",
        ".traffic.rate_limit_profiles[].sessions.quota_sessions.interval_secs:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].sessions.quota_sessions:required hand=[\"amount\"]",
        ".traffic.rate_limit_profiles[].traffic.burst_bytes:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].traffic.bytes_per_sec:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].traffic.quota_bytes.amount:maximum hand=999999999999999",
        ".traffic.rate_limit_profiles[].traffic.quota_bytes.amount:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].traffic.quota_bytes.amount:type hand=[\"integer\"] derived=[\"integer\",\"null\"]",
        ".traffic.rate_limit_profiles[].traffic.quota_bytes.interval_secs:maximum hand=999999999999999",
        ".traffic.rate_limit_profiles[].traffic.quota_bytes.interval_secs:minimum hand=1 derived=0",
        ".traffic.rate_limit_profiles[].traffic.quota_bytes:required hand=[\"amount\"]",
        ".upstreams[].discovery.interval_ms:minimum hand=1 derived=0",
        ".upstreams[].discovery.max_ttl_ms:minimum hand=1 derived=0",
        ".upstreams[].discovery.min_ttl_ms:minimum hand=1 derived=0",
        ".upstreams[].discovery.port:minimum hand=1 derived=0",
        ".upstreams[].discovery.refresh_timeout_ms:minimum hand=1 derived=0",
        ".upstreams[].resilience.ejection.base_ms:minimum hand=1 derived=0",
        ".upstreams[].resilience.ejection.max_ms:minimum hand=1 derived=0",
        ".upstreams[].resilience.half_open.max_probes:minimum hand=1 derived=0",
        ".upstreams[].resilience.half_open.probe_timeout_ms:minimum hand=1 derived=0",
        ".upstreams[].resilience.half_open.successes_to_close:minimum hand=1 derived=0",
        ".upstreams[].resilience.max_upstream_concurrency:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.consecutive_failures.connect_errors:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.consecutive_failures.http_5xx:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.consecutive_failures.resets:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.consecutive_failures.timeouts:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.latency.min_requests:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.latency.p95_ms:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.success_rate.interval_ms:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.success_rate.min_hosts:minimum hand=2 derived=0",
        ".upstreams[].resilience.outlier_detection.success_rate.min_requests:minimum hand=1 derived=0",
        ".upstreams[].resilience.outlier_detection.success_rate.stdev_factor_milli:minimum hand=1 derived=0",
        ".upstreams[].resilience.retry.attempts:minimum hand=1 derived=0",
        ".upstreams[].resilience.retry.budget.burst_tokens:maximum hand=42949672",
        ".upstreams[].resilience.retry.budget.burst_tokens:minimum hand=1 derived=0",
        ".upstreams[].resilience.retry.budget.retry_percent:maximum hand=100",
        ".upstreams[].resilience.retry.budget.retry_percent:minimum hand=1 derived=0",
        ".upstreams[].resilience.retry.retry_body_threshold_bytes:minimum hand=1 derived=0",
        "derived-only .caches[].allow_local_only_remote_coordination",
        "derived-only .caches[].auth_header_env",
        "derived-only .caches[].endpoint",
        "derived-only .caches[].name",
        "derived-only .caches[].path",
        "derived-only .caches[].writer_lease_ttl_ms",
        "derived-only .caches[].writer_mode",
        "derived-only .edges[].cache.allow_authorization_without_vary_store",
        "derived-only .edges[].cache.allow_set_cookie_store",
        "derived-only .edges[].cache.backend",
        "derived-only .edges[].cache.enable_cache_groups",
        "derived-only .edges[].cache.enable_partial_responses",
        "derived-only .edges[].cache.namespace",
        "derived-only .edges[].cache.target_cdn_cache_control",
        "derived-only .edges[].connection_filter[].action",
        "derived-only .edges[].connection_filter[].auth",
        "derived-only .edges[].connection_filter[].headers",
        "derived-only .edges[].connection_filter[].match.alpn",
        "derived-only .edges[].connection_filter[].match.authority",
        "derived-only .edges[].connection_filter[].match.client_cert",
        "derived-only .edges[].connection_filter[].match.destination",
        "derived-only .edges[].connection_filter[].match.dst_port",
        "derived-only .edges[].connection_filter[].match.headers",
        "derived-only .edges[].connection_filter[].match.host",
        "derived-only .edges[].connection_filter[].match.http_version",
        "derived-only .edges[].connection_filter[].match.method",
        "derived-only .edges[].connection_filter[].match.path",
        "derived-only .edges[].connection_filter[].match.query",
        "derived-only .edges[].connection_filter[].match.request_size",
        "derived-only .edges[].connection_filter[].match.response_size",
        "derived-only .edges[].connection_filter[].match.response_status",
        "derived-only .edges[].connection_filter[].match.rpc",
        "derived-only .edges[].connection_filter[].match.scheme",
        "derived-only .edges[].connection_filter[].match.sni",
        "derived-only .edges[].connection_filter[].match.src_ip",
        "derived-only .edges[].connection_filter[].match.tls_fingerprint",
        "derived-only .edges[].connection_filter[].match.tls_version",
        "derived-only .edges[].connection_filter[].match.upstream_cert",
        "derived-only .edges[].connection_filter[].name",
        "derived-only .edges[].connection_filter[].rate_limit",
        "derived-only .edges[].destination_resolution.conflict_mode",
        "derived-only .edges[].destination_resolution.merge_mode",
        "derived-only .edges[].destination_resolution.precedence",
        "derived-only .edges[].ftp.enabled",
        "derived-only .edges[].http.response_rules[].effects",
        "derived-only .edges[].http.response_rules[].match.alpn",
        "derived-only .edges[].http.response_rules[].match.authority",
        "derived-only .edges[].http.response_rules[].match.client_cert",
        "derived-only .edges[].http.response_rules[].match.destination",
        "derived-only .edges[].http.response_rules[].match.dst_port",
        "derived-only .edges[].http.response_rules[].match.headers",
        "derived-only .edges[].http.response_rules[].match.host",
        "derived-only .edges[].http.response_rules[].match.http_version",
        "derived-only .edges[].http.response_rules[].match.method",
        "derived-only .edges[].http.response_rules[].match.path",
        "derived-only .edges[].http.response_rules[].match.query",
        "derived-only .edges[].http.response_rules[].match.request_size",
        "derived-only .edges[].http.response_rules[].match.response_size",
        "derived-only .edges[].http.response_rules[].match.response_status",
        "derived-only .edges[].http.response_rules[].match.rpc",
        "derived-only .edges[].http.response_rules[].match.scheme",
        "derived-only .edges[].http.response_rules[].match.sni",
        "derived-only .edges[].http.response_rules[].match.src_ip",
        "derived-only .edges[].http.response_rules[].match.tls_fingerprint",
        "derived-only .edges[].http.response_rules[].match.tls_version",
        "derived-only .edges[].http.response_rules[].match.upstream_cert",
        "derived-only .edges[].http.response_rules[].name",
        "derived-only .edges[].http3.connect_ip.allowed_destination_cidrs",
        "derived-only .edges[].http3.connect_ip.allowed_source_cidrs",
        "derived-only .edges[].http3.connect_ip.device",
        "derived-only .edges[].http3.connect_ip.enabled",
        "derived-only .edges[].http3.connect_ip.uri_template",
        "derived-only .edges[].http3.connect_ip.wintun_dll",
        "derived-only .edges[].http3.connect_udp.allowed_destination_cidrs",
        "derived-only .edges[].http3.connect_udp.enabled",
        "derived-only .edges[].http3.connect_udp.uri_template",
        "derived-only .edges[].rate_limit.apply_to",
        "derived-only .edges[].rate_limit.enabled",
        "derived-only .edges[].rate_limit.experimental_rate_limit_fields",
        "derived-only .edges[].rate_limit.key",
        "derived-only .edges[].rules[].action",
        "derived-only .edges[].rules[].headers",
        "derived-only .edges[].rules[].match.alpn",
        "derived-only .edges[].rules[].match.authority",
        "derived-only .edges[].rules[].match.client_cert",
        "derived-only .edges[].rules[].match.destination",
        "derived-only .edges[].rules[].match.dst_port",
        "derived-only .edges[].rules[].match.headers",
        "derived-only .edges[].rules[].match.host",
        "derived-only .edges[].rules[].match.http_version",
        "derived-only .edges[].rules[].match.method",
        "derived-only .edges[].rules[].match.path",
        "derived-only .edges[].rules[].match.query",
        "derived-only .edges[].rules[].match.request_size",
        "derived-only .edges[].rules[].match.response_size",
        "derived-only .edges[].rules[].match.response_status",
        "derived-only .edges[].rules[].match.rpc",
        "derived-only .edges[].rules[].match.scheme",
        "derived-only .edges[].rules[].match.sni",
        "derived-only .edges[].rules[].match.src_ip",
        "derived-only .edges[].rules[].match.tls_fingerprint",
        "derived-only .edges[].rules[].match.tls_version",
        "derived-only .edges[].rules[].match.upstream_cert",
        "derived-only .edges[].rules[].name",
        "derived-only .edges[].rules[].rate_limit.apply_to",
        "derived-only .edges[].rules[].rate_limit.enabled",
        "derived-only .edges[].rules[].rate_limit.experimental_rate_limit_fields",
        "derived-only .edges[].rules[].rate_limit.key",
        "derived-only .edges[].tls_inspection.ca",
        "derived-only .edges[].tls_inspection.enabled",
        "derived-only .edges[].tls_inspection.upstream_trust",
        "derived-only .edges[].tls_inspection.upstream_trust_profile",
        "derived-only .edges[].tls_inspection.verify_exceptions",
        "derived-only .edges[].tls_inspection.verify_upstream",
        "derived-only .edges[].xdp.enabled",
        "derived-only .edges[].xdp.metadata_mode",
        "derived-only .edges[].xdp.require_metadata",
        "derived-only .edges[].xdp.trusted_peers",
        "derived-only .http.guard_profiles[].name",
        "derived-only .http.guard_profiles[].normalize",
        "derived-only .http.guard_profiles[].protocol_safety",
        "derived-only .security.decisions.services[].auth",
        "derived-only .security.decisions.services[].cache.enabled",
        "derived-only .security.decisions.services[].capability.authority",
        "derived-only .security.decisions.services[].capability.constraints.allowed_request_headers_to_add",
        "derived-only .security.decisions.services[].capability.constraints.allowed_response_headers_to_add",
        "derived-only .security.decisions.services[].capability.constraints.override_upstreams",
        "derived-only .security.decisions.services[].capability.effects",
        "derived-only .security.decisions.services[].capability.modes",
        "derived-only .security.decisions.services[].capability.phases",
        "derived-only .security.decisions.services[].contract",
        "derived-only .security.decisions.services[].endpoint",
        "derived-only .security.decisions.services[].name",
        "derived-only .security.decisions.services[].pep_signal",
        "derived-only .security.decisions.services[].request_mapping",
        "derived-only .security.decisions.services[].response_mapping",
        "derived-only .security.decisions.services[].schema_resolution",
        "derived-only .security.decisions.services[].signal_extensions",
        "derived-only .security.named_sets[].file",
        "derived-only .security.named_sets[].name",
        "derived-only .security.named_sets[].type",
        "derived-only .security.named_sets[].values",
        "derived-only .security.upstream_trust_profiles[].client_cert",
        "derived-only .security.upstream_trust_profiles[].client_key",
        "derived-only .security.upstream_trust_profiles[].issuer",
        "derived-only .security.upstream_trust_profiles[].name",
        "derived-only .security.upstream_trust_profiles[].pin_sha256",
        "derived-only .security.upstream_trust_profiles[].san_dns",
        "derived-only .security.upstream_trust_profiles[].san_uri",
        "derived-only .traffic.rate_limit_profiles[].apply_to",
        "derived-only .traffic.rate_limit_profiles[].enabled",
        "derived-only .traffic.rate_limit_profiles[].experimental_rate_limit_fields",
        "derived-only .traffic.rate_limit_profiles[].key",
        "derived-only .upstreams[].discovery.kind",
        "derived-only .upstreams[].discovery.name",
        "derived-only .upstreams[].name",
        "derived-only .upstreams[].resilience.retry.backoff_ms",
        "derived-only .upstreams[].resilience.retry.retry_body_replay",
        "derived-only .upstreams[].tls_trust",
        "derived-only .upstreams[].tls_trust_profile",
        "derived-only .upstreams[].url",
        "hand-only .edges[].connection_filter[].match.identity",
        "hand-only .edges[].http.response_rules[].match.identity",
        "hand-only .edges[].rules[].match.identity",
    ];

    const CONSTRAINT_KEYS: [&str; 14] = [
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
        "type",
        "required",
        "additionalProperties",
    ];

    /// The largest value a Rust type can hold, as the JSON Schema format
    /// schemars names it. A maximum equal to it states only the type's range.
    fn type_maximum(format: Option<&str>) -> Option<u64> {
        Some(match format? {
            "uint8" => u64::from(u8::MAX),
            "uint16" => u64::from(u16::MAX),
            "uint32" => u64::from(u32::MAX),
            "uint64" | "uint" => u64::MAX,
            "int8" => i8::MAX as u64,
            "int16" => i16::MAX as u64,
            "int32" => i32::MAX as u64,
            "int64" | "int" => i64::MAX as u64,
            _ => return None,
        })
    }

    fn constraints_agree(hand: &Value, derived: &Value) -> bool {
        fn sorted(value: &Value) -> Value {
            match value {
                Value::Array(items) => {
                    let mut items = items.iter().map(sorted).collect::<Vec<_>>();
                    items.sort_by_key(ToString::to_string);
                    Value::Array(items)
                }
                Value::String(item) => Value::Array(vec![Value::String(item.clone())]),
                other => other.clone(),
            }
        }
        // A field's nullability is a serialization detail of `Option`, not a
        // constraint on the values a field accepts.
        fn without_null(value: Value) -> Value {
            match value {
                Value::Array(items) => Value::Array(
                    items
                        .into_iter()
                        .filter(|item| item.as_str() != Some("null"))
                        .collect(),
                ),
                other => other,
            }
        }
        without_null(sorted(hand)) == without_null(sorted(derived))
    }

    /// The statement a schema makes for one keyword, read through its union
    /// branches: `type` and `required` accumulate across them, other keywords
    /// take the first statement found.
    fn facet(doc: &Value, node: &Value, key: &str) -> Option<Value> {
        fn collect(doc: &Value, node: &Value, key: &str, out: &mut Vec<Value>) {
            let node = resolve(doc, node);
            match node.get(key) {
                Some(Value::Array(items)) if key == "type" || key == "required" => {
                    out.extend(items.iter().cloned());
                }
                Some(value) => out.push(value.clone()),
                None => {}
            }
            for branch_key in ["anyOf", "allOf", "oneOf"] {
                if let Some(branches) = node.get(branch_key).and_then(Value::as_array) {
                    for branch in branches {
                        collect(doc, branch, key, out);
                    }
                }
            }
        }
        let mut values = Vec::new();
        collect(doc, node, key, &mut values);
        match key {
            "type" | "required" => {
                values.sort_by_key(ToString::to_string);
                values.dedup();
                (!values.is_empty()).then_some(Value::Array(values))
            }
            _ => values.into_iter().next(),
        }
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
            let derived_node = resolve(derived_doc, derived);
            match (facet(hand_doc, hand, key), facet(derived_doc, derived, key)) {
                (Some(h), Some(d)) if constraints_agree(&h, &d) => {}
                (Some(h), Some(d)) => {
                    mismatches.push(format!("{path}:{key} hand={h} derived={d}"));
                }
                // A maximum equal to the field type's own range is implied.
                (Some(h), None)
                    if key == "maximum"
                        && h.as_u64()
                            == type_maximum(derived_node.get("format").and_then(Value::as_str)) => {
                }
                (Some(h), None) => mismatches.push(format!("{path}:{key} hand={h}")),
                _ => {}
            }
        }
        let (hand_properties, derived_properties) = (
            first_properties(hand_doc, hand),
            first_properties(derived_doc, derived),
        );
        if let (Some(hand_properties), Some(derived_properties)) =
            (hand_properties, derived_properties)
        {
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
        }
        let (hand_items, derived_items) = (
            resolve(hand_doc, hand).get("items"),
            resolve(derived_doc, derived).get("items"),
        );
        if let (Some(hand_items), Some(derived_items)) = (hand_items, derived_items) {
            walk(
                hand_doc,
                derived_doc,
                hand_items,
                derived_items,
                &format!("{path}[]"),
                mismatches,
            );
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
