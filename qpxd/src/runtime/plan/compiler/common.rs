use super::super::types::*;
use super::streaming::{
    add_module_buffering_reasons, resolve_streaming_limits, validate_streaming_requirement,
};
use crate::http::modules::compile_http_modules;
use crate::http::policy::guard::compile_http_guard_profile;
use crate::http::policy::response_policy::HttpResponseRuleEngine;
use crate::policy_context::EffectivePolicyContext;
use crate::rate_limit::{CompiledRateLimitPlan, RateLimitSet};
use crate::runtime::RuntimeResources;
use anyhow::{Result, anyhow};
use qpx_core::config::{
    ActionConfig, ActionKind, DestinationResolutionOverrideConfig, GrpcConfig, IngressEdgeConfig,
    LocalResponseConfig, ReverseRouteConfig, SseStreamingPolicy, StreamingConfig,
    StreamingRequirement,
};
use qpx_core::tls::CompiledUpstreamTlsTrust;
use std::sync::Arc;

pub(super) struct ExecutionPlanInputs<'a> {
    pub(super) listener_streaming: Option<&'a StreamingConfig>,
    pub(super) route_streaming: Option<&'a StreamingConfig>,
    pub(super) listener_grpc: Option<&'a GrpcConfig>,
    pub(super) route_grpc: Option<&'a GrpcConfig>,
    pub(super) listener_sse: Option<&'a SseStreamingPolicy>,
    pub(super) route_sse: Option<&'a SseStreamingPolicy>,
    pub(super) policy_context: EffectivePolicyContext,
    pub(super) destination_resolution:
        Option<&'a qpx_core::config::DestinationResolutionOverrideConfig>,
    pub(super) http_guard_profile: Option<&'a str>,
    pub(super) cache: Option<&'a qpx_core::config::CachePolicyConfig>,
    pub(super) capture: Option<&'a qpx_core::config::CapturePolicyConfig>,
    pub(super) rate_limit: Option<&'a qpx_core::config::RateLimitConfig>,
    pub(super) http: Option<&'a qpx_core::config::HttpPolicyConfig>,
    pub(super) http_modules: &'a [qpx_core::config::HttpModuleConfig],
    pub(super) streaming_requirement: Option<&'a StreamingRequirement>,
}

pub(super) fn execution_plan_for_reverse_route(
    config: &RuntimeResources,
    reverse_edges: &qpx_core::config::ReverseEdgeConfig,
    route: &ReverseRouteConfig,
) -> Result<ExecutionPlan> {
    let mut plan = execution_plan_for_common(
        config,
        ExecutionPlanInputs {
            listener_streaming: reverse_edges.streaming.as_ref(),
            route_streaming: route.streaming.as_ref(),
            listener_grpc: reverse_edges.grpc.as_ref(),
            route_grpc: route.grpc.as_ref(),
            listener_sse: reverse_edges.sse.as_ref(),
            route_sse: route.sse.as_ref(),
            policy_context: EffectivePolicyContext::merged(
                reverse_edges.policy_context.as_ref(),
                route.policy_context.as_ref(),
            ),
            destination_resolution: merge_destination_resolution_override(
                reverse_edges.destination_resolution.as_ref(),
                route.destination_resolution.as_ref(),
            )
            .as_ref(),
            http_guard_profile: route.http_guard_profile.as_deref(),
            cache: route.cache.as_ref(),
            capture: route.capture.as_ref(),
            rate_limit: route.rate_limit.as_ref(),
            http: route.http.as_ref(),
            http_modules: route.http_modules.as_slice(),
            streaming_requirement: route.streaming_requirement.as_ref(),
        },
    )?;
    plan.rate_limits = CompiledRateLimitPlan::from_sets(
        RateLimitSet::default(),
        RateLimitSet::from_config(
            route.rate_limit.as_ref(),
            config.operational.runtime.rate_limit_entry_ttl_secs,
        ),
    );
    if route.target.is_ipc() {
        plan.flags.insert(PlanFlags::IPC);
    }
    if !route.mirrors.is_empty() {
        plan.flags.insert(PlanFlags::MIRRORING);
    }
    if route
        .resilience
        .as_ref()
        .and_then(|r| r.retry.as_ref())
        .is_some_and(|retry| retry.attempts > 1)
    {
        plan.flags.insert(PlanFlags::RETRY_BODY_BUFFER);
        plan.add_buffering_reason("retry.body_template");
    }
    Ok(plan)
}

pub(super) fn execution_plan_for_forward_action(
    config: &RuntimeResources,
    inputs: ExecutionPlanInputs<'_>,
    action: Option<&ActionConfig>,
) -> Result<ExecutionPlan> {
    let mut plan = execution_plan_for_common(config, inputs)?;
    if action
        .map(|action| matches!(&action.kind, ActionKind::Tunnel))
        .unwrap_or(false)
    {
        plan.flags.insert(PlanFlags::WEBSOCKET);
    }
    if let Some(local_response) = action.and_then(|action| action.local_response.as_ref()) {
        plan.local_response = Some(compile_local_response_plan(local_response));
    }
    Ok(plan)
}

fn compile_local_response_plan(local: &LocalResponseConfig) -> CompiledLocalResponsePlan {
    CompiledLocalResponsePlan {
        status: local.status,
        content_type: local.content_type.as_deref().map(Arc::<str>::from),
        header_count: local.headers.len(),
        body_bytes: local.body.len(),
        rpc_protocol: local
            .rpc
            .as_ref()
            .map(|rpc| Arc::<str>::from(rpc.protocol.as_str())),
        rpc_status: local
            .rpc
            .as_ref()
            .and_then(|rpc| rpc.status.as_deref().map(Arc::<str>::from)),
        rpc_http_status: local.rpc.as_ref().and_then(|rpc| rpc.http_status),
    }
}

pub(super) fn compile_ingress_edge_settings(
    listener: &IngressEdgeConfig,
) -> Result<CompiledListenerSettings> {
    let upstream_trust = CompiledUpstreamTlsTrust::from_config(
        listener
            .tls_inspection
            .as_ref()
            .and_then(|cfg| cfg.upstream_trust.as_ref()),
    )?;
    let requires_upstream_cert_preview = listener.rules.iter().any(|rule| {
        rule.r#match
            .as_ref()
            .and_then(|m| m.upstream_cert.as_ref())
            .is_some()
    }) || upstream_trust.is_some();
    Ok(CompiledListenerSettings {
        upstream_proxy: listener.upstream_proxy.as_deref().map(Arc::from),
        ftp: listener.ftp.clone(),
        connect_tcp: listener
            .connect_tcp
            .clone()
            .unwrap_or(qpx_core::config::ConnectTcpConfig {
                enabled: false,
                idle_timeout_secs: 120,
                uri_template: None,
                allowed_destination_cidrs: Vec::new(),
            }),
        tls_inspection: listener
            .tls_inspection
            .as_ref()
            .map(|cfg| CompiledTlsInspectionSettings {
                enabled: cfg.enabled,
                verify_upstream: cfg.verify_upstream,
                upstream_trust: upstream_trust.clone(),
            }),
        requires_upstream_cert_preview,
    })
}

fn execution_plan_for_common(
    config: &RuntimeResources,
    inputs: ExecutionPlanInputs<'_>,
) -> Result<ExecutionPlan> {
    let mut plan = ExecutionPlan::empty();
    plan.streaming = resolve_streaming_limits(
        &config.operational.runtime,
        inputs.listener_streaming,
        inputs.route_streaming,
        inputs.listener_grpc,
        inputs.route_grpc,
        inputs.listener_sse,
        inputs.route_sse,
    );
    plan.modules =
        compile_http_modules(inputs.http_modules, config.http_module_registry().as_ref())?;
    validate_streaming_requirement(inputs.streaming_requirement, plan.modules.as_ref())?;
    add_module_buffering_reasons(plan.modules.aggregate().body_access, &mut plan);
    plan.cache = inputs.cache.filter(|cache| cache.enabled).cloned();
    plan.destination_resolution = inputs.destination_resolution.cloned();
    plan.policy_context = inputs.policy_context;
    if let Some(exporter) = config
        .operational
        .telemetry
        .exporter
        .as_ref()
        .filter(|exporter| exporter.enabled)
        && exporter.capture.encrypted
    {
        plan.flags.insert(PlanFlags::CAPTURE_ENCRYPTED);
        plan.capture.encrypted = true;
    }
    if !plan.policy_context.identity_sources.is_empty() {
        plan.flags.insert(PlanFlags::IDENTITY_SOURCES);
    }
    if plan.policy_context.decision_service.is_some() {
        plan.flags.insert(PlanFlags::DECISION_SERVICE);
    }
    if plan.destination_resolution.is_some() {
        plan.flags.insert(PlanFlags::DESTINATION_INTEL);
    }
    plan.guard = inputs
        .http_guard_profile
        .map(|name| {
            config
                .operational
                .http
                .guard_profiles
                .iter()
                .find(|profile| profile.name == name)
                .map(compile_http_guard_profile)
                .ok_or_else(|| anyhow!("http_guard_profile not found: {name}"))
        })
        .transpose()?;
    if let Some(guard) = plan.guard.as_ref() {
        plan.flags.insert(PlanFlags::HTTP_GUARD);
        if guard.may_require_request_body_buffering() {
            plan.add_buffering_reason("http_guard.body");
        }
    }
    if plan.cache.is_some() {
        plan.flags.insert(PlanFlags::CACHE_LOOKUP);
        plan.flags.insert(PlanFlags::CACHE_STORE);
    }
    if let Some(capture) = inputs.capture {
        if capture.encrypted {
            plan.flags.insert(PlanFlags::CAPTURE_ENCRYPTED);
            plan.capture.encrypted = true;
        }
        if capture.plaintext.enabled {
            plan.flags.insert(PlanFlags::CAPTURE_PLAINTEXT);
            plan.capture.plaintext = Some(CompiledPlaintextCapturePlan {
                headers: capture.plaintext.headers,
                body: capture.plaintext.body,
                body_sample_bytes: capture.plaintext.body_sample_bytes,
                sample_percent: capture.plaintext.sample_percent,
                max_body_bytes: capture.plaintext.max_body_bytes,
                redact: capture.plaintext.redact.clone(),
            });
            if capture.plaintext.body.is_full() {
                if plan
                    .capture
                    .plaintext
                    .as_ref()
                    .and_then(|plaintext| plaintext.max_body_bytes)
                    .is_none()
                {
                    return Err(anyhow!(
                        "plaintext body capture requires plaintext.max_body_bytes"
                    ));
                }
                plan.flags.insert(PlanFlags::CAPTURE_BODY);
            }
        }
    }
    if inputs
        .rate_limit
        .as_ref()
        .map(|r| r.enabled)
        .unwrap_or(false)
    {
        plan.flags.insert(PlanFlags::REQUEST_BODY_OBSERVE);
    }
    plan.response_rules = inputs
        .http
        .as_ref()
        .and_then(|http| HttpResponseRuleEngine::new(http.response_rules.as_slice()).transpose())
        .transpose()?
        .map(Arc::new);
    plan.forwarded = inputs
        .http
        .and_then(|http| http.forwarded.as_ref())
        .map(compile_forwarded_policy)
        .transpose()?
        .map(Arc::new);
    plan.api_metadata = inputs
        .http
        .and_then(|http| http.api_metadata.as_ref())
        .map(compile_api_metadata)
        .transpose()?
        .map(Arc::new);
    plan.hsts = inputs
        .http
        .and_then(|http| http.hsts.as_ref())
        .map(|hsts| {
            let policy = qpx_http::hsts::HstsPolicy {
                max_age_seconds: hsts.max_age_seconds,
                include_subdomains: hsts.include_subdomains,
            };
            policy.to_header_value()?;
            Ok::<_, anyhow::Error>(policy)
        })
        .transpose()?;
    plan.cors = inputs
        .http
        .and_then(|http| http.cors.as_ref())
        .map(qpx_core::cors::CorsPolicy::compile)
        .transpose()?
        .map(Arc::new);
    if plan.cors.is_some() {
        plan.flags.insert(PlanFlags::CORS);
    }
    if let Some(client_certificate) = inputs
        .http
        .and_then(|http| http.client_certificate.as_ref())
    {
        plan.client_certificate = qpx_http::client_cert::ClientCertPolicy {
            enabled: true,
            include_chain: client_certificate.include_chain,
            reject_inbound: client_certificate.reject_inbound,
            limits: qpx_http::client_cert::ClientCertLimits::new(
                client_certificate.max_certificate_bytes,
                client_certificate.max_chain_certificates,
                client_certificate.max_field_bytes,
                client_certificate.max_total_field_bytes,
            ),
        };
    }
    plan.cookies = inputs
        .http
        .and_then(|http| http.cookies.as_ref())
        .map(|cookies| qpx_http::cookie_policy::CookieSecurityPolicy {
            require_secure: cookies.require_secure,
            require_http_only: cookies.require_http_only,
            same_site: cookies.same_site.map(|same_site| match same_site {
                qpx_core::config::CookieSameSiteConfig::Strict => {
                    qpx_http::cookie_policy::SameSite::Strict
                }
                qpx_core::config::CookieSameSiteConfig::Lax => {
                    qpx_http::cookie_policy::SameSite::Lax
                }
                qpx_core::config::CookieSameSiteConfig::None => {
                    qpx_http::cookie_policy::SameSite::None
                }
            }),
            require_partitioned: cookies.require_partitioned,
            max_field_bytes: cookies.max_field_bytes,
        });
    plan.fetch_metadata = inputs
        .http
        .and_then(|http| http.fetch_metadata.as_ref())
        .map(qpx_core::browser_policy::FetchMetadataPolicy::compile)
        .transpose()?
        .map(Arc::new);
    plan.browser_security = inputs
        .http
        .and_then(|http| http.browser_security.as_ref())
        .map(qpx_core::browser_policy::BrowserResponsePolicy::compile)
        .transpose()?
        .map(Arc::new);
    plan.reporting_collector = inputs
        .http
        .and_then(|http| http.reporting_collector.clone());
    if inputs.http.is_some_and(|http| {
        http.client_certificate.is_some()
            || http.fetch_metadata.is_some()
            || http.reporting_collector.is_some()
    }) {
        plan.flags.insert(PlanFlags::ORIGIN_REQUEST_POLICY);
    }
    plan.require_precondition = inputs.http.is_some_and(|http| http.require_precondition);
    if let Some(rules) = plan.response_rules.clone() {
        plan.flags.insert(PlanFlags::RESPONSE_RULES);
        if rules.any_rule_requires_response_body_observation()
            || rules.any_rule_requires_response_size()
            || rules.any_rule_requires_response_rpc_observation()
        {
            plan.flags.insert(PlanFlags::RESPONSE_BODY_OBSERVE);
        }
        if rules.any_rule_requires_response_body_observation() {
            plan.add_buffering_reason("response_rules.response_body");
        }
        if rules.any_rule_requires_response_size_matcher() {
            plan.add_buffering_reason("response_rules.response_size_exact_unknown");
        }
        if rules.any_rule_requires_response_rpc_observation() {
            plan.add_buffering_reason("response_rules.rpc.body");
        }
        if rules.any_rule_requires_response_request_body_observation() {
            plan.add_buffering_reason("response_rules.request_body");
        }
    }
    apply_module_flags(plan.modules.as_ref(), &mut plan.flags);
    Ok(plan)
}

fn compile_forwarded_policy(
    config: &qpx_core::config::ForwardedConfig,
) -> Result<CompiledForwardedPolicy> {
    if config.trusted_peers.is_empty() {
        return Err(anyhow!("http.forwarded.trusted_peers must not be empty"));
    }
    let trusted_peers = config
        .trusted_peers
        .iter()
        .map(|peer| {
            peer.parse::<cidr::IpCidr>().map_err(|error| {
                anyhow!("invalid http.forwarded.trusted_peers CIDR {peer}: {error}")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let by = config.by.trim();
    qpx_http::forwarded::ForwardedElement::new([("by".to_string(), by.to_string())])
        .map_err(|error| anyhow!("invalid http.forwarded.by value: {error}"))?;
    Ok(CompiledForwardedPolicy {
        trusted_peers: trusted_peers.into(),
        by: Arc::from(by),
        untrusted_chain: config.untrusted_chain,
        current_hops: Arc::new(arc_swap::ArcSwap::from_pointee(Default::default())),
    })
}

fn compile_api_metadata(
    config: &qpx_core::config::ApiMetadataConfig,
) -> Result<qpx_http::api_metadata::PreparedApiMetadata> {
    let deprecation = config
        .deprecation_unix_seconds
        .map(system_time_from_unix_seconds)
        .transpose()?;
    let sunset = config
        .sunset_unix_seconds
        .map(system_time_from_unix_seconds)
        .transpose()?;
    let links = config
        .links
        .iter()
        .map(|link| {
            let value =
                qpx_http::api_metadata::LinkValue::new(link.target.clone(), link.relation.clone())?;
            link.media_type
                .as_ref()
                .map(|media_type| value.clone().with_media_type(media_type.clone()))
                .transpose()
                .map(|with_type| with_type.unwrap_or(value))
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let metadata = qpx_http::api_metadata::ApiMetadata {
        deprecation,
        sunset,
        links,
    };
    Ok(metadata.prepare()?)
}

fn system_time_from_unix_seconds(seconds: i64) -> Result<std::time::SystemTime> {
    if seconds >= 0 {
        std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(seconds as u64))
            .ok_or_else(|| anyhow!("http.api_metadata date is outside SystemTime range"))
    } else {
        std::time::UNIX_EPOCH
            .checked_sub(std::time::Duration::from_secs(seconds.unsigned_abs()))
            .ok_or_else(|| anyhow!("http.api_metadata date is outside SystemTime range"))
    }
}

fn merge_destination_resolution_override(
    base: Option<&DestinationResolutionOverrideConfig>,
    route: Option<&DestinationResolutionOverrideConfig>,
) -> Option<DestinationResolutionOverrideConfig> {
    match (base, route) {
        (None, None) => None,
        (Some(base), None) => Some(base.clone()),
        (None, Some(route)) => Some(route.clone()),
        (Some(base), Some(route)) => Some(DestinationResolutionOverrideConfig {
            precedence: route.precedence.clone().or_else(|| base.precedence.clone()),
            conflict_mode: route.conflict_mode.or(base.conflict_mode),
            merge_mode: route.merge_mode.or(base.merge_mode),
            min_confidence: match (&base.min_confidence, &route.min_confidence) {
                (None, None) => None,
                (Some(base), None) => Some(base.clone()),
                (None, Some(route)) => Some(route.clone()),
                (Some(base), Some(route)) => {
                    Some(qpx_core::config::DestinationMinConfidenceConfig {
                        category: route.category.or(base.category),
                        reputation: route.reputation.or(base.reputation),
                        application: route.application.or(base.application),
                    })
                }
            },
        }),
    }
}

fn apply_module_flags(
    chain: &crate::http::modules::CompiledHttpModuleChain,
    flags: &mut PlanFlags,
) {
    let aggregate = chain.aggregate();
    if chain.has_request_side_modules() {
        flags.insert(PlanFlags::REQUEST_MODULES);
    }
    if chain.has_response_side_modules() {
        flags.insert(PlanFlags::RESPONSE_MODULES);
    }
    match aggregate.body_access {
        crate::http::modules::BodyAccess::HeadersOnly => {}
        crate::http::modules::BodyAccess::RequestBodyBuffered { .. } => {
            flags.insert(PlanFlags::REQUEST_BODY_OBSERVE);
        }
        crate::http::modules::BodyAccess::ResponseBodyBuffered { .. } => {
            flags.insert(PlanFlags::RESPONSE_BODY_OBSERVE);
        }
        crate::http::modules::BodyAccess::RequestAndResponseBodyBuffered { .. }
        | crate::http::modules::BodyAccess::Streaming => {
            flags.insert(PlanFlags::REQUEST_BODY_OBSERVE);
            flags.insert(PlanFlags::RESPONSE_BODY_OBSERVE);
        }
    }
    if chain.needs_frozen_request() {
        flags.insert(PlanFlags::FROZEN_REQUEST);
    }
}
