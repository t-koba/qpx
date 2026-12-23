use crate::http::dispatch::ProxyKind;
use crate::runtime::RuntimeState;
use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use http::header::HeaderName;
use http_body_util::BodyExt;
use hyper::Request;
use jsonschema::Validator;
use qpx_core::config::{
    ActionConfig, ActionKind, DecisionServiceAuthorityConfig, DecisionServiceConfig,
    DecisionServiceConstraintsConfig, DecisionServiceDriver, DecisionServiceMappingRuleConfig,
    DecisionServiceMappingTargetDocument, HeaderControl, LocalResponseConfig,
    OAuth2ClientAuthMethod, UpstreamTlsTrustConfig,
};
use qpx_core::http_content_length::declared_content_length;
use qpx_core::rules::CompiledHeaderControl;
use qpx_core::tls::CompiledUpstreamTlsTrust;
use qpx_http::body::Body;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use serde_json_path::JsonPath;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::time::{Duration, Instant, timeout};
use tracing::warn;
use url::Url;
use zeroize::Zeroizing;

use super::identity::{EffectivePolicyContext, ResolvedIdentity};
use super::util::{normalize_string_list, selected_headers_map};
use qpx_observability::access_log::RequestLogContext;

mod cache;
mod effect;
mod mapping;
mod mtls;
mod oauth;
mod request;
mod schema;
mod signature;
mod validation;

use self::cache::{DecisionServiceCache, compile_cache, decision_cache_key};
use self::effect::*;
use self::mapping::*;
use self::mtls::*;
use self::oauth::{OAuth2ClientCredentialsProvider, fetch_oauth2_client_credentials_token};
use self::request::*;
use self::schema::*;
use self::signature::{CompiledSignature, apply_http_message_signature, compile_signature};
pub(crate) use self::validation::validate_decision_service_allow_mode;
use self::validation::{
    validate_decision_service_local_response, validate_decision_service_upstream_value,
};

pub(crate) struct CompiledDecisionService {
    name: String,
    driver: DecisionServiceDriver,
    endpoint: Url,
    timeout: Duration,
    max_response_bytes: usize,
    profile_id: String,
    contract_id: Option<String>,
    selected_headers: Vec<HeaderName>,
    sensitive_headers: HashSet<HeaderName>,
    signal_extensions: Value,
    expected_auth_context: Value,
    request_mapping: Vec<CompiledMappingRule>,
    response_mapping: Vec<CompiledMappingRule>,
    remote_request_schema: Option<Validator>,
    remote_response_schema: Option<Validator>,
    remote_auth_context_schema: Option<Validator>,
    qpx_enforceable_effect_schema: Validator,
    authority: DecisionServiceAuthorityConfig,
    constraints: DecisionServiceConstraintsConfig,
    allowed_modes: HashSet<String>,
    allowed_effects: HashSet<String>,
    upstream_trust: Option<Arc<CompiledUpstreamTlsTrust>>,
    bearer_token: Option<String>,
    oauth2_client_credentials: Option<OAuth2ClientCredentialsProvider>,
    signature: Option<CompiledSignature>,
    cache: Option<Arc<DecisionServiceCache>>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DecisionServiceAllow {
    pub(crate) external_decision_id: Option<String>,
    pub(crate) policy_id: Option<String>,
    pub(crate) override_upstream: Option<String>,
    pub(crate) headers: Option<Arc<CompiledHeaderControl>>,
    pub(crate) timeout_override: Option<Duration>,
    pub(crate) cache_bypass: bool,
    pub(crate) mirror_upstreams: Vec<String>,
    pub(crate) rate_limit_profile: Option<String>,
    pub(crate) force_inspect: bool,
    pub(crate) force_tunnel: bool,
    pub(crate) policy_tags: Vec<String>,
}

impl DecisionServiceAllow {
    pub(crate) fn apply_action_overrides(&self, action: &mut ActionConfig) {
        apply_override_upstream(action, self.override_upstream.clone());
        if self.force_inspect {
            action.kind = ActionKind::Inspect;
        } else if self.force_tunnel {
            action.kind = ActionKind::Tunnel;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecisionServiceMode {
    ForwardHttp,
    ForwardConnect,
    #[cfg(feature = "mitm")]
    ForwardMitmHttp,
    ReverseHttp,
    TransparentHttp,
    TransparentTls,
    #[cfg(feature = "http3")]
    TransparentUdp,
}

impl DecisionServiceMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ForwardHttp => "forward_http",
            Self::ForwardConnect => "forward_connect",
            #[cfg(feature = "mitm")]
            Self::ForwardMitmHttp => "forward_mitm_http",
            Self::ReverseHttp => "reverse_http",
            Self::TransparentHttp => "transparent_http",
            Self::TransparentTls => "transparent_tls",
            #[cfg(feature = "http3")]
            Self::TransparentUdp => "transparent_udp",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DecisionServiceDeny {
    pub(crate) policy_id: Option<String>,
    pub(crate) headers: Option<Arc<CompiledHeaderControl>>,
    pub(crate) local_response: Option<LocalResponseConfig>,
    pub(crate) policy_tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum DecisionServiceEnforcement {
    Continue(DecisionServiceAllow),
    Deny(DecisionServiceDeny),
}

impl DecisionServiceEnforcement {
    pub(crate) fn policy_id(&self) -> Option<&str> {
        match self {
            Self::Continue(allow) => allow.policy_id.as_deref(),
            Self::Deny(deny) => deny.policy_id.as_deref(),
        }
    }

    pub(crate) fn policy_tags(&self) -> &[String] {
        match self {
            Self::Continue(allow) => &allow.policy_tags,
            Self::Deny(deny) => &deny.policy_tags,
        }
    }

    pub(crate) fn tagged_log_context(
        &self,
        identity: &ResolvedIdentity,
        matched_rule: Option<&str>,
        matched_route: Option<&str>,
    ) -> (Option<String>, RequestLogContext) {
        let policy_id = self.policy_id().map(str::to_owned);
        let mut log_context =
            identity.to_log_context(matched_rule, matched_route, policy_id.as_deref());
        log_context.policy_tags = self.policy_tags().to_vec();
        (policy_id, log_context)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DecisionServiceInput<'a> {
    pub(crate) mode: DecisionServiceMode,
    pub(crate) proxy_kind: ProxyKind,
    pub(crate) proxy_name: &'a str,
    pub(crate) scope_name: &'a str,
    pub(crate) remote_ip: IpAddr,
    pub(crate) dst_port: Option<u16>,
    pub(crate) host: Option<&'a str>,
    pub(crate) sni: Option<&'a str>,
    pub(crate) method: Option<&'a str>,
    pub(crate) path: Option<&'a str>,
    pub(crate) uri: Option<&'a str>,
    pub(crate) matched_rule: Option<&'a str>,
    pub(crate) matched_route: Option<&'a str>,
    pub(crate) action: Option<&'a ActionConfig>,
    pub(crate) headers: Option<&'a qpx_core::http_message::Headers>,
    pub(crate) identity: &'a ResolvedIdentity,
}

impl CompiledDecisionService {
    pub(crate) fn from_config(
        config: &DecisionServiceConfig,
        trust_profiles: &HashMap<String, UpstreamTlsTrustConfig>,
    ) -> Result<Self> {
        let selected_headers = config
            .pep_signal
            .selected_headers
            .iter()
            .map(|name| HeaderName::from_bytes(name.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let sensitive_headers = config
            .pep_signal
            .sensitive_headers
            .iter()
            .map(|name| HeaderName::from_bytes(name.as_bytes()))
            .collect::<std::result::Result<HashSet<_>, _>>()?;
        let remote_request_schema = load_schema_ref(
            config.schema_resolution.local_bundle.as_deref(),
            config.contract.schemas.remote.decision_request.as_ref(),
        )?
        .map(|schema| compile_schema(schema, "decision_request"))
        .transpose()?;
        let remote_response_schema = load_schema_ref(
            config.schema_resolution.local_bundle.as_deref(),
            config.contract.schemas.remote.decision_response.as_ref(),
        )?
        .map(|schema| compile_schema(schema, "decision_response"))
        .transpose()?;
        let remote_auth_context_schema = load_schema_ref(
            config.schema_resolution.local_bundle.as_deref(),
            config.contract.schemas.remote.auth_context.as_ref(),
        )?
        .map(|schema| compile_schema(schema, "auth_context"))
        .transpose()?;
        let qpx_enforceable_effect_schema = qpx_enforceable_effect_schema();
        verify_builtin_schema_ref(
            config.contract.schemas.qpx.enforceable_effect.as_ref(),
            &qpx_enforceable_effect_schema,
        )?;
        let qpx_enforceable_effect_schema =
            compile_schema(qpx_enforceable_effect_schema, "enforceable_effect")?;
        let upstream_trust = compile_mtls(config, trust_profiles)?;
        let signature = compile_signature(config)?;
        let cache = compile_cache(config)?;
        Ok(Self {
            name: config.name.clone(),
            driver: config.contract.driver,
            endpoint: Url::parse(&config.endpoint)?,
            timeout: Duration::from_millis(config.timeout_ms),
            max_response_bytes: config.max_response_bytes,
            profile_id: config.contract.profile_id.clone(),
            contract_id: config.contract.contract_id.clone(),
            selected_headers,
            sensitive_headers,
            signal_extensions: config.signal_extensions.clone(),
            expected_auth_context: config.auth.expected_auth_context.clone(),
            request_mapping: compile_mapping_rules(&config.request_mapping)?,
            response_mapping: compile_mapping_rules(&config.response_mapping)?,
            remote_request_schema,
            remote_response_schema,
            remote_auth_context_schema,
            qpx_enforceable_effect_schema,
            authority: config.capability.authority.clone(),
            constraints: config.capability.constraints.clone(),
            allowed_modes: config
                .capability
                .modes
                .iter()
                .map(|value| value.trim().to_ascii_lowercase())
                .filter(|value| !value.is_empty())
                .collect(),
            allowed_effects: config
                .capability
                .effects
                .iter()
                .map(|value| value.trim().to_ascii_lowercase())
                .filter(|value| !value.is_empty())
                .collect(),
            upstream_trust,
            bearer_token: config
                .auth
                .bearer_token_env
                .as_ref()
                .map(std::env::var)
                .transpose()
                .with_context(|| {
                    format!(
                        "decision_service {} auth.bearer_token_env could not be read",
                        config.name
                    )
                })?,
            oauth2_client_credentials: config
                .auth
                .oauth2_client_credentials
                .as_ref()
                .map(|oauth| {
                    Ok::<OAuth2ClientCredentialsProvider, anyhow::Error>(
                        OAuth2ClientCredentialsProvider {
                            endpoint: Url::parse(&oauth.token_endpoint)?,
                            client_id: oauth.client_id.clone(),
                            client_secret: oauth
                                .client_secret_env
                                .as_ref()
                                .map(std::env::var)
                                .transpose()
                                .with_context(|| {
                                    format!(
                                        "decision_service {} OAuth client secret could not be read",
                                        config.name
                                    )
                                })?
                                .map(Zeroizing::new),
                            private_key: oauth
                                .private_key_env
                                .as_ref()
                                .map(std::env::var)
                                .transpose()
                                .with_context(|| {
                                    format!(
                                        "decision_service {} OAuth private key could not be read",
                                        config.name
                                    )
                                })?
                                .map(|value| BASE64.decode(value))
                                .transpose()
                                .with_context(|| "OAuth private key must be base64 PKCS#8")?
                                .map(Zeroizing::new),
                            key_id: oauth.key_id.clone(),
                            scope: oauth.scope.clone(),
                            resource: oauth.resource.clone(),
                            client_auth_method: oauth.client_auth_method,
                            token: tokio::sync::Mutex::new(None),
                        },
                    )
                })
                .transpose()?,
            signature,
            cache,
        })
    }
}

pub(crate) async fn enforce_decision_service(
    state: &RuntimeState,
    policy: &EffectivePolicyContext,
    input: DecisionServiceInput<'_>,
) -> Result<DecisionServiceEnforcement> {
    let Some(name) = policy.decision_service.as_deref() else {
        return Ok(DecisionServiceEnforcement::Continue(
            DecisionServiceAllow::default(),
        ));
    };
    let cfg = state
        .security
        .decisions
        .services
        .get(name)
        .ok_or_else(|| anyhow!("decision_service missing at runtime: {}", name))?;

    let result = decision_service_round_trip(&state.pools, cfg, input).await;
    match result {
        Ok(enforcement) => Ok(enforcement),
        Err(err) => {
            warn!(decision_service = %name, error = ?err, "decision_service evaluation failed");
            Ok(DecisionServiceEnforcement::Deny(
                DecisionServiceDeny::default(),
            ))
        }
    }
}

async fn decision_service_round_trip(
    pools: &crate::pool::PoolRegistry,
    cfg: &CompiledDecisionService,
    input: DecisionServiceInput<'_>,
) -> Result<DecisionServiceEnforcement> {
    cfg.validate_mode(input.mode)?;
    let request_value = build_remote_decision_request(cfg, &input)?;
    let body = serde_json::to_vec(&request_value)?;
    let cache_key = cfg.cache.as_ref().map(|_| decision_cache_key(cfg, &body));
    if let (Some(cache), Some(key)) = (cfg.cache.as_ref(), cache_key.as_deref())
        && let Some(enforcement) = cache.get(key)
    {
        return Ok(enforcement);
    }
    let mut builder = Request::builder()
        .method(http::Method::POST)
        .uri(cfg.endpoint.as_str())
        .header(http::header::CONTENT_TYPE, "application/json");
    let access_token = if let Some(provider) = cfg.oauth2_client_credentials.as_ref() {
        Some(fetch_oauth2_client_credentials_token(pools, cfg, provider).await?)
    } else {
        cfg.bearer_token
            .as_ref()
            .map(|token| Zeroizing::new(token.clone()))
    };
    if let Some(token) = access_token.as_deref() {
        let mut authorization = http::HeaderValue::from_str(&format!("Bearer {token}"))?;
        authorization.set_sensitive(true);
        builder = builder.header(http::header::AUTHORIZATION, authorization);
    }
    builder = apply_http_message_signature(builder, cfg, &body)?;
    let request = builder.body(Body::from(body))?;

    let (status, body_len, raw_response) = match cfg.endpoint.scheme() {
        "http" => {
            timeout(cfg.timeout, async {
                let response = crate::http::protocol::common::request_with_shared_client(
                    request,
                    pools.direct_origin.http1_max_header_bytes(),
                )
                .await?;
                let status = response.status();
                validate_decision_service_content_length(
                    declared_content_length(response.headers()).ok().flatten(),
                    cfg.max_response_bytes,
                )?;
                let (body_len, response) = parse_decision_service_response_body(
                    response.into_body(),
                    cfg.max_response_bytes,
                )
                .await?;
                anyhow::Ok((status, body_len, response))
            })
            .await??
        }
        "https" => {
            timeout(cfg.timeout, async {
                let response = crate::upstream::origin::shared_reverse_https_request_with_trust(
                    pools,
                    qpx_core::http_message::Request::from_http(request),
                    cfg.upstream_trust.as_deref(),
                )
                .await?;
                let status = response.status();
                validate_decision_service_content_length(
                    response.headers().declared_content_length().ok().flatten(),
                    cfg.max_response_bytes,
                )?;
                let (body_len, response) = parse_decision_service_response_body(
                    response.into_head_and_body().1,
                    cfg.max_response_bytes,
                )
                .await?;
                anyhow::Ok((status, body_len, response))
            })
            .await??
        }
        other => return Err(anyhow!("unsupported decision_service scheme: {}", other)),
    };
    if !status.is_success() {
        return Err(anyhow!("decision_service returned {}", status));
    }
    super::metrics::decision_service_response_body_bytes(cfg.endpoint.scheme(), body_len);
    let enforcement = map_remote_decision_response(cfg, raw_response)?;
    if let (Some(cache), Some(key)) = (cfg.cache.as_ref(), cache_key) {
        cache.insert(key, enforcement.clone());
    }
    Ok(enforcement)
}

pub(crate) fn merge_header_controls(
    base: Option<Arc<CompiledHeaderControl>>,
    extra: Option<Arc<CompiledHeaderControl>>,
) -> Option<Arc<CompiledHeaderControl>> {
    match (base, extra) {
        (Some(base), Some(extra)) => Some(Arc::new(base.as_ref().merged(extra.as_ref()))),
        (Some(base), None) => Some(base),
        (None, Some(extra)) => Some(extra),
        (None, None) => None,
    }
}

pub(crate) fn prepare_decision_service_allow(
    mut allow: DecisionServiceAllow,
    mode: DecisionServiceMode,
    base_headers: Option<Arc<CompiledHeaderControl>>,
) -> Result<DecisionServiceAllow> {
    validate_decision_service_allow_mode(&allow, mode)?;
    allow.headers = merge_header_controls(base_headers, allow.headers);
    Ok(allow)
}

pub(crate) fn apply_override_upstream(
    action: &mut ActionConfig,
    override_upstream: Option<String>,
) {
    let Some(override_upstream) = override_upstream else {
        return;
    };
    if matches!(action.kind, ActionKind::Direct) {
        action.kind = ActionKind::Proxy;
    }
    action.upstream = Some(override_upstream);
}

#[cfg(test)]
mod tests;
