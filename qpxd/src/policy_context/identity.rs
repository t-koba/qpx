use crate::http::protocol::base_fields::BaseRequestFields;
use crate::runtime::RuntimeState;
use crate::runtime::auth::AuthenticatedUser;
use anyhow::{Result, anyhow};
use qpx_core::config::{
    IdentitySourceConfig, IdentitySourceHeadersConfig, IdentitySourceKind, MtlsIdentityMapConfig,
    PolicyContextConfig,
};
use qpx_core::http_message::{Headers, OrdinaryHeaderName};
use qpx_observability::access_log::RequestLogContext;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use super::bearer::CompiledBearerIdentity;
use super::signed_assertion::CompiledSignedAssertion;

#[cfg(feature = "tls-rustls")]
use x509_parser::certificate::X509Certificate;
#[cfg(feature = "tls-rustls")]
use x509_parser::extensions::GeneralName;
#[cfg(feature = "tls-rustls")]
use x509_parser::prelude::FromDer;

#[derive(Debug, Clone, Default)]
pub(crate) struct EffectivePolicyContext {
    pub(crate) identity_sources: Vec<String>,
    pub(crate) decision_service: Option<String>,
}

impl EffectivePolicyContext {
    pub(crate) fn from_single(policy: Option<&PolicyContextConfig>) -> Self {
        Self::merged(None, policy)
    }

    pub(crate) fn merged(
        base: Option<&PolicyContextConfig>,
        overlay: Option<&PolicyContextConfig>,
    ) -> Self {
        let mut identity_sources = Vec::new();
        let mut seen = HashSet::new();
        for policy in [base, overlay].into_iter().flatten() {
            for source in &policy.identity_sources {
                if seen.insert(source.clone()) {
                    identity_sources.push(source.clone());
                }
            }
        }
        let decision_service = overlay
            .and_then(|policy| policy.decision_service.clone())
            .or_else(|| base.and_then(|policy| policy.decision_service.clone()));
        Self {
            identity_sources,
            decision_service,
        }
    }
}

/// Request facts required to validate an RFC 9449 proof of possession.
#[derive(Debug, Clone)]
pub(crate) struct IdentityRequestContext {
    pub(crate) method: String,
    pub(crate) request_uri: String,
}

impl IdentityRequestContext {
    pub(crate) fn new(method: impl Into<String>, request_uri: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            request_uri: request_uri.into(),
        }
    }

    pub(crate) fn from_request_parts(
        method: &str,
        uri: &http::Uri,
        headers: &Headers,
        default_scheme: &str,
    ) -> Option<Self> {
        let request_uri = if uri.scheme().is_some() {
            uri.to_string()
        } else {
            let host = OrdinaryHeaderName::try_from(http::header::HOST)
                .ok()
                .and_then(|name| headers.get(&name))
                .and_then(|value| value.to_str().ok());
            let authority = uri.authority().map(|value| value.as_str()).or(host)?;
            let path = uri
                .path_and_query()
                .map(|value| value.as_str())
                .unwrap_or("/");
            format!("{default_scheme}://{authority}{path}")
        };
        Some(Self::new(method, request_uri))
    }

    pub(crate) fn from_base(base: &BaseRequestFields, default_scheme: &str) -> Option<Self> {
        let request_uri = if base.uri.scheme().is_some() {
            base.uri.to_string()
        } else {
            let authority = base.authority()?;
            let path = base.request_uri();
            let path = if path.is_empty() { "/" } else { path };
            format!("{default_scheme}://{authority}{path}")
        };
        Some(Self::new(base.method.as_str(), request_uri))
    }
}

/// Identity data qpx can report after its optional local Basic check and
/// configured trusted-header, verified client-certificate, external Bearer, or
/// signed-assertion mapping. Other identity validation and policy decisions
/// belong to qid.
#[derive(Debug, Clone, Default)]
pub(crate) struct ResolvedIdentity {
    pub(crate) user: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) roles: Vec<String>,
    pub(crate) entitlements: Vec<String>,
    pub(crate) device_id: Option<String>,
    pub(crate) posture: Vec<String>,
    pub(crate) tenant: Option<String>,
    pub(crate) auth_strength: Option<String>,
    pub(crate) idp: Option<String>,
    pub(crate) identity_source: Option<String>,
}

impl ResolvedIdentity {
    fn merge(&mut self, other: ResolvedIdentity) {
        if self.user.is_none() {
            self.user = other.user;
        }
        if self.device_id.is_none() {
            self.device_id = other.device_id;
        }
        if self.tenant.is_none() {
            self.tenant = other.tenant;
        }
        if self.auth_strength.is_none() {
            self.auth_strength = other.auth_strength;
        }
        if self.idp.is_none() {
            self.idp = other.idp;
        }
        extend_unique(&mut self.groups, other.groups);
        extend_unique(&mut self.roles, other.roles);
        extend_unique(&mut self.entitlements, other.entitlements);
        extend_unique(&mut self.posture, other.posture);
        self.identity_source =
            merge_identity_source_labels(self.identity_source.take(), other.identity_source);
    }

    pub(crate) fn supplement_builtin_auth(&mut self, user: Option<&AuthenticatedUser>) {
        let Some(user) = user else {
            return;
        };
        if self.user.is_none() {
            self.user = Some(user.username.clone());
        }
        if self.idp.is_none() && user.provider != "none" {
            self.idp = Some(user.provider.clone());
        }
        for group in &user.groups {
            if !self.groups.iter().any(|existing| existing == group) {
                self.groups.push(group.clone());
            }
        }
    }

    pub(crate) fn to_log_context(
        &self,
        matched_rule: Option<&str>,
        matched_route: Option<&str>,
        decision_service_policy_id: Option<&str>,
    ) -> RequestLogContext {
        RequestLogContext {
            subject: self.user.clone(),
            groups: self.groups.clone(),
            device_id: self.device_id.clone(),
            posture: self.posture.clone(),
            tenant: self.tenant.clone(),
            auth_strength: self.auth_strength.clone(),
            idp: self.idp.clone(),
            identity_source: self.identity_source.clone(),
            policy_tags: Vec::new(),
            decision_service_policy_id: decision_service_policy_id.map(str::to_string),
            matched_rule: matched_rule.map(str::to_string),
            matched_route: matched_route.map(str::to_string),
            destination_trace: None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct CompiledIdentitySource {
    kind: CompiledIdentitySourceKind,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledHeaderSanitization {
    name: OrdinaryHeaderName,
    trusted_peers: Vec<cidr::IpCidr>,
    preserve_for_all_peers: bool,
}

#[derive(Debug)]
enum CompiledIdentitySourceKind {
    Bearer(Box<CompiledBearerIdentity>),
    TrustedHeaders(Box<CompiledTrustedHeaders>),
    MtlsSubject(CompiledMtlsIdentityMap),
    SignedAssertion(Box<CompiledSignedAssertion>),
}

#[derive(Debug, Clone)]
struct CompiledTrustedHeaders {
    name: String,
    trusted_peers: Vec<cidr::IpCidr>,
    headers: CompiledIdentityHeaders,
    strip_from_untrusted: bool,
}

#[derive(Debug, Clone)]
struct CompiledIdentityHeaders {
    user: Option<OrdinaryHeaderName>,
    groups: Option<OrdinaryHeaderName>,
    roles: Option<OrdinaryHeaderName>,
    entitlements: Option<OrdinaryHeaderName>,
    device_id: Option<OrdinaryHeaderName>,
    posture: Option<OrdinaryHeaderName>,
    tenant: Option<OrdinaryHeaderName>,
    auth_strength: Option<OrdinaryHeaderName>,
    idp: Option<OrdinaryHeaderName>,
}

#[derive(Debug, Clone)]
struct CompiledMtlsIdentityMap {
    name: String,
    user_from_san_uri_prefix: Option<String>,
    user_from_subject_cn: bool,
    auth_strength: Option<String>,
    idp: Option<String>,
}

// Shared names are kept when any source trusts the direct peer for that header;
// identity extraction remains scoped to each selected source's own CIDRs.
pub(crate) fn compile_header_sanitization(
    sources: &HashMap<String, Arc<CompiledIdentitySource>>,
) -> Vec<CompiledHeaderSanitization> {
    let mut policies = HashMap::new();
    for source in sources.values() {
        let CompiledIdentitySourceKind::TrustedHeaders(cfg) = &source.kind else {
            continue;
        };
        for name in cfg.headers.all_names() {
            let policy =
                policies
                    .entry(name.clone())
                    .or_insert_with(|| CompiledHeaderSanitization {
                        name: name.clone(),
                        trusted_peers: Vec::new(),
                        preserve_for_all_peers: false,
                    });
            if cfg.strip_from_untrusted {
                policy
                    .trusted_peers
                    .extend(cfg.trusted_peers.iter().cloned());
            } else {
                policy.preserve_for_all_peers = true;
            }
        }
    }
    policies.into_values().collect()
}

impl CompiledIdentitySource {
    pub(crate) fn from_config(config: &IdentitySourceConfig) -> Result<Self> {
        let kind = match config.kind {
            IdentitySourceKind::Bearer => {
                let bearer = config.bearer.as_ref().ok_or_else(|| {
                    anyhow!(
                        "bearer identity source {} is missing configuration",
                        config.name
                    )
                })?;
                CompiledIdentitySourceKind::Bearer(Box::new(CompiledBearerIdentity::from_config(
                    &config.name,
                    bearer,
                )?))
            }
            IdentitySourceKind::TrustedHeaders => {
                let headers = config
                    .headers
                    .as_ref()
                    .ok_or_else(|| anyhow!("trusted_headers source requires headers"))?;
                CompiledIdentitySourceKind::TrustedHeaders(Box::new(CompiledTrustedHeaders {
                    name: config.name.clone(),
                    trusted_peers: config
                        .from
                        .trusted_peers
                        .iter()
                        .map(|raw| raw.parse())
                        .collect::<Result<Vec<cidr::IpCidr>, _>>()?,
                    headers: CompiledIdentityHeaders::from_config(headers)?,
                    strip_from_untrusted: config.strip_from_untrusted.unwrap_or(true),
                }))
            }
            IdentitySourceKind::MtlsSubject => {
                let map = config
                    .map
                    .as_ref()
                    .ok_or_else(|| anyhow!("mtls_subject source requires map"))?;
                CompiledIdentitySourceKind::MtlsSubject(CompiledMtlsIdentityMap::from_config(
                    &config.name,
                    map,
                ))
            }
            IdentitySourceKind::SignedAssertion => {
                let assertion = config
                    .assertion
                    .as_ref()
                    .ok_or_else(|| anyhow!("signed_assertion source requires assertion"))?;
                CompiledIdentitySourceKind::SignedAssertion(Box::new(
                    CompiledSignedAssertion::from_config(&config.name, assertion)?,
                ))
            }
        };
        Ok(Self { kind })
    }
}

impl CompiledIdentityHeaders {
    fn from_config(config: &IdentitySourceHeadersConfig) -> Result<Self> {
        Ok(Self {
            user: compile_optional_header_name(config.user.as_deref())?,
            groups: compile_optional_header_name(config.groups.as_deref())?,
            roles: compile_optional_header_name(config.roles.as_deref())?,
            entitlements: compile_optional_header_name(config.entitlements.as_deref())?,
            device_id: compile_optional_header_name(config.device_id.as_deref())?,
            posture: compile_optional_header_name(config.posture.as_deref())?,
            tenant: compile_optional_header_name(config.tenant.as_deref())?,
            auth_strength: compile_optional_header_name(config.auth_strength.as_deref())?,
            idp: compile_optional_header_name(config.idp.as_deref())?,
        })
    }

    fn all_names(&self) -> impl Iterator<Item = &OrdinaryHeaderName> {
        [
            self.user.as_ref(),
            self.groups.as_ref(),
            self.roles.as_ref(),
            self.entitlements.as_ref(),
            self.device_id.as_ref(),
            self.posture.as_ref(),
            self.tenant.as_ref(),
            self.auth_strength.as_ref(),
            self.idp.as_ref(),
        ]
        .into_iter()
        .flatten()
    }
}

impl CompiledMtlsIdentityMap {
    fn from_config(name: &str, map: &MtlsIdentityMapConfig) -> Self {
        Self {
            name: name.to_string(),
            user_from_san_uri_prefix: map.user_from_san_uri_prefix.clone(),
            user_from_subject_cn: map.user_from_subject_cn,
            auth_strength: map.auth_strength.clone(),
            idp: map.idp.clone(),
        }
    }
}

fn compile_optional_header_name(name: Option<&str>) -> Result<Option<OrdinaryHeaderName>> {
    name.map(|value| OrdinaryHeaderName::try_from(value.trim()).map_err(Into::into))
        .transpose()
}

fn peer_matches(peer_ip: IpAddr, trusted_peers: &[cidr::IpCidr]) -> bool {
    trusted_peers.iter().any(|cidr| cidr.contains(&peer_ip))
}

fn extract_first_header(headers: &Headers, name: Option<&OrdinaryHeaderName>) -> Option<String> {
    headers
        .get_all(name?)
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .find(|v| !v.is_empty())
        .map(str::to_owned)
}

fn extract_list_header(headers: &Headers, name: Option<&OrdinaryHeaderName>) -> Vec<String> {
    let Some(name) = name else {
        return Vec::new();
    };
    let mut selected = Vec::new();
    for value in headers.get_all(name).filter_map(|v| v.to_str().ok()) {
        for member in value.split(',') {
            let member = member.trim();
            if !member.is_empty() && !selected.iter().any(|existing| existing == member) {
                selected.push(member.to_string());
            }
        }
    }
    selected
}

fn extend_unique(target: &mut Vec<String>, values: Vec<String>) {
    for value in values {
        if !target.iter().any(|existing| existing == &value) {
            target.push(value);
        }
    }
}

fn merge_identity_source_labels(left: Option<String>, right: Option<String>) -> Option<String> {
    match (left, right) {
        (Some(left), Some(right)) if left == right => Some(left),
        (Some(left), Some(right)) => Some(format!("{left},{right}")),
        (Some(left), None) => Some(left),
        (None, Some(right)) => Some(right),
        (None, None) => None,
    }
}

pub(crate) fn sanitize_headers_for_policy(
    state: &RuntimeState,
    policy: &EffectivePolicyContext,
    direct_peer_ip: IpAddr,
    headers: &mut Headers,
) -> Result<()> {
    if state.security.identity_sources.sources.is_empty() {
        return Ok(());
    }
    for source_name in &policy.identity_sources {
        state
            .security
            .identity_sources
            .sources
            .get(source_name)
            .ok_or_else(|| anyhow!("identity source missing at runtime: {source_name}"))?;
    }
    for policy in &state.security.identity_sources.header_sanitization {
        if !policy.preserve_for_all_peers && !peer_matches(direct_peer_ip, &policy.trusted_peers) {
            headers.remove(&policy.name);
        }
    }
    Ok(())
}

pub(crate) async fn resolve_identity(
    state: &RuntimeState,
    policy: &EffectivePolicyContext,
    direct_peer_ip: IpAddr,
    headers: Option<&Headers>,
    peer_certificates: Option<&[Vec<u8>]>,
    request: Option<&IdentityRequestContext>,
) -> Result<ResolvedIdentity> {
    let mut resolved = ResolvedIdentity::default();
    for source_name in &policy.identity_sources {
        let source = state
            .security
            .identity_sources
            .sources
            .get(source_name)
            .ok_or_else(|| anyhow!("identity source missing at runtime: {source_name}"))?;
        let extracted = match &source.kind {
            CompiledIdentitySourceKind::Bearer(cfg) => match headers {
                Some(headers) => cfg.extract(state, headers, request).await?,
                None => ResolvedIdentity::default(),
            },
            CompiledIdentitySourceKind::TrustedHeaders(cfg) => headers
                .filter(|_| peer_matches(direct_peer_ip, &cfg.trusted_peers))
                .map(|headers| cfg.extract(headers))
                .unwrap_or_default(),
            CompiledIdentitySourceKind::MtlsSubject(cfg) => {
                extract_mtls_identity(cfg, peer_certificates).unwrap_or_default()
            }
            CompiledIdentitySourceKind::SignedAssertion(cfg) => match headers {
                Some(headers) => cfg.extract(headers)?,
                None => ResolvedIdentity::default(),
            },
        };
        resolved.merge(extracted);
    }
    Ok(resolved)
}

impl CompiledTrustedHeaders {
    fn extract(&self, headers: &Headers) -> ResolvedIdentity {
        let mut identity = ResolvedIdentity {
            user: extract_first_header(headers, self.headers.user.as_ref()),
            groups: extract_list_header(headers, self.headers.groups.as_ref()),
            roles: extract_list_header(headers, self.headers.roles.as_ref()),
            entitlements: extract_list_header(headers, self.headers.entitlements.as_ref()),
            device_id: extract_first_header(headers, self.headers.device_id.as_ref()),
            posture: extract_list_header(headers, self.headers.posture.as_ref()),
            tenant: extract_first_header(headers, self.headers.tenant.as_ref()),
            auth_strength: extract_first_header(headers, self.headers.auth_strength.as_ref()),
            idp: extract_first_header(headers, self.headers.idp.as_ref()),
            ..ResolvedIdentity::default()
        };
        if identity.user.is_some()
            || !identity.groups.is_empty()
            || !identity.roles.is_empty()
            || !identity.entitlements.is_empty()
            || identity.device_id.is_some()
            || !identity.posture.is_empty()
            || identity.tenant.is_some()
            || identity.auth_strength.is_some()
            || identity.idp.is_some()
        {
            identity.identity_source = Some(self.name.clone());
        }
        identity
    }
}

#[cfg(feature = "tls-rustls")]
fn extract_mtls_identity(
    cfg: &CompiledMtlsIdentityMap,
    peer_certificates: Option<&[Vec<u8>]>,
) -> Option<ResolvedIdentity> {
    let cert = peer_certificates?.first()?;
    let (_, cert) = X509Certificate::from_der(cert).ok()?;
    let mut identity = ResolvedIdentity::default();

    if let Some(prefix) = cfg.user_from_san_uri_prefix.as_deref()
        && let Ok(Some(san)) = cert.subject_alternative_name()
    {
        for name in &san.value.general_names {
            if let GeneralName::URI(uri) = name
                && let Some(user) = uri.strip_prefix(prefix)
                && !user.is_empty()
            {
                identity.user = Some(user.to_string());
                break;
            }
        }
    }

    if identity.user.is_none()
        && cfg.user_from_subject_cn
        && let Some(cn) = cert
            .subject()
            .iter_common_name()
            .filter_map(|attr| attr.as_str().ok())
            .find(|value| !value.trim().is_empty())
    {
        identity.user = Some(cn.trim().to_string());
    }

    identity.auth_strength = cfg.auth_strength.clone();
    identity.idp = cfg.idp.clone();
    if identity.user.is_some() || identity.auth_strength.is_some() || identity.idp.is_some() {
        identity.identity_source = Some(cfg.name.clone());
        return Some(identity);
    }
    None
}

#[cfg(not(feature = "tls-rustls"))]
fn extract_mtls_identity(
    cfg: &CompiledMtlsIdentityMap,
    _peer_certificates: Option<&[Vec<u8>]>,
) -> Option<ResolvedIdentity> {
    let _ = (
        &cfg.name,
        &cfg.user_from_san_uri_prefix,
        cfg.user_from_subject_cn,
        &cfg.auth_strength,
        &cfg.idp,
    );
    None
}

#[cfg(test)]
mod tests;
