//! Typed browser-facing HTTP policy parsing and response application.
//!
//! The web platform defines a number of security policies outside the HTTP
//! core specifications.  Treating those fields as arbitrary strings is
//! unsafe: a typo can silently weaken a policy and duplicate fields can make
//! user-agent processing differ from the operator's intent.  This module
//! therefore parses each policy before it reaches a response and applies the
//! compiled value authoritatively, removing upstream copies first.

use crate::http_message::{OrdinaryHeaderMut, OrdinaryHeaderName};
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use thiserror::Error;
use url::Url;

mod client_hints;
mod cross_origin;
mod csp;
mod fetch_metadata;
mod permissions;
mod referrer;
mod response_headers;
#[cfg(test)]
mod tests;

pub use client_hints::*;
pub use cross_origin::*;
pub use csp::*;
pub use fetch_metadata::*;
pub use permissions::*;
pub use referrer::*;
pub use response_headers::*;

const SEC_FETCH_SITE: &str = "sec-fetch-site";
const SEC_FETCH_MODE: &str = "sec-fetch-mode";
const SEC_FETCH_DEST: &str = "sec-fetch-dest";
const SEC_FETCH_USER: &str = "sec-fetch-user";

const CONTENT_SECURITY_POLICY: &str = "content-security-policy";
const CONTENT_SECURITY_POLICY_REPORT_ONLY: &str = "content-security-policy-report-only";
const REFERRER_POLICY: &str = "referrer-policy";
const PERMISSIONS_POLICY: &str = "permissions-policy";
const PERMISSIONS_POLICY_REPORT_ONLY: &str = "permissions-policy-report-only";
const CROSS_ORIGIN_OPENER_POLICY: &str = "cross-origin-opener-policy";
const CROSS_ORIGIN_OPENER_POLICY_REPORT_ONLY: &str = "cross-origin-opener-policy-report-only";
const CROSS_ORIGIN_EMBEDDER_POLICY: &str = "cross-origin-embedder-policy";
const CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_ONLY: &str = "cross-origin-embedder-policy-report-only";
const CROSS_ORIGIN_RESOURCE_POLICY: &str = "cross-origin-resource-policy";
const X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";
const ORIGIN_AGENT_CLUSTER: &str = "origin-agent-cluster";
const CLEAR_SITE_DATA: &str = "clear-site-data";
const REPORTING_ENDPOINTS: &str = "reporting-endpoints";
const TIMING_ALLOW_ORIGIN: &str = "timing-allow-origin";
const ACCEPT_CH: &str = "accept-ch";
const CRITICAL_CH: &str = "critical-ch";

/// A parsing or validation failure in a browser policy.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum BrowserPolicyError {
    /// A field value does not satisfy the field's grammar.
    #[error("invalid {field}: {detail}")]
    Invalid {
        /// The HTTP field or policy component.
        field: &'static str,
        /// A concise parser diagnostic.
        detail: String,
    },
    /// A singleton field or directive appeared more than once.
    #[error("duplicate {field}: {value}")]
    Duplicate {
        /// The HTTP field or policy component.
        field: &'static str,
        /// The duplicated value.
        value: String,
    },
    /// Two configured policies cannot be applied coherently.
    #[error("inconsistent browser policy: {detail}")]
    Inconsistent {
        /// A description of the conflicting policies.
        detail: String,
    },
}

type Result<T> = std::result::Result<T, BrowserPolicyError>;

fn invalid(field: &'static str, detail: impl Into<String>) -> BrowserPolicyError {
    BrowserPolicyError::Invalid {
        field,
        detail: detail.into(),
    }
}

fn insert_header(headers: &mut impl OrdinaryHeaderMut, name: &'static str, value: &str) {
    let name = HeaderName::from_static(name);
    if let Ok(value) = HeaderValue::from_str(value)
        && let Ok(name) = OrdinaryHeaderName::try_from(name)
    {
        headers.ordinary_insert(name, value);
    }
}

fn remove_header(headers: &mut impl OrdinaryHeaderMut, name: &'static str) {
    if let Ok(name) = OrdinaryHeaderName::try_from(name) {
        headers.ordinary_remove(&name);
    }
}

fn append_vary(headers: &mut impl OrdinaryHeaderMut, field: &'static str) {
    // Collect every Vary line before replacing: insert drops all but the
    // written line, so reading only the first line deletes later upstream
    // dimensions (including `*`, which forbids reuse without revalidation).
    let Ok(vary) = OrdinaryHeaderName::try_from("vary") else {
        return;
    };
    let present = crate::http_token::value_members(headers.ordinary_values(&vary))
        .any(|member| member.eq_ignore_ascii_case(field));
    let mut tokens = crate::http_token::value_members(headers.ordinary_values(&vary))
        .filter(|member| !member.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if present {
        return;
    }
    tokens.push(field.to_string());
    insert_header(headers, "vary", tokens.join(", ").as_str());
}

fn is_ascii_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'0'..=b'9'
                    | b'a'..=b'z'
                    | b'A'..=b'Z'
                    | b'-'
                    | b'_'
                    | b'.'
            )
        })
}

fn is_sf_key(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first == b'*')
        && bytes.all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'*' | b'-' | b'.' | b'_')
        })
}

fn is_csp_base64(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut padding = 0;
    let mut payload = 0;
    for byte in value.bytes() {
        if byte == b'=' {
            padding += 1;
            if padding > 2 {
                return false;
            }
        } else {
            if padding != 0 {
                return false;
            }
            payload += 1;
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')) {
                return false;
            }
        }
    }
    payload != 0
}

fn is_csp_scheme(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn is_csp_host_source(value: &str) -> bool {
    let (authority, path) = value
        .split_once('/')
        .map_or((value, None), |(authority, path)| (authority, Some(path)));
    if authority.is_empty() || authority.starts_with('[') {
        return false;
    }
    let (host, port) = authority
        .rsplit_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    let host = host.strip_prefix("*.").unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return false;
    }
    if let Some(port) = port
        && port != "*"
        && (port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return false;
    }
    // A trailing `/` is a valid path-absolute root path, so an empty
    // remainder after the authority is allowed; forbidden bytes are not.
    path.is_none_or(|path| {
        !path
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b';' | b',' | b'"' | b'\''))
    })
}

fn is_csp_host_expression(value: &str) -> bool {
    if let Some((scheme, authority)) = value.split_once("://") {
        is_csp_scheme(scheme) && is_csp_host_source(authority)
    } else {
        is_csp_host_source(value)
    }
}

fn parse_single_header<'a>(
    headers: &'a crate::http_message::Headers,
    name: &'static str,
) -> Result<Option<&'a str>> {
    let name_key = crate::http_message::OrdinaryHeaderName::try_from(name)
        .map_err(|_| invalid(name, "field name is not an ordinary header"))?;
    let mut values = headers.get_all(&name_key);
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(BrowserPolicyError::Duplicate {
            field: name,
            value: "multiple field lines".to_string(),
        });
    }
    let value = value
        .to_str()
        .map_err(|_| invalid(name, "field value is not visible ASCII"))?
        .trim();
    if value.is_empty() {
        return Err(invalid(name, "field value must not be empty"));
    }
    Ok(Some(value))
}

fn parse_origin(value: &str, field: &'static str) -> Result<String> {
    if value == "null" {
        return Ok(value.to_string());
    }
    let url = Url::parse(value).map_err(|_| invalid(field, "origin is not an absolute URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(field, "origin must be a canonical HTTP(S) origin"));
    }
    Ok(url.origin().ascii_serialization())
}

fn parse_http_url(value: &str, field: &'static str) -> Result<String> {
    let url = Url::parse(value).map_err(|_| invalid(field, "URL is not absolute"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            field,
            "URL must be an absolute HTTP(S) URL without credentials or fragment",
        ));
    }
    Ok(url.to_string())
}

fn parse_reporting_endpoint_url(value: &str) -> Result<String> {
    if value.starts_with('/') && !value.starts_with("//") {
        if value.contains('#')
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b'"')
        {
            return Err(invalid(
                REPORTING_ENDPOINTS,
                "relative endpoint URL contains a fragment or control",
            ));
        }
        return Ok(value.to_string());
    }
    parse_http_url(value, REPORTING_ENDPOINTS)
}

fn canonical_set<T: Ord + Clone + fmt::Debug>(
    values: impl IntoIterator<Item = T>,
    field: &'static str,
) -> Result<BTreeSet<T>> {
    let mut set = BTreeSet::new();
    for value in values {
        if !set.insert(value.clone()) {
            return Err(BrowserPolicyError::Duplicate {
                field,
                value: format!("{value:?}"),
            });
        }
    }
    Ok(set)
}

/// Raw configuration for all browser-facing response policies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserResponsePolicyConfig {
    /// Content-Security-Policy value.
    #[serde(default)]
    pub content_security_policy: Option<String>,
    /// Content-Security-Policy-Report-Only value.
    #[serde(default)]
    pub content_security_policy_report_only: Option<String>,
    /// Referrer-Policy value.
    #[serde(default)]
    pub referrer_policy: Option<String>,
    /// Permissions-Policy value.
    #[serde(default)]
    pub permissions_policy: Option<String>,
    /// Permissions-Policy-Report-Only value.
    #[serde(default)]
    pub permissions_policy_report_only: Option<String>,
    /// Cross-Origin-Opener-Policy value.
    #[serde(default)]
    pub cross_origin_opener_policy: Option<String>,
    /// Cross-Origin-Opener-Policy-Report-Only value.
    #[serde(default)]
    pub cross_origin_opener_policy_report_only: Option<String>,
    /// Cross-Origin-Embedder-Policy value.
    #[serde(default)]
    pub cross_origin_embedder_policy: Option<String>,
    /// Cross-Origin-Embedder-Policy-Report-Only value.
    #[serde(default)]
    pub cross_origin_embedder_policy_report_only: Option<String>,
    /// Cross-Origin-Resource-Policy value.
    #[serde(default)]
    pub cross_origin_resource_policy: Option<String>,
    /// X-Content-Type-Options value.
    #[serde(default)]
    pub x_content_type_options: Option<String>,
    /// Origin-Agent-Cluster value.
    #[serde(default)]
    pub origin_agent_cluster: Option<String>,
    /// Clear-Site-Data value.
    #[serde(default)]
    pub clear_site_data: Option<String>,
    /// Reporting-Endpoints value.
    #[serde(default)]
    pub reporting_endpoints: Option<String>,
    /// Timing-Allow-Origin value.
    #[serde(default)]
    pub timing_allow_origin: Option<String>,
    /// Accept-CH value.
    #[serde(default)]
    pub accept_ch: Option<String>,
    /// Critical-CH value.
    #[serde(default)]
    pub critical_ch: Option<String>,
}

/// Compiled and validated browser response policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserResponsePolicy {
    content_security_policy: Option<ContentSecurityPolicy>,
    content_security_policy_report_only: Option<ContentSecurityPolicy>,
    referrer_policy: Option<ReferrerPolicy>,
    permissions_policy: Option<PermissionsPolicy>,
    permissions_policy_report_only: Option<PermissionsPolicy>,
    cross_origin_opener_policy: Option<CrossOriginOpenerPolicy>,
    cross_origin_opener_policy_report_only: Option<CrossOriginOpenerPolicy>,
    cross_origin_embedder_policy: Option<CrossOriginEmbedderPolicy>,
    cross_origin_embedder_policy_report_only: Option<CrossOriginEmbedderPolicy>,
    cross_origin_resource_policy: Option<CrossOriginResourcePolicy>,
    x_content_type_options: Option<ContentTypeOptions>,
    origin_agent_cluster: Option<OriginAgentCluster>,
    clear_site_data: Option<ClearSiteData>,
    reporting_endpoints: Option<ReportingEndpoints>,
    timing_allow_origin: Option<TimingAllowOrigin>,
    accept_ch: Option<AcceptClientHints>,
    critical_ch: Option<CriticalClientHints>,
}

impl BrowserResponsePolicy {
    /// Compiles every configured browser response policy and checks cross-field invariants.
    pub fn compile(config: &BrowserResponsePolicyConfig) -> Result<Self> {
        let policy = Self {
            content_security_policy: config
                .content_security_policy
                .as_deref()
                .map(ContentSecurityPolicy::parse)
                .transpose()?,
            content_security_policy_report_only: config
                .content_security_policy_report_only
                .as_deref()
                .map(ContentSecurityPolicy::parse)
                .transpose()?,
            referrer_policy: config
                .referrer_policy
                .as_deref()
                .map(ReferrerPolicy::parse)
                .transpose()?,
            permissions_policy: config
                .permissions_policy
                .as_deref()
                .map(PermissionsPolicy::parse)
                .transpose()?,
            permissions_policy_report_only: config
                .permissions_policy_report_only
                .as_deref()
                .map(PermissionsPolicy::parse)
                .transpose()?,
            cross_origin_opener_policy: config
                .cross_origin_opener_policy
                .as_deref()
                .map(CrossOriginOpenerPolicy::parse)
                .transpose()?,
            cross_origin_opener_policy_report_only: config
                .cross_origin_opener_policy_report_only
                .as_deref()
                .map(CrossOriginOpenerPolicy::parse)
                .transpose()?,
            cross_origin_embedder_policy: config
                .cross_origin_embedder_policy
                .as_deref()
                .map(CrossOriginEmbedderPolicy::parse)
                .transpose()?,
            cross_origin_embedder_policy_report_only: config
                .cross_origin_embedder_policy_report_only
                .as_deref()
                .map(CrossOriginEmbedderPolicy::parse)
                .transpose()?,
            cross_origin_resource_policy: config
                .cross_origin_resource_policy
                .as_deref()
                .map(CrossOriginResourcePolicy::parse)
                .transpose()?,
            x_content_type_options: config
                .x_content_type_options
                .as_deref()
                .map(ContentTypeOptions::parse)
                .transpose()?,
            origin_agent_cluster: config
                .origin_agent_cluster
                .as_deref()
                .map(OriginAgentCluster::parse)
                .transpose()?,
            clear_site_data: config
                .clear_site_data
                .as_deref()
                .map(ClearSiteData::parse)
                .transpose()?,
            reporting_endpoints: config
                .reporting_endpoints
                .as_deref()
                .map(ReportingEndpoints::parse)
                .transpose()?,
            timing_allow_origin: config
                .timing_allow_origin
                .as_deref()
                .map(TimingAllowOrigin::parse)
                .transpose()?,
            accept_ch: config
                .accept_ch
                .as_deref()
                .map(AcceptClientHints::parse)
                .transpose()?,
            critical_ch: config
                .critical_ch
                .as_deref()
                .map(CriticalClientHints::parse)
                .transpose()?,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates cross-policy invariants and returns the unchanged policy.
    pub fn validate(&self) -> Result<()> {
        if let Some(critical) = self.critical_ch.as_ref() {
            let Some(accept) = self.accept_ch.as_ref() else {
                return Err(BrowserPolicyError::Inconsistent {
                    detail: "critical_ch requires accept_ch".to_string(),
                });
            };
            if critical.names().iter().any(|name| !accept.0.contains(name)) {
                return Err(BrowserPolicyError::Inconsistent {
                    detail: "every critical client hint must be listed in accept_ch".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Applies all configured response fields after removing upstream copies.
    pub fn apply(&self, headers: &mut impl OrdinaryHeaderMut) {
        for name in MANAGED_RESPONSE_HEADERS {
            remove_header(headers, name);
        }
        if let Some(policy) = self.content_security_policy.as_ref() {
            insert_header(headers, CONTENT_SECURITY_POLICY, policy.as_str());
        }
        if let Some(policy) = self.content_security_policy_report_only.as_ref() {
            insert_header(
                headers,
                CONTENT_SECURITY_POLICY_REPORT_ONLY,
                policy.as_str(),
            );
        }
        if let Some(policy) = self.referrer_policy.as_ref() {
            insert_header(headers, REFERRER_POLICY, policy.as_str());
        }
        if let Some(policy) = self.permissions_policy.as_ref() {
            insert_header(headers, PERMISSIONS_POLICY, policy.as_str());
        }
        if let Some(policy) = self.permissions_policy_report_only.as_ref() {
            insert_header(headers, PERMISSIONS_POLICY_REPORT_ONLY, policy.as_str());
        }
        if let Some(policy) = self.cross_origin_opener_policy.as_ref() {
            insert_header(
                headers,
                CROSS_ORIGIN_OPENER_POLICY,
                policy.serialize().as_str(),
            );
        }
        if let Some(policy) = self.cross_origin_opener_policy_report_only.as_ref() {
            insert_header(
                headers,
                CROSS_ORIGIN_OPENER_POLICY_REPORT_ONLY,
                policy.serialize().as_str(),
            );
        }
        if let Some(policy) = self.cross_origin_embedder_policy.as_ref() {
            insert_header(
                headers,
                CROSS_ORIGIN_EMBEDDER_POLICY,
                policy.serialize().as_str(),
            );
        }
        if let Some(policy) = self.cross_origin_embedder_policy_report_only.as_ref() {
            insert_header(
                headers,
                CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_ONLY,
                policy.serialize().as_str(),
            );
        }
        if let Some(policy) = self.cross_origin_resource_policy.as_ref() {
            insert_header(
                headers,
                CROSS_ORIGIN_RESOURCE_POLICY,
                policy.value().to_string().as_str(),
            );
        }
        if self.x_content_type_options.is_some() {
            insert_header(headers, X_CONTENT_TYPE_OPTIONS, "nosniff");
        }
        if let Some(policy) = self.origin_agent_cluster.as_ref() {
            insert_header(
                headers,
                ORIGIN_AGENT_CLUSTER,
                if policy.enabled() { "?1" } else { "?0" },
            );
        }
        if let Some(policy) = self.clear_site_data.as_ref() {
            insert_header(headers, CLEAR_SITE_DATA, policy.as_str());
        }
        if let Some(policy) = self.reporting_endpoints.as_ref() {
            insert_header(headers, REPORTING_ENDPOINTS, policy.as_str());
        }
        if let Some(policy) = self.timing_allow_origin.as_ref() {
            insert_header(headers, TIMING_ALLOW_ORIGIN, policy.as_str().as_str());
        }
        if let Some(policy) = self.accept_ch.as_ref() {
            insert_header(headers, ACCEPT_CH, policy.as_str());
        }
        if let Some(policy) = self.critical_ch.as_ref() {
            insert_header(headers, CRITICAL_CH, policy.as_str());
        }
    }

    /// Returns the compiled Fetch-independent response policy state.
    pub fn is_empty(&self) -> bool {
        self.content_security_policy.is_none()
            && self.content_security_policy_report_only.is_none()
            && self.referrer_policy.is_none()
            && self.permissions_policy.is_none()
            && self.permissions_policy_report_only.is_none()
            && self.cross_origin_opener_policy.is_none()
            && self.cross_origin_opener_policy_report_only.is_none()
            && self.cross_origin_embedder_policy.is_none()
            && self.cross_origin_embedder_policy_report_only.is_none()
            && self.cross_origin_resource_policy.is_none()
            && self.x_content_type_options.is_none()
            && self.origin_agent_cluster.is_none()
            && self.clear_site_data.is_none()
            && self.reporting_endpoints.is_none()
            && self.timing_allow_origin.is_none()
            && self.accept_ch.is_none()
            && self.critical_ch.is_none()
    }
}

const MANAGED_RESPONSE_HEADERS: [&str; 17] = [
    CONTENT_SECURITY_POLICY,
    CONTENT_SECURITY_POLICY_REPORT_ONLY,
    REFERRER_POLICY,
    PERMISSIONS_POLICY,
    PERMISSIONS_POLICY_REPORT_ONLY,
    CROSS_ORIGIN_OPENER_POLICY,
    CROSS_ORIGIN_OPENER_POLICY_REPORT_ONLY,
    CROSS_ORIGIN_EMBEDDER_POLICY,
    CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_ONLY,
    CROSS_ORIGIN_RESOURCE_POLICY,
    X_CONTENT_TYPE_OPTIONS,
    ORIGIN_AGENT_CLUSTER,
    CLEAR_SITE_DATA,
    REPORTING_ENDPOINTS,
    TIMING_ALLOW_ORIGIN,
    ACCEPT_CH,
    CRITICAL_CH,
];
