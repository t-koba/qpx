use crate::http::dispatch::ProxyKind;
use anyhow::{Result, anyhow};
use http::header::HOST;
use http::{Extensions, StatusCode};
use qpx_core::config::CachePolicyConfig;
use qpx_core::http_message::{HeaderTransferPatch, OrdinaryHeaderName};
use std::net::IpAddr;

use super::views::FrozenRequestSnapshot;
use qpx_core::http_message::Request as OwnerRequest;
use qpx_http::body::Body;

#[derive(Debug)]
pub(crate) struct HttpModuleSessionInit<'a> {
    pub(crate) proxy_kind: ProxyKind,
    pub(crate) proxy_name: &'a str,
    pub(crate) scope_name: &'a str,
    pub(crate) route_name: Option<&'a str>,
    pub(crate) remote_ip: IpAddr,
    pub(crate) sni: Option<&'a str>,
    pub(crate) identity_user: Option<&'a str>,
    pub(crate) cache_policy: Option<CachePolicyConfig>,
    pub(crate) cache_default_scheme: Option<&'a str>,
}

pub(super) struct HttpModuleSession {
    pub(super) proxy_kind: ProxyKind,
    pub(super) proxy_name: String,
    pub(super) scope_name: String,
    pub(super) route_name: Option<String>,
    pub(super) remote_ip: IpAddr,
    pub(super) sni: Option<String>,
    pub(super) identity_user: Option<String>,
    pub(super) request: Option<FrozenRequestSnapshot>,
    pub(super) response_status: Option<StatusCode>,
    pub(super) cache_policy: Option<CachePolicyConfig>,
    pub(super) cache_default_scheme: Option<String>,
    pub(super) pending_response_headers: Vec<HeaderTransferPatch>,
    pub(super) extensions: Extensions,
}

impl HttpModuleSession {
    pub(super) fn new(init: HttpModuleSessionInit<'_>) -> Self {
        Self {
            proxy_kind: init.proxy_kind,
            proxy_name: init.proxy_name.to_string(),
            scope_name: init.scope_name.to_string(),
            route_name: init.route_name.map(str::to_string),
            remote_ip: init.remote_ip,
            sni: init.sni.map(str::to_string),
            identity_user: init.identity_user.map(str::to_string),
            request: None,
            response_status: None,
            cache_policy: init.cache_policy,
            cache_default_scheme: init.cache_default_scheme.map(str::to_string),
            pending_response_headers: Vec::new(),
            extensions: Extensions::new(),
        }
    }
}

// Routing/policy already selected this authority before module execution. Keep
// this separate from the mutable frozen-request view used by later hooks.
pub(super) struct ModuleRequestAuthority {
    authority: Option<String>,
    scheme: String,
}

impl ModuleRequestAuthority {
    pub(super) fn from_request(req: &OwnerRequest<Body>, default_scheme: Option<&str>) -> Self {
        let authority = req
            .uri()
            .authority()
            .map(|value| value.as_str().to_owned())
            .or_else(|| {
                req.headers()
                    .get(&OrdinaryHeaderName::try_from(HOST).ok()?)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            });
        Self::new(
            authority,
            req.uri().scheme_str().or(default_scheme).unwrap_or("http"),
        )
    }

    pub(super) fn new(authority: Option<String>, scheme: &str) -> Self {
        Self {
            authority,
            scheme: scheme.to_ascii_lowercase(),
        }
    }

    fn default_port(scheme: &str) -> Option<u16> {
        if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
            Some(443)
        } else if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
            Some(80)
        } else if scheme.eq_ignore_ascii_case("ftp") {
            Some(21)
        } else {
            None
        }
    }

    pub(super) fn check(&self, uri: &http::Uri, label: &str, stage: &str) -> Result<()> {
        // Origin-form carries no replacement authority: forwarding uses the
        // previously selected target (including absolute-form reconstruction).
        let Some(authority) = uri.authority() else {
            return Ok(());
        };
        let candidate_scheme = uri.scheme_str().unwrap_or(&self.scheme);
        let unchanged = self.authority.as_deref().is_some_and(|original| {
            if self.scheme.eq_ignore_ascii_case(candidate_scheme)
                && original.eq_ignore_ascii_case(authority.as_str())
            {
                return true;
            }
            let parse = |value, scheme| {
                qpx_http::protocol::address::parse_authority_host_port_with_default(
                    value,
                    Self::default_port(scheme),
                )
            };
            let before = parse(original, &self.scheme);
            before.is_some() && before == parse(authority.as_str(), candidate_scheme)
        });
        if !unchanged {
            return Err(anyhow!(
                "http module {label} {stage} failed: request URI authority changed"
            ));
        }
        Ok(())
    }
}
