use crate::reverse::router::normalize_host_for_match;
use anyhow::{Result, anyhow};
use globset::GlobSet;
use qpx_core::config::ReverseEdgeConfig;
use qpx_core::http_message::{OrdinaryHeaderName, Request};
use qpx_core::text_pattern::build_globset;
use qpx_http::body::Body;

#[derive(Clone)]
pub(crate) struct ReverseTlsHostPolicy {
    enforce_sni_host_match: bool,
    exception_globs: Option<GlobSet>,
}

impl ReverseTlsHostPolicy {
    pub(in crate::reverse) fn from_config(reverse: &ReverseEdgeConfig) -> Result<Self> {
        let exception_globs = build_globset(&reverse.sni_host_exceptions)?;
        Ok(Self {
            enforce_sni_host_match: reverse.enforce_sni_host_match,
            exception_globs,
        })
    }

    pub(in crate::reverse) fn validate_request(
        &self,
        req: &Request<Body>,
        tls_sni: Option<&str>,
        tls_terminated: bool,
    ) -> Result<()> {
        if !self.enforce_sni_host_match {
            return Ok(());
        }
        if !tls_terminated {
            return Ok(());
        }

        let Some(host) = request_host(req) else {
            return Ok(());
        };
        let Some(sni_raw) = tls_sni else {
            return Err(anyhow!("missing TLS SNI"));
        };
        let sni = normalize_host_for_match(sni_raw);
        if sni.is_empty() {
            return Err(anyhow!("missing TLS SNI"));
        }

        if host == sni {
            return Ok(());
        }
        if self
            .exception_globs
            .as_ref()
            .map(|set| set.is_match(host.as_str()) && set.is_match(sni.as_str()))
            .unwrap_or(false)
        {
            return Ok(());
        }

        Err(anyhow!("SNI/Host mismatch"))
    }
}

fn request_host(req: &Request<Body>) -> Option<String> {
    req.headers()
        .get(&OrdinaryHeaderName::try_from(http::header::HOST).expect("ordinary header"))
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .map(normalize_host_for_match)
        .filter(|h| !h.is_empty())
}

#[cfg(test)]
mod tests;
