use anyhow::{Result, anyhow};
use std::collections::{HashMap, HashSet};

use super::super::types::{
    CacheBackendConfig, Config, UpstreamConfig, UpstreamDiscoveryKind, UpstreamTlsTrustConfig,
};
use super::UPSTREAM_URL_SCHEMES;
use super::rules::validate_resilience_config;
use super::security::validate_upstream_trust_profile_ref;

pub(super) fn validate_cache_backends(backends: &[CacheBackendConfig]) -> Result<HashSet<String>> {
    let mut cache_backends = HashSet::new();
    for backend in backends {
        if backend.name.trim().is_empty() {
            return Err(anyhow!("cache backend name must not be empty"));
        }
        if !cache_backends.insert(backend.name.clone()) {
            return Err(anyhow!("duplicate cache backend name: {}", backend.name));
        }
        if backend.kind != "http" && backend.kind != "redis" && backend.kind != "disk" {
            return Err(anyhow!(
                "cache backend {} has unsupported kind: {}",
                backend.name,
                backend.kind
            ));
        }
        if backend.writer_mode == super::super::types::CacheWriterMode::Shared
            && (backend.kind != "disk" || !cfg!(unix))
        {
            return Err(anyhow!(
                "cache backend {} writer_mode shared requires disk on Unix",
                backend.name
            ));
        }
        if backend.kind == "disk" {
            if backend.commit_lock_stripes == 0 {
                return Err(anyhow!(
                    "cache backend {} commit_lock_stripes must be > 0",
                    backend.name
                ));
            }
            let Some(path) = backend
                .path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            else {
                return Err(anyhow!(
                    "cache backend {} path must be set for disk kind",
                    backend.name
                ));
            };
            if path.as_bytes().contains(&0) {
                return Err(anyhow!(
                    "cache backend {} path must not contain NUL bytes",
                    backend.name
                ));
            }
            if backend.max_bytes.unwrap_or(0) < 1024 * 1024 {
                return Err(anyhow!(
                    "cache backend {} max_bytes must be >= 1048576 for disk kind",
                    backend.name
                ));
            }
            if backend.sweep_interval_secs == 0 {
                return Err(anyhow!(
                    "cache backend {} sweep_interval_secs must be >= 1",
                    backend.name
                ));
            }
        } else if backend.endpoint.trim().is_empty() {
            return Err(anyhow!(
                "cache backend {} endpoint must not be empty",
                backend.name
            ));
        }
        if backend.kind == "http" {
            let url = url::Url::parse(backend.endpoint.as_str()).map_err(|e| {
                anyhow!(
                    "cache backend {} has invalid endpoint url {} ({})",
                    backend.name,
                    backend.endpoint,
                    e
                )
            })?;
            if !url.username().is_empty() || url.password().is_some() {
                return Err(anyhow!(
                    "cache backend {} endpoint must not include userinfo",
                    backend.name
                ));
            }
            let scheme = url.scheme();
            if scheme != "http" && scheme != "https" {
                return Err(anyhow!(
                    "cache backend {} has unsupported http endpoint scheme: {}",
                    backend.name,
                    scheme
                ));
            }
        }
        if backend.timeout_ms == 0 {
            return Err(anyhow!(
                "cache backend {} timeout_ms must be >= 1",
                backend.name
            ));
        }
        if backend.max_object_bytes == 0 {
            return Err(anyhow!(
                "cache backend {} max_object_bytes must be >= 1",
                backend.name
            ));
        }
    }
    Ok(cache_backends)
}

fn validate_upstream_retry_budget(upstream: &UpstreamConfig) -> Result<()> {
    if upstream
        .resilience
        .as_ref()
        .and_then(|resilience| resilience.retry.as_ref())
        .is_some_and(|retry| retry.budget.is_some())
    {
        return Err(anyhow!(
            "upstream {} resilience.retry.budget is only supported on reverse routes",
            upstream.name
        ));
    }
    Ok(())
}

pub(super) fn validate_upstream_configs(
    config: &Config,
    upstream_trust_profiles: &HashSet<String>,
) -> Result<HashMap<String, url::Url>> {
    let mut upstreams = HashMap::new();
    for upstream in &config.upstreams {
        if upstream.name.trim().is_empty() {
            return Err(anyhow!("upstream name must not be empty"));
        }
        if upstreams.contains_key(&upstream.name) {
            return Err(anyhow!("duplicate upstream name: {}", upstream.name));
        }
        if upstream.url.trim().is_empty() {
            return Err(anyhow!("upstream {} url must not be empty", upstream.name));
        }
        let url = url::Url::parse(upstream.url.as_str()).map_err(|e| {
            anyhow!(
                "upstream {} has invalid url {} ({})",
                upstream.name,
                upstream.url,
                e
            )
        })?;
        let scheme = url.scheme();
        if !UPSTREAM_URL_SCHEMES
            .iter()
            .copied()
            .any(|allowed| allowed == scheme)
        {
            return Err(anyhow!(
                "upstream {} has unsupported url scheme: {}",
                upstream.name,
                scheme
            ));
        }
        if (!url.username().is_empty() || url.password().is_some())
            && !scheme.eq_ignore_ascii_case("http")
            && !scheme.eq_ignore_ascii_case("https")
        {
            return Err(anyhow!(
                "upstream {} url includes userinfo but scheme is not http/https",
                upstream.name
            ));
        }
        if let Some(discovery) = upstream.discovery.as_ref() {
            if let Some(servers) = &discovery.nameservers
                && (servers.is_empty()
                    || servers.iter().any(|s| {
                        let ip = s.ip().to_canonical();
                        s.port() == 0
                            || ip.is_unspecified()
                            || ip.is_multicast()
                            || ip == std::net::Ipv4Addr::BROADCAST
                    }))
            {
                return Err(anyhow!(
                    "upstream {} discovery.nameservers requires a nonempty list of unicast IP addresses with nonzero ports",
                    upstream.name
                ));
            }
            if discovery.interval_ms == 0 {
                return Err(anyhow!(
                    "upstream {} discovery.interval_ms must be >= 1",
                    upstream.name
                ));
            }
            if discovery.min_ttl_ms == 0 {
                return Err(anyhow!(
                    "upstream {} discovery.min_ttl_ms must be >= 1",
                    upstream.name
                ));
            }
            if discovery.max_ttl_ms == 0 {
                return Err(anyhow!(
                    "upstream {} discovery.max_ttl_ms must be >= 1",
                    upstream.name
                ));
            }
            if discovery.refresh_timeout_ms == 0 {
                return Err(anyhow!(
                    "upstream {} discovery.refresh_timeout_ms must be >= 1",
                    upstream.name
                ));
            }
            if discovery.min_ttl_ms > discovery.max_ttl_ms {
                return Err(anyhow!(
                    "upstream {} discovery.min_ttl_ms must be <= discovery.max_ttl_ms",
                    upstream.name
                ));
            }
            if matches!(discovery.port, Some(0)) {
                return Err(anyhow!(
                    "upstream {} discovery.port must be >= 1 when set",
                    upstream.name
                ));
            }
            if let Some(name) = discovery.name.as_deref()
                && name.trim().is_empty()
            {
                return Err(anyhow!(
                    "upstream {} discovery.name must not be empty when set",
                    upstream.name
                ));
            }
            match discovery.kind {
                UpstreamDiscoveryKind::Dns => {}
                UpstreamDiscoveryKind::Srv => {
                    if discovery
                        .name
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                    {
                        return Err(anyhow!(
                            "upstream {} discovery.kind=srv requires discovery.name",
                            upstream.name
                        ));
                    }
                    if discovery.port.is_some() {
                        return Err(anyhow!(
                            "upstream {} discovery.kind=srv does not support discovery.port",
                            upstream.name
                        ));
                    }
                }
            }
        }
        validate_upstream_retry_budget(upstream)?;
        validate_resilience_config(
            upstream.resilience.as_ref(),
            &format!("upstream {}", upstream.name),
        )?;
        validate_upstream_trust_profile_ref(
            upstream.tls_trust_profile.as_deref(),
            upstream_trust_profiles,
            &format!("upstream {}", upstream.name),
        )?;
        validate_upstream_tls_trust_config(
            upstream.tls_trust.as_ref(),
            &format!("upstream {}", upstream.name),
        )?;
        upstreams.insert(upstream.name.clone(), url);
    }
    Ok(upstreams)
}

pub(super) fn validate_named_upstream_ref(
    upstream_ref: &str,
    upstreams: &HashMap<String, url::Url>,
    context: &str,
    allowed_schemes: &[&str],
    allow_userinfo: bool,
    allow_authority: bool,
) -> Result<()> {
    if !upstream_ref.contains("://")
        && allow_authority
        && (upstream_ref.contains(':') || upstream_ref.starts_with('['))
    {
        if !allow_userinfo && upstream_ref.contains('@') {
            return Err(anyhow!(
                "{context} upstream authority must not include userinfo"
            ));
        }
        upstream_ref.parse::<http::uri::Authority>().map_err(|_| {
            anyhow!(
                "{context} has invalid upstream authority reference: {}",
                upstream_ref
            )
        })?;
        return Ok(());
    }

    let url = if upstream_ref.contains("://") {
        url::Url::parse(upstream_ref).map_err(|e| {
            anyhow!(
                "{context} has invalid upstream URL reference: {} ({})",
                upstream_ref,
                e
            )
        })?
    } else {
        upstreams
            .get(upstream_ref)
            .cloned()
            .ok_or_else(|| anyhow!("{} references unknown upstream: {}", context, upstream_ref))?
    };

    if (!url.username().is_empty() || url.password().is_some()) && !allow_userinfo {
        return Err(anyhow!("{context} upstream URL must not include userinfo"));
    }

    let scheme = url.scheme();
    if !allowed_schemes
        .iter()
        .copied()
        .any(|allowed| allowed == scheme)
    {
        return Err(anyhow!(
            "{context} has unsupported upstream URL scheme: {}",
            scheme
        ));
    }
    Ok(())
}

pub(super) fn validate_upstream_tls_trust_config(
    config: Option<&UpstreamTlsTrustConfig>,
    context: &str,
) -> Result<()> {
    let Some(config) = config else {
        return Ok(());
    };
    super::rules::validate_pattern_list(
        config.issuer.as_slice(),
        &format!("{context} upstream_trust.issuer"),
    )?;
    super::rules::validate_pattern_list(
        config.san_dns.as_slice(),
        &format!("{context} upstream_trust.san_dns"),
    )?;
    super::rules::validate_pattern_list(
        config.san_uri.as_slice(),
        &format!("{context} upstream_trust.san_uri"),
    )?;
    match (
        config
            .client_cert
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        config
            .client_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(_), Some(_)) | (None, None) => {}
        _ => {
            return Err(anyhow!(
                "{context} upstream_trust.client_cert and client_key must be set together"
            ));
        }
    }
    for pin in &config.pin_sha256 {
        let pin = pin.trim();
        if pin.len() != 64 || !pin.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(anyhow!(
                "{context} upstream_trust.pin_sha256 entries must be 64 hex characters"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CacheWriterMode, UpstreamConfig};

    #[test]
    fn upstream_retry_budget_is_rejected() {
        let upstream: UpstreamConfig = serde_json::from_value(serde_json::json!({
            "name": "origin",
            "url": "http://127.0.0.1:8080",
            "resilience": {
                "retry": {
                    "attempts": 2,
                    "budget": { "retry_percent": 25, "burst_tokens": 2 }
                }
            }
        }))
        .expect("upstream config");
        let err = validate_upstream_retry_budget(&upstream).expect_err("budget");
        assert!(
            err.to_string().contains("only supported on reverse routes"),
            "{err}"
        );
    }

    #[test]
    fn cache_writer_mode_defaults_and_validation() {
        let cfg: CacheBackendConfig = serde_json::from_value(serde_json::json!({
            "name": "disk", "kind": "disk", "path": "cache", "max_bytes": 1048576
        }))
        .unwrap();
        assert_eq!(cfg.writer_mode, CacheWriterMode::SingleInstance);
        assert_eq!(cfg.commit_lock_stripes, 64);
        validate_cache_backends(std::slice::from_ref(&cfg)).unwrap();
        let mut shared = cfg.clone();
        shared.writer_mode = CacheWriterMode::Shared;
        assert_eq!(
            validate_cache_backends(std::slice::from_ref(&shared)).is_ok(),
            cfg!(unix)
        );
        for kind in ["http", "redis"] {
            shared.kind = kind.into();
            shared.endpoint = "http://localhost:1".into();
            assert!(
                validate_cache_backends(std::slice::from_ref(&shared))
                    .unwrap_err()
                    .to_string()
                    .contains("shared")
            );
        }
        let mut invalid = cfg;
        invalid.commit_lock_stripes = 0;
        assert!(
            validate_cache_backends(&[invalid])
                .unwrap_err()
                .to_string()
                .contains("commit_lock_stripes")
        );
        assert!(
            serde_json::from_value::<CacheBackendConfig>(serde_json::json!({
                "name": "disk", "writer_mode": "typo"
            }))
            .is_err()
        );
    }
}
