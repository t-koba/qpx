use anyhow::{Result, anyhow};
use cidr::IpCidr;
use std::collections::HashSet;

use crate::config::types::{
    BearerIdentitySourceConfig, DpopConfig, IdentityClaimsConfig, IdentitySourceConfig,
    IdentitySourceKind,
};
use crate::config::validate::rules::validate_header_name;

fn validate_secure_or_loopback_url(value: &str, context: &str) -> Result<()> {
    let url =
        url::Url::parse(value.trim()).map_err(|error| anyhow!("{context} is invalid: {error}"))?;
    let loopback = url.scheme() == "http"
        && match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
            None => false,
        };
    if url.scheme() != "https" && !loopback {
        return Err(anyhow!("{context} must use https or loopback http"));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(anyhow!(
            "{context} must not contain credentials or a fragment"
        ));
    }
    Ok(())
}

pub(in crate::config::validate) fn validate_identity_sources(
    identity_sources: &[IdentitySourceConfig],
) -> Result<()> {
    let mut names = HashSet::new();
    for source in identity_sources {
        if source.name.trim().is_empty() {
            return Err(anyhow!("identity_sources[].name must not be empty"));
        }
        if source.name != source.name.trim() {
            return Err(anyhow!(
                "identity_sources {} name must not have surrounding whitespace",
                source.name
            ));
        }
        if !names.insert(source.name.clone()) {
            return Err(anyhow!("duplicate identity_sources name: {}", source.name));
        }
        for cidr in &source.from.trusted_peers {
            if cidr.trim().is_empty() {
                return Err(anyhow!(
                    "identity_sources {} from.trusted_peers entries must not be empty",
                    source.name
                ));
            }
            let _: IpCidr = cidr.parse().map_err(|_| {
                anyhow!(
                    "identity_sources {} has invalid trusted peer CIDR: {}",
                    source.name,
                    cidr
                )
            })?;
        }

        match source.kind {
            IdentitySourceKind::Bearer => {
                if !source.from.trusted_peers.is_empty()
                    || source.headers.is_some()
                    || source.map.is_some()
                    || source.assertion.is_some()
                    || source.strip_from_untrusted.is_some()
                {
                    return Err(anyhow!(
                        "identity_sources {} type=bearer only supports bearer configuration",
                        source.name
                    ));
                }
                let bearer = source.bearer.as_ref().ok_or_else(|| {
                    anyhow!(
                        "identity_sources {} type=bearer requires bearer configuration",
                        source.name
                    )
                })?;
                if bearer.authority_timeout_ms == 0 {
                    return Err(anyhow!(
                        "identity_sources {} bearer.authority_timeout_ms must be positive",
                        source.name
                    ));
                }
                if let Some(dpop) = bearer.dpop.as_ref() {
                    validate_dpop_config(dpop, &source.name)?;
                }
                match &bearer.source {
                    BearerIdentitySourceConfig::Jwt {
                        issuer,
                        audience,
                        algorithms,
                        jwks_url,
                        jwks_refresh_cooldown_seconds,
                        ..
                    } => {
                        if issuer.trim().is_empty() || audience.trim().is_empty() {
                            return Err(anyhow!(
                                "identity_sources {} bearer JWT issuer and audience are required",
                                source.name
                            ));
                        }
                        if *jwks_refresh_cooldown_seconds == 0 {
                            return Err(anyhow!(
                                "identity_sources {} bearer.jwks_refresh_cooldown_seconds must be positive",
                                source.name
                            ));
                        }
                        for algorithm in algorithms {
                            if !matches!(
                                algorithm.as_str(),
                                "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA"
                            ) {
                                return Err(anyhow!(
                                    "identity_sources {} bearer JWT algorithm is unsupported: {}",
                                    source.name,
                                    algorithm
                                ));
                            }
                        }
                        validate_secure_or_loopback_url(
                            jwks_url,
                            &format!("identity_sources {} bearer.jwks_url", source.name),
                        )?;
                    }
                    BearerIdentitySourceConfig::Introspection {
                        endpoint,
                        client_id,
                        client_secret_env,
                        positive_cache_seconds,
                        negative_cache_seconds,
                        cache_max_entries,
                    } => {
                        if client_id.trim().is_empty() || client_secret_env.trim().is_empty() {
                            return Err(anyhow!(
                                "identity_sources {} introspection client credentials are required",
                                source.name
                            ));
                        }
                        if *positive_cache_seconds == 0
                            || *negative_cache_seconds == 0
                            || *cache_max_entries == 0
                        {
                            return Err(anyhow!(
                                "identity_sources {} introspection cache limits must be positive",
                                source.name
                            ));
                        }
                        validate_secure_or_loopback_url(
                            endpoint,
                            &format!(
                                "identity_sources {} bearer.introspection.endpoint",
                                source.name
                            ),
                        )?;
                    }
                }
                validate_identity_claims(&bearer.claims, &source.name, "bearer")?;
            }
            IdentitySourceKind::TrustedHeaders => {
                if source.bearer.is_some() || source.map.is_some() || source.assertion.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} type=trusted_headers contains fields for another identity source type",
                        source.name
                    ));
                }
                if source.from.trusted_peers.is_empty() {
                    return Err(anyhow!(
                        "identity_sources {} type=trusted_headers requires from.trusted_peers",
                        source.name
                    ));
                }
                let headers = source.headers.as_ref().ok_or_else(|| {
                    anyhow!(
                        "identity_sources {} type=trusted_headers requires headers",
                        source.name
                    )
                })?;
                let mut any = false;
                for header in [
                    headers.user.as_deref(),
                    headers.groups.as_deref(),
                    headers.roles.as_deref(),
                    headers.entitlements.as_deref(),
                    headers.device_id.as_deref(),
                    headers.posture.as_deref(),
                    headers.tenant.as_deref(),
                    headers.auth_strength.as_deref(),
                    headers.idp.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    any = true;
                    match header.trim().to_ascii_lowercase().as_str() {
                        "authorization"
                        | "proxy-authorization"
                        | "cookie"
                        | "host"
                        | "content-length"
                        | "transfer-encoding" => {
                            return Err(anyhow!(
                                "identity_sources {} cannot map credential or framing header {header}",
                                source.name
                            ));
                        }
                        _ => {}
                    }
                    validate_header_name(
                        header,
                        &format!("identity_sources {} headers", source.name),
                    )?;
                }
                if !any {
                    return Err(anyhow!(
                        "identity_sources {} type=trusted_headers requires at least one mapped header",
                        source.name
                    ));
                }
            }
            IdentitySourceKind::MtlsSubject => {
                if source.bearer.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} type=mtls_subject does not support bearer configuration",
                        source.name
                    ));
                }
                if source.assertion.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} type=mtls_subject does not support assertion configuration",
                        source.name
                    ));
                }
                if source.strip_from_untrusted.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} strip_from_untrusted applies only to trusted_headers",
                        source.name
                    ));
                }
                #[cfg(not(feature = "tls-rustls"))]
                {
                    return Err(anyhow!(
                        "identity_sources {} type=mtls_subject requires tls-rustls build support",
                        source.name
                    ));
                }
                #[cfg(feature = "tls-rustls")]
                {
                    if !source.from.trusted_peers.is_empty() {
                        return Err(anyhow!(
                            "identity_sources {} type=mtls_subject does not support from.trusted_peers",
                            source.name
                        ));
                    }
                    if source.headers.is_some() {
                        return Err(anyhow!(
                            "identity_sources {} type=mtls_subject does not support headers",
                            source.name
                        ));
                    }
                    let map = source.map.as_ref().ok_or_else(|| {
                        anyhow!(
                            "identity_sources {} type=mtls_subject requires map",
                            source.name
                        )
                    })?;
                    if let Some(prefix) = map.user_from_san_uri_prefix.as_deref()
                        && prefix.trim().is_empty()
                    {
                        return Err(anyhow!(
                            "identity_sources {} map.user_from_san_uri_prefix must not be empty when set",
                            source.name
                        ));
                    }
                    if let Some(auth_strength) = map.auth_strength.as_deref()
                        && auth_strength.trim().is_empty()
                    {
                        return Err(anyhow!(
                            "identity_sources {} map.auth_strength must not be empty when set",
                            source.name
                        ));
                    }
                    if let Some(idp) = map.idp.as_deref()
                        && idp.trim().is_empty()
                    {
                        return Err(anyhow!(
                            "identity_sources {} map.idp must not be empty when set",
                            source.name
                        ));
                    }
                    if map.user_from_san_uri_prefix.is_none()
                        && !map.user_from_subject_cn
                        && map.auth_strength.is_none()
                        && map.idp.is_none()
                    {
                        return Err(anyhow!(
                            "identity_sources {} type=mtls_subject must configure at least one map output",
                            source.name
                        ));
                    }
                }
            }
            IdentitySourceKind::SignedAssertion => {
                if source.bearer.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} type=signed_assertion does not support bearer configuration",
                        source.name
                    ));
                }
                if !source.from.trusted_peers.is_empty() {
                    return Err(anyhow!(
                        "identity_sources {} type=signed_assertion does not support from.trusted_peers",
                        source.name
                    ));
                }
                if source.headers.is_some() || source.map.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} type=signed_assertion must use assertion config instead of headers/map",
                        source.name
                    ));
                }
                if source.strip_from_untrusted.is_some() {
                    return Err(anyhow!(
                        "identity_sources {} type=signed_assertion does not support strip_from_untrusted",
                        source.name
                    ));
                }
                let assertion = source.assertion.as_ref().ok_or_else(|| {
                    anyhow!(
                        "identity_sources {} type=signed_assertion requires assertion",
                        source.name
                    )
                })?;
                validate_header_name(
                    &assertion.header,
                    &format!("identity_sources {} assertion.header", source.name),
                )?;
                if let Some(prefix) = assertion.prefix.as_deref()
                    && prefix.trim().is_empty()
                {
                    return Err(anyhow!(
                        "identity_sources {} assertion.prefix must not be empty when set",
                        source.name
                    ));
                }
                if let Some(issuer) = assertion.issuer.as_deref()
                    && issuer.trim().is_empty()
                {
                    return Err(anyhow!(
                        "identity_sources {} assertion.issuer must not be empty when set",
                        source.name
                    ));
                }
                if let Some(audience) = assertion.audience.as_deref()
                    && audience.trim().is_empty()
                {
                    return Err(anyhow!(
                        "identity_sources {} assertion.audience must not be empty when set",
                        source.name
                    ));
                }
                let has_secret = assertion
                    .secret_env
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|value| !value.is_empty());
                let has_public_key = assertion
                    .public_key_env
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|value| !value.is_empty());
                if !has_secret && !has_public_key {
                    return Err(anyhow!(
                        "identity_sources {} type=signed_assertion requires assertion.secret_env or assertion.public_key_env",
                        source.name
                    ));
                }
                let algorithms = if assertion.algorithms.is_empty() {
                    let mut derived = Vec::new();
                    if has_secret {
                        derived.push("HS256".to_string());
                    }
                    if has_public_key {
                        derived.extend(
                            ["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"]
                                .into_iter()
                                .map(str::to_string),
                        );
                    }
                    derived
                } else {
                    assertion.algorithms.clone()
                };
                let mut needs_secret = false;
                let mut needs_public_key = false;
                for algorithm in &algorithms {
                    match algorithm.as_str() {
                        "HS256" | "HS384" | "HS512" => needs_secret = true,
                        "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA" => {
                            needs_public_key = true;
                        }
                        _ => {
                            return Err(anyhow!(
                                "identity_sources {} assertion.algorithms has unsupported algorithm: {}",
                                source.name,
                                algorithm
                            ));
                        }
                    }
                }
                if needs_secret && !has_secret {
                    return Err(anyhow!(
                        "identity_sources {} signed_assertion HMAC algorithms require assertion.secret_env",
                        source.name
                    ));
                }
                if needs_public_key && !has_public_key {
                    return Err(anyhow!(
                        "identity_sources {} signed_assertion public-key algorithms require assertion.public_key_env",
                        source.name
                    ));
                }
                validate_identity_claims(&assertion.claims, &source.name, "assertion")?;
            }
        }
    }
    Ok(())
}

fn validate_identity_claims(
    claims: &IdentityClaimsConfig,
    source_name: &str,
    label: &str,
) -> Result<()> {
    if let Some(separator) = claims.groups_separator.as_deref()
        && separator.is_empty()
    {
        return Err(anyhow!(
            "identity_sources {source_name} {label}.claims.groups_separator must not be empty when set"
        ));
    }
    let mut any = claims.user_from_sub;
    for (claim_label, claim) in [
        ("user", claims.user.as_deref()),
        ("groups", claims.groups.as_deref()),
        ("roles", claims.roles.as_deref()),
        ("entitlements", claims.entitlements.as_deref()),
        ("device_id", claims.device_id.as_deref()),
        ("posture", claims.posture.as_deref()),
        ("tenant", claims.tenant.as_deref()),
        ("auth_strength", claims.auth_strength.as_deref()),
        ("idp", claims.idp.as_deref()),
    ] {
        if let Some(claim) = claim {
            if claim.trim().is_empty() {
                return Err(anyhow!(
                    "identity_sources {source_name} {label}.claims.{claim_label} must not be empty when set"
                ));
            }
            any = true;
        }
    }
    if !any {
        return Err(anyhow!(
            "identity_sources {source_name} {label} requires at least one claim mapping"
        ));
    }
    Ok(())
}

fn validate_dpop_config(config: &DpopConfig, source_name: &str) -> Result<()> {
    if config.max_age_seconds == 0 {
        return Err(anyhow!(
            "identity_sources {} bearer.dpop.max_age_seconds must be greater than zero",
            source_name
        ));
    }
    if config.replay_cache_capacity == 0 {
        return Err(anyhow!(
            "identity_sources {} bearer.dpop.replay_cache_capacity must be greater than zero",
            source_name
        ));
    }
    if let Some(nonce) = config.nonce.as_deref()
        && (nonce.is_empty()
            || nonce.len() > 512
            || !nonce.is_ascii()
            || nonce.chars().any(char::is_control))
    {
        return Err(anyhow!(
            "identity_sources {} bearer.dpop.nonce must be 1..512 ASCII non-control characters",
            source_name
        ));
    }
    let mut algorithms = HashSet::new();
    for algorithm in &config.algorithms {
        let normalized = algorithm.trim();
        if !algorithms.insert(normalized.to_string()) {
            return Err(anyhow!(
                "identity_sources {} bearer.dpop.algorithms contains duplicate {}",
                source_name,
                algorithm
            ));
        }
        if !matches!(
            normalized,
            "ES256" | "ES384" | "RS256" | "RS384" | "RS512" | "EdDSA"
        ) {
            return Err(anyhow!(
                "identity_sources {} bearer.dpop.algorithms contains unsupported algorithm: {}",
                source_name,
                algorithm
            ));
        }
    }
    if config.algorithms.is_empty() {
        return Err(anyhow!(
            "identity_sources {} bearer.dpop.algorithms must not be empty",
            source_name
        ));
    }
    Ok(())
}
