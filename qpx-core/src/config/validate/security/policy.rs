use anyhow::{Result, anyhow};
use std::collections::HashSet;

use crate::config::types::{
    DestinationResolutionConfig, DestinationResolutionOverrideConfig, HttpGuardProfileConfig,
    NamedSetConfig, RateLimitProfileConfig,
};
use crate::config::validate::rules::validate_rate_limit_config;

pub(in crate::config::validate) fn validate_named_sets(
    named_sets: &[NamedSetConfig],
) -> Result<()> {
    let mut names = HashSet::new();
    for set in named_sets {
        if set.name.trim().is_empty() {
            return Err(anyhow!("named_sets[].name must not be empty"));
        }
        if !names.insert(set.name.clone()) {
            return Err(anyhow!("duplicate named_sets name: {}", set.name));
        }
        if set.values.is_empty() && set.file.as_deref().unwrap_or("").trim().is_empty() {
            return Err(anyhow!(
                "named_sets {} must set at least one of values or file",
                set.name
            ));
        }
        if let Some(file) = set.file.as_deref()
            && file.trim().is_empty()
        {
            return Err(anyhow!(
                "named_sets {} file must not be empty when set",
                set.name
            ));
        }
        for value in &set.values {
            if value.trim().is_empty() {
                return Err(anyhow!(
                    "named_sets {} values entries must not be empty",
                    set.name
                ));
            }
        }
    }
    Ok(())
}

pub(in crate::config::validate) fn validate_rate_limit_profiles(
    profiles: &[RateLimitProfileConfig],
) -> Result<()> {
    let mut names = HashSet::new();
    for profile in profiles {
        if profile.name.trim().is_empty() {
            return Err(anyhow!("rate_limit_profiles[].name must not be empty"));
        }
        if !names.insert(profile.name.clone()) {
            return Err(anyhow!(
                "duplicate rate_limit_profiles name: {}",
                profile.name
            ));
        }
        validate_rate_limit_config(
            Some(&profile.limit),
            &format!("rate_limit_profiles {}", profile.name),
        )?;
    }
    Ok(())
}

pub(in crate::config::validate) fn validate_destination_resolution_config(
    config: &DestinationResolutionConfig,
) -> Result<()> {
    validate_destination_resolution_precedence(
        config.defaults.precedence.as_slice(),
        "destination_resolution.defaults.precedence",
    )?;
    validate_destination_min_confidence(
        &config.defaults.min_confidence,
        "destination_resolution.defaults.min_confidence",
    )
}

pub(in crate::config::validate) fn validate_destination_resolution_override(
    config: Option<&DestinationResolutionOverrideConfig>,
    context: &str,
) -> Result<()> {
    let Some(config) = config else {
        return Ok(());
    };
    if let Some(precedence) = config.precedence.as_ref() {
        validate_destination_resolution_precedence(
            precedence.as_slice(),
            &format!("{context}.destination_resolution.precedence"),
        )?;
    }
    if let Some(min_confidence) = config.min_confidence.as_ref() {
        validate_destination_min_confidence(
            min_confidence,
            &format!("{context}.destination_resolution.min_confidence"),
        )?;
    }
    Ok(())
}

pub(in crate::config::validate) fn validate_http_guard_profiles(
    profiles: &[HttpGuardProfileConfig],
) -> Result<HashSet<String>> {
    let mut names = HashSet::new();
    for profile in profiles {
        if profile.name.trim().is_empty() {
            return Err(anyhow!("http_guard_profiles[].name must not be empty"));
        }
        if !names.insert(profile.name.clone()) {
            return Err(anyhow!(
                "duplicate http_guard_profiles name: {}",
                profile.name
            ));
        }
        for (field, value) in [
            ("limits.header_count", profile.limits.header_count),
            ("limits.header_bytes", profile.limits.header_bytes),
            ("limits.path_bytes", profile.limits.path_bytes),
            ("limits.query_pairs", profile.limits.query_pairs),
            ("limits.query_key_bytes", profile.limits.query_key_bytes),
            ("limits.query_value_bytes", profile.limits.query_value_bytes),
            ("limits.body_bytes", profile.limits.body_bytes),
            ("json.max_depth", profile.json.max_depth),
            ("json.max_fields", profile.json.max_fields),
            ("multipart.max_parts", profile.multipart.max_parts),
            ("multipart.max_name_bytes", profile.multipart.max_name_bytes),
            (
                "multipart.max_filename_bytes",
                profile.multipart.max_filename_bytes,
            ),
        ] {
            if matches!(value, Some(0)) {
                return Err(anyhow!(
                    "http_guard_profiles {} {} must be >= 1 when set",
                    profile.name,
                    field
                ));
            }
        }
    }
    Ok(names)
}

pub(in crate::config::validate) fn validate_http_guard_profile_ref(
    profile: Option<&str>,
    profiles: &HashSet<String>,
    context: &str,
) -> Result<()> {
    let Some(profile) = profile.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    if !profiles.contains(profile) {
        return Err(anyhow!(
            "{context} references unknown http_guard_profile: {profile}"
        ));
    }
    Ok(())
}

fn validate_destination_resolution_precedence<T>(precedence: &[T], context: &str) -> Result<()>
where
    T: std::cmp::Eq + std::hash::Hash + Copy,
{
    if precedence.is_empty() {
        return Err(anyhow!("{context} must not be empty"));
    }
    let mut seen = HashSet::new();
    for entry in precedence {
        if !seen.insert(*entry) {
            return Err(anyhow!("{context} must not contain duplicates"));
        }
    }
    Ok(())
}

fn validate_destination_min_confidence(
    min_confidence: &crate::config::types::DestinationMinConfidenceConfig,
    context: &str,
) -> Result<()> {
    for (field, value) in [
        ("category", min_confidence.category),
        ("reputation", min_confidence.reputation),
        ("application", min_confidence.application),
    ] {
        if let Some(value) = value
            && value > 100
        {
            return Err(anyhow!("{context}.{field} must be 0..=100"));
        }
    }
    Ok(())
}
