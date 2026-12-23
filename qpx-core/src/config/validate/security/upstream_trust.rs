use anyhow::{Result, anyhow};
use std::collections::HashSet;

use crate::config::types::UpstreamTlsTrustProfileConfig;
use crate::config::validate::upstreams::validate_upstream_tls_trust_config;

pub(in crate::config::validate) fn validate_upstream_trust_profiles(
    profiles: &[UpstreamTlsTrustProfileConfig],
) -> Result<HashSet<String>> {
    let mut names = HashSet::new();
    for profile in profiles {
        if profile.name.trim().is_empty() {
            return Err(anyhow!("upstream_trust_profiles[].name must not be empty"));
        }
        if !names.insert(profile.name.clone()) {
            return Err(anyhow!(
                "duplicate upstream_trust_profiles name: {}",
                profile.name
            ));
        }
        validate_upstream_tls_trust_config(
            Some(&profile.trust),
            &format!("upstream_trust_profiles {}", profile.name),
        )?;
    }
    Ok(names)
}

pub(in crate::config::validate) fn validate_upstream_trust_profile_ref(
    profile: Option<&str>,
    profiles: &HashSet<String>,
    context: &str,
) -> Result<()> {
    let Some(profile) = profile.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(());
    };
    if !profiles.contains(profile) {
        return Err(anyhow!(
            "{context} references unknown upstream_trust_profile: {profile}"
        ));
    }
    Ok(())
}
