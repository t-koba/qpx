use super::*;

pub(super) fn compile_mtls(
    config: &DecisionServiceConfig,
    trust_profiles: &HashMap<String, UpstreamTlsTrustConfig>,
) -> Result<Option<Arc<CompiledUpstreamTlsTrust>>> {
    let Some(mtls) = config.auth.mtls.as_ref() else {
        return Ok(None);
    };
    let profile_name = mtls
        .upstream_trust_profile
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "decision_service {} auth.mtls.upstream_trust_profile is required",
                config.name
            )
        })?;
    let trust = trust_profiles.get(profile_name).ok_or_else(|| {
        anyhow!(
            "decision_service {} auth.mtls references unknown upstream_trust_profile: {}",
            config.name,
            profile_name
        )
    })?;
    if trust
        .client_cert
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_none()
        || trust
            .client_key
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
    {
        return Err(anyhow!(
            "decision_service {} auth.mtls upstream_trust_profile must configure client_cert and client_key",
            config.name
        ));
    }
    CompiledUpstreamTlsTrust::from_config(Some(trust)).with_context(|| {
        format!(
            "decision_service {} failed to compile auth.mtls upstream_trust_profile {}",
            config.name, profile_name
        )
    })
}
