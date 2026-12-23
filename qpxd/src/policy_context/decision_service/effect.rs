use super::*;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnforceableEffect {
    pub(super) decision: String,
    #[serde(default)]
    pub(super) external_decision_id: Option<String>,
    #[serde(default)]
    pub(super) policy_id: Option<String>,
    #[serde(default)]
    pub(super) override_upstream: Option<String>,
    #[serde(default)]
    pub(super) inject_headers: Option<HeaderControl>,
    #[serde(default)]
    pub(super) local_response: Option<LocalResponseConfig>,
    #[serde(default)]
    pub(super) timeout_override_ms: Option<u64>,
    #[serde(default)]
    pub(super) cache_bypass: bool,
    #[serde(default)]
    pub(super) mirror_upstreams: Vec<String>,
    #[serde(default)]
    pub(super) rate_limit_profile: Option<String>,
    #[serde(default)]
    pub(super) force_inspect: bool,
    #[serde(default)]
    pub(super) force_tunnel: bool,
    #[serde(default)]
    pub(super) policy_tags: Vec<String>,
}

impl EnforceableEffect {
    pub(super) fn into_enforcement(
        self,
        cfg: &CompiledDecisionService,
    ) -> Result<DecisionServiceEnforcement> {
        if self.force_inspect && self.force_tunnel {
            return Err(anyhow!(
                "decision_service enforceable_effect cannot set both force_inspect and force_tunnel"
            ));
        }
        self.validate_effect_capabilities(cfg)?;
        let headers = self
            .inject_headers
            .as_ref()
            .map(|headers| {
                let headers = validate_header_constraints(headers, cfg)?;
                Ok::<Arc<CompiledHeaderControl>, anyhow::Error>(Arc::new(
                    CompiledHeaderControl::compile(&headers)?,
                ))
            })
            .transpose()?;
        let timeout_override = self
            .timeout_override_ms
            .map(|timeout_ms| Duration::from_millis(timeout_ms.max(1)));
        if let Some(timeout_ms) = self.timeout_override_ms
            && let Some(max) = cfg.constraints.max_timeout_override_ms
            && timeout_ms > max
        {
            return Err(anyhow!(
                "decision_service timeout_override_ms exceeds capability constraint"
            ));
        }
        let rate_limit_profile = self
            .rate_limit_profile
            .map(|profile| profile.trim().to_string())
            .filter(|profile| !profile.is_empty());
        let override_upstream = self
            .override_upstream
            .map(|value| validate_override_upstream(value, cfg))
            .transpose()?;
        let mirror_upstreams = normalize_string_list(self.mirror_upstreams);
        for upstream in &mirror_upstreams {
            validate_decision_service_upstream_value(upstream.clone(), "mirror_upstreams")?;
        }
        let policy_tags = normalize_string_list(self.policy_tags);
        let local_response = self
            .local_response
            .map(validate_decision_service_local_response)
            .transpose()?;
        let decision = self.decision.trim().to_ascii_lowercase();
        match decision.as_str() {
            "allow" => {
                cfg.validate_effect_allowed("allow")?;
                if !cfg.authority.can_allow {
                    return Err(anyhow!("decision_service is not authorized to allow"));
                }
                Ok(DecisionServiceEnforcement::Continue(DecisionServiceAllow {
                    external_decision_id: self.external_decision_id,
                    policy_id: self.policy_id,
                    override_upstream,
                    headers,
                    timeout_override,
                    cache_bypass: self.cache_bypass,
                    mirror_upstreams,
                    rate_limit_profile,
                    force_inspect: self.force_inspect,
                    force_tunnel: self.force_tunnel,
                    policy_tags,
                }))
            }
            "deny" => {
                cfg.validate_effect_allowed("deny")?;
                if !cfg.authority.can_deny {
                    return Err(anyhow!("decision_service is not authorized to deny"));
                }
                Ok(DecisionServiceEnforcement::Deny(DecisionServiceDeny {
                    policy_id: self.policy_id,
                    headers,
                    local_response,
                    policy_tags,
                }))
            }
            "local_response" | "challenge" => {
                cfg.validate_effect_allowed(if decision == "challenge" {
                    "challenge"
                } else {
                    "local_response"
                })?;
                if !cfg.authority.can_deny {
                    return Err(anyhow!(
                        "decision_service is not authorized to produce local responses"
                    ));
                }
                let local_response = local_response.ok_or_else(|| {
                    anyhow!("decision_service local_response decision requires local_response")
                })?;
                Ok(DecisionServiceEnforcement::Deny(DecisionServiceDeny {
                    policy_id: self.policy_id,
                    headers,
                    local_response: Some(local_response),
                    policy_tags,
                }))
            }
            other => Err(anyhow!(
                "unsupported enforceable_effect decision: {}",
                other
            )),
        }
    }

    fn validate_effect_capabilities(&self, cfg: &CompiledDecisionService) -> Result<()> {
        if self.inject_headers.is_some() {
            cfg.validate_effect_allowed("inject_headers")?;
        }
        if self.override_upstream.is_some() {
            cfg.validate_effect_allowed("override_upstream")?;
        }
        if self.timeout_override_ms.is_some() {
            cfg.validate_effect_allowed("timeout_override")?;
        }
        if self.cache_bypass {
            cfg.validate_effect_allowed("cache_bypass")?;
        }
        if !self.mirror_upstreams.is_empty() {
            cfg.validate_effect_allowed("mirror_upstreams")?;
        }
        if self.rate_limit_profile.is_some() {
            cfg.validate_effect_allowed("rate_limit_profile")?;
        }
        if self.force_inspect {
            cfg.validate_effect_allowed("force_inspect")?;
        }
        if self.force_tunnel {
            cfg.validate_effect_allowed("force_tunnel")?;
            if !cfg.authority.can_weaken_local_policy {
                return Err(anyhow!(
                    "decision_service is not authorized to weaken local policy"
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn validate_header_constraints(
    headers: &HeaderControl,
    cfg: &CompiledDecisionService,
) -> Result<HeaderControl> {
    let allowed_request = cfg
        .constraints
        .allowed_request_headers_to_add
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<HashSet<_>>();
    let allowed_response = cfg
        .constraints
        .allowed_response_headers_to_add
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<HashSet<_>>();
    for name in headers
        .request_set
        .keys()
        .chain(headers.request_add.keys())
        .chain(headers.request_remove.iter())
        .chain(
            headers
                .request_regex_replace
                .iter()
                .map(|item| &item.header),
        )
    {
        if !allowed_request.contains(&name.to_ascii_lowercase()) {
            return Err(anyhow!(
                "decision_service attempted request header mutation outside capability: {name}"
            ));
        }
    }
    for name in headers
        .response_set
        .keys()
        .chain(headers.response_add.keys())
        .chain(headers.response_remove.iter())
        .chain(
            headers
                .response_regex_replace
                .iter()
                .map(|item| &item.header),
        )
    {
        if !allowed_response.contains(&name.to_ascii_lowercase()) {
            return Err(anyhow!(
                "decision_service attempted response header mutation outside capability: {name}"
            ));
        }
    }
    Ok(headers.clone())
}

pub(super) fn validate_override_upstream(
    value: String,
    cfg: &CompiledDecisionService,
) -> Result<String> {
    let value = validate_decision_service_upstream_value(value, "override_upstream")?;
    if cfg.authority.can_override_route {
        return Ok(value);
    }
    if cfg
        .constraints
        .override_upstreams
        .iter()
        .any(|allowed| allowed == &value)
    {
        return Ok(value);
    }
    Err(anyhow!(
        "decision_service attempted override_upstream outside capability"
    ))
}

pub(super) fn is_empty_json_value(value: &Value) -> bool {
    value.is_null() || value.as_object().is_some_and(Map::is_empty)
}
