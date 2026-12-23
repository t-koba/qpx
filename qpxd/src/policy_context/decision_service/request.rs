use super::*;

pub(super) fn build_remote_decision_request(
    cfg: &CompiledDecisionService,
    input: &DecisionServiceInput<'_>,
) -> Result<Value> {
    if cfg.driver == DecisionServiceDriver::Authzen {
        return Ok(build_authzen_request(cfg, input));
    }
    let source = if mapping_rules_need_json_source(&cfg.request_mapping) {
        let pep_signal = build_pep_signal(cfg, input);
        let effect_capability = build_effect_capability(cfg, input.mode);
        Some(json!({
            "pep_signal": pep_signal,
            "effect_capability": effect_capability
        }))
    } else {
        None
    };
    let mut docs = MappingDocuments::default();
    let builtins = MappingBuiltins {
        cfg,
        input: Some(input),
        decision_response: None,
    };
    apply_mapping(&cfg.request_mapping, source.as_ref(), builtins, &mut docs)?;
    let request = docs.decision_request;
    if let Some(schema) = cfg.remote_auth_context_schema.as_ref() {
        validate_schema(schema, &docs.auth_assertions, "auth_context")?;
    }
    if !is_empty_json_value(&cfg.expected_auth_context)
        && docs.auth_assertions != cfg.expected_auth_context
    {
        return Err(anyhow!(
            "decision_service {} auth_assertions did not match expected_auth_context",
            cfg.name
        ));
    }
    if let Some(schema) = cfg.remote_request_schema.as_ref() {
        validate_schema(schema, &request, "decision_request")?;
    }
    Ok(request)
}

pub(super) fn build_authzen_request(
    cfg: &CompiledDecisionService,
    input: &DecisionServiceInput<'_>,
) -> Value {
    let resource_id = input.uri.or(input.path).or(input.host).unwrap_or("unknown");
    json!({
        "subject": {
            "type": input.identity.identity_source.as_deref().unwrap_or("identity"),
            "id": input.identity.user.as_deref().unwrap_or("anonymous"),
            "properties": {
                "issuer": input.identity.idp,
                "tenant": input.identity.tenant,
                "groups": input.identity.groups,
                "roles": input.identity.roles,
                "entitlements": input.identity.entitlements,
                "assurance": input.identity.auth_strength,
                "device_id": input.identity.device_id,
                "posture": input.identity.posture
            }
        },
        "resource": {
            "type": input.proxy_kind.as_str(),
            "id": resource_id,
            "properties": {
                "host": input.host,
                "sni": input.sni,
                "port": input.dst_port,
                "path": input.path,
                "matched_rule": input.matched_rule,
                "matched_route": input.matched_route
            }
        },
        "action": {
            "name": input.method.unwrap_or(input.mode.as_str()),
            "properties": {
                "mode": input.mode.as_str(),
                "proxy": input.proxy_name,
                "scope": input.scope_name
            }
        },
        "context": {
            "remote_ip": input.remote_ip.to_string(),
            "profile_id": cfg.profile_id,
            "contract_id": cfg.contract_id,
            "extensions": cfg.signal_extensions
        }
    })
}

impl CompiledDecisionService {
    pub(super) fn validate_mode(&self, mode: DecisionServiceMode) -> Result<()> {
        if self.allowed_modes.is_empty() || self.allowed_modes.contains(mode.as_str()) {
            return Ok(());
        }
        Err(anyhow!(
            "decision_service {} is not configured for mode {}",
            self.name,
            mode.as_str()
        ))
    }

    pub(super) fn validate_effect_allowed(&self, effect: &'static str) -> Result<()> {
        if self.allowed_effects.is_empty() && effect == "allow" {
            return Ok(());
        }
        if self.allowed_effects.contains(effect) {
            return Ok(());
        }
        Err(anyhow!(
            "decision_service {} effect {} is outside configured capability",
            self.name,
            effect
        ))
    }
}

pub(super) fn map_remote_decision_response(
    cfg: &CompiledDecisionService,
    raw_response: Value,
) -> Result<DecisionServiceEnforcement> {
    if let Some(schema) = cfg.remote_response_schema.as_ref() {
        validate_schema(schema, &raw_response, "decision_response")?;
    }
    let source = if mapping_rules_need_json_source(&cfg.response_mapping) {
        Some(json!({ "decision_response": raw_response }))
    } else {
        None
    };
    let mut docs = MappingDocuments::default();
    if cfg.driver == DecisionServiceDriver::Authzen {
        let decision = raw_response
            .get("decision")
            .and_then(Value::as_bool)
            .ok_or_else(|| anyhow!("AuthZEN response decision must be boolean"))?;
        docs.enforceable_effect["decision"] =
            Value::String(if decision { "allow" } else { "deny" }.to_string());
    }
    let builtins = MappingBuiltins {
        cfg,
        input: None,
        decision_response: Some(&raw_response),
    };
    apply_mapping(&cfg.response_mapping, source.as_ref(), builtins, &mut docs)?;
    validate_schema(
        &cfg.qpx_enforceable_effect_schema,
        &docs.enforceable_effect,
        "enforceable_effect",
    )?;
    let effect: EnforceableEffect = serde_json::from_value(docs.enforceable_effect)
        .with_context(|| "failed to parse qpx enforceable_effect")?;
    effect.into_enforcement(cfg)
}

pub(super) fn build_pep_signal(
    cfg: &CompiledDecisionService,
    input: &DecisionServiceInput<'_>,
) -> Value {
    let mut headers = selected_headers_map(input.headers, &cfg.selected_headers);
    for forbidden in ["authorization", "proxy-authorization", "cookie"] {
        headers.remove(forbidden);
    }
    for sensitive in &cfg.sensitive_headers {
        headers.remove(sensitive.as_str());
    }
    json!({
        "proxy": {
            "kind": input.proxy_kind,
            "name": input.proxy_name,
            "scope": input.scope_name,
            "matched_rule": input.matched_rule,
            "matched_route": input.matched_route,
            "action": input.action.map(|action| format!("{:?}", action.kind).to_ascii_lowercase()),
            "mode": input.mode.as_str()
        },
        "request": {
            "remote_ip": input.remote_ip.to_string(),
            "dst_port": input.dst_port,
            "host": input.host,
            "sni": input.sni,
            "method": input.method,
            "path": input.path,
            "uri": input.uri,
            "headers": headers
        },
        "identity": {
            "user": &input.identity.user,
            "groups": &input.identity.groups,
            "device_id": &input.identity.device_id,
            "posture": &input.identity.posture,
            "tenant": &input.identity.tenant,
            "auth_strength": &input.identity.auth_strength,
            "idp": &input.identity.idp,
            "source": &input.identity.identity_source
        },
        "extensions": &cfg.signal_extensions
    })
}

pub(super) fn build_effect_capability(
    cfg: &CompiledDecisionService,
    mode: DecisionServiceMode,
) -> Value {
    let driver = match cfg.driver {
        DecisionServiceDriver::Authzen => "authzen",
        DecisionServiceDriver::SchemaMappedHttp => "schema_mapped_http",
    };
    json!({
        "driver": driver,
        "profile_id": cfg.profile_id,
        "contract_id": cfg.contract_id,
        "mode": mode.as_str(),
        "phase": "request_headers_after_route",
        "authority": {
            "can_allow": cfg.authority.can_allow,
            "can_deny": cfg.authority.can_deny,
            "can_override_route": cfg.authority.can_override_route,
            "can_weaken_local_policy": cfg.authority.can_weaken_local_policy
        },
        "constraints": {
            "allowed_request_headers_to_add": &cfg.constraints.allowed_request_headers_to_add,
            "allowed_response_headers_to_add": &cfg.constraints.allowed_response_headers_to_add,
            "override_upstreams": &cfg.constraints.override_upstreams,
            "max_timeout_override_ms": cfg.constraints.max_timeout_override_ms
        }
    })
}

pub(super) fn validate_decision_service_content_length(
    length: Option<u64>,
    max_bytes: usize,
) -> Result<()> {
    let Some(len) = length else {
        return Ok(());
    };
    if len > max_bytes as u64 {
        return Err(anyhow!(
            "decision_service response body exceeds hard cap of {} bytes",
            max_bytes
        ));
    }
    Ok(())
}

pub(super) async fn parse_decision_service_response_body<B>(
    body: B,
    max_bytes: usize,
) -> Result<(usize, Value)>
where
    B: http_body::Body<Data = bytes::Bytes> + Unpin,
    B::Error: Into<qpx_http::body::BodyError>,
{
    let bytes = collect_decision_service_response_body(body, max_bytes).await?;
    let value = serde_json::from_slice(&bytes)
        .with_context(|| "failed to parse decision_service response body as JSON")?;
    Ok((bytes.len(), value))
}

pub(super) async fn collect_decision_service_response_body<B>(
    mut body: B,
    max_bytes: usize,
) -> Result<Vec<u8>>
where
    B: http_body::Body<Data = bytes::Bytes> + Unpin,
    B::Error: Into<qpx_http::body::BodyError>,
{
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(Into::into)?;
        if let Ok(data) = frame.into_data() {
            let next = out
                .len()
                .checked_add(data.len())
                .ok_or_else(|| anyhow!("decision_service response body size overflow"))?;
            if next > max_bytes {
                return Err(anyhow!(
                    "decision_service response body exceeds hard cap of {} bytes",
                    max_bytes
                ));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}
