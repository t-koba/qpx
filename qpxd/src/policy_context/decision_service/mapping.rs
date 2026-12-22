use super::*;

#[derive(Debug)]
pub(super) struct CompiledMappingRule {
    target_document: DecisionServiceMappingTargetDocument,
    target: String,
    source: Option<CompiledMappingSource>,
    literal: Option<Value>,
    value_map: std::collections::BTreeMap<String, Value>,
    optional: bool,
}

#[derive(Debug)]
enum CompiledMappingSource {
    JsonPath(JsonPath),
    Builtin(BuiltinMappingSource),
}

#[derive(Debug)]
enum BuiltinMappingSource {
    PepSignal(BuiltinPepSignalSource),
    EffectCapability(BuiltinEffectCapabilitySource),
    DecisionResponsePointer(String),
}

#[derive(Debug, Clone, Copy)]
enum BuiltinPepSignalSource {
    ProxyKind,
    ProxyName,
    ProxyScope,
    ProxyMatchedRule,
    ProxyMatchedRoute,
    ProxyAction,
    ProxyMode,
    RequestRemoteIp,
    RequestDstPort,
    RequestHost,
    RequestSni,
    RequestMethod,
    RequestPath,
    RequestUri,
    RequestHeaders,
    IdentityUser,
    IdentityGroups,
    IdentityDeviceId,
    IdentityPosture,
    IdentityTenant,
    IdentityAuthStrength,
    IdentityIdp,
    IdentitySource,
    Extensions,
}

#[derive(Debug, Clone, Copy)]
enum BuiltinEffectCapabilitySource {
    Driver,
    ProfileId,
    ContractId,
    Mode,
    Phase,
    AuthorityCanAllow,
    AuthorityCanDeny,
    AuthorityCanOverrideRoute,
    AuthorityCanWeakenLocalPolicy,
    ConstraintsAllowedRequestHeadersToAdd,
    ConstraintsAllowedResponseHeadersToAdd,
    ConstraintsOverrideUpstreams,
    ConstraintsMaxTimeoutOverrideMs,
}

#[derive(Debug)]
pub(super) struct MappingDocuments {
    pub(super) decision_request: Value,
    pub(super) enforceable_effect: Value,
    pub(super) auth_assertions: Value,
}

impl Default for MappingDocuments {
    fn default() -> Self {
        Self {
            decision_request: Value::Object(Map::new()),
            enforceable_effect: Value::Object(Map::new()),
            auth_assertions: Value::Object(Map::new()),
        }
    }
}

pub(super) fn compile_mapping_rules(
    rules: &[DecisionServiceMappingRuleConfig],
) -> Result<Vec<CompiledMappingRule>> {
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        let source = match rule.source.as_deref() {
            Some(source) => Some(compile_mapping_source(source)?),
            None => None,
        };
        out.push(CompiledMappingRule {
            target_document: rule.target_document.clone(),
            target: rule.target.clone(),
            source,
            literal: rule.literal.clone(),
            value_map: rule.value_map.clone(),
            optional: rule.optional,
        });
    }
    Ok(out)
}

fn compile_mapping_source(source: &str) -> Result<CompiledMappingSource> {
    if let Some(builtin) = compile_builtin_mapping_source(source) {
        return Ok(CompiledMappingSource::Builtin(builtin));
    }
    JsonPath::parse(source)
        .map(CompiledMappingSource::JsonPath)
        .map_err(|err| anyhow!("invalid JSONPath {source}: {err}"))
}

fn compile_builtin_mapping_source(source: &str) -> Option<BuiltinMappingSource> {
    match source {
        "$.pep_signal.proxy.kind" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyKind,
        )),
        "$.pep_signal.proxy.name" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyName,
        )),
        "$.pep_signal.proxy.scope" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyScope,
        )),
        "$.pep_signal.proxy.matched_rule" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyMatchedRule,
        )),
        "$.pep_signal.proxy.matched_route" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyMatchedRoute,
        )),
        "$.pep_signal.proxy.action" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyAction,
        )),
        "$.pep_signal.proxy.mode" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::ProxyMode,
        )),
        "$.pep_signal.request.remote_ip" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestRemoteIp,
        )),
        "$.pep_signal.request.dst_port" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestDstPort,
        )),
        "$.pep_signal.request.host" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestHost,
        )),
        "$.pep_signal.request.sni" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestSni,
        )),
        "$.pep_signal.request.method" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestMethod,
        )),
        "$.pep_signal.request.path" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestPath,
        )),
        "$.pep_signal.request.uri" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestUri,
        )),
        "$.pep_signal.request.headers" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::RequestHeaders,
        )),
        "$.pep_signal.identity.user" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityUser,
        )),
        "$.pep_signal.identity.groups" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityGroups,
        )),
        "$.pep_signal.identity.device_id" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityDeviceId,
        )),
        "$.pep_signal.identity.posture" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityPosture,
        )),
        "$.pep_signal.identity.tenant" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityTenant,
        )),
        "$.pep_signal.identity.auth_strength" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityAuthStrength,
        )),
        "$.pep_signal.identity.idp" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentityIdp,
        )),
        "$.pep_signal.identity.source" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::IdentitySource,
        )),
        "$.pep_signal.extensions" => Some(BuiltinMappingSource::PepSignal(
            BuiltinPepSignalSource::Extensions,
        )),
        "$.effect_capability.driver" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::Driver,
        )),
        "$.effect_capability.profile_id" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::ProfileId,
        )),
        "$.effect_capability.contract_id" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::ContractId,
        )),
        "$.effect_capability.mode" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::Mode,
        )),
        "$.effect_capability.phase" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::Phase,
        )),
        "$.effect_capability.authority.can_allow" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::AuthorityCanAllow,
        )),
        "$.effect_capability.authority.can_deny" => Some(BuiltinMappingSource::EffectCapability(
            BuiltinEffectCapabilitySource::AuthorityCanDeny,
        )),
        "$.effect_capability.authority.can_override_route" => {
            Some(BuiltinMappingSource::EffectCapability(
                BuiltinEffectCapabilitySource::AuthorityCanOverrideRoute,
            ))
        }
        "$.effect_capability.authority.can_weaken_local_policy" => {
            Some(BuiltinMappingSource::EffectCapability(
                BuiltinEffectCapabilitySource::AuthorityCanWeakenLocalPolicy,
            ))
        }
        "$.effect_capability.constraints.allowed_request_headers_to_add" => {
            Some(BuiltinMappingSource::EffectCapability(
                BuiltinEffectCapabilitySource::ConstraintsAllowedRequestHeadersToAdd,
            ))
        }
        "$.effect_capability.constraints.allowed_response_headers_to_add" => {
            Some(BuiltinMappingSource::EffectCapability(
                BuiltinEffectCapabilitySource::ConstraintsAllowedResponseHeadersToAdd,
            ))
        }
        "$.effect_capability.constraints.override_upstreams" => {
            Some(BuiltinMappingSource::EffectCapability(
                BuiltinEffectCapabilitySource::ConstraintsOverrideUpstreams,
            ))
        }
        "$.effect_capability.constraints.max_timeout_override_ms" => {
            Some(BuiltinMappingSource::EffectCapability(
                BuiltinEffectCapabilitySource::ConstraintsMaxTimeoutOverrideMs,
            ))
        }
        "$.decision_response" => Some(BuiltinMappingSource::DecisionResponsePointer(String::new())),
        _ => source
            .strip_prefix("$.decision_response.")
            .filter(|suffix| is_simple_jsonpath_property_suffix(suffix))
            .map(json_path_suffix_to_pointer)
            .map(BuiltinMappingSource::DecisionResponsePointer),
    }
}

fn is_simple_jsonpath_property_suffix(suffix: &str) -> bool {
    suffix.split('.').all(is_simple_jsonpath_property_segment)
}

fn is_simple_jsonpath_property_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn json_path_suffix_to_pointer(suffix: &str) -> String {
    let mut pointer = String::new();
    for segment in suffix.split('.') {
        pointer.push('/');
        pointer.push_str(&segment.replace('~', "~0").replace('/', "~1"));
    }
    pointer
}

pub(super) fn mapping_rules_need_json_source(rules: &[CompiledMappingRule]) -> bool {
    rules
        .iter()
        .any(|rule| matches!(rule.source, Some(CompiledMappingSource::JsonPath(_))))
}

#[derive(Clone, Copy)]
pub(super) struct MappingBuiltins<'a, 'b> {
    pub(super) cfg: &'a CompiledDecisionService,
    pub(super) input: Option<&'b DecisionServiceInput<'b>>,
    pub(super) decision_response: Option<&'b Value>,
}

pub(super) fn apply_mapping(
    rules: &[CompiledMappingRule],
    source: Option<&Value>,
    builtins: MappingBuiltins<'_, '_>,
    docs: &mut MappingDocuments,
) -> Result<()> {
    for rule in rules {
        let value = match (&rule.literal, &rule.source) {
            (Some(value), None) => value.clone(),
            (None, Some(CompiledMappingSource::Builtin(builtin))) => {
                let Some(value) = builtin_mapping_value(builtin, builtins) else {
                    if rule.optional {
                        continue;
                    }
                    return Err(anyhow!(
                        "mapping source for {} matched no values",
                        rule.target
                    ));
                };
                value
            }
            (None, Some(CompiledMappingSource::JsonPath(path))) => {
                let Some(value) = query_jsonpath_mapping_value(path, source, rule)? else {
                    continue;
                };
                value
            }
            _ => {
                return Err(anyhow!(
                    "mapping rule must set exactly one of source or literal"
                ));
            }
        };
        let value = if rule.value_map.is_empty() {
            value
        } else {
            let key = value.as_str().ok_or_else(|| {
                anyhow!(
                    "mapping source for {} must be a string when value_map is configured",
                    rule.target
                )
            })?;
            rule.value_map.get(key).cloned().ok_or_else(|| {
                anyhow!(
                    "mapping source for {} produced unmapped value {key}",
                    rule.target
                )
            })?
        };
        let target = match rule.target_document {
            DecisionServiceMappingTargetDocument::DecisionRequest => &mut docs.decision_request,
            DecisionServiceMappingTargetDocument::EnforceableEffect => &mut docs.enforceable_effect,
            DecisionServiceMappingTargetDocument::AuthAssertions => &mut docs.auth_assertions,
        };
        insert_json_pointer(target, &rule.target, value)?;
    }
    Ok(())
}

fn query_jsonpath_mapping_value(
    path: &JsonPath,
    source: Option<&Value>,
    rule: &CompiledMappingRule,
) -> Result<Option<Value>> {
    let source = source.ok_or_else(|| {
        anyhow!(
            "mapping source for {} requires generic JSONPath source",
            rule.target
        )
    })?;
    let values = path.query(source).all();
    match values.len() {
        0 if rule.optional => Ok(None),
        0 => Err(anyhow!(
            "mapping source for {} matched no values",
            rule.target
        )),
        1 => Ok(Some((*values[0]).clone())),
        count => Err(anyhow!(
            "mapping source for {} matched {} values",
            rule.target,
            count
        )),
    }
}

fn builtin_mapping_value(
    source: &BuiltinMappingSource,
    builtins: MappingBuiltins<'_, '_>,
) -> Option<Value> {
    match source {
        BuiltinMappingSource::PepSignal(source) => {
            builtin_pep_signal_value(*source, builtins.cfg, builtins.input?)
        }
        BuiltinMappingSource::EffectCapability(source) => {
            builtin_effect_capability_value(*source, builtins.cfg, builtins.input?.mode)
        }
        BuiltinMappingSource::DecisionResponsePointer(pointer) => {
            let response = builtins.decision_response?;
            if pointer.is_empty() {
                Some(response.clone())
            } else {
                response.pointer(pointer).cloned()
            }
        }
    }
}

fn builtin_pep_signal_value(
    source: BuiltinPepSignalSource,
    cfg: &CompiledDecisionService,
    input: &DecisionServiceInput<'_>,
) -> Option<Value> {
    match source {
        BuiltinPepSignalSource::ProxyKind => Some(json!(input.proxy_kind)),
        BuiltinPepSignalSource::ProxyName => Some(json!(input.proxy_name)),
        BuiltinPepSignalSource::ProxyScope => Some(json!(input.scope_name)),
        BuiltinPepSignalSource::ProxyMatchedRule => input.matched_rule.map(Value::from),
        BuiltinPepSignalSource::ProxyMatchedRoute => input.matched_route.map(Value::from),
        BuiltinPepSignalSource::ProxyAction => input
            .action
            .map(|action| Value::from(format!("{:?}", action.kind).to_ascii_lowercase())),
        BuiltinPepSignalSource::ProxyMode => Some(json!(input.mode.as_str())),
        BuiltinPepSignalSource::RequestRemoteIp => Some(json!(input.remote_ip.to_string())),
        BuiltinPepSignalSource::RequestDstPort => input.dst_port.map(Value::from),
        BuiltinPepSignalSource::RequestHost => input.host.map(Value::from),
        BuiltinPepSignalSource::RequestSni => input.sni.map(Value::from),
        BuiltinPepSignalSource::RequestMethod => input.method.map(Value::from),
        BuiltinPepSignalSource::RequestPath => input.path.map(Value::from),
        BuiltinPepSignalSource::RequestUri => input.uri.map(Value::from),
        BuiltinPepSignalSource::RequestHeaders => {
            Some(json!(build_selected_headers(cfg, input.headers)))
        }
        BuiltinPepSignalSource::IdentityUser => input.identity.user.as_deref().map(Value::from),
        BuiltinPepSignalSource::IdentityGroups => Some(json!(&input.identity.groups)),
        BuiltinPepSignalSource::IdentityDeviceId => {
            input.identity.device_id.as_deref().map(Value::from)
        }
        BuiltinPepSignalSource::IdentityPosture => Some(json!(&input.identity.posture)),
        BuiltinPepSignalSource::IdentityTenant => input.identity.tenant.as_deref().map(Value::from),
        BuiltinPepSignalSource::IdentityAuthStrength => {
            input.identity.auth_strength.as_deref().map(Value::from)
        }
        BuiltinPepSignalSource::IdentityIdp => input.identity.idp.as_deref().map(Value::from),
        BuiltinPepSignalSource::IdentitySource => {
            input.identity.identity_source.as_deref().map(Value::from)
        }
        BuiltinPepSignalSource::Extensions => Some(cfg.signal_extensions.clone()),
    }
}

fn builtin_effect_capability_value(
    source: BuiltinEffectCapabilitySource,
    cfg: &CompiledDecisionService,
    mode: DecisionServiceMode,
) -> Option<Value> {
    match source {
        BuiltinEffectCapabilitySource::Driver => Some(json!("schema_mapped_http")),
        BuiltinEffectCapabilitySource::ProfileId => Some(json!(cfg.profile_id)),
        BuiltinEffectCapabilitySource::ContractId => cfg.contract_id.as_deref().map(Value::from),
        BuiltinEffectCapabilitySource::Mode => Some(json!(mode.as_str())),
        BuiltinEffectCapabilitySource::Phase => Some(json!("request_headers_after_route")),
        BuiltinEffectCapabilitySource::AuthorityCanAllow => Some(json!(cfg.authority.can_allow)),
        BuiltinEffectCapabilitySource::AuthorityCanDeny => Some(json!(cfg.authority.can_deny)),
        BuiltinEffectCapabilitySource::AuthorityCanOverrideRoute => {
            Some(json!(cfg.authority.can_override_route))
        }
        BuiltinEffectCapabilitySource::AuthorityCanWeakenLocalPolicy => {
            Some(json!(cfg.authority.can_weaken_local_policy))
        }
        BuiltinEffectCapabilitySource::ConstraintsAllowedRequestHeadersToAdd => {
            Some(json!(&cfg.constraints.allowed_request_headers_to_add))
        }
        BuiltinEffectCapabilitySource::ConstraintsAllowedResponseHeadersToAdd => {
            Some(json!(&cfg.constraints.allowed_response_headers_to_add))
        }
        BuiltinEffectCapabilitySource::ConstraintsOverrideUpstreams => {
            Some(json!(&cfg.constraints.override_upstreams))
        }
        BuiltinEffectCapabilitySource::ConstraintsMaxTimeoutOverrideMs => {
            cfg.constraints.max_timeout_override_ms.map(Value::from)
        }
    }
}

pub(super) fn build_selected_headers(
    cfg: &CompiledDecisionService,
    headers: Option<&qpx_core::http_message::Headers>,
) -> Map<String, Value> {
    let mut selected = selected_headers_map(headers, &cfg.selected_headers);
    for forbidden in ["authorization", "proxy-authorization", "cookie"] {
        selected.remove(forbidden);
    }
    for sensitive in &cfg.sensitive_headers {
        selected.remove(sensitive.as_str());
    }
    selected
        .into_iter()
        .map(|(name, values)| (name, json!(values)))
        .collect()
}

fn insert_json_pointer(root: &mut Value, pointer: &str, value: Value) -> Result<()> {
    if !pointer.starts_with('/') {
        return Err(anyhow!("mapping target must be a JSON Pointer: {pointer}"));
    }
    let tokens = pointer
        .split('/')
        .skip(1)
        .map(unescape_json_pointer_token)
        .collect::<Result<Vec<_>>>()?;
    insert_pointer_tokens(root, &tokens, value)
}

fn insert_pointer_tokens(current: &mut Value, tokens: &[String], value: Value) -> Result<()> {
    let Some((head, tail)) = tokens.split_first() else {
        *current = value;
        return Ok(());
    };
    if tail.is_empty() {
        match current {
            Value::Object(map) => {
                if map.contains_key(head) {
                    return Err(anyhow!("mapping target /{} is duplicated", head));
                }
                map.insert(head.clone(), value);
                Ok(())
            }
            Value::Array(items) => {
                let index = parse_array_index(head)?;
                if index != items.len() {
                    return Err(anyhow!("array mapping targets must append in order"));
                }
                items.push(value);
                Ok(())
            }
            Value::Null => {
                let mut map = Map::new();
                map.insert(head.clone(), value);
                *current = Value::Object(map);
                Ok(())
            }
            _ => Err(anyhow!("mapping target crosses a scalar value")),
        }
    } else {
        match current {
            Value::Object(map) => {
                let next = map.entry(head.clone()).or_insert_with(|| {
                    if tail[0].parse::<usize>().is_ok() {
                        Value::Array(Vec::new())
                    } else {
                        Value::Object(Map::new())
                    }
                });
                insert_pointer_tokens(next, tail, value)
            }
            Value::Array(items) => {
                let index = parse_array_index(head)?;
                if index > items.len() {
                    return Err(anyhow!("array mapping target skips index {index}"));
                }
                if index == items.len() {
                    items.push(if tail[0].parse::<usize>().is_ok() {
                        Value::Array(Vec::new())
                    } else {
                        Value::Object(Map::new())
                    });
                }
                insert_pointer_tokens(&mut items[index], tail, value)
            }
            Value::Null => {
                *current = Value::Object(Map::new());
                insert_pointer_tokens(current, tokens, value)
            }
            _ => Err(anyhow!("mapping target crosses a scalar value")),
        }
    }
}

fn parse_array_index(token: &str) -> Result<usize> {
    token
        .parse::<usize>()
        .map_err(|_| anyhow!("array mapping target must be a numeric index"))
}

fn unescape_json_pointer_token(token: &str) -> Result<String> {
    let mut out = String::new();
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch != '~' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            Some(other) => return Err(anyhow!("invalid JSON Pointer escape: ~{other}")),
            None => return Err(anyhow!("invalid trailing JSON Pointer escape")),
        }
    }
    Ok(out)
}
