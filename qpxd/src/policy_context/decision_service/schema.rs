use super::*;

pub(super) fn compile_schema(schema: Value, context: &str) -> Result<Validator> {
    jsonschema::validator_for(&schema)
        .with_context(|| format!("failed to compile {context} schema"))
}

pub(super) fn validate_schema(
    validator: &Validator,
    instance: &Value,
    context: &str,
) -> Result<()> {
    validator
        .validate(instance)
        .map_err(|err| anyhow!("{context} schema validation failed: {err}"))
}

#[derive(Debug, Deserialize)]
pub(super) struct SchemaBundleManifest {
    pub(super) schemas: Vec<SchemaBundleEntry>,
}

#[derive(Debug, Deserialize)]
pub(super) struct SchemaBundleEntry {
    pub(super) id: String,
    pub(super) path: String,
    pub(super) digest: String,
}

pub(super) fn load_schema_ref(
    local_bundle: Option<&str>,
    schema_ref: Option<&qpx_core::config::DecisionServiceSchemaRefConfig>,
) -> Result<Option<Value>> {
    let Some(schema_ref) = schema_ref else {
        return Ok(None);
    };
    let bundle = local_bundle.ok_or_else(|| {
        anyhow!(
            "schema_resolution.local_bundle is required for remote schema {}",
            schema_ref.id
        )
    })?;
    let manifest_path = schema_manifest_path(bundle);
    let manifest_bytes = fs::read(&manifest_path).with_context(|| {
        format!(
            "failed to read decision_service schema manifest {}",
            manifest_path.display()
        )
    })?;
    let manifest: SchemaBundleManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| "failed to parse decision_service schema manifest")?;
    let entry = manifest
        .schemas
        .iter()
        .find(|entry| entry.id == schema_ref.id)
        .ok_or_else(|| anyhow!("schema bundle does not contain schema id {}", schema_ref.id))?;
    if entry.digest != schema_ref.digest {
        return Err(anyhow!(
            "schema bundle digest for {} does not match config",
            schema_ref.id
        ));
    }
    let schema_path = manifest_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&entry.path);
    let schema_bytes = fs::read(&schema_path)
        .with_context(|| format!("failed to read schema {}", schema_path.display()))?;
    let digest = sha256_digest(&schema_bytes);
    if digest != schema_ref.digest {
        return Err(anyhow!(
            "schema {} digest mismatch: expected {}, got {}",
            schema_ref.id,
            schema_ref.digest,
            digest
        ));
    }
    let schema: Value = serde_json::from_slice(&schema_bytes)
        .with_context(|| format!("failed to parse schema {}", schema_path.display()))?;
    if let Some(id) = schema.get("$id").and_then(Value::as_str)
        && id != schema_ref.id
    {
        return Err(anyhow!(
            "schema {} has mismatched $id {}",
            schema_ref.id,
            id
        ));
    }
    Ok(Some(schema))
}

pub(super) fn schema_manifest_path(bundle: &str) -> PathBuf {
    let path = PathBuf::from(bundle);
    if path.is_dir() {
        path.join("manifest.json")
    } else {
        path
    }
}

pub(super) fn verify_builtin_schema_ref(
    schema_ref: Option<&qpx_core::config::DecisionServiceSchemaRefConfig>,
    schema: &Value,
) -> Result<()> {
    let Some(schema_ref) = schema_ref else {
        return Ok(());
    };
    if let Some(id) = schema.get("$id").and_then(Value::as_str)
        && id != schema_ref.id
    {
        return Err(anyhow!(
            "qpx schema id mismatch: expected {}, got {}",
            schema_ref.id,
            id
        ));
    }
    let bytes = serde_json::to_vec(schema)?;
    let digest = sha256_digest(&bytes);
    if digest != schema_ref.digest {
        return Err(anyhow!(
            "qpx schema {} digest mismatch: expected {}, got {}",
            schema_ref.id,
            schema_ref.digest,
            digest
        ));
    }
    Ok(())
}

pub(super) fn sha256_digest(bytes: &[u8]) -> String {
    sha256_output_to_digest(Sha256::digest(bytes))
}

pub(super) fn sha256_output_to_digest(digest: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity("sha256:".len() + 64);
    out.push_str("sha256:");
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", *byte);
    }
    out
}

pub(super) fn qpx_enforceable_effect_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:qpx:schema:enforceable_effect:v1",
        "type": "object",
        "required": ["decision"],
        "additionalProperties": false,
        "properties": {
            "decision": {"enum": ["allow", "deny", "local_response", "challenge"]},
            "external_decision_id": {"type": "string", "minLength": 1},
            "policy_id": {"type": "string"},
            "override_upstream": {"type": "string"},
            "inject_headers": {"type": "object"},
            "local_response": {"type": "object"},
            "timeout_override_ms": {"type": "integer", "minimum": 1},
            "cache_bypass": {"type": "boolean"},
            "mirror_upstreams": {"type": "array", "items": {"type": "string"}},
            "rate_limit_profile": {"type": "string"},
            "force_inspect": {"type": "boolean"},
            "force_tunnel": {"type": "boolean"},
            "policy_tags": {"type": "array", "items": {"type": "string"}}
        }
    })
}
