use super::*;

#[cfg(test)]
mod general;

#[cfg(test)]
mod http;

#[cfg(test)]
mod network;

#[cfg(test)]
mod runtime;

#[cfg(test)]
mod security;

#[cfg(test)]
mod services;

/// Follow a JSON pointer through the derived schema, resolving `$ref` links
/// and union branches when a token is not directly present: shared types are
/// referenced from `$defs` instead of being inlined.
fn ptr<'a>(schema: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    fn step<'a>(
        root: &'a serde_json::Value,
        node: &'a serde_json::Value,
        token: &str,
    ) -> Option<&'a serde_json::Value> {
        if let Some(next) = node.get(token) {
            return Some(next);
        }
        if let Some(index) = token.parse::<usize>().ok().and_then(|i| node.get(i)) {
            return Some(index);
        }
        if let Some(reference) = node.get("$ref").and_then(serde_json::Value::as_str)
            && let Some(target) = root.pointer(&reference[1..])
            && let Some(next) = step(root, target, token)
        {
            return Some(next);
        }
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(branches) = node.get(key).and_then(serde_json::Value::as_array) {
                for branch in branches {
                    if let Some(next) = step(root, branch, token) {
                        return Some(next);
                    }
                }
            }
        }
        None
    }
    let mut node = schema;
    for token in path.trim_start_matches('/').split('/') {
        node = step(schema, node, token)?;
    }
    Some(node)
}

fn validator() -> &'static jsonschema::Validator {
    static VALIDATOR: std::sync::OnceLock<jsonschema::Validator> = std::sync::OnceLock::new();
    VALIDATOR.get_or_init(|| {
        jsonschema::validator_for(&input_schema_value()).expect("canonical schema compiles")
    })
}

/// The schema node at `path`, which must exist.
fn field<'a>(schema: &'a serde_json::Value, path: &[&str]) -> &'a serde_json::Value {
    let path = path.join("/");
    ptr(schema, &path).unwrap_or_else(|| panic!("missing schema field {path}"))
}

/// The schema must accept or reject `config` exactly as expected.
fn assert_schema(config: &serde_json::Value, valid: bool) {
    assert_eq!(validator().is_valid(config), valid, "schema: {config}");
}

/// The loader must accept or reject `config` exactly as expected.
fn assert_loader(config: &serde_json::Value, valid: bool) {
    let loaded = load_via_loader(config);
    assert_eq!(loaded.is_ok(), valid, "loader: {config}: {loaded:?}");
}

/// Schema and loader must both agree with `valid`.
fn assert_bounds_agree(config: &serde_json::Value, valid: bool) {
    assert_schema(config, valid);
    assert_loader(config, valid);
}

/// Both the JSON Schema and the typed serde contract must agree with `valid`.
fn assert_schema_and_serde_agree(config: &serde_json::Value, valid: bool) {
    let validator = validator();
    assert_eq!(validator.is_valid(config), valid, "schema: {config}");
    assert_eq!(
        serde_json::from_value::<crate::config::Config>(config.clone()).is_ok(),
        valid,
        "serde: {config}"
    );
}

/// Both the JSON Schema and the typed loader must agree with `valid`.
fn assert_schema_and_loader_agree(config: &serde_json::Value, valid: bool, label: &str) {
    let loaded = load_via_loader(config);
    assert_eq!(loaded.is_ok(), valid, "{label} in {config}: {loaded:?}");
    if valid {
        assert!(
            validator().is_valid(config),
            "{label} schema rejected a valid config: {config}"
        );
    }
}

fn load_via_loader(
    config: &serde_json::Value,
) -> Result<crate::config::Config, crate::config::ConfigLoadError> {
    // load_config_value takes the YAML value type (same pattern as the
    // cache-runtime test below). The loader requires at least one edge, so
    // give schema-minimal configs a plain forward edge (validates cleanly).
    let mut config = config.clone();
    if config["edges"]
        .as_array()
        .is_some_and(|edges| edges.is_empty())
    {
        config["edges"] = serde_json::json!([{
            "kind": "forward", "name": "forward", "listen": "127.0.0.1:18080",
            "default_action": {"type": "direct"}
        }]);
    }
    crate::config::load_config_value(serde_yaml::to_value(config).unwrap(), "boundary test")
}

#[test]
fn canonical_schema_tracks_transport_independent_connect_tcp_configuration() {
    let valid = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:8080",
            "default_action": {"type": "direct"},
            "http3": {
                "enabled": true,
                "listen": "127.0.0.1:8443",
                "connect_udp": {"enabled": true}
            },
            "connect_tcp": {"enabled": true}
        }]
    });
    assert_schema_and_serde_agree(&valid, true);

    let removed_h3_field = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:8080",
            "default_action": {"type": "direct"},
            "http3": {
                "enabled": true,
                "listen": "127.0.0.1:8443",
                "connect_tcp": {"enabled": true}
            }
        }]
    });
    assert_schema_and_serde_agree(&removed_h3_field, false);

    for flag in [true, false] {
        let explicit = serde_json::json!({
            "edges": [{
                "kind": "forward",
                "name": "forward",
                "listen": "127.0.0.1:8080",
                "default_action": {"type": "direct"},
                "connect_tcp": {"enabled": true},
                "http3": {
                    "enabled": true,
                    "listen": "127.0.0.1:8443",
                    "connect_tcp_enabled": flag
                }
            }]
        });
        assert_schema(&explicit, true);
        let loaded = serde_json::from_value::<crate::config::Config>(explicit).expect("config");
        let crate::config::EdgeConfig::Forward(edge) = &loaded.edges[0] else {
            panic!("forward edge");
        };
        assert_eq!(
            edge.http3
                .as_ref()
                .and_then(|http3| http3.connect_tcp_enabled),
            Some(flag)
        );
    }

    let unknown_connect_tcp_field = serde_json::json!({
        "edges": [{
            "kind": "forward",
            "name": "forward",
            "listen": "127.0.0.1:8080",
            "default_action": {"type": "direct"},
            "connect_tcp": {"enabled": true, "typo": true}
        }]
    });
    assert_schema_and_serde_agree(&unknown_connect_tcp_field, false);
}

/// One numeric bound found in the schema, with the JSON pointer of the field
/// that exercises it in the example configuration.
struct BoundCase {
    pointer: String,
    minimum: Option<u64>,
    maximum: Option<u64>,
}

/// The documented example configuration: valid, and it fills most sections,
/// so a walk over it reaches most bounded fields.
fn example_config_value() -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config/qpx.example.yaml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let yaml: serde_yaml::Value = serde_yaml::from_str(&text).expect("example config parses");
    serde_json::to_value(yaml).expect("example config is JSON-compatible")
}

fn resolve_schema<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
) -> &'a serde_json::Value {
    match schema.get("$ref").and_then(serde_json::Value::as_str) {
        Some(reference) => root
            .pointer(&reference[1..])
            .map_or(schema, |target| resolve_schema(root, target)),
        None => schema,
    }
}

fn schema_property<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
    key: &str,
) -> Option<&'a serde_json::Value> {
    let schema = resolve_schema(root, schema);
    if let Some(property) = schema
        .get("properties")
        .and_then(|properties| properties.get(key))
    {
        return Some(property);
    }
    if let Some(additional) = schema
        .get("additionalProperties")
        .filter(|extra| extra.is_object())
    {
        return Some(additional);
    }
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get(union).and_then(serde_json::Value::as_array) {
            for branch in branches {
                if let Some(found) = schema_property(root, branch, key) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn schema_items<'a>(
    root: &'a serde_json::Value,
    schema: &'a serde_json::Value,
) -> Option<&'a serde_json::Value> {
    let schema = resolve_schema(root, schema);
    if let Some(items) = schema.get("items") {
        return Some(items);
    }
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get(union).and_then(serde_json::Value::as_array) {
            for branch in branches {
                if let Some(found) = schema_items(root, branch) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn numeric_bounds(
    root: &serde_json::Value,
    schema: &serde_json::Value,
) -> (Option<u64>, Option<u64>) {
    let schema = resolve_schema(root, schema);
    let minimum = schema.get("minimum").and_then(serde_json::Value::as_u64);
    let maximum = schema.get("maximum").and_then(serde_json::Value::as_u64);
    if minimum.is_some() || maximum.is_some() {
        return (minimum, maximum);
    }
    for union in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = schema.get(union).and_then(serde_json::Value::as_array) {
            for branch in branches {
                let (minimum, maximum) = numeric_bounds(root, branch);
                if minimum.is_some() || maximum.is_some() {
                    return (minimum, maximum);
                }
            }
        }
    }
    (None, None)
}

fn collect_bound_cases(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    config: &serde_json::Value,
    pointer: &str,
    out: &mut Vec<BoundCase>,
) {
    match config {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                if let Some(property) = schema_property(root, schema, key) {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    collect_bound_cases(
                        root,
                        property,
                        value,
                        &format!("{pointer}/{escaped}"),
                        out,
                    );
                }
            }
        }
        serde_json::Value::Array(items) => {
            if let Some(item_schema) = schema_items(root, schema) {
                for (index, value) in items.iter().enumerate() {
                    collect_bound_cases(
                        root,
                        item_schema,
                        value,
                        &format!("{pointer}/{index}"),
                        out,
                    );
                }
            }
        }
        serde_json::Value::Number(_) => {
            let (minimum, maximum) = numeric_bounds(root, schema);
            if minimum.is_some() || maximum.is_some() {
                out.push(BoundCase {
                    pointer: pointer.to_string(),
                    minimum,
                    maximum,
                });
            }
        }
        _ => {}
    }
}

/// Fields whose loader check depends on another setting, a relation the flat
/// schema cannot express: the retry-template cap is compared against other
/// fields, and the exporter limits are enforced only when the exporter is
/// enabled (the schema keeps 0 for the disabled case).
const CONDITIONAL_LOADER_CHECKS: &[&str] = &[
    "/runtime/max_reverse_retry_template_body_bytes",
    "/telemetry/exporter/shm_size_mb",
    "/telemetry/exporter/max_queue_events",
    "/telemetry/exporter/capture/max_chunk_bytes",
];
