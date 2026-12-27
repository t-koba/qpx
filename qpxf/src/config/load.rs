use std::path::Path;

use qpx_core::envsubst::expand_env;

use super::QpxfConfig;

/// Load a `qpxf` configuration file: read it, expand environment variables,
/// and parse it as YAML. Call [`super::QpxfConfig::validate`] on the result
/// before use; loading alone does not validate.
pub fn load_config(path: &Path) -> anyhow::Result<QpxfConfig> {
    let content = std::fs::read_to_string(path)?;
    let expanded = expand_env(&content)?;
    let config: QpxfConfig = serde_yaml::from_str(&expanded)?;
    Ok(config)
}
