use crate::envsubst::expand_env_cow;
use anyhow::{Context, anyhow};
use serde_yaml::{Mapping, Value};
use std::error::Error as StdError;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use super::types::Config;
use super::validate::validate_config;

type Result<T> = std::result::Result<T, ConfigLoadError>;

/// Error returned while loading, merging, deserializing, or validating config.
#[derive(Debug, thiserror::Error)]
pub enum ConfigLoadError {
    /// No configuration paths were supplied to a multi-file loader.
    #[error("no config files provided")]
    NoConfigFiles,
    /// Backend error with its original context preserved.
    #[error(transparent)]
    Backend(#[from] anyhow::Error),
}

impl ConfigLoadError {
    /// Iterates this error and its source chain for user-facing diagnostics.
    pub fn chain(&self) -> ConfigLoadErrorChain<'_> {
        ConfigLoadErrorChain {
            next: Some(self as &(dyn StdError + 'static)),
        }
    }
}

/// Iterator over a [`ConfigLoadError`] source chain.
pub struct ConfigLoadErrorChain<'a> {
    next: Option<&'a (dyn StdError + 'static)>,
}

impl<'a> Iterator for ConfigLoadErrorChain<'a> {
    type Item = &'a (dyn StdError + 'static);

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next?;
        self.next = current.source();
        Some(current)
    }
}

/// Loads one YAML config file, including any nested includes, and validates it.
pub fn load_config(path: &Path) -> Result<Config> {
    load_config_with_sources(path).map(|(config, _sources)| config)
}

/// Loads one YAML config file and returns its source paths for file watching.
///
/// Sources include both the canonical target and the absolute configured entry
/// when they differ, for the root file and each include.
pub fn load_config_with_sources(path: &Path) -> Result<(Config, Vec<PathBuf>)> {
    let mut stack = Vec::new();
    let mut sources = Vec::new();
    let value = load_value(path, &mut stack, &mut sources)?;
    let config = load_config_value(value, path.display())?;
    Ok((config, sources))
}

/// Loads and deep-merges multiple config files in the supplied order.
pub fn load_configs(paths: &[PathBuf]) -> Result<Config> {
    load_configs_with_sources(paths).map(|(config, _sources)| config)
}

/// Loads multiple config files and returns the merged config plus source paths
/// as in [`load_config_with_sources`].
pub fn load_configs_with_sources(paths: &[PathBuf]) -> Result<(Config, Vec<PathBuf>)> {
    let mut sources = Vec::new();
    let config = load_configs_tracking_sources(paths, &mut sources)?;
    Ok((config, sources))
}

/// Like [`load_configs_with_sources`], but replaces `sources` with paths visited
/// even on failure, including entries that could not be resolved. This lets a
/// watcher retry when a missing or invalid include is repaired.
pub fn load_configs_tracking_sources(
    paths: &[PathBuf],
    sources: &mut Vec<PathBuf>,
) -> Result<Config> {
    sources.clear();
    if paths.is_empty() {
        return Err(ConfigLoadError::NoConfigFiles);
    }

    let mut merged = Value::Mapping(Mapping::new());
    for path in paths {
        let mut stack = Vec::new();
        let value = load_value(path, &mut stack, sources)?;
        merged = merge_values(merged, value);
    }

    load_config_value(merged, format!("merged config from {}", path_list(paths)))
}

/// Deserializes an already-expanded YAML value into a validated [`Config`].
pub fn load_config_value(value: Value, context: impl fmt::Display) -> Result<Config> {
    use serde::de::IntoDeserializer;

    let context = context.to_string();
    let mut ignored = Vec::new();
    let de = value.into_deserializer();
    let config: Config = serde_ignored::deserialize(de, |path| ignored.push(path.to_string()))
        .map_err(|err| anyhow!("failed to deserialize config: {context}: {err}"))?;
    if !ignored.is_empty() {
        ignored.sort();
        ignored.dedup();
        return Err(anyhow!(
            "unknown config keys in {context} (fix typos to avoid unexpected defaults): {}",
            ignored.join(", ")
        )
        .into());
    }
    validate_config(&config)?;
    Ok(config)
}

fn path_list(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn load_value(
    path: &Path,
    stack: &mut Vec<PathBuf>,
    sources: &mut Vec<PathBuf>,
) -> Result<Value> {
    let target = fs::canonicalize(path);
    // The canonical target tracks edits (and identifies include cycles); the
    // configured entry lets the watcher catch atomic symlink replacement.
    if let Ok(canonical) = &target
        && !sources.contains(canonical)
    {
        sources.push(canonical.clone());
    }
    let entry = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    if !sources.contains(&entry) {
        sources.push(entry);
    }
    let canonical = target.with_context(|| format!("config not found: {}", path.display()))?;
    if stack.contains(&canonical) {
        return Err(anyhow!("config include loop detected at {}", canonical.display()).into());
    }
    stack.push(canonical.clone());

    let mut value: Value = {
        let raw = fs::read_to_string(&canonical)
            .with_context(|| format!("failed to read config: {}", canonical.display()))?;
        let expanded = expand_env_cow(&raw)
            .with_context(|| format!("env expansion failed for {}", canonical.display()))?;
        serde_yaml::from_str(&expanded)
            .with_context(|| format!("yaml parse failed for {}", canonical.display()))?
    };

    let mut merged = Value::Mapping(Mapping::new());
    if let Value::Mapping(map) = &mut value
        && let Some(includes) = map.remove(Value::String("include".to_string()))
    {
        let include_list = includes
            .as_sequence()
            .ok_or_else(|| anyhow!("include in {} must be a list of paths", path.display()))?;
        for inc in include_list {
            let inc_path = match inc {
                Value::String(s) => canonical.parent().unwrap_or(Path::new(".")).join(s),
                _ => return Err(anyhow!("include entries must be strings").into()),
            };
            let inc_value = load_value(&inc_path, stack, sources)?;
            merged = merge_values(merged, inc_value);
        }
    }

    merged = merge_values(merged, value);
    stack.pop();
    Ok(merged)
}

fn merge_values(base: Value, overlay: Value) -> Value {
    merge_values_at(&[], base, overlay)
}

fn merge_values_at(path: &[&str], base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Mapping(mut a), Value::Mapping(b)) => {
            if a.is_empty() {
                return Value::Mapping(b);
            }
            for (k, v) in b {
                let merged = if let Some(existing) = a.remove(&k) {
                    let mut next_path = path.to_vec();
                    if let Value::String(key) = &k {
                        next_path.push(key);
                    }
                    if should_append_sequence(&next_path) {
                        merge_sequence_values(existing, v)
                    } else {
                        merge_values_at(&next_path, existing, v)
                    }
                } else {
                    v
                };
                a.insert(k, merged);
            }
            Value::Mapping(a)
        }
        (_, v) => v,
    }
}

fn should_append_sequence(path: &[&str]) -> bool {
    matches!(
        path,
        ["edges" | "upstreams" | "caches"]
            | ["http", "guard_profiles" | "module_chains"]
            | ["traffic", "rate_limit_profiles"]
            | [
                "security",
                "identity_sources" | "named_sets" | "upstream_trust_profiles"
            ]
            | ["security", "decisions", "services"]
            | ["security", "auth", "users"]
    )
}

fn merge_sequence_values(base: Value, overlay: Value) -> Value {
    match (base, overlay) {
        (Value::Sequence(mut a), Value::Sequence(b)) => {
            a.extend(b);
            Value::Sequence(a)
        }
        (_, v) => v,
    }
}
