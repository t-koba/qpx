use crate::files::{has_cfg_test, is_test_file, rust_files_under};
use crate::visitors::{FinalizeVisitor, PanicVisitor, UnwrapVisitor};
use anyhow::{Context, Result, anyhow, bail};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{GenericArgument, PathArguments, ReturnType, Type, Visibility};

fn missing_needles(content: &str, required: &[&str]) -> Vec<String> {
    required
        .iter()
        .filter(|needle| !content.contains(*needle))
        .map(|needle| (*needle).to_string())
        .collect()
}

/// Needles no production file in a check's scope may contain.
///
/// Returns the present (forbidden) needles in table order.
fn present_needles(content: &str, forbidden: &[&str]) -> Vec<String> {
    forbidden
        .iter()
        .filter(|needle| content.contains(*needle))
        .map(|needle| (*needle).to_string())
        .collect()
}

/// Read one workspace-relative file and report its raw needle violations:
/// the missing `required` needles followed by the present `forbidden` ones,
/// in table order. Callers add their own file prefix and bail message.
fn check_file_needles(
    root: &Path,
    rel: &str,
    required: &[&str],
    forbidden: &[&str],
) -> Result<Vec<String>> {
    let path = root.join(rel);
    let content =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut violations = missing_needles(&content, required);
    violations.extend(present_needles(&content, forbidden));
    Ok(violations)
}

fn rel_path<'a>(root: &Path, path: &'a Path) -> Cow<'a, str> {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy()
}

type RatchetDifferences<K> = (Vec<(K, usize, usize)>, Vec<(K, usize, usize)>);

fn ratchet_differences<K: Ord + Clone>(
    actual: &BTreeMap<K, usize>,
    baseline: &BTreeMap<K, usize>,
) -> RatchetDifferences<K> {
    let mut added = Vec::new();
    for (key, count) in actual {
        let allowed = baseline.get(key).copied().unwrap_or(0);
        if *count > allowed {
            added.push((key.clone(), *count, allowed));
        }
    }
    let mut stale = Vec::new();
    for (key, count) in baseline {
        let actual_count = actual.get(key).copied().unwrap_or(0);
        if actual_count < *count {
            stale.push((key.clone(), actual_count, *count));
        }
    }
    (added, stale)
}

fn workspace_member_crates(root: &Path) -> Result<Vec<String>> {
    let content = fs::read_to_string(root.join("Cargo.toml"))
        .with_context(|| "failed to read the workspace manifest".to_string())?;
    let manifest: toml::Value = toml::from_str(&content)
        .with_context(|| "failed to parse the workspace manifest".to_string())?;
    let members = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
        .ok_or_else(|| anyhow!("the workspace manifest has no members list"))?
        .iter()
        .filter_map(|member| member.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    if members.is_empty() {
        bail!("the workspace manifest has no members list");
    }
    for member in &members {
        if member.contains('*') || member.contains('?') || member.contains('[') {
            bail!(
                "the workspace manifest member {member} is a pattern; list each member explicitly"
            );
        }
        if !root.join(member).is_dir() {
            bail!("the workspace manifest member {member} has no directory at the workspace root");
        }
    }
    Ok(members)
}

mod boundaries;
mod deps;
mod gates;
mod hazards;
mod metrics;

pub(crate) use boundaries::*;
pub(crate) use deps::*;
pub(crate) use gates::*;
pub(crate) use hazards::*;
pub(crate) use metrics::*;

#[cfg(test)]
mod tests;
