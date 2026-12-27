use super::*;

// Tokio 1.55.1 requires a distinct windows-link version alongside existing consumers.
const DEPENDENCY_DUPLICATE_NAME_MAX: usize = 33;
const DENY_SKIP_ENTRY_MAX: usize = 35;

pub(crate) fn check_dependency_duplicate_baseline(root: &Path) -> Result<()> {
    let lock_path = root.join("Cargo.lock");
    let lock = fs::read_to_string(&lock_path)
        .with_context(|| format!("failed to read {}", lock_path.display()))?;
    let mut package_versions = BTreeMap::<String, BTreeSet<String>>::new();
    let mut current_name: Option<String> = None;
    for line in lock.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            current_name = None;
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("name = ") {
            current_name = Some(unquote_toml_string(value)?);
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("version = ")
            && let Some(name) = current_name.as_ref()
        {
            package_versions
                .entry(name.clone())
                .or_default()
                .insert(unquote_toml_string(value)?);
        }
    }

    let duplicates = package_versions
        .values()
        .filter(|versions| versions.len() > 1)
        .count();
    if duplicates > DEPENDENCY_DUPLICATE_NAME_MAX {
        bail!(
            "dependency duplicate-name baseline exceeded: {} > {}",
            duplicates,
            DEPENDENCY_DUPLICATE_NAME_MAX
        );
    }
    eprintln!(
        "dependency duplicate-name baseline: {} / {}",
        duplicates, DEPENDENCY_DUPLICATE_NAME_MAX
    );
    Ok(())
}

pub(crate) fn check_dependency_policy_config(root: &Path) -> Result<()> {
    let deny_path = root.join("deny.toml");
    let content = fs::read_to_string(&deny_path)
        .with_context(|| format!("failed to read {}", deny_path.display()))?;
    let value: toml::Value = toml::from_str(&content)
        .with_context(|| format!("failed to parse {}", deny_path.display()))?;
    let mut violations = dependency_policy_config_violations(&value);
    violations.extend(external_wildcard_dependency_violations(root)?);
    if !violations.is_empty() {
        bail!(
            "dependency policy config violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

pub(crate) fn check_workspace_lint_posture(root: &Path) -> Result<()> {
    let cargo_path = root.join("Cargo.toml");
    let cargo_content = fs::read_to_string(&cargo_path)
        .with_context(|| format!("failed to read {}", cargo_path.display()))?;
    let cargo: toml::Value = toml::from_str(&cargo_content)
        .with_context(|| format!("failed to parse {}", cargo_path.display()))?;
    let mut violations = workspace_lint_posture_violations(&cargo);
    for (rel, required) in [
        ("qpx-acme/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        (
            "qpx-auth/src/lib.rs",
            &["#![warn(missing_docs)]", "#![forbid(unsafe_code)]"][..],
        ),
        ("qpx-core/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        (
            "qpx-h3/src/lib.rs",
            &["#![warn(missing_docs)]", "#![forbid(unsafe_code)]"][..],
        ),
        ("qpx-http/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        ("qpxd/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        ("qpxd-cache/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        ("qpxf/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        (
            "qpx-observability/src/lib.rs",
            &["#![warn(missing_docs)]"][..],
        ),
        (
            "qpx-wasm/src/lib.rs",
            &["#![warn(missing_docs)]", "#![forbid(unsafe_code)]"][..],
        ),
        ("qpx-webdav/src/lib.rs", &["#![warn(missing_docs)]"][..]),
        ("qpxc/src/main.rs", &["#![forbid(unsafe_code)]"][..]),
    ] {
        let content =
            fs::read_to_string(root.join(rel)).with_context(|| format!("failed to read {rel}"))?;
        for needle in required {
            if !content.contains(needle) {
                violations.push(format!("{rel} missing {needle}"));
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "workspace lint posture violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

pub(crate) fn workspace_lint_posture_violations(cargo: &toml::Value) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(workspace) = cargo.get("workspace").and_then(toml::Value::as_table) else {
        return vec!["Cargo.toml missing [workspace]".to_string()];
    };
    let rust_version = workspace
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|package| package.get("rust-version"))
        .and_then(toml::Value::as_str);
    if rust_version != Some("1.97") {
        violations.push("workspace.package.rust-version must be 1.97".to_string());
    }
    let Some(lints) = workspace.get("lints").and_then(toml::Value::as_table) else {
        violations.push("Cargo.toml missing [workspace.lints]".to_string());
        return violations;
    };
    let rust_lints = lints.get("rust").and_then(toml::Value::as_table);
    for lint in ["dead_code", "unsafe_op_in_unsafe_fn", "unused"] {
        if rust_lints
            .and_then(|table| table.get(lint))
            .and_then(toml::Value::as_str)
            != Some("deny")
        {
            violations.push(format!("workspace rust lint {lint} must be deny"));
        }
    }
    let clippy_lints = lints.get("clippy").and_then(toml::Value::as_table);
    if clippy_lints
        .and_then(|table| table.get("undocumented_unsafe_blocks"))
        .and_then(toml::Value::as_str)
        != Some("deny")
    {
        violations
            .push("workspace clippy lint undocumented_unsafe_blocks must be deny".to_string());
    }
    violations
}

pub(crate) fn dependency_policy_config_violations(value: &toml::Value) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(bans) = value.get("bans").and_then(toml::Value::as_table) else {
        return vec!["deny.toml missing [bans]".to_string()];
    };
    if bans.get("multiple-versions").and_then(toml::Value::as_str) != Some("deny") {
        violations.push("deny.toml bans.multiple-versions must be deny".to_string());
    }
    if bans.get("wildcards").and_then(toml::Value::as_str) != Some("allow") {
        violations.push(
            "deny.toml bans.wildcards must be allow; xtask rejects external wildcard dependencies"
                .to_string(),
        );
    }
    if bans
        .get("skip-tree")
        .and_then(toml::Value::as_array)
        .is_none_or(|skip_tree| !skip_tree.is_empty())
    {
        violations.push("deny.toml bans.skip-tree must stay empty".to_string());
    }
    let skip = bans
        .get("skip")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    if skip.len() > DENY_SKIP_ENTRY_MAX {
        violations.push(format!(
            "deny.toml skip baseline exceeded: {} > {}",
            skip.len(),
            DENY_SKIP_ENTRY_MAX
        ));
    }
    for (idx, entry) in skip.iter().enumerate() {
        let Some(table) = entry.as_table() else {
            violations.push(format!("deny.toml bans.skip[{idx}] must be a table"));
            continue;
        };
        if table
            .get("crate")
            .and_then(toml::Value::as_str)
            .is_none_or(str::is_empty)
        {
            violations.push(format!("deny.toml bans.skip[{idx}] missing crate"));
        }
        if table
            .get("reason")
            .and_then(toml::Value::as_str)
            .is_none_or(str::is_empty)
        {
            violations.push(format!("deny.toml bans.skip[{idx}] missing reason"));
        }
    }
    let Some(sources) = value.get("sources").and_then(toml::Value::as_table) else {
        violations.push("deny.toml missing [sources]".to_string());
        return violations;
    };
    if sources
        .get("unknown-registry")
        .and_then(toml::Value::as_str)
        != Some("deny")
    {
        violations.push("deny.toml sources.unknown-registry must be deny".to_string());
    }
    if sources.get("unknown-git").and_then(toml::Value::as_str) != Some("deny") {
        violations.push("deny.toml sources.unknown-git must be deny".to_string());
    }
    violations
}

const DEPENDENCY_SECTIONS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// Every dependency table a manifest declares, named by its TOML path: the
/// plain sections, their `[target.<cfg>.*]` variants and the workspace root's
/// `[workspace.dependencies]`.
fn dependency_tables(manifest: &toml::Value) -> Vec<(String, &toml::Table)> {
    let mut tables = Vec::new();
    for section in DEPENDENCY_SECTIONS {
        if let Some(deps) = manifest.get(section).and_then(toml::Value::as_table) {
            tables.push((section.to_string(), deps));
        }
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for (target, config) in targets {
            for section in DEPENDENCY_SECTIONS {
                if let Some(deps) = config.get(section).and_then(toml::Value::as_table) {
                    tables.push((format!("target.{target}.{section}"), deps));
                }
            }
        }
    }
    if let Some(deps) = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        tables.push(("workspace.dependencies".to_string(), deps));
    }
    tables
}

pub(crate) fn external_wildcard_dependency_violations(root: &Path) -> Result<Vec<String>> {
    let mut manifests = Vec::new();
    for member in workspace_member_crates(root)? {
        let manifest_path = root.join(&member).join("Cargo.toml");
        let content = fs::read_to_string(&manifest_path)
            .with_context(|| format!("failed to read {}", manifest_path.display()))?;
        let manifest: toml::Value = toml::from_str(&content)
            .with_context(|| format!("failed to parse {}", manifest_path.display()))?;
        manifests.push((format!("{member}/Cargo.toml"), manifest));
    }
    let workspace_path = root.join("Cargo.toml");
    let content = fs::read_to_string(&workspace_path)
        .with_context(|| format!("failed to read {}", workspace_path.display()))?;
    let workspace_manifest: toml::Value = toml::from_str(&content)
        .with_context(|| format!("failed to parse {}", workspace_path.display()))?;
    manifests.push(("Cargo.toml".to_string(), workspace_manifest));

    let mut violations = Vec::new();
    for (label, manifest) in manifests {
        for (section, deps) in dependency_tables(&manifest) {
            for (name, dep) in deps {
                if dependency_is_external_wildcard(dep) {
                    violations.push(format!(
                        "{label} {section}.{name} must use workspace, path, or an explicit version"
                    ));
                }
            }
        }
    }
    Ok(violations)
}

pub(crate) fn dependency_is_external_wildcard(dep: &toml::Value) -> bool {
    match dep {
        toml::Value::String(version) => version.trim() == "*",
        toml::Value::Table(table) => {
            !table.contains_key("workspace")
                && !table.contains_key("path")
                && table
                    .get("version")
                    .and_then(toml::Value::as_str)
                    .is_none_or(|version| version.trim() == "*")
        }
        _ => false,
    }
}

fn unquote_toml_string(value: &str) -> Result<String> {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Ok(inner.to_string())
    } else {
        bail!("expected quoted Cargo.lock value, got {trimmed:?}")
    }
}
