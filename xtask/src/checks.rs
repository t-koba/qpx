use crate::budget::TotalLocBudgets;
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

const LIBRARY_ANYHOW_BOUNDARY_MAX: usize = 0;
const RAW_METRIC_MACRO_MAX: usize = 0;
const TEST_HELPER_DUPLICATE_MAX: usize = 0;
const DEPENDENCY_DUPLICATE_NAME_MAX: usize = 35;
const DENY_SKIP_ENTRY_MAX: usize = 53;
const POOL_STRUCT_BASELINE_MAX: usize = 7;
const QPXD_TLS_TYPE_BASELINE_MAX: usize = 1;
const DIRECT_HEADER_MUTATION_BASELINE_MAX: usize = 0;
const DIRECT_RESPONSE_POLICY_ENGINE_BASELINE_MAX: usize = 0;
const DISPATCH_PARALLEL_FILE_BASELINES: &[(&str, usize)] = &[
    ("access.rs", 2),
    ("prepare.rs", 3),
    ("policy.rs", 2),
    ("types.rs", 3),
    ("outcome.rs", 2),
];
fn duplicate_test_helpers() -> impl Iterator<Item = &'static str> {
    include_str!("../duplicate-test-helpers.txt").lines()
}

fn qpx_core_tls_allowed() -> impl Iterator<Item = &'static str> {
    include_str!("../qpx-core-tls-allowed.txt").lines()
}

struct FinalizeRule {
    path: &'static str,
    allowed_functions: Vec<&'static str>,
}

fn finalize_rules() -> impl Iterator<Item = FinalizeRule> {
    include_str!("../finalize-rules.tsv")
        .lines()
        .filter_map(|line| {
            let (path, allowed) = line.split_once('\t')?;
            Some(FinalizeRule {
                path,
                allowed_functions: allowed
                    .split(',')
                    .filter(|value| !value.is_empty())
                    .collect(),
            })
        })
}

// Shared needle helpers for the file-content checks below. Each check owns a
// small table of required and/or forbidden needles; these helpers evaluate
// the tables so the per-check wrappers stay one-liners with no copy-pasted
// contains loops.

/// Needles every production file in a check's scope must contain.
///
/// Returns the missing needles in table order; wrappers either report them
/// directly or collapse them into a single message.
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

pub(crate) fn check_total_loc_budgets(root: &Path, budgets: TotalLocBudgets) -> Result<()> {
    let totals = measure_total_loc(root)?;
    let notices = [
        (
            "production rust LOC",
            totals.production_rust,
            budgets.production_rust,
        ),
        ("test rust LOC", totals.test_rust, budgets.test_rust),
        (
            "docs markdown LOC",
            totals.docs_markdown,
            budgets.docs_markdown,
        ),
    ]
    .into_iter()
    .filter(|(_, actual, max)| actual > max)
    .map(|(label, actual, max)| format!("{label}: {actual} > {max}"))
    .collect::<Vec<_>>();
    if !notices.is_empty() {
        eprintln!(
            "advisory workspace total LOC budget notices:\n{}",
            notices.join("\n")
        );
    }
    eprintln!(
        "workspace LOC advisory baselines: production_rust={} / {}, test_rust={} / {}, docs_markdown={} / {}",
        totals.production_rust,
        budgets.production_rust,
        totals.test_rust,
        budgets.test_rust,
        totals.docs_markdown,
        budgets.docs_markdown
    );
    Ok(())
}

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
    let cargo_path = root.join("Cargo.toml");
    let cargo_content = fs::read_to_string(&cargo_path)
        .with_context(|| format!("failed to read {}", cargo_path.display()))?;
    let cargo: toml::Value = toml::from_str(&cargo_content)
        .with_context(|| format!("failed to parse {}", cargo_path.display()))?;
    violations.extend(external_wildcard_dependency_violations(root, &cargo)?);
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
        (
            "qpx-h3/src/lib.rs",
            &["#![warn(missing_docs)]", "#![forbid(unsafe_code)]"][..],
        ),
        (
            "qpx-observability/src/lib.rs",
            &["#![warn(missing_docs)]"][..],
        ),
        (
            "qpx-wasm/src/lib.rs",
            &["#![warn(missing_docs)]", "#![forbid(unsafe_code)]"][..],
        ),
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

fn workspace_lint_posture_violations(cargo: &toml::Value) -> Vec<String> {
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

fn dependency_policy_config_violations(value: &toml::Value) -> Vec<String> {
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

fn external_wildcard_dependency_violations(
    root: &Path,
    cargo: &toml::Value,
) -> Result<Vec<String>> {
    let Some(members) = cargo
        .get("workspace")
        .and_then(toml::Value::as_table)
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
    else {
        return Ok(vec!["Cargo.toml missing workspace.members".to_string()]);
    };

    let mut violations = Vec::new();
    for member in members.iter().filter_map(toml::Value::as_str) {
        if member.contains('*') {
            continue;
        }
        let manifest_path = root.join(member).join("Cargo.toml");
        if !manifest_path.exists() {
            continue;
        }
        let content = fs::read_to_string(&manifest_path)
            .with_context(|| format!("failed to read {}", manifest_path.display()))?;
        let manifest: toml::Value = toml::from_str(&content)
            .with_context(|| format!("failed to parse {}", manifest_path.display()))?;
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let Some(deps) = manifest.get(section).and_then(toml::Value::as_table) else {
                continue;
            };
            for (name, dep) in deps {
                if dependency_is_external_wildcard(dep) {
                    violations.push(format!(
                        "{member}/Cargo.toml {section}.{name} must use workspace, path, or an explicit version"
                    ));
                }
            }
        }
    }
    Ok(violations)
}

fn dependency_is_external_wildcard(dep: &toml::Value) -> bool {
    match dep {
        toml::Value::String(version) => version.trim() == "*",
        toml::Value::Table(table) => {
            !table.contains_key("workspace")
                && !table.contains_key("path")
                && table.get("version").is_none_or(|version| {
                    version.as_str().is_none_or(|version| version.trim() == "*")
                })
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

struct TotalLoc {
    production_rust: usize,
    test_rust: usize,
    docs_markdown: usize,
}

fn measure_total_loc(root: &Path) -> Result<TotalLoc> {
    let mut production_rust = 0usize;
    let mut test_rust = 0usize;
    for crate_dir in workspace_member_crates(root)? {
        let crate_root = root.join(crate_dir);
        if !crate_root.is_dir() {
            continue;
        }
        let src = crate_root.join("src");
        if src.is_dir() {
            for path in rust_files_under(&src)? {
                let content = fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?;
                if is_test_file(&path) {
                    test_rust += count_code_lines(&content);
                } else {
                    let (production, tests) = split_inline_test_code_lines(&content);
                    production_rust += production;
                    test_rust += tests;
                }
            }
        }
        let tests = crate_root.join("tests");
        if tests.is_dir() {
            for path in rust_files_under(&tests)? {
                let content = fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?;
                test_rust += count_code_lines(&content);
            }
        }
    }

    let docs_markdown = count_markdown_loc(&root.join("docs"))?
        + count_markdown_file(root.join("ARCHITECTURE.md").as_path())?
        + count_markdown_file(root.join("README.md").as_path())?;

    Ok(TotalLoc {
        production_rust,
        test_rust,
        docs_markdown,
    })
}

fn split_inline_test_code_lines(content: &str) -> (usize, usize) {
    let mut production = 0usize;
    let mut tests = 0usize;
    let mut in_test = false;
    let mut test_depth = 0isize;
    let mut pending_cfg_test = false;
    let mut classifier = LineClassifier::default();
    for line in content.lines() {
        let blanked = blank_string_literals(line);
        let trimmed = blanked.trim_start();
        if !in_test && trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test && trimmed.starts_with("mod tests") && trimmed.contains('{') {
            in_test = true;
            test_depth = brace_delta(&blanked);
            pending_cfg_test = false;
            continue;
        }
        if pending_cfg_test {
            pending_cfg_test = false;
        }
        if classifier.is_counted(line) {
            if in_test {
                tests += 1;
            } else {
                production += 1;
            }
        }
        if in_test {
            test_depth += brace_delta(&blanked);
            if test_depth <= 0 {
                in_test = false;
                test_depth = 0;
            }
        }
    }
    (production, tests)
}

fn count_code_lines(content: &str) -> usize {
    let mut classifier = LineClassifier::default();
    content
        .lines()
        .filter(|line| classifier.is_counted(line))
        .count()
}

#[derive(Default)]
struct LineClassifier {
    in_block_comment: bool,
}

impl LineClassifier {
    /// A line contributes to LOC when it has code outside `//` and `/* */`
    /// comments. Block-comment state carries across lines, so a `*x = y;`
    /// deref assignment counts while a `*`-prefixed comment continuation does
    /// not.
    fn is_counted(&mut self, line: &str) -> bool {
        let line = blank_string_literals(line);
        let mut rest = line.as_str();
        let mut counted = false;
        loop {
            if self.in_block_comment {
                match rest.find("*/") {
                    Some(end) => {
                        rest = &rest[end + 2..];
                        self.in_block_comment = false;
                    }
                    None => break,
                }
                continue;
            }
            let block = rest.find("/*");
            let line_comment = rest.find("//");
            match (block, line_comment) {
                (Some(block), Some(line_comment)) if line_comment < block => {
                    counted |= has_code(&rest[..line_comment]);
                    break;
                }
                (Some(block), _) => {
                    counted |= has_code(&rest[..block]);
                    rest = &rest[block + 2..];
                    self.in_block_comment = true;
                }
                (None, Some(line_comment)) => {
                    counted |= has_code(&rest[..line_comment]);
                    break;
                }
                (None, None) => {
                    counted |= has_code(rest);
                    break;
                }
            }
        }
        counted
    }
}

/// Blanks the contents of string and raw-string literals so comment markers
/// inside them cannot open or close block comments. Char literals are left
/// alone: they cannot contain the two-character `/*` or `//` sequences used
/// here, and treating `'` as a quote would break Rust lifetimes.
fn blank_string_literals(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                i += 1;
                if bytes.get(i - 1) == Some(&b'"') {
                    break;
                }
            }
            out.push(b' ');
            continue;
        }
        if bytes[i] == b'r' {
            let mut hashes = 0;
            while bytes.get(i + 1 + hashes) == Some(&b'#') {
                hashes += 1;
            }
            if bytes.get(i + 1 + hashes) == Some(&b'"') {
                let mut j = i + 2 + hashes;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'"'
                        && bytes.get(j + 1..j + 1 + hashes) == Some(&vec![b'#'; hashes][..])
                    {
                        j += 1 + hashes;
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                let end = if closed { j } else { bytes.len() };
                out.extend(std::iter::repeat_n(b' ', end - i));
                i = end;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

fn has_code(fragment: &str) -> bool {
    !fragment.trim().is_empty()
}

fn brace_delta(line: &str) -> isize {
    let uncommented = line.split("//").next().unwrap_or(line);
    uncommented.matches('{').count() as isize - uncommented.matches('}').count() as isize
}

fn count_markdown_loc(root: &Path) -> Result<usize> {
    if !root.is_dir() {
        return Ok(0);
    }
    let mut total = 0usize;
    for entry in fs::read_dir(root).with_context(|| format!("failed to read {}", root.display()))? {
        let entry = entry.with_context(|| format!("failed to read entry in {}", root.display()))?;
        let path = entry.path();
        if path.is_dir() {
            total += count_markdown_loc(&path)?;
        } else {
            total += count_markdown_file(&path)?;
        }
    }
    Ok(total)
}

fn count_markdown_file(path: &Path) -> Result<usize> {
    if path.extension().and_then(|value| value.to_str()) != Some("md") {
        return Ok(0);
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count())
}

fn rel_path<'a>(root: &Path, path: &'a Path) -> Cow<'a, str> {
    path.strip_prefix(root).unwrap_or(path).to_string_lossy()
}

pub(crate) fn check_qpx_core_tls_baseline(root: &Path) -> Result<()> {
    let cargo_toml = root.join("qpx-core/Cargo.toml");
    let content = fs::read_to_string(&cargo_toml)
        .with_context(|| format!("failed to read {}", cargo_toml.display()))?;
    let value: toml::Value = toml::from_str(&content)
        .with_context(|| format!("failed to parse {}", cargo_toml.display()))?;
    let dependencies = value
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| anyhow!("qpx-core/Cargo.toml is missing [dependencies]"))?;

    let allowed = qpx_core_tls_allowed().collect::<BTreeSet<_>>();
    let mut violations = Vec::new();
    for name in dependencies.keys() {
        let is_tlsish = name.contains("tls")
            || name.contains("rustls")
            || matches!(name.as_str(), "rcgen" | "webpki-roots" | "lru");
        if is_tlsish && !allowed.contains(name.as_str()) {
            violations.push(name.clone());
        }
    }
    if !violations.is_empty() {
        bail!(
            "qpx-core direct TLS dependencies exceeded baseline: {}",
            violations.join(", ")
        );
    }
    Ok(())
}

pub(crate) fn check_finalize_entrypoints(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for rule in finalize_rules() {
        let path = root.join(rule.path);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let syntax = syn::parse_file(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let mut visitor = FinalizeVisitor::default();
        visitor.visit_file(&syntax);
        for call in visitor.calls {
            if !rule.allowed_functions.contains(&call.enclosing_fn.as_str()) {
                violations.push(format!(
                    "{}: {} called inside {}",
                    rule.path, call.callee, call.enclosing_fn
                ));
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "entrypoint finalize_response violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

pub(crate) fn check_documented_unsafe_blocks(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for crate_dir in workspace_member_crates(root)?
        .into_iter()
        .filter(|crate_dir| crate_dir != "xtask")
    {
        let src = root.join(crate_dir).join("src");
        if !src.is_dir() {
            continue;
        }
        for path in rust_files_under(&src)? {
            if is_test_file(&path) {
                continue;
            }
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let lines = content.lines().collect::<Vec<_>>();
            let rel = rel_path(root, &path);
            for (idx, line) in lines.iter().enumerate() {
                if !line.contains("unsafe") || line.trim_start().starts_with("//") {
                    continue;
                }
                if line.contains("unsafe fn") || line.contains("unsafe trait") {
                    continue;
                }
                if !line.contains("unsafe {") {
                    continue;
                }
                let start = idx.saturating_sub(4);
                let has_safety = lines[start..idx]
                    .iter()
                    .any(|candidate| candidate.contains("SAFETY:"));
                if !has_safety {
                    violations.push(format!(
                        "{}:{}: unsafe block missing SAFETY comment",
                        rel,
                        idx + 1
                    ));
                }
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "undocumented unsafe block violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

// Recorded existing production panic debt. `cargo xtask structure` fails on a new or
// raised occurrence and on a stale count, so this inventory only ratchets down.
const PRODUCTION_UNWRAP_BASELINE: &str = include_str!("../production-unwraps-baseline.tsv");

type ProductionUnwrapKey = (String, String, String);

fn production_unwrap_baseline() -> Result<BTreeMap<ProductionUnwrapKey, usize>> {
    let mut baseline = BTreeMap::new();
    for (index, line) in PRODUCTION_UNWRAP_BASELINE.lines().enumerate() {
        let line = line.trim_end();
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() != 4 {
            bail!("invalid production unwrap baseline line {}", index + 1);
        }
        if !matches!(fields[2], "unwrap" | "expect") {
            bail!(
                "invalid production unwrap method on baseline line {}",
                index + 1
            );
        }
        let count = fields[3].parse::<usize>().with_context(|| {
            format!(
                "invalid production unwrap count on baseline line {}",
                index + 1
            )
        })?;
        if count == 0 {
            bail!(
                "production unwrap baseline line {} must have a positive count",
                index + 1
            );
        }
        let key = (
            fields[0].to_string(),
            fields[1].to_string(),
            fields[2].to_string(),
        );
        if baseline.insert(key, count).is_some() {
            bail!("duplicate production unwrap baseline line {}", index + 1);
        }
    }
    Ok(baseline)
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

pub(crate) fn check_production_unwraps(root: &Path) -> Result<()> {
    let mut actual = BTreeMap::new();
    visit_production_sources(root, |rel, syntax| {
        let mut visitor = UnwrapVisitor::default();
        visitor.visit_file(&syntax);
        for call in visitor.panicking_calls {
            *actual
                .entry((rel.clone(), call.enclosing_fn, call.method))
                .or_insert(0) += 1;
        }
        Ok(())
    })?;
    let baseline = production_unwrap_baseline()?;
    let (added, stale) = ratchet_differences(&actual, &baseline);
    if !added.is_empty() || !stale.is_empty() {
        let added = added
            .into_iter()
            .map(|(key, count, allowed)| {
                format!(
                    "{}: {}() in {} (actual {count}, baseline {allowed})",
                    key.0, key.2, key.1
                )
            })
            .collect::<Vec<_>>();
        let stale = stale
            .into_iter()
            .map(|(key, actual_count, count)| {
                format!(
                    "{}: {}() in {} (actual {actual_count}, baseline {count})",
                    key.0, key.2, key.1
                )
            })
            .collect::<Vec<_>>();
        let mut details = Vec::new();
        if !added.is_empty() {
            details.push(format!(
                "new or raised production unwrap()/expect() sites:\n{}",
                added.join("\n")
            ));
        }
        if !stale.is_empty() {
            details.push(format!(
                "stale baseline entries; lower or remove their counts:\n{}",
                stale.join("\n")
            ));
        }
        bail!(
            "production unwrap()/expect() ratchet violations:\n{}",
            details.join("\n")
        );
    }
    Ok(())
}

pub(crate) fn check_production_panics(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    visit_production_sources(root, |rel, syntax| {
        let mut visitor = PanicVisitor::default();
        visitor.visit_file(&syntax);
        for call in visitor.panics {
            violations.push(format!(
                "{rel}: {}!() in {}",
                call.macro_name, call.enclosing_fn
            ));
        }
        Ok(())
    })?;
    if !violations.is_empty() {
        bail!(
            "production panic/todo/unimplemented violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn visit_production_sources(
    root: &Path,
    mut visit: impl FnMut(String, syn::File) -> Result<()>,
) -> Result<()> {
    for crate_dir in workspace_member_crates(root)? {
        let scan_root = root.join(crate_dir).join("src");
        for path in rust_files_under(scan_root.as_path())? {
            if is_test_file(&path) {
                continue;
            }
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let syntax = syn::parse_file(&content)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            if has_cfg_test(&syntax.attrs) {
                continue;
            }
            visit(rel_path(root, &path).to_string(), syntax)?;
        }
    }
    Ok(())
}

pub(crate) fn check_dispatch_dependency_direction(root: &Path) -> Result<()> {
    let dispatch_dir = root.join("qpxd/src/http/dispatch");
    if !dispatch_dir.is_dir() {
        bail!("qpxd/src/http/dispatch is missing");
    }
    let forbidden = [
        "crate::forward",
        "crate::reverse",
        "crate::transparent",
        "super::super::forward",
        "super::super::reverse",
        "super::super::transparent",
    ];
    let mut violations = Vec::new();
    for path in rust_files_under(&dispatch_dir)? {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let rel = rel_path(root, &path);
        for needle in forbidden {
            if content.contains(needle) {
                violations.push(format!("{rel}: imports mode-specific module via {needle}"));
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "http/dispatch dependency direction violations:\n{}",
            violations.join("\n")
        );
    }
    let acceptance = fs::read_to_string(root.join("scripts/check-ci-acceptance-gates.sh"))?;
    for needle in "fn policy_id(&self) -> Option<&str>;fn policy_tags(&self) -> &[String];build_dispatch_audit_context;apply_decision_service_http_access;apply_dispatch_response_policy;dispatch_cache_collapse_continue;finalize_dispatch_collapsed_cache_decision;check_dispatch_limit_response_commonality;check_http_token_vocabulary_single_owner;check_content_length_single_owner;check_dispatch_annotated_local_response_commonality;check_response_capture_after_finalize;check_proxy_authorization_header_boundary;check_reverse_response_rules_dispatch_boundary;check_h3_origin_pool_load_semantics;check_qpxf_cgi_header_parser_zero_copy;check_qpx_h3_static_response_boundary;check_rpc_frame_boundary_tests;finalize_response_headers_common;finalize_response_with_headers_in_place;set_proxy_authorization_header;trait HeaderTransform;trait ResponseTransform;MIRROR_MAX_INFLIGHT_PER_ENDPOINT;collect_decision_service_response_body;request_side_fail_closed;send_prefixed_datagram;validate_secure_file_handle".split(';') {
        if !acceptance.contains(needle) {
            bail!("CI acceptance gate is missing required check: {needle}");
        }
    }
    Ok(())
}

pub(crate) fn check_architecture_baselines(root: &Path) -> Result<()> {
    check_dispatch_parallel_file_baseline(root)?;
    check_connection_pool_trait_boundary(root)?;
    check_pool_struct_baseline(root)?;
    check_qpxd_tls_type_baseline(root)?;
    check_response_transform_baselines(root)?;
    check_reverse_response_rules_dispatch_boundary(root)?;
    check_proxy_authorization_header_boundary(root)?;
    check_dispatch_access_commonality_baseline(root)?;
    check_dispatch_audit_builder_commonality(root)?;
    check_canonical_config_loader_baseline(root)?;
    check_manual_session_shard_modulo_baseline(root)?;
    check_shard_initialization_helper_baseline(root)?;
    check_reverse_dispatch_no_debug_cache_keys(root)?;
    check_qpx_h3_datagram_send_boundary(root)?;
    check_h3_open_queue_backpressure_baseline(root)?;
    check_h3_origin_pool_load_semantics(root)?;
    check_reverse_mirror_spawn_backpressure(root)?;
    check_decision_service_response_buffering(root)?;
    check_response_compression_worker_backpressure(root)?;
    check_reverse_retry_template_bounded_body(root)?;
    check_http_module_body_mode_contract(root)?;
    check_rpc_frame_boundary_tests(root)?;
    check_qpxr_capture_publish_order(root)?;
    check_qpxf_cgi_header_parser_zero_copy(root)?;
    check_qpxf_ipc_cleanup_backpressure(root)?;
    check_secure_file_write_boundaries(root)?;
    check_qpx_h3_static_response_boundary(root)?;
    check_dispatch_cache_collapse_commonality(root)?;
    check_dispatch_limit_response_commonality(root)?;
    check_http_token_vocabulary_single_owner(root)?;
    check_content_length_single_owner(root)?;
    check_http_response_body_hard_cap(root)?;
    check_dispatch_annotated_local_response_commonality(root)?;
    check_dispatch_max_forwards_response_commonality(root)?;
    check_dispatch_body_too_large_response_commonality(root)?;
    Ok(())
}

pub(crate) fn check_secret_zeroize_boundaries(root: &Path) -> Result<()> {
    let util = fs::read_to_string(root.join("qpxd/src/policy_context/util.rs"))?;
    let local = fs::read_to_string(root.join("qpx-auth/src/auth/local.rs"))?;
    let cargo = fs::read_to_string(root.join("Cargo.toml"))?;
    let violations = secret_zeroize_boundary_violations(&util, &local, &cargo);
    if !violations.is_empty() {
        bail!(
            "secret zeroize boundary violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn secret_zeroize_boundary_violations(
    policy_util: &str,
    auth_local: &str,
    cargo_toml: &str,
) -> Vec<String> {
    let mut violations = missing_needles(cargo_toml, &["zeroize = \"1\""]);
    violations.extend(missing_needles(
        policy_util,
        &[
            "use zeroize::Zeroizing;",
            "let secret = Zeroizing::new(",
            "Arc::<[u8]>::from(secret.as_slice())",
        ],
    ));
    violations.extend(missing_needles(
        auth_local,
        &[
            "use zeroize::Zeroize;",
            "struct LocalPasswordDigest",
            "impl Drop for LocalPasswordDigest",
            "self.0.zeroize();",
            "struct LocalDigestHa1",
            "impl Drop for LocalDigestHa1",
        ],
    ));
    violations
}
fn check_reverse_dispatch_no_debug_cache_keys(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/reverse/transport/dispatch.rs",
        "qpxd/src/reverse/transport/dispatch/prepare.rs",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        let content = fs::read_to_string(root.join(rel))?;
        for violation in reverse_debug_cache_key_violations(&content) {
            violations.push(format!("{rel}: {violation}"));
        }
    }
    if !violations.is_empty() {
        bail!(
            "reverse dispatch hot path must not allocate Debug cache keys:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn reverse_debug_cache_key_violations(content: &str) -> Vec<String> {
    present_needles(content, &["format!(\"{:?}\"", "format!(r#\"{:?}\""])
        .into_iter()
        .map(|_| "format!(\"{:?}\")".to_string())
        .collect()
}
fn check_dispatch_access_commonality_baseline(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/forward/request/dispatch.rs",
        "qpxd/src/reverse/transport/dispatch/access.rs",
        "qpxd/src/transparent/http/dispatch/complete.rs",
        "qpxd/src/http/mitm/dispatch.rs",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        let path = root.join(rel);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        violations.extend(
            dispatch_access_commonality_violations(&content)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "dispatch access commonality baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn dispatch_access_commonality_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    // The combined stage wraps audit construction and decision_service application;
    // dispatchers may either call it or use the two shared primitives, but
    // must never hand-roll the sequence.
    if !content.contains("enforce_http_access(") {
        violations.extend(
            missing_needles(
                content,
                &[
                    "build_dispatch_audit_context(",
                    "apply_decision_service_http_access(",
                ],
            )
            .into_iter()
            .map(|needle| format!("missing {}", needle.trim_end_matches('('))),
        );
    }
    violations.extend(present_needles(
        content,
        &[
            "DispatchAuditContext::new(",
            ".policy_id()",
            ".policy_tags()",
            "DecisionServiceEnforcement::Continue",
            "DecisionServiceEnforcement::Deny",
        ],
    ));
    violations
}
fn check_dispatch_audit_builder_commonality(root: &Path) -> Result<()> {
    let paths = [
        ("qpxd/src/forward/request/dispatch.rs", true),
        ("qpxd/src/forward/request/dispatch/policy.rs", true),
        ("qpxd/src/http/mitm/dispatch.rs", true),
        (
            "qpxd/src/transparent/http/dispatch/prepare_helpers.rs",
            true,
        ),
        ("qpxd/src/reverse/transport/dispatch.rs", false),
    ];
    let mut violations = Vec::new();
    for (rel, require_builder) in paths {
        let content = fs::read_to_string(root.join(rel))?;
        violations.extend(
            dispatch_audit_builder_commonality_violations(&content, require_builder)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "dispatch audit builder commonality violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn dispatch_audit_builder_commonality_violations(
    content: &str,
    require_builder: bool,
) -> Vec<String> {
    let mut violations = Vec::new();
    if require_builder && !content.contains("build_dispatch_audit_context(") {
        violations.push("missing build_dispatch_audit_context".to_string());
    }
    violations.extend(present_needles(content, &["DispatchAuditContext::new("]));
    violations
}
fn check_connection_pool_trait_boundary(root: &Path) -> Result<()> {
    let mod_rel = "qpxd/src/upstream/pool/mod.rs";
    let mod_content = fs::read_to_string(root.join(mod_rel))?;
    let cluster_rel = "qpxd/src/upstream/pool/cluster.rs";
    let cluster_content = fs::read_to_string(root.join(cluster_rel))?;
    let violations = connection_pool_trait_boundary_violations(&mod_content, &cluster_content);
    if !violations.is_empty() {
        bail!(
            "connection pool trait boundary violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn connection_pool_trait_boundary_violations(
    mod_content: &str,
    cluster_content: &str,
) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        mod_content,
        &[
            "trait ConnectionPool<T>",
            "type Acquire;",
            "fn acquire_connection",
        ],
    )
    .is_empty()
    {
        violations.push("missing ConnectionPool acquire contract".to_string());
    }
    if !missing_needles(
        cluster_content,
        &[
            "impl ConnectionPool<ResolvedUpstreamProxy> for Arc<UpstreamProxyCluster>",
            "self.select()",
        ],
    )
    .is_empty()
    {
        violations.push("UpstreamProxyCluster must implement ConnectionPool acquisition without changing selection semantics".to_string());
    }
    violations
}
fn check_dispatch_cache_collapse_commonality(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/forward/request/dispatch/request_dispatch_cache.rs",
        "qpxd/src/reverse/transport/dispatch/dispatch_cache.rs",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        let path = root.join(rel);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        violations.extend(
            dispatch_cache_collapse_commonality_violations(&content)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "dispatch cache collapse commonality baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn dispatch_cache_collapse_commonality_violations(content: &str) -> Vec<String> {
    let mut violations: Vec<String> = missing_needles(
        content,
        &[
            "dispatch_cache_collapse_continue(",
            "dispatch_cache_collapse_response(",
            "finalize_dispatch_collapsed_cache_decision(",
        ],
    )
    .into_iter()
    .map(|needle| format!("missing {}", needle.trim_end_matches('(')))
    .collect();
    violations.extend(present_needles(
        content,
        &[
            "DispatchOutcome::CacheCollapsedHit",
            "DispatchOutcome::CacheCollapsedStale",
        ],
    ));
    violations
}
const DISPATCH_LIMIT_RESPONSE_FORBIDDEN: &[&str] = &[
    "too_many_requests_response(",
    "DispatchOutcome::RateLimited",
    "DispatchOutcome::ConcurrencyLimited",
];

fn check_dispatch_limit_response_commonality(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/forward/request/dispatch",
        "qpxd/src/reverse/transport/dispatch",
        "qpxd/src/transparent/http/dispatch",
        "qpxd/src/http/mitm",
        "qpxd/src/http/dispatch",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        for path in rust_files_under(&root.join(rel))? {
            let rel_path = rel_path(root, &path);
            if rel_path == "qpxd/src/http/dispatch/limit_response.rs" {
                continue;
            }
            violations.extend(
                check_file_needles(
                    root,
                    rel_path.as_ref(),
                    &[],
                    DISPATCH_LIMIT_RESPONSE_FORBIDDEN,
                )?
                .into_iter()
                .map(|violation| format!("{rel_path}: {violation}")),
            );
        }
    }
    if !violations.is_empty() {
        bail!(
            "dispatch limit response commonality baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}
/// The HTTP token grammar and the comma-separated header token search have
/// one owner: `qpx-core::http_token`.
///
/// The owner sits below the crates that use it - the configuration
/// validation, the DPoP claim validation and the HTTP runtime - so a single
/// implementation can serve all of them. A copy in any of them would let the
/// Forwarded element names, the WebSocket subprotocol names, the Connection
/// tokens, the configuration's header names and the DPoP method claim drift
/// apart, and the DPoP copy already had.
///
/// The gate covers the whole workspace, not one crate. No other file may
/// define a token grammar predicate or a header token search under one of the
/// names the workspace has used, and no other file may spell the search the
/// way the owner spells it: a comma split on a comma literal, in either
/// literal spelling, whose members are compared case-insensitively after
/// trimming, within 240 bytes of the split.
///
/// The other token vocabularies are not the owner's: the structured field
/// token, the media type token and the HTTP method name each have their own
/// rules.
///
/// What the text match cannot see is stated here rather than implied: a copy
/// that renames the predicate and spells the character set differently, a
/// copy that trims its members another way, and a copy whose comparison
/// stands further from its split. The owner below its users is what keeps
/// those from mattering.
fn check_http_token_vocabulary_single_owner(root: &Path) -> Result<()> {
    const OWNER: &str = "qpx-core/src/http_token.rs";
    const OWNER_FUNCTIONS: [&str; 2] = [
        "pub fn is_http_token(",
        "pub fn header_values_contain_token(",
    ];
    let mut violations = Vec::new();
    let owner = fs::read_to_string(root.join(OWNER))
        .with_context(|| format!("the HTTP token vocabulary owner {OWNER} is missing"))?;
    for required in OWNER_FUNCTIONS {
        if !owner.contains(required) {
            violations.push(format!("{OWNER}: the owner does not define `{required}`"));
        }
    }
    for crate_dir in workspace_member_crates(root)? {
        // The gate's own crate names the vocabulary it looks for.
        if crate_dir == "xtask" {
            continue;
        }
        let crate_root = root.join(&crate_dir);
        for dir in ["src", "tests"] {
            let scan_root = crate_root.join(dir);
            if !scan_root.is_dir() {
                continue;
            }
            for path in rust_files_under(&scan_root)? {
                let rel_path = rel_path(root, &path);
                if rel_path == OWNER {
                    continue;
                }
                let content = fs::read_to_string(&path)
                    .with_context(|| format!("failed to read {}", path.display()))?;
                violations.extend(
                    http_token_vocabulary_violations(&content)
                        .into_iter()
                        .map(|violation| format!("{rel_path}: {violation}")),
                );
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "the HTTP token vocabulary must have one owner ({OWNER}):\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

/// Parsing and canonicalization live here; opaque `Headers` enforce ownership
/// in-domain. This is only a syntactic backstop at raw codec/library boundaries:
/// no aliases, helper-name inventory, macro expansion or dataflow inference.
const CONTENT_LENGTH_OWNER: &str = "qpx-core/src/http_content_length.rs";

fn check_content_length_single_owner(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for crate_dir in workspace_member_crates(root)? {
        // The gate's own fixtures deliberately contain forbidden syntax.
        if crate_dir == "xtask" {
            continue;
        }
        let scan_root = root.join(crate_dir).join("src");
        if !scan_root.is_dir() {
            continue;
        }
        for path in rust_files_under(&scan_root)? {
            let rel = rel_path(root, &path);
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            violations.extend(content_length_direct_read_violations(&rel, &content)?);
        }
    }
    if !violations.is_empty() {
        bail!(
            "read declared Content-Length through its owner ({CONTENT_LENGTH_OWNER}):\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn content_length_direct_read_violations(path: &str, content: &str) -> Result<Vec<String>> {
    if path == CONTENT_LENGTH_OWNER || is_test_file(Path::new(path)) {
        return Ok(Vec::new());
    }
    let syntax = syn::parse_file(content).with_context(|| format!("failed to parse {path}"))?;
    if has_cfg_test(&syntax.attrs) {
        return Ok(Vec::new());
    }
    let mut visitor = ContentLengthDirectReads::default();
    visitor.visit_file(&syntax);
    Ok(visitor
        .lines
        .into_iter()
        .map(|line| format!("{path}:{line}: direct Content-Length value read"))
        .collect())
}

#[derive(Default)]
struct ContentLengthDirectReads {
    lines: Vec<usize>,
}

impl Visit<'_> for ContentLengthDirectReads {
    fn visit_item(&mut self, node: &syn::Item) {
        let attrs = match node {
            syn::Item::Fn(item) => &item.attrs,
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Impl(item) => &item.attrs,
            syn::Item::Trait(item) => &item.attrs,
            syn::Item::Const(item) => &item.attrs,
            syn::Item::Static(item) => &item.attrs,
            _ => return syn::visit::visit_item(self, node),
        };
        if !has_cfg_test(attrs) && !attrs.iter().any(|attr| attr.path().is_ident("test")) {
            syn::visit::visit_item(self, node);
        }
    }

    fn visit_impl_item(&mut self, node: &syn::ImplItem) {
        let attrs = match node {
            syn::ImplItem::Fn(item) => &item.attrs,
            syn::ImplItem::Const(item) => &item.attrs,
            syn::ImplItem::Type(item) => &item.attrs,
            _ => return syn::visit::visit_impl_item(self, node),
        };
        if !has_cfg_test(attrs) {
            syn::visit::visit_impl_item(self, node);
        }
    }

    fn visit_trait_item(&mut self, node: &syn::TraitItem) {
        let attrs = match node {
            syn::TraitItem::Fn(item) => &item.attrs,
            syn::TraitItem::Const(item) => &item.attrs,
            syn::TraitItem::Type(item) => &item.attrs,
            _ => return syn::visit::visit_trait_item(self, node),
        };
        if !has_cfg_test(attrs) {
            syn::visit::visit_trait_item(self, node);
        }
    }

    fn visit_expr_method_call(&mut self, node: &syn::ExprMethodCall) {
        if (node.method == "get" || node.method == "get_all")
            && node.args.first().is_some_and(is_explicit_content_length)
        {
            self.lines.push(node.span().start().line);
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_index(&mut self, node: &syn::ExprIndex) {
        if is_explicit_content_length(&node.index) {
            self.lines.push(node.span().start().line);
        }
        syn::visit::visit_expr_index(self, node);
    }
}

/// Unwraps syntactic forms that preserve the value they contain. Aliases and
/// dataflow are deliberately not followed.
fn transparent_key_inner(expr: &syn::Expr) -> Option<&syn::Expr> {
    match expr {
        syn::Expr::MethodCall(call)
            if matches!(
                call.method.to_string().as_str(),
                "unwrap" | "expect" | "clone" | "to_owned"
            ) =>
        {
            Some(&call.receiver)
        }
        syn::Expr::Try(try_expr) => Some(&try_expr.expr),
        syn::Expr::Reference(reference) => Some(&reference.expr),
        syn::Expr::Paren(paren) => Some(&paren.expr),
        syn::Expr::Group(group) => Some(&group.expr),
        _ => None,
    }
}

fn is_explicit_content_length(expr: &syn::Expr) -> bool {
    if let Some(inner) = transparent_key_inner(expr) {
        return is_explicit_content_length(inner);
    }
    match expr {
        syn::Expr::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "CONTENT_LENGTH"),
        syn::Expr::Lit(literal) => is_content_length_literal(&literal.lit),
        syn::Expr::Call(call) => {
            let field_name_constructor = match &*call.func {
                syn::Expr::Path(path) => path.path.segments.last().is_some_and(|segment| {
                    segment.ident == "from_static"
                        || segment.ident == "from_bytes"
                        || segment.ident == "from_lowercase"
                        || segment.ident == "try_from"
                }),
                _ => false,
            };
            field_name_constructor
                && call
                    .args
                    .first()
                    .is_some_and(is_content_length_literal_expr)
        }
        _ => false,
    }
}

fn is_content_length_literal_expr(expr: &syn::Expr) -> bool {
    if let Some(inner) = transparent_key_inner(expr) {
        return is_content_length_literal_expr(inner);
    }
    match expr {
        syn::Expr::Lit(literal) => is_content_length_literal(&literal.lit),
        _ => false,
    }
}

fn is_content_length_literal(literal: &syn::Lit) -> bool {
    match literal {
        syn::Lit::Str(text) => text.value().eq_ignore_ascii_case("content-length"),
        syn::Lit::ByteStr(text) => text.value().eq_ignore_ascii_case(b"content-length"),
        _ => false,
    }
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

/// The names the workspace has used for the token grammar and the header
/// token search.
const HTTP_TOKEN_VOCABULARY_NAMES: [&str; 7] = [
    "fn is_http_token(",
    "fn is_http_token_char(",
    "fn is_forwarded_token(",
    "fn has_connection_token(",
    "fn header_values_contain_token(",
    "fn is_token_char(",
    "fn is_token(",
];

fn http_token_vocabulary_violations(content: &str) -> Vec<String> {
    let mut violations = present_needles(content, &HTTP_TOKEN_VOCABULARY_NAMES);
    if contains_token_search_idiom(content) {
        violations.push(
            "the header token search idiom (a comma split compared case-insensitively)".to_string(),
        );
    }
    violations
}
/// The owner's spelling of the header token search: a comma split on a
/// comma literal whose members are compared case-insensitively after
/// trimming.
///
/// The comma literal is matched in either Rust spelling, so a copy that
/// splits on `","` is caught like one that splits on `','`.
fn contains_token_search_idiom(content: &str) -> bool {
    const COMPARE: &str = "trim().eq_ignore_ascii_case(";
    const WINDOW: usize = 240;
    let mut rest = content;
    while let Some(index) = rest.find("split") {
        let after = &rest[index + "split".len()..];
        let window = after.get(..WINDOW).unwrap_or(after);
        let split = window.find("','").or_else(|| window.find("\",\""));
        if let Some(split) = split
            && window[split..].contains(COMPARE)
        {
            return true;
        }
        rest = after;
    }
    false
}

fn check_http_response_body_hard_cap(root: &Path) -> Result<()> {
    let files = [
        "qpxd/src/http/capture/stream.rs",
        "qpxd/src/http/dispatch/cache.rs",
        "qpxd/src/http/dispatch/cache_decision.rs",
        "qpxd/src/forward/request/dispatch/request_dispatch_upstream.rs",
        "qpxd/src/forward/request/dispatch.rs",
        "qpxd/src/forward/request/dispatch/prepare.rs",
        "qpxd/src/reverse/transport/dispatch/outcome.rs",
        "qpxd/src/reverse/transport/dispatch/success.rs",
        "qpxd/src/reverse/transport/dispatch/dispatch_http.rs",
        "qpxd/src/reverse/transport/dispatch/dispatch_ipc.rs",
        "qpxd/src/transparent/http/dispatch/complete.rs",
        "qpxd/src/transparent/http/dispatch/prepared.rs",
        "qpxd/src/http/mitm/dispatch.rs",
        "qpxd/src/http/mitm/upstream.rs",
    ];
    let mut content = String::new();
    for rel in files {
        content.push_str(&fs::read_to_string(root.join(rel)).with_context(|| rel.to_string())?);
        content.push('\n');
    }
    let violations = http_response_body_hard_cap_violations(&content);
    if !violations.is_empty() {
        bail!(
            "HTTP/1/2 response body hard-cap boundary violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

pub(crate) const HTTP_BODY_SPOOL_FAILURE_REQUIRED: &[&str] = &[
    "pub(crate) enum ObservedBodySpoolError",
    "Create {",
    "operation: &'static str",
    "is_observed_body_spool_error",
    "record_body_spool_error(direction, reason, \"create\")",
    "record_body_spool_error(direction, reason, \"write\")",
    "record_body_spool_error(direction, reason, \"flush\")",
    "write_observed_body_spool(",
    "flush_observed_body_spool(",
];

pub(crate) fn check_http_body_spool_failure_handling(root: &Path) -> Result<()> {
    let violations = check_file_needles(
        root,
        "qpxd/src/http/body/size.rs",
        HTTP_BODY_SPOOL_FAILURE_REQUIRED,
        &[],
    )?;
    if !violations.is_empty() {
        bail!(
            "HTTP body spool failure handling violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}
const RPC_FRAME_BOUNDARY_TEST_REQUIRED: &[&str] = &[
    "grpc_observer_parses_five_byte_header_split_one_byte_at_a_time",
    "grpc_web_text_observer_parses_base64_quantum_split_one_byte_at_a_time",
    "connect_streaming_observer_reassembles_eos_metadata_split_one_byte_at_a_time",
    "for byte in body",
    "for byte in encoded.bytes()",
];

fn check_rpc_frame_boundary_tests(root: &Path) -> Result<()> {
    let violations = check_file_needles(
        root,
        "qpxd/src/http/rpc/tests.rs",
        RPC_FRAME_BOUNDARY_TEST_REQUIRED,
        &[],
    )?;
    if !violations.is_empty() {
        bail!(
            "RPC frame boundary test coverage violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}
fn http_response_body_hard_cap_violations(content: &str) -> Vec<String> {
    missing_needles(
        content,
        &[
            "pub(crate) fn limit_response_body_for_plan",
            "plan.streaming.max_response_body_bytes",
            "body.limit_bytes(max_bytes)",
            "emit_optional_response_for_export(response, selected_plan",
            "emit_optional_response_for_export(",
            "capture_reverse_response_outcome",
            "finalize_dispatch_cached_response",
            "plan: &'a crate::runtime::ExecutionPlan",
            "limit_response_body_for_plan(\n        response, plan,",
            "limit_response_body_for_plan(response, &selected_plan)",
            "limit_response_body_for_plan(response, selected_plan)",
            "input.selected_plan",
        ],
    )
}
fn check_dispatch_annotated_local_response_commonality(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/forward/request/dispatch",
        "qpxd/src/reverse/transport/dispatch",
        "qpxd/src/transparent/http/dispatch",
        "qpxd/src/http/mitm",
        "qpxd/src/http/dispatch",
    ];
    let allowed = "qpxd/src/http/dispatch/prepare/response.rs";
    let mut violations = Vec::new();
    for rel in paths {
        for path in rust_files_under(&root.join(rel))? {
            let rel_path = rel_path(root, &path);
            if rel_path == allowed {
                continue;
            }
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            violations.extend(
                dispatch_annotated_local_response_commonality_violations(&content)
                    .into_iter()
                    .map(|violation| format!("{rel_path}: {violation}")),
            );
        }
    }
    if !violations.is_empty() {
        bail!(
            "dispatch annotated local response commonality baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn dispatch_annotated_local_response_commonality_violations(content: &str) -> Vec<String> {
    present_needles(content, &["finalized_local_response("])
}
fn check_dispatch_max_forwards_response_commonality(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/reverse/transport/dispatch.rs",
        "qpxd/src/transparent/http/dispatch/complete.rs",
        "qpxd/src/http/mitm/upstream.rs",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        let content = fs::read_to_string(root.join(rel))?;
        violations.extend(
            dispatch_max_forwards_response_commonality_violations(&content)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "dispatch max-forwards response commonality baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn dispatch_max_forwards_response_commonality_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !content.contains("annotated_max_forwards_response(") {
        violations.push("missing annotated_max_forwards_response".to_string());
    }
    violations.extend(present_needles(content, &["handle_max_forwards_in_place("]));
    violations
}
fn check_dispatch_body_too_large_response_commonality(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/http/dispatch/prepare.rs",
        "qpxd/src/reverse/transport/dispatch/prepare.rs",
        "qpxd/src/http/mitm/dispatch.rs",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        let content = fs::read_to_string(root.join(rel))?;
        violations.extend(
            dispatch_body_too_large_response_commonality_violations(&content)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "dispatch body-too-large response commonality baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn dispatch_body_too_large_response_commonality_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !content.contains("request_body_too_large_response(") {
        violations.push("missing request_body_too_large_response".to_string());
    }
    violations.extend(present_needles(
        content,
        &[
            "StatusCode::PAYLOAD_TOO_LARGE",
            "http::StatusCode::PAYLOAD_TOO_LARGE",
            "Body::from(\"request body too large\")",
        ],
    ));
    violations
}
const CANONICAL_LOADER_FORBIDDEN: &[&str] =
    &["unreachable!(", "panic!(", "todo!(", "unimplemented!("];

fn check_canonical_config_loader_baseline(root: &Path) -> Result<()> {
    let loader_rel = "qpx-core/src/config/types/canonical/mod.rs";
    let mut violations = check_file_needles(root, loader_rel, &[], CANONICAL_LOADER_FORBIDDEN)?
        .into_iter()
        .map(|violation| format!("{loader_rel}: {violation}"))
        .collect::<Vec<_>>();
    let sample_path = root.join("qpx-core/src/config/tests/sample_config_tests.rs");
    let sample_content = fs::read_to_string(&sample_path)
        .with_context(|| format!("failed to read {}", sample_path.display()))?;
    violations.extend(
        canonical_sample_config_guard_violations(&sample_content)
            .into_iter()
            .map(|violation| {
                format!("qpx-core/src/config/tests/sample_config_tests.rs: {violation}")
            }),
    );
    if !violations.is_empty() {
        bail!(
            "canonical config loader baseline violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}
fn canonical_sample_config_guard_violations(content: &str) -> Vec<String> {
    if missing_needles(
        content,
        &[
            "fn sample_qpxd_configs_load()",
            "collect_yaml_files(&root.join(\"config/usecases\"), &mut files)",
            "root.join(\"config/qpx.example.yaml\")",
            "is_qpxd_sample_config(path)",
            "expand_sample_env(&raw)",
            "copy_sample_fragments(&root, &dir)",
            "load_config(&config)",
        ],
    )
    .is_empty()
    {
        Vec::new()
    } else {
        vec![
            "sample config guard must load qpx.example and qpxd usecases through the real loader"
                .to_string(),
        ]
    }
}
fn check_manual_session_shard_modulo_baseline(root: &Path) -> Result<()> {
    let paths = [
        "qpxd/src/reverse/h3/passthrough/index/shared.rs",
        "qpxd/src/transparent/udp/session/index.rs",
        "qpx-h3/src/client/registry.rs",
        "qpx-h3/src/server/registry.rs",
        "qpx-h3/src/transport/datagram.rs",
        "qpxd/src/http/modules/response_compression/streaming.rs",
    ];
    let mut violations = Vec::new();
    for rel in paths {
        let path = root.join(rel);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        for needle in manual_session_shard_modulo_needles(&content) {
            violations.push(format!("{rel}: {needle}"));
        }
    }
    if !violations.is_empty() {
        bail!(
            "manual session shard modulo baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn manual_session_shard_modulo_needles(content: &str) -> Vec<&'static str> {
    let compact = content
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    [
        (
            "(session_id as usize) % self.shards.len()",
            "(session_idasusize)%self.shards.len()",
        ),
        (
            "(stream_id as usize) % self.streams.len()",
            "(stream_idasusize)%self.streams.len()",
        ),
        (
            "session_id as usize % self.workers.len()",
            "session_idasusize%self.workers.len()",
        ),
    ]
    .into_iter()
    .filter_map(|(reported, compact_needle)| compact.contains(compact_needle).then_some(reported))
    .collect()
}

fn check_shard_initialization_helper_baseline(root: &Path) -> Result<()> {
    let helper = fs::read_to_string(root.join("qpx-http/src/sharding.rs"))?;
    let mut violations = shard_initialization_helper_violations(&helper);
    let async_map_files = [
        "qpxd/src/upstream/pool/sender_pool.rs",
        "qpxd/src/ipc_client/pool.rs",
        "qpxd/src/upstream/origin/http_backend/h3_pool/alt_svc.rs",
    ];
    for rel in async_map_files {
        let content = fs::read_to_string(root.join(rel))?;
        if !content.contains("AsyncShardMap") {
            violations.push(format!("{rel}: missing AsyncShardMap"));
        }
        violations.extend(
            async_shard_map_field_violations(&content)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    for rel in [
        "qpxd/src/upstream/pool/sender_pool.rs",
        "qpxd/src/ipc_client/pool.rs",
        "qpxd-cache/src/types.rs",
        "qpxd/src/http3/quinn_socket/broker/rate_limiter.rs",
    ] {
        let content = fs::read_to_string(root.join(rel))?;
        violations.extend(
            shard_initialization_loop_violations(&content)
                .into_iter()
                .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "shard initialization helper baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn shard_initialization_helper_violations(content: &str) -> Vec<String> {
    missing_needles(
        content,
        &[
            "fn sync_mutex_shards",
            "fn async_mutex_shards",
            "struct AsyncShardMap",
        ],
    )
    .into_iter()
    .map(|needle| format!("missing {needle}"))
    .collect()
}
fn shard_initialization_loop_violations(content: &str) -> Vec<String> {
    let compact = content
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    let mut violations = Vec::new();
    if compact.contains("Vec::with_capacity(shards)") {
        violations.push("manual shard Vec::with_capacity(shards)".to_string());
    }
    if compact.contains("for_in0..shards") {
        violations.push("manual shard initialization loop".to_string());
    }
    violations
}

fn async_shard_map_field_violations(content: &str) -> Vec<String> {
    let compact = content
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    if compact.contains("Vec<Mutex<HashMap") {
        vec!["manual async sharded HashMap field".to_string()]
    } else {
        Vec::new()
    }
}

fn check_qpx_h3_datagram_send_boundary(root: &Path) -> Result<()> {
    let rel = "qpx-h3/src/transport/datagram.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = qpx_h3_datagram_send_boundary_violations(&content);
    if !violations.is_empty() {
        bail!(
            "qpx-h3 datagram send boundary violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn qpx_h3_datagram_send_boundary_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        content,
        &[
            "pub fn send_prefixed_datagram",
            "pub fn send_unprefixed_datagram_with_scratch",
        ],
    )
    .is_empty()
    {
        violations.push("missing explicit datagram send boundary".to_string());
    }
    if !present_needles(content, &["pub fn send_datagram("]).is_empty() {
        violations.push("ambiguous unprefixed send_datagram API".to_string());
    }
    violations
}
fn check_h3_open_queue_backpressure_baseline(root: &Path) -> Result<()> {
    let rel = "qpxd/src/upstream/origin/http_backend/h3_pool.rs";
    let path = root.join(rel);
    let content =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;
    let production = content.split("#[cfg(test)]").next().unwrap_or(&content);
    let violations = h3_open_queue_backpressure_violations(production);
    if !violations.is_empty() {
        bail!(
            "H3 origin open queue backpressure baseline exceeded:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn h3_open_queue_backpressure_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(content, &["request_open_tx.send(job)"]).is_empty() {
        violations.push("missing bounded request_open_tx.send(job)".to_string());
    }
    if content.contains("request_open_tx.try_send(") || content.contains(".try_send(job)") {
        violations.push("request open queue uses try_send".to_string());
    }
    if !present_needles(
        content,
        &[
            "Mutex<H3SendRequest",
            "Mutex < H3SendRequest",
            "sender: Mutex",
        ],
    )
    .is_empty()
    {
        violations.push("request open uses sender mutex".to_string());
    }
    violations
}
fn check_h3_origin_pool_load_semantics(root: &Path) -> Result<()> {
    let rel = "qpxd/src/upstream/origin/http_backend/h3_pool/pool.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = h3_origin_pool_load_semantics_violations(&content);
    if !violations.is_empty() {
        bail!(
            "H3 origin pool load semantics violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn h3_origin_pool_load_semantics_violations(content: &str) -> Vec<&'static str> {
    let mut violations = Vec::new();
    let Some(load_fn) = function_body_section(content, "fn h3_connection_effective_load") else {
        return vec!["missing h3_connection_effective_load"];
    };
    if !load_fn.contains("conn.inflight_streams.load(Ordering::Relaxed)") {
        violations.push("effective load must use reserved inflight streams");
    }
    if load_fn.contains("open_queue_depth") {
        violations.push("effective load must not double count open queue depth");
    }
    let Some(capacity_fn) =
        function_body_section(content, "fn h3_connection_stream_capacity_for_limits")
    else {
        violations.push("missing h3_connection_stream_capacity_for_limits");
        return violations;
    };
    if !capacity_fn.contains("max_inflight_streams_per_connection.min(open_queue_capacity)") {
        violations.push("stream capacity must be capped by open queue capacity");
    }
    violations
}

fn function_body_section<'a>(content: &'a str, signature: &str) -> Option<&'a str> {
    let start = content.find(signature)?;
    let section = &content[start..];
    let body_start = section.find('{')?;
    let mut depth = 0isize;
    for (idx, ch) in section[body_start..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&section[..body_start + idx + 1]);
                }
            }
            _ => {}
        }
    }
    Some(section)
}

fn check_reverse_mirror_spawn_backpressure(root: &Path) -> Result<()> {
    let rel = "qpxd/src/reverse/transport/mirrors.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = reverse_mirror_spawn_backpressure_violations(&content);
    if !violations.is_empty() {
        bail!(
            "reverse mirror spawn backpressure baseline exceeded:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn reverse_mirror_spawn_backpressure_violations(content: &str) -> Vec<&'static str> {
    let mut violations = Vec::new();
    let permit_count = content.matches("try_acquire_mirror_permit(").count();
    let spawn_count = content.matches("tokio::spawn(async move").count();
    if permit_count < spawn_count {
        violations.push("mirror spawn count exceeds permit acquisition count");
    }
    for dispatch_fn in [
        "pub(super) fn dispatch_mirrors(",
        "pub(super) fn dispatch_streaming_mirrors(",
    ] {
        let Some(start) = content.find(dispatch_fn) else {
            violations.push("missing mirror dispatch function");
            continue;
        };
        let section = &content[start..];
        let permit_pos = section.find("try_acquire_mirror_permit(");
        let spawn_pos = section.find("tokio::spawn(async move");
        match (permit_pos, spawn_pos) {
            (Some(permit_pos), Some(spawn_pos)) if permit_pos < spawn_pos => {}
            (Some(_), Some(_)) => violations.push("mirror task spawned before permit acquisition"),
            (None, Some(_)) => violations.push("mirror task spawned without permit acquisition"),
            (Some(_), None) => {
                violations.push("mirror dispatch acquires permit but does not spawn task")
            }
            (None, None) => violations.push("mirror dispatch missing permit acquisition and spawn"),
        }
    }
    violations
}

fn check_decision_service_response_buffering(root: &Path) -> Result<()> {
    let rel = "qpxd/src/policy_context/decision_service/mod.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = decision_service_response_buffering_violations(&content);
    if !violations.is_empty() {
        bail!(
            "decision_service response buffering baseline exceeded:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn decision_service_response_buffering_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        content,
        &[
            "collect_decision_service_response_body(",
            "Result<Vec<u8>>",
            "let mut out = Vec::new();",
            "while let Some(frame) = body.frame().await",
            ".checked_add(data.len())",
            "next > max_bytes",
            "out.extend_from_slice(&data);",
        ],
    )
    .is_empty()
    {
        violations
            .push("missing cancellable bounded decision_service response collector".to_string());
    }
    if content.contains("to_bytes_limited(") {
        violations.push("decision_service response collector uses to_bytes_limited".to_string());
    }
    if content.contains(".collect().await") {
        violations.push("decision_service response collector uses collect().await".to_string());
    }
    if content.contains("spawn_blocking") || content.contains("SyncIoBridge") {
        violations.push(
            "decision_service response collector uses non-cancellable blocking parser".to_string(),
        );
    }
    violations
}

fn check_response_compression_worker_backpressure(root: &Path) -> Result<()> {
    let rel = "qpxd/src/http/modules/response_compression/streaming.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = response_compression_worker_backpressure_violations(&content);
    if !violations.is_empty() {
        bail!(
            "response compression worker backpressure violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn response_compression_worker_backpressure_violations(content: &str) -> Vec<&'static str> {
    let mut violations = Vec::new();
    if content.contains(".blocking_send(") {
        violations.push("compression worker must not block on async result channels");
    }
    if !content.contains("send_compression_worker_result(") {
        violations.push("compression worker results must go through nonblocking helper");
    }
    if !content.contains("mpsc::channel(COMPRESSION_PIPELINE_DEPTH.max(1))") {
        violations.push("compression result channel must remain bounded");
    }
    violations
}

fn check_reverse_retry_template_bounded_body(root: &Path) -> Result<()> {
    let template_rel = "qpxd/src/reverse/transport/request_template.rs";
    let template = fs::read_to_string(root.join(template_rel))?;
    let dispatch_dir = root.join("qpxd/src/reverse/transport/dispatch");
    let mut prepare = String::new();
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(&dispatch_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("prepare") && name.ends_with(".rs") {
            names.push(name);
        }
    }
    names.sort();
    for name in &names {
        prepare.push_str(&fs::read_to_string(dispatch_dir.join(name))?);
        prepare.push('\n');
    }
    let validate_rel = "qpx-core/src/config/validate/reverse.rs";
    let validate = fs::read_to_string(root.join(validate_rel))?;
    let violations = reverse_retry_template_bounded_body_violations(&template, &prepare, &validate);
    if !violations.is_empty() {
        bail!(
            "reverse retry template bounded-body baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn reverse_retry_template_bounded_body_violations(
    template: &str,
    prepare: &str,
    validate: &str,
) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        template,
        &[
            "content_length(req).is_some_and(|len| len <= body_threshold_bytes as u64)",
            "&OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)",
            "return None;",
            "if next > max_body_bytes",
            "create_template_spool().await?",
        ],
    )
    .is_empty()
    {
        violations.push("reverse retry template must stay explicitly bounded".to_string());
    }
    if template.contains("request_may_have_body(req) ||") {
        violations.push("reverse retry template accepts unknown body length".to_string());
    }
    if template.contains("collect().await") || template.contains("to_bytes_limited(") {
        violations.push("reverse retry template uses whole-body collection helper".to_string());
    }
    if !prepare.contains("ReverseReplayRecorder::wrap_first_request(")
        || prepare.contains("ReverseRequestTemplate::from_request(")
    {
        violations.push(
            "reverse retry prepare must stream first attempt through replay recorder".to_string(),
        );
    }
    if !validate.contains("retry.retry_body_threshold_bytes")
        || !validate.contains("> config.runtime.max_reverse_retry_template_body_bytes")
    {
        violations.push(
            "reverse retry body threshold is not capped by runtime template limit".to_string(),
        );
    }
    violations
}

fn check_http_module_body_mode_contract(root: &Path) -> Result<()> {
    let traits_rel = "qpxd/src/http/modules/traits.rs";
    let traits = fs::read_to_string(root.join(traits_rel))?;
    let chain_rel = "qpxd/src/http/modules/chain.rs";
    let chain = fs::read_to_string(root.join(chain_rel))?;
    let streaming_rel = "qpxd/src/runtime/plan/compiler/streaming.rs";
    let streaming = fs::read_to_string(root.join(streaming_rel))?;
    let cli_rel = "qpxd/src/cli_render/mod.rs";
    let cli = fs::read_to_string(root.join(cli_rel))?;
    let violations = http_module_body_mode_contract_violations(&traits, &chain, &streaming, &cli);
    if !violations.is_empty() {
        bail!(
            "HTTP module body mode contract violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn http_module_body_mode_contract_violations(
    traits: &str,
    chain: &str,
    streaming: &str,
    cli: &str,
) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        traits,
        &[
            "pub fn mode_label(self) -> &'static str",
            "pub fn streaming_safe(self) -> bool",
            "pub fn request_buffer_bytes(self) -> Option<usize>",
            "pub fn response_buffer_bytes(self) -> Option<usize>",
        ],
    )
    .is_empty()
    {
        violations.push("BodyAccess must expose explicit body mode metadata".to_string());
    }
    if !missing_needles(
        chain,
        &[
            "body_mode={}",
            "streaming_safe={}",
            "request_buffer_max_bytes=",
            "response_buffer_max_bytes=",
            "pub(crate) fn buffering_modules(&self) -> Vec<String>",
        ],
    )
    .is_empty()
    {
        violations.push("compiled HTTP modules must explain body mode per module".to_string());
    }
    if !streaming.contains("modules.buffering_modules()")
        || !streaming.contains("requires body buffering: {}")
    {
        violations.push("streaming requirement errors must identify buffering modules".to_string());
    }
    if !cli.contains("body_access.mode_label()") {
        violations.push("explain JSON must use canonical body mode labels".to_string());
    }
    violations
}

fn check_qpxf_cgi_header_parser_zero_copy(root: &Path) -> Result<()> {
    let rel = "qpxf/src/server/protocol.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = qpxf_cgi_header_parser_zero_copy_violations(&content);
    if !violations.is_empty() {
        bail!(
            "qpxf CGI header parser zero-copy violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn qpxf_cgi_header_parser_zero_copy_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        content,
        &[
            "use memchr::memmem;",
            "body_leftover: Bytes",
            "chunk.slice(chunk_header_end..)",
            "memmem::find(chunk, b\"\\n\\n\")",
            "memmem::find(chunk, b\"\\r\\n\\r\\n\")",
        ],
    )
    .is_empty()
    {
        violations
            .push("CGI parser must keep memmem search and Bytes-sliced body leftovers".to_string());
    }
    let Some(parser_section) = function_body_section(content, "fn consume_cgi_stdout_header")
    else {
        violations.push("missing consume_cgi_stdout_header".to_string());
        return violations;
    };
    if parser_section.contains("Bytes::copy_from_slice")
        || parser_section.contains("to_vec()")
        || parser_section.contains("Vec::from")
    {
        violations.push("CGI parser must not materialize initial body leftover".to_string());
    }
    violations
}

fn check_qpxf_ipc_cleanup_backpressure(root: &Path) -> Result<()> {
    let rel = "qpxf/src/server/protocol.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = qpxf_ipc_cleanup_backpressure_violations(&content);
    if !violations.is_empty() {
        bail!(
            "qpxf IPC cleanup/backpressure violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn qpxf_ipc_cleanup_backpressure_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(drain_fn) = function_body_section(content, "async fn drain_req_ring") else {
        violations.push("missing bounded SHM request drain".to_string());
        return violations;
    };
    if !missing_needles(
        drain_fn,
        &[
            "max_drain_bytes: usize",
            "drained = drained.saturating_add(data.len())",
            "drained > max_drain_bytes",
        ],
    )
    .is_empty()
    {
        violations.push("SHM rejected-request drain must enforce a byte ceiling".to_string());
    }
    if content.matches("drain_req_ring(").count() < 4 || !content.contains("max_stdin_bytes,") {
        violations.push(
            "SHM rejection/overload/startup-error drains must pass max_stdin_bytes".to_string(),
        );
    }

    let Some(tcp_fn) = function_body_section(content, "pub(super) async fn handle_one_request_tcp")
    else {
        violations.push("missing TCP IPC handler".to_string());
        return violations;
    };
    if !missing_needles(
        tcp_fn,
        &[
            "drained = drained.saturating_add(n)",
            "drained > max_stdin_bytes",
            "IPC TCP rejected request drain exceeded limit",
        ],
    )
    .is_empty()
    {
        violations.push("TCP rejected-request drain must enforce max_stdin_bytes".to_string());
    }
    if !missing_needles(
        tcp_fn,
        &[
            "bad gateway (no output)",
            "abort_execution(exec_abort, stdin_task, exec_done).await",
        ],
    )
    .is_empty()
    {
        violations
            .push("TCP incomplete CGI headers must abort executor and stdin relay".to_string());
    }

    let Some(shm_fn) = function_body_section(content, "pub(super) async fn handle_one_request_shm")
    else {
        violations.push("missing SHM IPC handler".to_string());
        return violations;
    };
    let Some(forwarding_start) = shm_fn.find("let forwarding_result: Result<()> = async {") else {
        violations.push("SHM handler missing body_leftover write path".to_string());
        return violations;
    };
    let forwarding_tail = &shm_fn[forwarding_start..];
    let Some(forwarding_end) = forwarding_tail.find(".await;") else {
        violations.push("SHM handler missing body_leftover write path".to_string());
        return violations;
    };
    let forwarding = &forwarding_tail[..forwarding_end];
    if !missing_needles(
        forwarding,
        &[
            "if !prepared.body_leftover.is_empty()",
            "push_ring_bytes(&mut res_ring, &prepared.body_leftover, input_idle).await?",
        ],
    )
    .is_empty()
    {
        violations.push(
            "SHM body_leftover push failures must propagate to forwarding cleanup".to_string(),
        );
    }

    let cleanup = &forwarding_tail[forwarding_end..];
    let Some(error_check) = cleanup.find("if forwarding_result.is_err()") else {
        violations.push(
            "SHM body_leftover push failures must abort execution and release response ring"
                .to_string(),
        );
        return violations;
    };
    let error_handling = &cleanup[error_check..];
    let Some(success_branch) = error_handling.find("} else {") else {
        violations.push(
            "SHM body_leftover push failures must abort execution and release response ring"
                .to_string(),
        );
        return violations;
    };
    let error_branch = &error_handling[..success_branch];
    let success_branch = &error_handling[success_branch..];
    let drop_ring = cleanup.find("drop(res_ring);");
    let release_path = cleanup.find("release_ipc_shm_path(&res_path, shm_reusable)");
    if !error_branch.contains("abort_execution(exec_abort, stdin_task, exec_done).await")
        || error_branch.contains("exec_done.await")
        || !success_branch.contains("exec_done.await")
        || drop_ring.is_none()
        || release_path.is_none()
        || drop_ring >= release_path
    {
        violations.push(
            "SHM body_leftover push failures must abort execution and release response ring"
                .to_string(),
        );
    }
    violations
}

fn check_secure_file_write_boundaries(root: &Path) -> Result<()> {
    let secure_file = fs::read_to_string(root.join("qpx-core/src/secure_file.rs"))?;
    let tls_ca = fs::read_to_string(root.join("qpx-core/src/tls/ca.rs"))?;
    let acme = fs::read_to_string(root.join("qpx-acme/src/provisioner.rs"))?;
    let shm_ring = fs::read_to_string(root.join("qpx-core/src/shm_ring.rs"))?;
    let qpxr_hub = fs::read_to_string(root.join("qpxr/src/hub.rs"))?;
    let violations =
        secure_file_write_boundary_violations(&secure_file, &tls_ca, &acme, &shm_ring, &qpxr_hub);
    if !violations.is_empty() {
        bail!(
            "secure file write boundary violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn secure_file_write_boundary_violations(
    secure_file: &str,
    tls_ca: &str,
    acme: &str,
    shm_ring: &str,
    qpxr_hub: &str,
) -> Vec<String> {
    let mut violations = Vec::new();

    let Some(validate_secure_file) =
        function_body_section(secure_file, "pub fn validate_secure_file_handle")
    else {
        violations.push("secure_file missing fd-based handle validation".to_string());
        return violations;
    };
    if !missing_needles(
        validate_secure_file,
        &[
            "meta.file_type().is_file()",
            "meta.nlink() != 1",
            "meta.uid()",
        ],
    )
    .is_empty()
    {
        violations.push(
            "secure_file validation must reject non-regular, hardlinked, or foreign-owned files"
                .to_string(),
        );
    }
    let Some(open_secure_options) = function_body_section(secure_file, "fn open_secure_options")
    else {
        violations.push("secure_file missing secure open helper".to_string());
        return violations;
    };
    if !open_secure_options.contains("validate_secure_file_handle(&file, path)?")
        || !open_secure_options.contains("file.set_permissions")
        || open_secure_options.contains("fs::set_permissions(path")
        || open_secure_options.contains("std::fs::set_permissions(path")
    {
        violations.push("secure output helper must validate and chmod the opened fd".to_string());
    }

    let Some(tls_write) = function_body_section(tls_ca, "fn write_text_file") else {
        violations.push("MITM CA writer missing write_text_file".to_string());
        return violations;
    };
    if !tls_write.contains("crate::secure_file::open_secure_output_file(path)")
        || !tls_write.contains("file.set_permissions")
        || tls_write.contains("fs::set_permissions(path")
    {
        violations
            .push("MITM CA material writes must use secure fd helper and fd chmod".to_string());
    }
    let Some(tls_key) = function_body_section(tls_ca, "fn enforce_private_key_permissions") else {
        violations.push("MITM CA key permission check missing".to_string());
        return violations;
    };
    if !tls_key.contains("validate_secure_file_handle(&file, path)")
        || !tls_key.contains("file.set_permissions")
        || tls_key.contains("fs::set_permissions(path")
    {
        violations
            .push("MITM CA existing key chmod must validate and chmod the opened fd".to_string());
    }

    let Some(acme_write) = function_body_section(acme, "fn write_bytes_file") else {
        violations.push("ACME writer missing write_bytes_file".to_string());
        return violations;
    };
    if !acme_write.contains("qpx_core::secure_file::open_secure_output_file(path)")
        || !acme_write.contains("file.set_permissions")
        || acme_write.contains("fs::set_permissions(path")
    {
        violations.push("ACME material writes must use secure fd helper and fd chmod".to_string());
    }

    let Some(shm_open) = function_body_section(shm_ring, "fn open_shm_file") else {
        violations.push("SHM ring missing open_shm_file".to_string());
        return violations;
    };
    let validate_pos = shm_open.find("validate_secure_shm_file(&file, path)?");
    let chmod_pos = shm_open.find("file.set_permissions");
    match (validate_pos, chmod_pos) {
        (Some(validate_pos), Some(chmod_pos)) if validate_pos < chmod_pos => {}
        _ => {
            violations.push("SHM ring file must validate the opened fd before fd chmod".to_string())
        }
    }
    if shm_open.contains("fs::set_permissions(path") {
        violations.push("SHM ring file must not chmod by path after open".to_string());
    }

    let Some(qpxr_open) = function_body_section(qpxr_hub, "fn open_secure_file") else {
        violations.push("qpxr pcapng writer missing secure open helper".to_string());
        return violations;
    };
    if !qpxr_open.contains("qpx_core::secure_file::open_secure_output_file(path)")
        || qpxr_open.contains("OpenOptions::new")
        || qpxr_open.contains("fs::set_permissions(path")
    {
        violations.push(
            "qpxr pcapng writer must use secure output helper without path chmod".to_string(),
        );
    }

    violations
}

fn check_qpx_h3_static_response_boundary(root: &Path) -> Result<()> {
    let rel = "qpxd/src/forward/h3/qpx/response.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = qpx_h3_static_response_boundary_violations(&content);
    if !violations.is_empty() {
        bail!(
            "QPX H3 static response boundary violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn qpx_h3_static_response_boundary_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(send_section) =
        function_body_section(content, "pub(super) async fn send_qpx_static_response")
    else {
        return vec!["missing send_qpx_static_response".to_string()];
    };
    if !send_section.contains("qpx_static_response(status, body)?") {
        violations.push("send_qpx_static_response must delegate response construction".to_string());
    }
    let Some(static_section) = function_body_section(content, "fn qpx_static_response") else {
        violations.push("missing qpx_static_response".to_string());
        return violations;
    };
    if !missing_needles(
        static_section,
        &[
            "-> Result<OwnerResponse<Body>>",
            "u64::try_from(body.len())?",
            "OwnerResponse::new(Body::from(Bytes::copy_from_slice(body)))",
            "set_content_length(content_length)",
        ],
    )
    .is_empty()
    {
        violations.push(
            "qpx_static_response must return an owner with exact Content-Length and Bytes body"
                .to_string(),
        );
    }
    if static_section.contains("body.to_vec()")
        || static_section.contains("Vec::from(body)")
        || static_section.contains("Body::from(body.to_vec())")
    {
        violations.push("qpx_static_response must not materialize through Vec".to_string());
    }
    violations
}

fn check_dispatch_parallel_file_baseline(root: &Path) -> Result<()> {
    let dispatch_dirs = [
        "qpxd/src/http/dispatch",
        "qpxd/src/forward/request/dispatch",
        "qpxd/src/reverse/transport/dispatch",
        "qpxd/src/transparent/http/dispatch",
    ];
    let mut violations = Vec::new();
    for (file_name, max) in DISPATCH_PARALLEL_FILE_BASELINES {
        let count = dispatch_dirs
            .iter()
            .filter(|dir| root.join(dir).join(file_name).is_file())
            .count();
        if count > *max {
            violations.push(format!("{file_name}: {count} > {max}"));
        }
        eprintln!("dispatch parallel file baseline: {file_name} {count} / {max}");
    }
    if !violations.is_empty() {
        bail!(
            "dispatch parallel file baseline exceeded:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn check_pool_struct_baseline(root: &Path) -> Result<()> {
    let mut count = 0usize;
    for path in rust_files_under(root.join("qpxd/src").as_path())? {
        let rel = rel_path(root, &path);
        if is_test_file(&path)
            || rel.ends_with("quinn_socket/broker/packet_pool.rs")
            || rel.ends_with("http/modules/response_compression/streaming.rs")
        {
            continue;
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let syntax = syn::parse_file(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let mut visitor = PoolStructVisitor::default();
        visitor.visit_file(&syntax);
        count += visitor.count;
    }
    if count > POOL_STRUCT_BASELINE_MAX {
        bail!(
            "connection pool struct baseline exceeded: {} > {}",
            count,
            POOL_STRUCT_BASELINE_MAX
        );
    }
    eprintln!(
        "connection pool struct baseline: {} / {}",
        count, POOL_STRUCT_BASELINE_MAX
    );
    Ok(())
}

fn check_qpxd_tls_type_baseline(root: &Path) -> Result<()> {
    let tls_dir = root.join("qpxd/src/tls");
    let mut count = 0usize;
    for path in rust_files_under(&tls_dir)? {
        if is_test_file(&path) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let syntax = syn::parse_file(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let mut visitor = PublicOrCrateTypeVisitor::default();
        visitor.visit_file(&syntax);
        count += visitor.count;
    }
    if count > QPXD_TLS_TYPE_BASELINE_MAX {
        bail!(
            "qpxd TLS type baseline exceeded: {} > {}",
            count,
            QPXD_TLS_TYPE_BASELINE_MAX
        );
    }
    eprintln!(
        "qpxd TLS type baseline: {} / {}",
        count, QPXD_TLS_TYPE_BASELINE_MAX
    );
    Ok(())
}

#[derive(Default)]
struct PoolStructVisitor {
    count: usize,
}

impl<'ast> Visit<'ast> for PoolStructVisitor {
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        let name = node.ident.to_string();
        if name == "Pool"
            || name.ends_with("Pool")
            || name.ends_with("PoolShard")
            || name.ends_with("PoolState")
            || name.ends_with("UpstreamPool")
        {
            self.count += 1;
        }
        syn::visit::visit_item_struct(self, node);
    }
}

#[derive(Default)]
struct PublicOrCrateTypeVisitor {
    count: usize,
}

impl<'ast> Visit<'ast> for PublicOrCrateTypeVisitor {
    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if is_visible_outside_module(&node.vis) {
            self.count += 1;
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if is_visible_outside_module(&node.vis) {
            self.count += 1;
        }
        syn::visit::visit_item_enum(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        if is_visible_outside_module(&node.vis) {
            self.count += 1;
        }
        syn::visit::visit_item_type(self, node);
    }
}

fn is_visible_outside_module(vis: &Visibility) -> bool {
    !matches!(vis, Visibility::Inherited)
}

fn check_response_transform_baselines(root: &Path) -> Result<()> {
    check_header_transform_trait(root)?;
    check_response_transform_trait(root)?;

    let direct_header_mutations = count_direct_response_transform_files(
        root,
        &["apply_request_headers(", "apply_response_headers("],
        &[
            "qpxd/src/http/protocol/header_control.rs",
            "qpxd/src/http/protocol/l7.rs",
        ],
    )?;
    if direct_header_mutations > DIRECT_HEADER_MUTATION_BASELINE_MAX {
        bail!(
            "direct header transform baseline exceeded: {} > {}",
            direct_header_mutations,
            DIRECT_HEADER_MUTATION_BASELINE_MAX
        );
    }
    eprintln!(
        "direct header transform baseline: {} / {}",
        direct_header_mutations, DIRECT_HEADER_MUTATION_BASELINE_MAX
    );

    let direct_response_policy_engine = count_direct_response_policy_engine_files(
        root,
        &[
            "qpxd/src/http/policy/response_policy.rs",
            "qpxd/src/http/dispatch/response_policy.rs",
        ],
    )?;
    if direct_response_policy_engine > DIRECT_RESPONSE_POLICY_ENGINE_BASELINE_MAX {
        bail!(
            "direct response-policy engine baseline exceeded: {} > {}",
            direct_response_policy_engine,
            DIRECT_RESPONSE_POLICY_ENGINE_BASELINE_MAX
        );
    }
    eprintln!(
        "direct response-policy engine baseline: {} / {}",
        direct_response_policy_engine, DIRECT_RESPONSE_POLICY_ENGINE_BASELINE_MAX
    );
    Ok(())
}

fn check_response_transform_trait(root: &Path) -> Result<()> {
    let rel = "qpxd/src/http/dispatch/response_policy.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = response_transform_trait_violations(&content);
    if !violations.is_empty() {
        bail!(
            "response transform trait violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn response_transform_trait_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !missing_needles(
        content,
        &[
            "trait ResponseTransform",
            "struct DispatchResponseTransformContext",
            "impl ResponseTransform for ListenerResponsePolicyDecision",
            "async fn apply_dispatch_transform(",
            ".apply_dispatch_transform(DispatchResponseTransformContext",
        ],
    )
    .is_empty()
    {
        violations.push(
            "ListenerResponsePolicyDecision must transform through ResponseTransform".to_string(),
        );
    }
    let Some(dispatch_section) = function_body_section(
        content,
        "pub(crate) async fn apply_dispatch_response_policy",
    ) else {
        violations.push("missing apply_dispatch_response_policy".to_string());
        return violations;
    };
    if dispatch_section.contains("ListenerResponsePolicyDecision::Continue")
        || dispatch_section.contains("ListenerResponsePolicyDecision::LocalResponse")
    {
        violations.push(
            "apply_dispatch_response_policy must not inline listener decision matching".to_string(),
        );
    }
    violations
}

fn check_header_transform_trait(root: &Path) -> Result<()> {
    let rel = "qpxd/src/http/protocol/header_control.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = header_transform_trait_violations(&content);
    if !violations.is_empty() {
        bail!(
            "header transform trait violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn header_transform_trait_violations(content: &str) -> Vec<String> {
    if missing_needles(
        content,
        &[
            "trait HeaderTransform",
            "impl HeaderTransform for CompiledHeaderControl",
            "fn apply_request_transform(&self, headers: &mut qpx_core::http_message::Headers)",
            "control.apply_request_transform(headers)",
            "fn apply_response_headers",
            "control.apply_response_owned(headers)",
        ],
    )
    .is_empty()
    {
        Vec::new()
    } else {
        vec![
            "CompiledHeaderControl must implement HeaderTransform behind protocol entrypoints"
                .to_string(),
        ]
    }
}
fn count_direct_response_transform_files(
    root: &Path,
    needles: &[&str],
    allowed_paths: &[&str],
) -> Result<usize> {
    let mut count = 0usize;
    for path in rust_files_under(root.join("qpxd/src").as_path())? {
        if is_test_file(&path) {
            continue;
        }
        let rel = rel_path(root, &path);
        if allowed_paths.iter().any(|allowed| rel.as_ref() == *allowed) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if has_direct_response_transform_needle(&content, needles) {
            count += 1;
        }
    }
    Ok(count)
}

fn has_direct_response_transform_needle(content: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| content.contains(needle))
}

const PROXY_AUTHORIZATION_HEADER_FORBIDDEN: &[&str] = &[
    ".insert(http::header::PROXY_AUTHORIZATION",
    ".insert(::http::header::PROXY_AUTHORIZATION",
    ".remove(http::header::PROXY_AUTHORIZATION",
    ".remove(::http::header::PROXY_AUTHORIZATION",
];

fn check_proxy_authorization_header_boundary(root: &Path) -> Result<()> {
    let allowed = "qpxd/src/http/protocol/header_control.rs";
    let mut violations = Vec::new();
    for path in rust_files_under(root.join("qpxd/src").as_path())? {
        if is_test_file(&path) {
            continue;
        }
        let rel = rel_path(root, &path);
        if rel.as_ref() == allowed {
            continue;
        }
        violations.extend(
            check_file_needles(
                root,
                rel.as_ref(),
                &[],
                PROXY_AUTHORIZATION_HEADER_FORBIDDEN,
            )?
            .into_iter()
            .map(|violation| format!("{rel}: {violation}")),
        );
    }
    if !violations.is_empty() {
        bail!(
            "proxy authorization header boundary violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn count_direct_response_policy_engine_files(root: &Path, allowed_paths: &[&str]) -> Result<usize> {
    let mut count = 0usize;
    for path in rust_files_under(root.join("qpxd/src").as_path())? {
        if is_test_file(&path) {
            continue;
        }
        let rel = rel_path(root, &path);
        if allowed_paths.iter().any(|allowed| rel.as_ref() == *allowed) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let syntax = syn::parse_file(&content)
            .with_context(|| format!("failed to parse {}", path.display()))?;
        let mut visitor = DirectResponsePolicyEngineVisitor::default();
        visitor.visit_file(&syntax);
        if visitor.count > 0 {
            count += 1;
        }
    }
    Ok(count)
}

fn check_reverse_response_rules_dispatch_boundary(root: &Path) -> Result<()> {
    let rel = "qpxd/src/reverse/transport/response_rules.rs";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = reverse_response_rules_dispatch_boundary_violations(&content);
    if !violations.is_empty() {
        bail!(
            "reverse response rules dispatch boundary violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

fn reverse_response_rules_dispatch_boundary_violations(content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !content.contains("fn response_policy_parts") {
        violations.push("missing shared response_policy_parts".to_string());
    }
    if !content.contains("apply_dispatch_response_policy(DispatchResponsePolicyInput") {
        violations.push("missing dispatch response policy entrypoint".to_string());
    }
    let production = strip_cfg_test_response_policy_sections(content);
    violations.extend(present_needles(
        &production,
        &[
            "apply_listener_response_policy",
            "ListenerResponsePolicyDecision",
            "response.headers().clone()",
        ],
    ));
    violations
}

fn strip_cfg_test_response_policy_sections(content: &str) -> String {
    let mut output = String::new();
    let mut lines = content.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]" {
            let Some(next) = lines.next() else {
                break;
            };
            let trimmed = next.trim_start();
            if trimmed.starts_with("use ") {
                if !next.contains(';') {
                    for line in lines.by_ref() {
                        if line.contains(';') {
                            break;
                        }
                    }
                }
                continue;
            }
            if trimmed.starts_with("pub(super) async fn apply_response_rules") {
                let mut depth = brace_delta(next);
                let mut seen_body = next.contains('{');
                for line in lines.by_ref() {
                    depth += brace_delta(line);
                    seen_body |= line.contains('{');
                    if seen_body && depth <= 0 {
                        break;
                    }
                }
                continue;
            }
            continue;
        }
        output.push_str(line);
        output.push('\n');
    }
    output
}

#[derive(Default)]
struct DirectResponsePolicyEngineVisitor {
    cfg_test_depth: usize,
    count: usize,
}

impl<'ast> Visit<'ast> for DirectResponsePolicyEngineVisitor {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if self.cfg_test_depth > 0 || has_cfg_test(&node.attrs) {
            return;
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        syn::visit::visit_item_mod(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if node.segments.last().is_some_and(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "ListenerResponsePolicyDecision" | "apply_listener_response_policy"
            )
        }) {
            self.count += 1;
        }
        syn::visit::visit_path(self, node);
    }
}

pub(crate) fn check_refactor_docs(root: &Path) -> Result<()> {
    for (path, section) in [
        ("ARCHITECTURE.md", "## Crates"),
        ("ARCHITECTURE.md", "## Quality Gates"),
        ("docs/refactor-fwd-rev.md", "## Shared Mechanics"),
        ("docs/refactor-fwd-rev.md", "## Refactor Boundary"),
        ("docs/refactor-crate-boundaries.md", "## Current Decision"),
        ("docs/refactor-crate-boundaries.md", "## Split Criteria"),
        ("docs/refactor-crate-boundaries.md", "## Non Goals"),
    ] {
        if !fs::read_to_string(root.join(path))?.contains(section) {
            bail!("{path} is missing {section}");
        }
    }
    let fwd_rev = fs::read_to_string(root.join("docs/refactor-fwd-rev.md"))?;
    let violations = forward_reverse_refactor_doc_violations(&fwd_rev);
    if !violations.is_empty() {
        bail!(
            "forward/reverse refactor spike documentation violations:\n{}",
            violations.join("\n")
        );
    }
    let crate_boundaries = fs::read_to_string(root.join("docs/refactor-crate-boundaries.md"))?;
    let violations = crate_boundary_refactor_doc_violations(&crate_boundaries);
    if !violations.is_empty() {
        bail!(
            "crate-boundary refactor documentation violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn crate_boundary_refactor_doc_violations(content: &str) -> Vec<String> {
    missing_needles(
        content,
        &[
            "do not split qpxd solely to move LOC",
            "no feature loss",
            "no default hot-path performance regression",
            "Cargo-enforced dependency direction",
            "extract only acyclic boundaries",
            "keep qpxd as wiring",
        ],
    )
}
pub(crate) fn check_ci_acceptance_gates(root: &Path) -> Result<()> {
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml"))?;
    let security = fs::read_to_string(root.join(".github/workflows/security-qa.yml"))?;
    let codeql = fs::read_to_string(root.join(".github/workflows/codeql.yml"))?;
    let structure = fs::read_to_string(root.join(".github/workflows/structure.yml"))?;
    let release = fs::read_to_string(root.join(".github/workflows/release.yml"))?;
    let preflight = fs::read_to_string(root.join(".github/workflows/release-preflight.yml"))?;
    let about = fs::read_to_string(root.join("about.toml"))?;
    let public_api = fs::read_to_string(root.join("scripts/check-public-api.sh"))?;
    let xtask_main = fs::read_to_string(root.join("xtask/src/main.rs"))?;
    let mut violations = ci_acceptance_violations(
        &ci,
        &security,
        &codeql,
        &structure,
        &release,
        &preflight,
        &about,
        &public_api,
    );
    violations.extend(xtask_structure_dispatch_violations(&xtask_main));
    if !violations.is_empty() {
        bail!("CI acceptance gate violations:\n{}", violations.join("\n"));
    }
    Ok(())
}

pub(crate) fn check_public_api_snapshot_script(root: &Path) -> Result<()> {
    let rel = "scripts/check-public-api.sh";
    let content = fs::read_to_string(root.join(rel))?;
    let violations = public_api_snapshot_script_violations(&content);
    if !violations.is_empty() {
        bail!(
            "public API snapshot script violations:\n{}",
            violations
                .into_iter()
                .map(|violation| format!("{rel}: {violation}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(())
}

pub(crate) fn check_security_qa_fuzz_targets(root: &Path) -> Result<()> {
    let security_rel = ".github/workflows/security-qa.yml";
    let security = fs::read_to_string(root.join(security_rel))?;
    let mut violations = security_qa_fuzz_target_violations(&security);
    for target in PLAN_P3_FUZZ_TARGETS {
        let rel = format!("fuzz/fuzz_targets/{target}.rs");
        if !root.join(&rel).is_file() {
            violations.push(format!("missing fuzz target source {rel}"));
        }
    }
    if !violations.is_empty() {
        bail!(
            "security QA fuzz target violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

const PLAN_P3_FUZZ_TARGETS: &[&str] = &[
    "auth_credential_parser",
    "cache_key",
    "client_hello_sniff",
    "config_canonical_loader",
    "connect_frame_observer",
    "datagram_capsule_parser",
    "dispatch_policy_match",
    "ftp_response_parser",
    "grpc_frame_observer",
    "grpc_web_binary_frame_observer",
    "grpc_web_text_base64_observer",
    "h3_content_length_state",
    "h3_trailer_sanitizer",
    "http1_request_head",
    "ipc_meta_frame",
    "proxy_v2_parser",
    "qpack_decoder",
    "reverse_target_input_deserializer",
    "shm_ring_ops",
    "sse_event_observer",
    "streaming_requirement_config_validator",
];

fn security_qa_fuzz_target_violations(security_workflow: &str) -> Vec<String> {
    let mut violations = Vec::new();
    if !security_workflow.contains("cargo fuzz run \"${target}\"") {
        violations.push("security-qa workflow must run cargo fuzz for each target".to_string());
    }
    for target in PLAN_P3_FUZZ_TARGETS {
        if !security_workflow.contains(target) {
            violations.push(format!("security-qa workflow missing fuzz target {target}"));
        }
    }
    violations
}

fn public_api_snapshot_script_violations(content: &str) -> Vec<String> {
    let expected = [
        "qpx-core",
        "qpx-auth",
        "qpx-h3",
        "qpx-acme",
        "qpx-observability",
    ];
    let mut violations = Vec::new();
    let mut seen = BTreeMap::<String, String>::new();
    let hash_vars = public_api_hash_variables(content);
    for line in content.lines().map(str::trim) {
        let Some(rest) = line.strip_prefix("check_crate ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(crate_name) = parts.next() else {
            continue;
        };
        let Some(hash) = parts.next() else {
            violations.push(format!("check_crate {crate_name} missing expected hash"));
            continue;
        };
        if parts.next().is_some() {
            violations.push(format!(
                "check_crate {crate_name} has unexpected extra fields"
            ));
            continue;
        }
        if !is_sha256_hex(hash) && !is_valid_public_api_hash_var(hash, &hash_vars) {
            violations.push(format!(
                "check_crate {crate_name} expected hash must be 64 hex chars"
            ));
        }
        if seen
            .insert(crate_name.to_string(), hash.to_string())
            .is_some()
        {
            violations.push(format!("duplicate public API snapshot for {crate_name}"));
        }
    }
    for crate_name in expected {
        if !seen.contains_key(crate_name) {
            violations.push(format!("missing public API snapshot for {crate_name}"));
        }
    }
    for crate_name in seen.keys() {
        if !expected.contains(&crate_name.as_str()) {
            violations.push(format!("unexpected public API snapshot for {crate_name}"));
        }
    }
    violations
}

fn public_api_hash_variables(content: &str) -> BTreeMap<String, bool> {
    let mut vars = BTreeMap::new();
    for line in content.lines().map(str::trim) {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if !is_shell_identifier(name) {
            continue;
        }
        let valid = is_sha256_hex(value);
        vars.entry(name.to_string())
            .and_modify(|current| *current &= valid)
            .or_insert(valid);
    }
    vars
}

fn is_valid_public_api_hash_var(hash: &str, vars: &BTreeMap<String, bool>) -> bool {
    let Some(name) = hash
        .strip_prefix('"')
        .and_then(|hash| hash.strip_suffix('"'))
    else {
        return false;
    };
    let Some(name) = name.strip_prefix('$') else {
        return false;
    };
    vars.get(name).copied().unwrap_or(false)
}

fn is_shell_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn matrix_entry_matches(workflow: &str, target: &str, fields: &[&str]) -> bool {
    let target_line = format!("- target: {target}");
    let lines: Vec<_> = workflow.lines().collect();
    let entries: Vec<_> = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| (line.trim_start() == target_line).then_some(index))
        .collect();
    if entries.len() != 1 {
        return false;
    }
    let start = entries[0];
    let end = lines[start + 1..]
        .iter()
        .position(|line| line.trim_start().starts_with("- target: "))
        .map_or(lines.len(), |offset| start + 1 + offset);
    fields
        .iter()
        .all(|field| lines[start..end].iter().any(|line| line.trim() == *field))
}

fn matrix_entry_is_exactly(workflow: &str, target: &str, expected: &[&str]) -> bool {
    let target_line = format!("- target: {target}");
    let lines: Vec<_> = workflow.lines().collect();
    let entries: Vec<_> = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| (line.trim_start() == target_line).then_some(index))
        .collect();
    if entries.len() != 1 {
        return false;
    }
    let start = entries[0];
    let end = lines[start + 1..]
        .iter()
        .position(|line| line.trim_start().starts_with("- target: "))
        .map_or(lines.len(), |offset| start + 1 + offset);
    let mut actual_set = std::collections::BTreeSet::new();
    for line in &lines[start..end] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        actual_set.insert(trimmed.to_string());
    }
    let expected_set: std::collections::BTreeSet<_> =
        expected.iter().map(|field| field.to_string()).collect();
    actual_set == expected_set
}

fn trimmed_block(content: &str, header: &str) -> Option<String> {
    let lines: Vec<_> = content.lines().collect();
    let start = lines.iter().position(|line| line.trim() == header)?;
    let indent = lines[start].len() - lines[start].trim_start().len();
    let mut end = start + 1;
    while end < lines.len() {
        let line = lines[end];
        if line.trim().is_empty() {
            end += 1;
            continue;
        }
        let line_indent = line.len() - line.trim_start().len();
        if line_indent <= indent {
            break;
        }
        end += 1;
    }
    Some(lines[start + 1..end].join("\n"))
}

fn ci_gate_results_branch_in_order(gate: &str) -> bool {
    let Some(step) = trimmed_block(gate, "- name: require every HTTP RFC gate") else {
        return false;
    };
    if !step.contains("        run: |") {
        return false;
    }
    let positions = [
        step.find("NEEDS_CONTEXT: ${{ toJSON(needs) }}"),
        step.find("for name, value in needs.items()"),
        step.find("value.get(\"result\") != \"success\""),
        step.find("HTTP RFC prerequisite {name}: {result}"),
        step.find("sys.exit(1 if failed else 0)"),
    ];
    match positions {
        [Some(env), Some(iter), Some(check), Some(report), Some(exit)] => {
            env < iter && iter < check && check < report && report < exit
        }
        _ => false,
    }
}

fn verify_preflight_branches_in_order(verify_run: &str) -> bool {
    let lines: Vec<_> = verify_run
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    lines
        == [
            "if [ \"$RELEASE_ARCHIVE_SMOKE\" = \"true\" ]; then",
            "python ./scripts/release_archive.py verify \"${{ matrix.target }}\" --smoke",
            "else",
            "python ./scripts/release_archive.py verify \"${{ matrix.target }}\"",
            "fi",
        ]
}

fn xtask_structure_dispatch_violations(xtask_main: &str) -> Vec<String> {
    let has_dispatch = xtask_main.contains("\"structure\"") && xtask_main.contains("run_structure");
    let run_body = xtask_main
        .split("fn run_structure")
        .nth(1)
        .and_then(|rest| rest.split("\nfn ").next().map(str::to_string))
        .unwrap_or_default();
    if !has_dispatch || !run_body.contains("check_ci_acceptance_gates") {
        return vec![
            "cargo xtask structure must reach the single Rust owner check_ci_acceptance_gates"
                .to_string(),
        ];
    }
    Vec::new()
}

fn workflow_job_block(workflow: &str, job_id: &str) -> Option<String> {
    let lines: Vec<_> = workflow.lines().collect();
    let (jobs_index, jobs_indent) = lines.iter().enumerate().find_map(|(index, line)| {
        (line.trim() == "jobs:").then(|| {
            (
                index,
                line.chars()
                    .take_while(|character| *character == ' ')
                    .count(),
            )
        })
    })?;
    let job_indent = jobs_indent + 2;
    let header = format!("{job_id}:");
    let start = (jobs_index + 1..lines.len()).find(|index| {
        let line = lines[*index];
        line.chars()
            .take_while(|character| *character == ' ')
            .count()
            == job_indent
            && line.trim() == header
    })?;
    let end = (start + 1..lines.len())
        .find(|index| {
            let line = lines[*index];
            if line.trim().is_empty() {
                return false;
            }
            let indent = line
                .chars()
                .take_while(|character| *character == ' ')
                .count();
            indent < job_indent || (indent == job_indent && line.trim().ends_with(':'))
        })
        .unwrap_or(lines.len());
    Some(lines[start..end].join("\n"))
}

fn normalize_workflow_line_endings(workflow: &str) -> String {
    workflow.replace("\r\n", "\n")
}

fn ci_preflight_dispatch_violations(ci: &str) -> Vec<String> {
    let normalized_ci = normalize_workflow_line_endings(ci);
    let ci = normalized_ci.as_str();
    let mut violations = Vec::new();
    let triggers = ci.split("permissions:").next().unwrap_or(ci);
    let dispatch = triggers.split("workflow_dispatch:").nth(1).unwrap_or("");
    let preflight_only_block =
        trimmed_block(ci, "release_target_preflight_only:").unwrap_or_default();
    let preflight_only_fields: std::collections::BTreeSet<&str> = preflight_only_block
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if !dispatch.contains("release_target_preflight_only:")
        || !dispatch.contains(
            "description: Run only archive preflight; this does not run the HTTP RFC release gate.",
        )
        || !["type: boolean", "default: false", "required: false"]
            .iter()
            .all(|required| preflight_only_fields.contains(required))
    {
        violations.push(
            "ci.yml workflow_dispatch must expose release_target_preflight_only as an opt-in boolean defaulting to false".to_string(),
        );
    }

    let lines: Vec<_> = ci.lines().collect();
    let Some((jobs_index, jobs_indent)) = lines.iter().enumerate().find_map(|(index, line)| {
        (line.trim() == "jobs:").then(|| {
            (
                index,
                line.chars()
                    .take_while(|character| *character == ' ')
                    .count(),
            )
        })
    }) else {
        violations.push("ci.yml is missing its jobs section".to_string());
        return violations;
    };
    let job_indent = jobs_indent + 2;
    let dispatch_guard =
        "github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true";
    let mut jobs = Vec::<(String, bool)>::new();
    let mut saw_preflight = false;
    let mut preflight_is_gated = false;
    let mut release_gate_name_is_scoped = false;
    let mut gate_needs = [false; 4];
    let mut saw_arm64_smoke = false;
    let mut arm64_smoke_is_gated = false;
    let mut gate_has_arm64 = false;

    for line in &lines[jobs_index + 1..] {
        let indent = line
            .chars()
            .take_while(|character| *character == ' ')
            .count();
        let content = line.trim();
        if content.is_empty() {
            continue;
        }
        if indent <= jobs_indent {
            break;
        }
        if indent == job_indent && content.ends_with(':') {
            let job = content.trim_end_matches(':').to_string();
            saw_preflight |= job == "release_target_preflight";
            saw_arm64_smoke |= job == "release_target_preflight_arm64_smoke";
            jobs.push((job, false));
            continue;
        }
        let Some((job, guarded)) = jobs.last_mut() else {
            continue;
        };
        if indent == job_indent + 2
            && job == "http_rfc_compliance"
            && content
                == "name: ${{ inputs.release_target_preflight_only == true && 'Archive preflight only (not release gate)' || 'HTTP RFC compliance release gate' }}"
        {
            release_gate_name_is_scoped = true;
        }
        if indent == job_indent + 2 && content.starts_with("if:") {
            if job == "release_target_preflight"
                && content.contains("inputs.release_target_preflight_only")
            {
                preflight_is_gated = true;
            }
            if job == "release_target_preflight_arm64_smoke"
                && content.contains("inputs.release_target_preflight_only")
            {
                arm64_smoke_is_gated = true;
            }
            // Former shell guards were exactly `if: <guard>` or `if: always() && (<guard>)`.
            *guarded |= content == format!("if: {dispatch_guard}")
                || content == format!("if: always() && ({dispatch_guard})");
        }
        if job == "http_rfc_compliance" {
            match content {
                "- perf_audit_qpx" => gate_needs[0] = true,
                "- perf_audit_proxy" => gate_needs[1] = true,
                "- perf_audit_protocol" => gate_needs[2] = true,
                "- release_target_preflight" => gate_needs[3] = true,
                "- release_target_preflight_arm64_smoke" => gate_has_arm64 = true,
                _ => {}
            }
        }
    }

    if !saw_preflight {
        violations.push("ci.yml is missing release_target_preflight".to_string());
    }
    if saw_arm64_smoke {
        violations.push(
            "CI must call the reusable preflight unconditionally, with no inline ARM64 job"
                .to_string(),
        );
    }
    for (job, guarded) in jobs {
        if job == "release_target_preflight" {
            continue;
        }
        if !guarded {
            violations.push(format!(
                "ci.yml job {job} must skip when release-target-preflight-only is selected"
            ));
        }
    }
    if preflight_is_gated {
        violations.push(
            "ci.yml release_target_preflight must run when preflight-only is selected".to_string(),
        );
    }
    if arm64_smoke_is_gated {
        violations
            .push("ci.yml native ARM64 smoke must run when preflight-only is selected".to_string());
    }
    let preflight = workflow_job_block(ci, "release_target_preflight").unwrap_or_default();
    let preflight_lines: Vec<_> = preflight
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if preflight_lines
        != [
            "release_target_preflight:",
            "uses: ./.github/workflows/release-preflight.yml",
        ]
    {
        violations.push(
            "CI must call the reusable preflight unconditionally, with no inline ARM64 job"
                .to_string(),
        );
    }
    if !release_gate_name_is_scoped {
        violations.push(
            "ci.yml scoped preflight must use a check name distinct from the release gate"
                .to_string(),
        );
    }
    let gate_block = workflow_job_block(ci, "http_rfc_compliance").unwrap_or_default();
    let gate_has_exact_always_guard = gate_block
        .lines()
        .any(|line| line.trim() == format!("if: always() && ({dispatch_guard})"));
    let gate_has_ordered_results = ci_gate_results_branch_in_order(&gate_block);
    if !gate_needs.into_iter().all(|dependency| dependency)
        || gate_has_arm64
        || !gate_has_exact_always_guard
        || !gate_has_ordered_results
    {
        violations.push(
            "ci.yml HTTP RFC gate must require all performance audits and the reusable preflight result"
                .to_string(),
        );
    }
    violations
}

// Scope the release contract to the checked-in workflow's block YAML style.
fn release_block<'a>(body: &'a str, header: &str) -> Option<&'a str> {
    let marker = format!("{header}\n");
    let contents = body.strip_prefix(&marker).or_else(|| {
        body.split_once(&format!("\n{marker}"))
            .map(|(_, rest)| rest)
    })?;
    let indent = header.len() - header.trim_start().len();
    let len = contents
        .split_inclusive('\n')
        .take_while(|line| line.trim().is_empty() || line.len() - line.trim_start().len() > indent)
        .map(str::len)
        .sum();
    Some(&contents[..len])
}

fn release_steps_in_order(job: &str, required: &[&[&str]]) -> bool {
    let mut steps = job.split("\n      - ").skip(1);
    required.iter().all(|fields| {
        steps.any(|step| {
            fields
                .iter()
                .all(|field| step.lines().any(|line| line.trim() == *field))
                && !step.lines().any(|line| {
                    line.starts_with("        if:")
                        || line.starts_with("        continue-on-error:")
                })
        })
    })
}

fn release_workflow_violations(release: &str) -> Vec<String> {
    let normalized_release = normalize_workflow_line_endings(release);
    let release = normalized_release.as_str();
    let mut violations = Vec::new();
    let jobs = release_block(release, "jobs:").unwrap_or_default();
    let (
        Some(caller),
        Some(tag_preconditions),
        Some(build),
        Some(smoke_arm64),
        Some(smoke_tagged),
        Some(publish),
    ) = (
        release_block(jobs, "  preflight:"),
        release_block(jobs, "  tag_preconditions:"),
        release_block(jobs, "  build:"),
        release_block(jobs, "  smoke_arm64:"),
        release_block(jobs, "  smoke_tagged_archives:"),
        release_block(jobs, "  publish:"),
    )
    else {
        return vec![
            "release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher"
                .to_string(),
        ];
    };
    {
        let mut headers: Vec<String> = jobs
            .lines()
            .filter_map(|line| {
                let indent = line.len() - line.trim_start().len();
                let trimmed = line.trim();
                (indent == 2
                    && trimmed.ends_with(':')
                    && trimmed.len() > 1
                    && trimmed
                        .trim_end_matches(':')
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'))
                .then(|| trimmed.to_string())
            })
            .collect();
        headers.sort();
        if headers
            != [
                "build:",
                "preflight:",
                "publish:",
                "smoke_arm64:",
                "smoke_tagged_archives:",
                "tag_preconditions:",
            ]
        {
            violations.push(
                "release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher"
                    .to_string(),
            );
        }
    }
    if !caller.contains(
        "if: github.event_name == 'workflow_dispatch' && !startsWith(github.ref, 'refs/tags/')",
    ) || !caller.contains("uses: ./.github/workflows/release-preflight.yml")
        || !caller
            .lines()
            .any(|line| line.contains("toolchain:") && line.contains("1.97"))
        || release_block(caller, "    permissions:").map(str::trim_end)
            != Some("      contents: read")
    {
        violations.push(
            "release.yml manual dispatch must call the reusable preflight with Rust 1.97"
                .to_string(),
        );
    }
    let tag_condition = "    if: startsWith(github.ref, 'refs/tags/')";
    if !tag_preconditions.lines().any(|line| line == tag_condition)
        || !build.lines().any(|line| line == tag_condition)
        || !smoke_arm64.lines().any(|line| line == tag_condition)
        || !smoke_tagged.lines().any(|line| line == tag_condition)
    {
        violations.push(
            "release.yml tag preconditions, builds, and archive smokes must be tag-only"
                .to_string(),
        );
    }
    let tag_gate_permissions =
        release_block(tag_preconditions, "    permissions:").map(str::trim_end);
    if !tag_preconditions.contains("runs-on: ubuntu-latest")
        || tag_gate_permissions != Some("      contents: read\n      checks: read")
        || !release_steps_in_order(
            tag_preconditions,
            &[
                &["uses: actions/checkout@v5", "fetch-depth: 0"],
                &["name: Verify release provenance on main", "shell: bash"],
                &[
                    "name: Require RFC release gate success for this commit",
                    "shell: bash",
                    "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
                ],
            ],
        )
        || ![
            "git fetch origin main:refs/remotes/origin/main --no-tags",
            "git merge-base --is-ancestor HEAD origin/main",
            "main receives releases only",
            "HTTP RFC compliance release gate",
            "--method GET",
            "check_name='HTTP RFC compliance release gate'",
            "select(.name == \"HTTP RFC compliance release gate\")",
            "completed/success",
            "completed/*",
            "fetch-failed/pending",
            "completed/*) echo",
            "exit 1 ;;",
            "seq 1 90",
            "sleep 60",
            "evidence missing/timed out",
        ]
        .iter()
        .all(|required| tag_preconditions.contains(required))
        || tag_preconditions.contains("cargo build")
        || tag_preconditions.contains("actions/attest")
    {
        violations.push(
            "release.yml tag gate must run with minimal read permissions and preserve the ancestry/RFC checks once before builds"
                .to_string(),
        );
    }
    if !build
        .lines()
        .any(|line| line == "    needs: tag_preconditions")
        || build.contains("fetch-depth: 0")
        || build.contains("checks: read")
        || build.contains("Verify release provenance on main")
        || build.contains("Require RFC release gate success for this commit")
    {
        violations.push(
            "release.yml target builds must depend on the shared gate without repeating it or fetching full history"
                .to_string(),
        );
    }
    if !["workflow_dispatch:", "tags:", "v*"]
        .iter()
        .all(|required| release.contains(required))
        || ![
            "dtolnay/rust-toolchain@1.97",
            "tool: cargo-about",
            "cross build --workspace --release --locked --target ${{ matrix.target }}",
            "cargo build --workspace --release --locked --target ${{ matrix.target }}",
            "actions/setup-python@v6",
            "python-version: \"3.12\"",
        ]
        .iter()
        .all(|required| build.contains(required))
    {
        violations.push("release.yml missing release trigger or build configuration".to_string());
    }
    let matrix = release_block(build, "      matrix:").unwrap_or_default();
    let mut targets: Vec<_> = matrix
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- target: "))
        .collect();
    targets.sort_unstable();
    if targets
        != [
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-musl",
            "x86_64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
        ]
    {
        violations.push("release.yml build must stage all six release targets".to_string());
    }
    if !matrix_entry_matches(
        matrix,
        "aarch64-unknown-linux-musl",
        &["os: ubuntu-latest", "use_cross: true", "smoke: false"],
    ) {
        violations.push(
            "release.yml aarch64 musl Cross build must run on the x64 runner without smoke"
                .to_string(),
        );
    }
    if !smoke_arm64.contains("name: smoke ARM64 archive")
        || !smoke_arm64.contains("needs: build")
        || !smoke_arm64.contains("runs-on: ubuntu-24.04-arm")
        || !smoke_arm64.contains("actions/download-artifact@v8")
        || !smoke_arm64.contains("name: release-assets-aarch64-unknown-linux-musl")
        || !smoke_arm64.contains(
            "python ./scripts/release_archive.py verify aarch64-unknown-linux-musl --smoke",
        )
        || !release_steps_in_order(
            smoke_arm64,
            &[
                &["uses: actions/checkout@v5"],
                &["uses: actions/setup-python@v6", "python-version: \"3.12\""],
                &[
                    "uses: actions/download-artifact@v8",
                    "name: release-assets-aarch64-unknown-linux-musl",
                    "path: .",
                ],
                &[
                    "run: python ./scripts/release_archive.py verify aarch64-unknown-linux-musl --smoke",
                ],
            ],
        )
    {
        violations.push(
            "release.yml must smoke the exact staged ARM64 archive on ubuntu-24.04-arm".to_string(),
        );
    }
    let tagged_smoke_matrix = release_block(smoke_tagged, "      matrix:").unwrap_or_default();
    let tagged_include = release_block(tagged_smoke_matrix, "        include:").unwrap_or_default();
    let mut tagged_targets: Vec<_> = tagged_include
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- target: "))
        .collect();
    tagged_targets.sort_unstable();
    if tagged_targets
        != [
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
        ]
        || tagged_smoke_matrix.trim_end()
            != format!("        include:\n{tagged_include}").trim_end()
        || !smoke_tagged.contains("name: smoke tagged archive (${{ matrix.target }})")
        || !smoke_tagged.contains("needs: build")
        || !smoke_tagged.contains("runs-on: ${{ matrix.os }}")
        || !matrix_entry_is_exactly(
            tagged_include,
            "x86_64-unknown-linux-musl",
            &["- target: x86_64-unknown-linux-musl", "os: ubuntu-latest"],
        )
        || !matrix_entry_is_exactly(
            tagged_include,
            "aarch64-apple-darwin",
            &["- target: aarch64-apple-darwin", "os: macos-15"],
        )
        || !matrix_entry_is_exactly(
            tagged_include,
            "x86_64-apple-darwin",
            &["- target: x86_64-apple-darwin", "os: macos-15-intel"],
        )
        || !matrix_entry_is_exactly(
            tagged_include,
            "x86_64-pc-windows-msvc",
            &["- target: x86_64-pc-windows-msvc", "os: windows-2022"],
        )
        || !matrix_entry_is_exactly(
            tagged_include,
            "x86_64-unknown-linux-gnu",
            &["- target: x86_64-unknown-linux-gnu", "os: ubuntu-latest"],
        )
        || !release_steps_in_order(
            smoke_tagged,
            &[
                &["uses: actions/checkout@v5"],
                &["uses: actions/setup-python@v6", "python-version: \"3.12\""],
                &[
                    "uses: actions/download-artifact@v8",
                    "name: release-assets-${{ matrix.target }}",
                    "path: .",
                ],
                &[
                    "run: python ./scripts/release_archive.py verify \"${{ matrix.target }}\" --smoke",
                ],
            ],
        )
        || smoke_tagged.contains("cargo build")
    {
        violations.push(
            "release.yml must smoke the five exact staged non-ARM64 archives on native runners"
                .to_string(),
        );
    }
    if !release.lines().any(|line| line == "permissions: {}")
        || release_block(build, "    permissions:").map(str::trim_end)
            != Some("      contents: read")
        || build.contains("softprops/action-gh-release@")
        || build.contains("actions/attest")
    {
        violations
            .push("release.yml build must be read-only and must not publish or attest".to_string());
    }
    if build.lines().any(|line| {
        line.starts_with("    continue-on-error:")
            || (line.starts_with("    if:") && line != tag_condition)
    }) || !release_steps_in_order(
        build,
        &[
            &["run: python ./scripts/release_archive.py package \"${{ matrix.target }}\""],
            &[
                "RELEASE_ARCHIVE_SMOKE: ${{ matrix.smoke }}",
                "python ./scripts/release_archive.py verify \"${{ matrix.target }}\"",
                "python ./scripts/release_archive.py verify \"${{ matrix.target }}\" --smoke",
            ],
            &[
                "uses: actions/upload-artifact@v7",
                "name: release-assets-${{ matrix.target }}",
                "path: |",
                "${{ env.ASSET }}",
                "${{ env.ASSET_SHA256 }}",
                "if-no-files-found: error",
                "retention-days: 7",
            ],
        ],
    ) {
        violations
            .push("release.yml build must verify and stage each archive and sidecar".to_string());
    }
    if !publish
        .lines()
        .any(|line| line == "    needs: [build, smoke_arm64, smoke_tagged_archives]")
        || !publish.lines().any(|line| line == tag_condition)
        || publish.lines().any(|line| {
            line.starts_with("    strategy:") || line.starts_with("    continue-on-error:")
        })
        || release_block(publish, "    permissions:").map(str::trim_end)
            != Some("      contents: write\n      id-token: write\n      attestations: write")
    {
        violations.push("release.yml publish must be tag-only, require successful builds, and have minimal write permissions".to_string());
    }
    if release.matches("softprops/action-gh-release@").count() != 1
        || release.matches("actions/attest").count() != 1
        || !release_steps_in_order(
            publish,
            &[
                &[
                    "uses: actions/download-artifact@v8",
                    "pattern: release-assets-*",
                    "path: release-assets",
                    "merge-multiple: true",
                ],
                &["run: python ./scripts/release_archive.py verify-set release-assets"],
                &[
                    "uses: actions/attest-build-provenance@v4.1.1",
                    "subject-path: release-assets/qpx-*",
                ],
                &[
                    "uses: softprops/action-gh-release@v3",
                    "files: release-assets/qpx-*",
                    "fail_on_unmatched_files: true",
                ],
            ],
        )
    {
        violations.push(
            "release.yml must verify the merged assets before attesting and publishing them once"
                .to_string(),
        );
    }
    violations
}

fn preflight_workflow_violations(preflight: &str) -> Vec<String> {
    let normalized_preflight = normalize_workflow_line_endings(preflight);
    let preflight = normalized_preflight.as_str();
    let mut violations = Vec::new();
    let on = preflight.split("permissions:").next().unwrap_or(preflight);
    if !on.contains("workflow_call:") || on.contains("workflow_dispatch:") {
        violations.push(
            "release-preflight.yml must be reusable-only with no workflow_dispatch trigger"
                .to_string(),
        );
    }
    let on = release_block(preflight, "on:").unwrap_or_default();
    let workflow_call = release_block(on, "  workflow_call:").unwrap_or_default();
    let inputs = release_block(workflow_call, "    inputs:").unwrap_or_default();
    let toolchain = release_block(inputs, "      toolchain:").unwrap_or_default();
    let toolchain_fields: std::collections::BTreeSet<_> = toolchain
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if !["type: string", "required: false", "default: stable"]
        .iter()
        .all(|field| toolchain_fields.contains(field))
        || !preflight.contains("toolchain: ${{ inputs.toolchain }}")
        || !preflight.contains("dtolnay/rust-toolchain@stable")
    {
        violations.push(
            "release-preflight.yml must expose a toolchain input defaulting to stable".to_string(),
        );
    }
    if release_block(preflight, "permissions:").map(str::trim_end) != Some("  contents: read") {
        violations.push(
            "release-preflight.yml must be read-only and must not publish or attest".to_string(),
        );
    }
    let jobs = release_block(preflight, "jobs:").unwrap_or_default();
    let (Some(build), Some(smoke)) = (
        release_block(jobs, "  release_target_preflight:"),
        release_block(jobs, "  release_target_preflight_arm64_smoke:"),
    ) else {
        violations.push(
            "release-preflight.yml must only run the target matrix and the native ARM64 smoke"
                .to_string(),
        );
        return violations;
    };
    {
        let mut headers: Vec<String> = jobs
            .lines()
            .filter_map(|line| {
                let indent = line.len() - line.trim_start().len();
                let trimmed = line.trim();
                (indent == 2
                    && trimmed.ends_with(':')
                    && trimmed.len() > 1
                    && trimmed
                        .trim_end_matches(':')
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-'))
                .then(|| trimmed.to_string())
            })
            .collect();
        headers.sort();
        if headers
            != [
                "release_target_preflight:",
                "release_target_preflight_arm64_smoke:",
            ]
        {
            violations.push(
                "release-preflight.yml must only run the target matrix and the native ARM64 smoke"
                    .to_string(),
            );
        }
    }
    if build
        .lines()
        .any(|line| line.starts_with("    if:") || line.starts_with("    continue-on-error:"))
        || smoke
            .lines()
            .any(|line| line.starts_with("    if:") || line.starts_with("    continue-on-error:"))
    {
        violations
            .push("release-preflight.yml neither job may skip or ignore failures".to_string());
    }
    let matrix = release_block(build, "      matrix:").unwrap_or_default();
    let include = release_block(matrix, "        include:").unwrap_or_default();
    if matrix.trim_end() != format!("        include:\n{include}").trim_end()
        || !build.contains("    runs-on: ${{ matrix.os }}")
    {
        violations.push(
            "release-preflight.yml must build exactly the six release targets on their matrix runners"
                .to_string(),
        );
    } else {
        let mut targets: Vec<_> = include
            .lines()
            .filter_map(|line| line.trim().strip_prefix("- target: "))
            .collect();
        targets.sort_unstable();
        if targets
            != [
                "aarch64-apple-darwin",
                "aarch64-unknown-linux-musl",
                "x86_64-apple-darwin",
                "x86_64-pc-windows-msvc",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-musl",
            ]
        {
            violations.push(
                "release-preflight.yml must build exactly the six release targets on their matrix runners"
                    .to_string(),
            );
        }
    }
    for (target, runner, cross, smoke_value) in [
        ("x86_64-unknown-linux-musl", "ubuntu-latest", "true", "true"),
        (
            "aarch64-unknown-linux-musl",
            "ubuntu-latest",
            "true",
            "false",
        ),
        ("aarch64-apple-darwin", "macos-15", "false", "true"),
        ("x86_64-apple-darwin", "macos-15-intel", "false", "true"),
        ("x86_64-pc-windows-msvc", "windows-2022", "false", "true"),
        ("x86_64-unknown-linux-gnu", "ubuntu-latest", "false", "true"),
    ] {
        if !matrix_entry_is_exactly(
            include,
            target,
            &[
                &format!("- target: {target}")[..],
                &format!("os: {runner}")[..],
                &format!("use_cross: {cross}")[..],
                &format!("smoke: {smoke_value}")[..],
            ],
        ) {
            violations.push(format!(
                "release-preflight.yml wrong runner, build mode or inline smoke setting for {target}"
            ));
        }
    }
    if !release_steps_in_order(
        build,
        &[
            &["run: python ./scripts/release_archive.py package \"${{ matrix.target }}\""],
            &[
                "name: Verify packaged release",
                "RELEASE_ARCHIVE_SMOKE: ${{ matrix.smoke }}",
            ],
        ],
    ) {
        violations
            .push("release-preflight.yml must package each target before verifying it".to_string());
    }
    let verify = release_block(build, "      - name: Verify packaged release").unwrap_or_default();
    let verify_run = release_block(verify, "        run: |").unwrap_or_default();
    if !verify_preflight_branches_in_order(verify_run) {
        violations.push(
            "release-preflight.yml must smoke four archives inline and verify the fifth"
                .to_string(),
        );
    }
    let stage = release_block(build, "      - name: Stage preflight archive and checksum")
        .unwrap_or_default();
    if !stage.contains("uses: actions/upload-artifact@v7")
        || !stage.contains("name: release-target-preflight-${{ matrix.target }}")
        || !stage.contains("${{ env.ASSET }}")
        || !stage.contains("${{ env.ASSET_SHA256 }}")
        || !stage.contains("if-no-files-found: error")
        || !stage.contains("retention-days: 7")
        || stage.contains("if: matrix.target")
        || stage.contains("continue-on-error:")
        || !build.contains("name: release-target-preflight-${{ matrix.target }}")
        || !smoke.contains("needs: release_target_preflight")
        || !smoke.contains("runs-on: ubuntu-24.04-arm")
        || !smoke.contains("name: release-target-preflight-aarch64-unknown-linux-musl")
        || !smoke.contains(
            "python ./scripts/release_archive.py verify aarch64-unknown-linux-musl --smoke",
        )
        || !release_steps_in_order(
            smoke,
            &[
                &[
                    "uses: actions/download-artifact@v8",
                    "name: release-target-preflight-aarch64-unknown-linux-musl",
                    "path: .",
                ],
                &[
                    "run: python ./scripts/release_archive.py verify aarch64-unknown-linux-musl --smoke",
                ],
            ],
        )
    {
        violations.push(
            "release-preflight.yml must stage all six archives and smoke the exact staged ARM64 bytes"
                .to_string(),
        );
    }
    let alternate = release_block(
        build,
        "      - name: build alternate qpxd feature variant (no warnings)",
    )
    .unwrap_or_default();
    if alternate.is_empty()
        || !alternate.contains("shell: bash")
        || !alternate.contains("CARGO_TARGET_DIR: target/alternate-features-preflight")
        || !alternate.contains("QPXD_SAMPLE_NATIVE_FEATURES: auth-digest,auth-ldap")
        || !alternate.contains("run: cargo build -p qpxd --release --locked --target ${{ matrix.target }} --no-default-features --features \"${QPXD_SAMPLE_NATIVE_FEATURES}\"")
    {
        violations.push(
            "release-preflight.yml must build the alternate qpxd feature variant without warnings"
                .to_string(),
        );
    }
    if preflight.contains("action-gh-release@")
        || preflight.contains("actions/attest")
        || preflight.contains("secrets.")
        || preflight.contains("gh release")
        || preflight.contains("gh attestation")
        || jobs.contains("    permissions:")
    {
        violations.push(
            "release-preflight.yml must be read-only and must not publish or attest".to_string(),
        );
    }
    violations
}

#[allow(clippy::too_many_arguments)]
fn ci_acceptance_violations(
    ci: &str,
    security: &str,
    codeql: &str,
    structure: &str,
    release: &str,
    preflight: &str,
    about: &str,
    public_api: &str,
) -> Vec<String> {
    let mut violations = ci_preflight_dispatch_violations(ci);
    violations.extend(preflight_workflow_violations(preflight));
    for required in [
        "dtolnay/rust-toolchain@1.97",
        "cargo fmt --all -- --check",
        "cargo check --workspace --locked",
        "cargo build --workspace --all-targets --locked",
        "cargo test --workspace --locked -- --test-threads=1",
        "cargo doc --workspace --locked --no-deps --document-private-items",
        "cargo llvm-cov --workspace --locked --fail-under-lines 20",
        "bash ./scripts/check-public-api.sh",
        "cargo clippy --workspace --all-targets --locked -- -D warnings",
        "cargo clippy -p \"${pkg}\" --locked --all-targets --no-default-features --features \"${features}\" -- -D warnings",
        "cargo audit",
        "cargo deny check",
        "bash ./scripts/e2e-control-plane.sh",
        "bash ./scripts/e2e-control-plane-soak.sh",
        "bash ./scripts/e2e-config-samples.sh",
        "bash ./scripts/e2e-local-response.sh",
        "bash ./scripts/e2e-http2.sh",
        "bash ./scripts/check-config-samples.sh",
        "bash ./scripts/audit-config-usecases.sh",
        "bash ./scripts/audit-config-behavior.sh",
        "cargo test -p qpxd --release --test advanced_transport_perf --locked --features http3-backend-qpx,mitm -- --nocapture",
        "stage perf smoke compatibility artifact",
        "target/perf/perf-smoke.jsonl",
        "target/perf/advanced-transport-perf.jsonl",
        "qpx-perf-smoke-jsonl",
        "qpx-perf-audit-jsonl-qpx",
        "- perf_audit_qpx",
        "cargo bench -p qpxd --bench streaming_throughput --locked -- --sample-size 10",
        "target/perf/perf-audit-protocol-h3-crate-perf.jsonl",
        "target/perf/perf-audit-protocol-qpx-h3-perf.jsonl",
        "target/perf/perf-audit-advanced-transport-perf.jsonl",
        "cargo test -p qpxd --release --test perf_smoke --locked --features http3-backend-h3 -- --nocapture",
        "cargo test -p qpxd --release --test perf_smoke --locked --features http3-backend-qpx -- --nocapture",
        "runs-on: ubuntu-latest",
        "scripts/check-perf-runner.sh",
        "target/perf/runner.jsonl",
        "scripts/ci-ubuntu-tools.sh apache2 apache2-utils iproute2 lighttpd nginx nghttp2-client openssl squid valgrind wrk jq",
        "cargo build -p qpxd --release --locked",
        "python3 scripts/test-perf-policy.py",
        "python3 scripts/test-streaming-reference-comparison.py",
        "python3 scripts/test-streaming-gap-percentile.py",
        "checkout pinned previous release",
        "d67a148e7ccbbd272750415213601005af0f38c5",
        "python3 scripts/perf-audit-policy.py run proxy",
        "${{ runner.temp }}/qpx-perf-policy/proxy/**",
        "python3 scripts/perf-audit-policy.py run http2",
        "${{ runner.temp }}/qpx-perf-policy/http2/**",
        "QPX_PERF_ASSESSMENT: shared",
        "target/perf/http2-compare-logs/**",
        "scripts/perf-audit-streaming-compare.sh \"$QPX_STREAMING_COMPARE_JSON\"",
        "target/perf/perf-audit-streaming-compare.jsonl",
        "target/perf/streaming-compare-logs/**",
        "scripts/perf-audit-allocation-profile.sh",
        "target/perf/perf-audit-allocation-profile.jsonl",
        "target/perf/allocations/**",
        "scripts/check-allocation-budget.sh target/perf/perf-audit-allocation-profile.jsonl perf/allocation-budget.json",
        "scripts/perf-audit-netem-compare.sh \"$QPX_NETEM_COMPARE_JSON\"",
        "target/perf/perf-audit-netem-proxy-compare.jsonl",
        "target/perf/perf-audit-netem-profile.jsonl",
        "target/perf/netem-proxy-compare-logs/**",
        "scripts/h3-interop/run.sh all",
        "target/perf/qpx-h3-interop-matrix.json",
        "target/perf/proxy-compare-logs/**",
        "scripts/perf-audit-profile.sh",
        "target/perf/perf-audit-profile-summary.jsonl",
        "target/perf/perf-audit-profile-events.jsonl",
        "target/perf/profiles/**",
        "CARGO_PROFILE_RELEASE_DEBUG: \"1\"",
        "CARGO_PROFILE_RELEASE_STRIP: \"none\"",
        "workflow_dispatch:",
        "release:",
        "types: [published]",
        "tags:",
        "\"v*\"",
        "scripts/ci-runner-minutes.py collect",
        "scripts/ci-runner-minutes.py report",
    ] {
        if !ci.contains(required) {
            violations.push(format!(
                "ci.yml missing required job or command: {required}"
            ));
            break;
        }
    }
    if ci.lines().any(|line| line == "  perf_smoke:") {
        violations.push(
            "ci.yml must not contain a separate perf_smoke job (covered by perf_audit_qpx)"
                .to_string(),
        );
    }
    for required in [
        "RUSTFLAGS: -Zsanitizer=address",
        "cargo test -Zbuild-std --target x86_64-unknown-linux-gnu -p qpx-core --lib shm_ring --no-default-features --features ipc-support -- --nocapture",
        "cargo test -Zbuild-std --target x86_64-unknown-linux-gnu -p qpxd ready_notifier_from_env_writes_readiness_byte -- --nocapture",
        "cargo fuzz run \"${target}\"",
        "config_canonical_loader",
        "connect_frame_observer",
        "datagram_capsule_parser",
        "grpc_frame_observer",
        "grpc_web_binary_frame_observer",
        "grpc_web_text_base64_observer",
        "h3_content_length_state",
        "h3_trailer_sanitizer",
        "reverse_target_input_deserializer",
        "sse_event_observer",
        "streaming_requirement_config_validator",
    ] {
        if !security.contains(required) {
            violations.push("security-qa.yml missing ASAN or fuzz smoke coverage".to_string());
            break;
        }
    }
    for required in [
        "github/codeql-action/init@v4",
        "github/codeql-action/analyze@v4",
    ] {
        if !codeql.contains(required) {
            violations.push("codeql.yml missing CodeQL init/analyze".to_string());
            break;
        }
    }
    for required in [
        "bash ./scripts/check-ci-acceptance-gates.sh",
        "cargo xtask structure",
        "cargo xtask budget",
    ] {
        if !structure.contains(required) {
            violations.push(
                "structure.yml must run acceptance, structure, and budget gates together"
                    .to_string(),
            );
            break;
        }
    }
    violations.extend(release_workflow_violations(release));
    if !about.contains("\"MIT-0\"") {
        violations.push("about.toml missing MIT-0 license allowance".to_string());
    }
    for required in [
        "check_crate qpx-core",
        "check_crate qpx-auth",
        "check_crate qpx-h3",
        "check_crate qpx-acme",
        "check_crate qpx-observability",
    ] {
        if !public_api.contains(required) {
            violations.push("public API script missing library crate snapshot check".to_string());
            break;
        }
    }
    violations
}

fn forward_reverse_refactor_doc_violations(content: &str) -> Vec<String> {
    let normalized = normalize_whitespace(content);
    if missing_needles(
        &normalized,
        &[
            "should not be fully merged",
            "shared HTTP dispatch modules own reusable policy, audit, response, cache, and limit primitives",
            "forward/reverse/transparent modules own mode-specific orchestration and upstream selection",
            "any new shared helper must remove real duplicated behavior, improve a responsibility boundary, or enforce a new mechanical gate without adding a compatibility branch",
            "the full forward/reverse request state machine",
            "route selection and body-observation ordering",
            "retry template creation and replay",
            "WebSocket/CONNECT special cases",
        ],
    )
    .is_empty()
    {
        Vec::new()
    } else {
        vec!["missing forward/reverse commonality boundary or non-goal".to_string()]
    }
}
fn normalize_whitespace(content: &str) -> String {
    content.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn check_response_capture_after_finalize(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for (path, rules) in response_capture_order_rules() {
        let content = fs::read_to_string(root.join(path))?;
        for rule in rules {
            violations.extend(
                response_capture_order_violations(&content, &rule)
                    .into_iter()
                    .map(|violation| format!("{path}: {violation}")),
            );
        }
    }
    if !violations.is_empty() {
        bail!(
            "response capture after-finalization violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

struct ResponseCaptureOrderRule {
    name: &'static str,
    finalize: &'static str,
    capture: &'static str,
}

fn response_capture_order_rules() -> Vec<(&'static str, Vec<ResponseCaptureOrderRule>)> {
    vec![
        (
            "qpxd/src/forward/request/dispatch/request_dispatch_upstream.rs",
            vec![ResponseCaptureOrderRule {
                name: "forward upstream response",
                finalize: "finalize_response_with_headers_in_place(\n        request_method",
                capture: "let mut response =\n        emit_optional_response_for_export(response, selected_plan",
            }],
        ),
        (
            "qpxd/src/transparent/http/dispatch/complete.rs",
            vec![ResponseCaptureOrderRule {
                name: "transparent upstream response",
                finalize: "finalize_response_with_headers_in_place(\n        input.request_method",
                capture: "emit_optional_response_for_export(response, input.selected_plan",
            }],
        ),
        (
            "qpxd/src/reverse/transport/dispatch/finalize.rs",
            vec![ResponseCaptureOrderRule {
                name: "reverse shared finalizer",
                finalize: "finalize_response_with_headers_in_place(\n        request_method",
                capture: "emit_optional_response_for_export(\n        R::from_finalized_owner(resp)",
            }],
        ),
        (
            "qpxd/src/reverse/transport/dispatch/success.rs",
            vec![ResponseCaptureOrderRule {
                name: "reverse normal-success shared finalizer call",
                finalize: "finalize_reverse_dispatch_response::<R>(ReverseFinalizeResponseInput",
                capture: "Box::new((interim, resp))",
            }],
        ),
        (
            "qpxd/src/reverse/transport/dispatch/dispatch_ipc.rs",
            vec![ResponseCaptureOrderRule {
                name: "reverse IPC upgrade response",
                finalize: "finalize_response_with_headers_in_place(\n                request_method",
                capture: "resp = crate::http::capture::stream::emit_optional_response_for_export(\n                resp",
            }],
        ),
        (
            "qpxd/src/http/mitm/upstream.rs",
            vec![ResponseCaptureOrderRule {
                name: "MITM upstream response",
                finalize: "finalize_response_with_headers_in_place(\n        req_method",
                capture: "emit_optional_response_for_export(response, selected_plan",
            }],
        ),
    ]
}

fn response_capture_order_violations(
    content: &str,
    rule: &ResponseCaptureOrderRule,
) -> Vec<String> {
    let mut violations = Vec::new();
    let finalize_pos = content.find(rule.finalize);
    let capture_pos = content.find(rule.capture);
    if finalize_pos.is_none() {
        violations.push(format!("{} missing finalization marker", rule.name));
    }
    if capture_pos.is_none() {
        violations.push(format!("{} missing response capture marker", rule.name));
    }
    if let (Some(finalize_pos), Some(capture_pos)) = (finalize_pos, capture_pos)
        && capture_pos < finalize_pos
    {
        violations.push(format!("{} captures before finalization", rule.name));
    }
    violations
}

pub(crate) fn check_qpxr_capture_publish_order(root: &Path) -> Result<()> {
    let path = root.join("qpxr/src/hub.rs");
    let content = fs::read_to_string(&path)?;
    let violations = qpxr_capture_publish_order_violations(&content);
    if !violations.is_empty() {
        bail!(
            "qpxr capture publish order violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

fn qpxr_capture_publish_order_violations(content: &str) -> Vec<&'static str> {
    let mut violations = Vec::new();
    let history_pos = content.find("self.push_history_locked(");
    let live_pos = content.find("self.live_tx.send(");
    let file_try_pos = content.find("tx.try_send(");
    if history_pos.is_none() {
        violations.push("missing history publish before file sink");
    }
    if live_pos.is_none() {
        violations.push("missing live publish before file sink");
    }
    if file_try_pos.is_none() {
        violations.push("file sink must use try_send");
    }
    if let (Some(history_pos), Some(file_try_pos)) = (history_pos, file_try_pos)
        && file_try_pos < history_pos
    {
        violations.push("file sink publish occurs before history publish");
    }
    if let (Some(live_pos), Some(file_try_pos)) = (live_pos, file_try_pos)
        && file_try_pos < live_pos
    {
        violations.push("file sink publish occurs before live publish");
    }
    if content.contains("tx.send(encoded).await")
        || content.contains("tx.send(encoded.clone()).await")
    {
        violations.push("file sink must not await downstream I/O");
    }
    violations
}

pub(crate) fn check_library_anyhow_boundaries(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for crate_dir in [
        "qpx-core",
        "qpx-auth",
        "qpx-h3",
        "qpx-acme",
        "qpx-observability",
        "qpx-wasm",
    ] {
        let src = root.join(crate_dir).join("src");
        if !src.is_dir() {
            continue;
        }
        for path in rust_files_under(&src)? {
            if is_test_file(&path) {
                continue;
            }
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let syntax = syn::parse_file(&content)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            let imports_anyhow_result = imports_anyhow_result(&syntax);
            let imports_anyhow_error = imports_anyhow_error(&syntax);
            let rel = rel_path(root, &path).into_owned();
            collect_public_anyhow_boundaries(
                &syntax,
                imports_anyhow_result,
                imports_anyhow_error,
                rel.as_str(),
                &mut violations,
            );
        }
    }
    if violations.len() > LIBRARY_ANYHOW_BOUNDARY_MAX {
        bail!(
            "library crate public anyhow boundary violations: {} > {}\n{}",
            violations.len(),
            LIBRARY_ANYHOW_BOUNDARY_MAX,
            violations.join("\n")
        );
    }
    Ok(())
}

pub(crate) fn check_raw_metric_macro_baseline(root: &Path) -> Result<()> {
    let mut count = 0usize;
    for crate_dir in workspace_member_crates(root)? {
        let src = root.join(crate_dir).join("src");
        if !src.is_dir() {
            continue;
        }
        for path in rust_files_under(&src)? {
            let name = path.file_name().and_then(|value| value.to_str());
            if is_test_file(&path)
                || name.is_some_and(|name| name == "metrics.rs")
                || path.ends_with("xtask/src/checks.rs")
            {
                continue;
            }
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let syntax = syn::parse_file(&content)
                .with_context(|| format!("failed to parse {}", path.display()))?;
            let mut visitor = RawMetricMacroVisitor::default();
            visitor.visit_file(&syntax);
            count += visitor.count;
        }
    }
    if count > RAW_METRIC_MACRO_MAX {
        bail!(
            "raw metric macro baseline exceeded: {} > {}",
            count,
            RAW_METRIC_MACRO_MAX
        );
    }
    eprintln!(
        "raw metric macro baseline: {} / {}",
        count, RAW_METRIC_MACRO_MAX
    );
    Ok(())
}

const METRIC_CARDINALITY_FORBIDDEN_LABELS: &[&str] = &[
    "path",
    "full_path",
    "authority",
    "peer_ip",
    "user_id",
    "user",
    "grpc_service",
    "grpc_method",
    "connect_procedure",
    "header",
    "header_value",
];

fn metric_cardinality_policy_violations_for_file(path: &Path, content: &str) -> Vec<String> {
    METRIC_CARDINALITY_FORBIDDEN_LABELS
        .iter()
        .filter_map(|label| {
            let needle = format!("\"{label}\" =>");
            content
                .contains(&needle)
                .then(|| format!("{} uses forbidden metric label {label}", path.display()))
        })
        .collect()
}

pub(crate) fn check_metric_cardinality_policy(root: &Path) -> Result<()> {
    let mut violations = Vec::new();
    for crate_dir in workspace_member_crates(root)? {
        let src = root.join(crate_dir).join("src");
        if !src.is_dir() {
            continue;
        }
        for path in rust_files_under(&src)? {
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                continue;
            };
            if name != "metrics.rs" {
                continue;
            }
            let content = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            violations.extend(metric_cardinality_policy_violations_for_file(
                &path, &content,
            ));
        }
    }
    if !violations.is_empty() {
        bail!(
            "metrics cardinality policy violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

#[derive(Default)]
struct RawMetricMacroVisitor {
    count: usize,
}

impl<'ast> Visit<'ast> for RawMetricMacroVisitor {
    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node.path.segments.last().is_some_and(|segment| {
            matches!(
                segment.ident.to_string().as_str(),
                "counter" | "gauge" | "histogram"
            )
        }) {
            self.count += 1;
        }
        syn::visit::visit_macro(self, node);
    }
}

pub(crate) fn check_test_helper_duplicate_baseline(root: &Path) -> Result<()> {
    let mut definitions = BTreeMap::<&'static str, Vec<String>>::new();
    let helper_names = duplicate_test_helpers().collect::<Vec<_>>();
    for crate_dir in workspace_member_crates(root)? {
        let tests_dir = root.join(&crate_dir).join("tests");
        if tests_dir.is_dir() {
            scan_duplicate_helpers_in_tests(root, &tests_dir, &helper_names, &mut definitions)?;
        }
        let src_dir = root.join(&crate_dir).join("src");
        if src_dir.is_dir() {
            scan_duplicate_helpers_in_src(root, &src_dir, &helper_names, &mut definitions)?;
        }
    }
    let duplicate_locations = definitions
        .values()
        .map(|locations| locations.len().saturating_sub(1))
        .sum::<usize>();
    if duplicate_locations > TEST_HELPER_DUPLICATE_MAX {
        bail!(
            "duplicate test helper baseline exceeded: {} > {}",
            duplicate_locations,
            TEST_HELPER_DUPLICATE_MAX
        );
    }
    eprintln!(
        "duplicate test helper baseline: {} / {}",
        duplicate_locations, TEST_HELPER_DUPLICATE_MAX
    );
    Ok(())
}

fn scan_duplicate_helpers_in_tests<'a>(
    root: &Path,
    dir: &Path,
    helper_names: &'a [&'a str],
    definitions: &mut BTreeMap<&'a str, Vec<String>>,
) -> Result<()> {
    for path in rust_files_under(dir)? {
        scan_duplicate_helpers_in_file(
            root,
            &path,
            helper_names,
            DuplicateHelperScope::AllFunctions,
            definitions,
        )?;
    }
    Ok(())
}

fn scan_duplicate_helpers_in_src<'a>(
    root: &Path,
    dir: &Path,
    helper_names: &'a [&'a str],
    definitions: &mut BTreeMap<&'a str, Vec<String>>,
) -> Result<()> {
    for path in rust_files_under(dir)? {
        let scope = if is_test_file(&path) {
            DuplicateHelperScope::AllFunctions
        } else {
            DuplicateHelperScope::CfgTestOnly
        };
        scan_duplicate_helpers_in_file(root, &path, helper_names, scope, definitions)?;
    }
    Ok(())
}

fn scan_duplicate_helpers_in_file<'a>(
    root: &Path,
    path: &Path,
    helper_names: &'a [&'a str],
    scope: DuplicateHelperScope,
    definitions: &mut BTreeMap<&'a str, Vec<String>>,
) -> Result<()> {
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let syntax =
        syn::parse_file(&content).with_context(|| format!("failed to parse {}", path.display()))?;
    let rel = rel_path(root, path);
    for helper_name in duplicate_helper_definitions(&syntax, helper_names, scope) {
        definitions
            .entry(helper_name)
            .or_default()
            .push(format!("{rel}:{helper_name}"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum DuplicateHelperScope {
    AllFunctions,
    CfgTestOnly,
}

fn duplicate_helper_definitions<'a>(
    syntax: &syn::File,
    helper_names: &'a [&'a str],
    scope: DuplicateHelperScope,
) -> Vec<&'a str> {
    let mut visitor = DuplicateHelperVisitor {
        helper_names,
        scope,
        cfg_test_depth: 0,
        definitions: Vec::new(),
    };
    visitor.visit_file(syntax);
    visitor.definitions
}

struct DuplicateHelperVisitor<'a> {
    helper_names: &'a [&'a str],
    scope: DuplicateHelperScope,
    cfg_test_depth: usize,
    definitions: Vec<&'a str>,
}

impl<'ast, 'a> Visit<'ast> for DuplicateHelperVisitor<'a> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if self.should_record_fn(node)
            && let Some(helper_name) = self
                .helper_names
                .iter()
                .copied()
                .find(|name| node.sig.ident == *name)
        {
            self.definitions.push(helper_name);
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let entered_cfg_test =
            matches!(self.scope, DuplicateHelperScope::CfgTestOnly) && has_cfg_test(&node.attrs);
        if entered_cfg_test {
            self.cfg_test_depth += 1;
        }
        syn::visit::visit_item_mod(self, node);
        if entered_cfg_test {
            self.cfg_test_depth -= 1;
        }
    }
}

impl DuplicateHelperVisitor<'_> {
    fn should_record_fn(&self, node: &syn::ItemFn) -> bool {
        matches!(self.scope, DuplicateHelperScope::AllFunctions)
            || self.cfg_test_depth > 0
            || has_cfg_test(&node.attrs)
    }
}

fn collect_public_anyhow_boundaries(
    syntax: &syn::File,
    imports_anyhow_result: bool,
    imports_anyhow_error: bool,
    rel: &str,
    violations: &mut Vec<String>,
) {
    collect_public_anyhow_items(
        &syntax.items,
        imports_anyhow_result,
        imports_anyhow_error,
        rel,
        "",
        violations,
    );
}

fn collect_public_anyhow_items(
    items: &[syn::Item],
    imports_anyhow_result: bool,
    imports_anyhow_error: bool,
    rel: &str,
    module_path: &str,
    violations: &mut Vec<String>,
) {
    for item in items {
        match item {
            syn::Item::Fn(item) if is_public(&item.vis) => {
                if return_type_exposes_anyhow(
                    &item.sig.output,
                    imports_anyhow_result,
                    imports_anyhow_error,
                ) {
                    violations.push(format!("{rel}: pub fn {module_path}{}", item.sig.ident));
                }
            }
            syn::Item::Type(item)
                if is_public(&item.vis)
                    && (type_path_is_anyhow_error(item.ty.as_ref(), imports_anyhow_error)
                        || type_path_is_anyhow_result(item.ty.as_ref(), imports_anyhow_result)
                        || type_contains_anyhow_error(item.ty.as_ref(), imports_anyhow_error)) =>
            {
                violations.push(format!("{rel}: pub type {module_path}{}", item.ident));
            }
            syn::Item::Struct(item) if is_public(&item.vis) => {
                for field in &item.fields {
                    if is_public(&field.vis)
                        && type_contains_anyhow_error(&field.ty, imports_anyhow_error)
                    {
                        let field_name = field
                            .ident
                            .as_ref()
                            .map_or_else(|| "<tuple-field>".to_string(), ToString::to_string);
                        violations.push(format!(
                            "{rel}: pub struct field {module_path}{}::{field_name}",
                            item.ident,
                        ));
                    }
                }
            }
            syn::Item::Enum(item)
                if is_public(&item.vis) && !item.ident.to_string().ends_with("Error") =>
            {
                for variant in &item.variants {
                    for (idx, field) in variant.fields.iter().enumerate() {
                        if type_contains_anyhow_error(&field.ty, imports_anyhow_error) {
                            let field_name = field
                                .ident
                                .as_ref()
                                .map_or_else(|| idx.to_string(), ToString::to_string);
                            violations.push(format!(
                                "{rel}: pub enum variant {module_path}{}::{}::{field_name}",
                                item.ident, variant.ident
                            ));
                        }
                    }
                }
            }
            syn::Item::Use(item) if is_public(&item.vis) => {
                if use_tree_imports_anyhow_name(&item.tree, "Result") {
                    violations.push(format!("{rel}: pub use {module_path}anyhow::Result"));
                }
                if use_tree_imports_anyhow_name(&item.tree, "Error") {
                    violations.push(format!("{rel}: pub use {module_path}anyhow::Error"));
                }
            }
            syn::Item::Impl(item) => {
                for impl_item in &item.items {
                    if let syn::ImplItem::Fn(func) = impl_item
                        && is_public(&func.vis)
                        && return_type_exposes_anyhow(
                            &func.sig.output,
                            imports_anyhow_result,
                            imports_anyhow_error,
                        )
                    {
                        violations
                            .push(format!("{rel}: pub method {module_path}{}", func.sig.ident));
                    }
                }
            }
            syn::Item::Trait(item) if is_public(&item.vis) => {
                for trait_item in &item.items {
                    match trait_item {
                        syn::TraitItem::Fn(func)
                            if return_type_exposes_anyhow(
                                &func.sig.output,
                                imports_anyhow_result,
                                imports_anyhow_error,
                            ) =>
                        {
                            violations.push(format!(
                                "{rel}: pub trait method {module_path}{}",
                                func.sig.ident
                            ));
                        }
                        syn::TraitItem::Type(assoc)
                            if assoc.default.as_ref().is_some_and(|(_, ty)| {
                                type_contains_anyhow_error(ty, imports_anyhow_error)
                            }) =>
                        {
                            violations.push(format!(
                                "{rel}: pub trait associated type {module_path}{}",
                                assoc.ident
                            ));
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Mod(item) if is_public(&item.vis) => {
                if let Some((_, items)) = &item.content {
                    let nested_module_path = format!("{module_path}{}::", item.ident);
                    collect_public_anyhow_items(
                        items,
                        imports_anyhow_result,
                        imports_anyhow_error,
                        rel,
                        &nested_module_path,
                        violations,
                    );
                }
            }
            _ => {}
        }
    }
}

fn is_public(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}

fn imports_anyhow_result(syntax: &syn::File) -> bool {
    imports_anyhow_name(syntax, "Result")
}

fn imports_anyhow_error(syntax: &syn::File) -> bool {
    imports_anyhow_name(syntax, "Error")
}

fn imports_anyhow_name(syntax: &syn::File, imported_name: &str) -> bool {
    syntax.items.iter().any(|item| {
        let syn::Item::Use(item) = item else {
            return false;
        };
        use_tree_imports_anyhow_name(&item.tree, imported_name)
    })
}

fn use_tree_imports_anyhow_name(tree: &syn::UseTree, imported_name: &str) -> bool {
    match tree {
        syn::UseTree::Path(path) if path.ident == "anyhow" => {
            use_tree_mentions_name(path.tree.as_ref(), imported_name)
        }
        syn::UseTree::Path(path) => use_tree_imports_anyhow_name(path.tree.as_ref(), imported_name),
        _ => false,
    }
}

fn use_tree_mentions_name(tree: &syn::UseTree, imported_name: &str) -> bool {
    match tree {
        syn::UseTree::Name(name) => name.ident == imported_name,
        syn::UseTree::Rename(rename) => rename.ident == imported_name,
        syn::UseTree::Group(group) => group
            .items
            .iter()
            .any(|item| use_tree_mentions_name(item, imported_name)),
        syn::UseTree::Path(path) => use_tree_mentions_name(path.tree.as_ref(), imported_name),
        _ => false,
    }
}

fn type_path_is_anyhow_error(ty: &Type, imports_anyhow_error: bool) -> bool {
    let Type::Path(path) = ty else {
        return false;
    };
    path_is_anyhow_name(&path.path, "Error", imports_anyhow_error)
}

fn type_path_is_anyhow_result(ty: &Type, imports_anyhow_result: bool) -> bool {
    let Type::Path(path) = ty else {
        return false;
    };
    path_is_anyhow_name(&path.path, "Result", imports_anyhow_result)
}

fn return_type_exposes_anyhow(
    output: &ReturnType,
    imports_anyhow_result: bool,
    imports_anyhow_error: bool,
) -> bool {
    let ReturnType::Type(_, ty) = output else {
        return false;
    };
    let Type::Path(path) = ty.as_ref() else {
        return type_contains_anyhow_error(ty.as_ref(), imports_anyhow_error);
    };
    path_is_anyhow_name(&path.path, "Result", imports_anyhow_result)
        || type_contains_anyhow_error(ty.as_ref(), imports_anyhow_error)
}

fn type_contains_anyhow_error(ty: &Type, imports_anyhow_error: bool) -> bool {
    match ty {
        Type::Path(path) => {
            path_is_anyhow_name(&path.path, "Error", imports_anyhow_error)
                || path.path.segments.iter().any(|segment| {
                    path_arguments_contain_anyhow_error(&segment.arguments, imports_anyhow_error)
                })
        }
        Type::Reference(reference) => {
            type_contains_anyhow_error(&reference.elem, imports_anyhow_error)
        }
        Type::Tuple(tuple) => tuple
            .elems
            .iter()
            .any(|elem| type_contains_anyhow_error(elem, imports_anyhow_error)),
        _ => false,
    }
}

fn path_arguments_contain_anyhow_error(
    arguments: &PathArguments,
    imports_anyhow_error: bool,
) -> bool {
    match arguments {
        PathArguments::AngleBracketed(args) => args.args.iter().any(|arg| match arg {
            GenericArgument::Type(ty) => type_contains_anyhow_error(ty, imports_anyhow_error),
            GenericArgument::AssocType(assoc) => {
                type_contains_anyhow_error(&assoc.ty, imports_anyhow_error)
            }
            _ => false,
        }),
        PathArguments::Parenthesized(args) => {
            args.inputs
                .iter()
                .any(|ty| type_contains_anyhow_error(ty, imports_anyhow_error))
                || matches!(args.output, ReturnType::Type(_, ref ty) if type_contains_anyhow_error(ty, imports_anyhow_error))
        }
        PathArguments::None => false,
    }
}

fn path_is_anyhow_name(path: &syn::Path, name: &str, imports_anyhow_name: bool) -> bool {
    let mut segments = path.segments.iter();
    match (segments.next(), path.segments.last()) {
        (Some(first), Some(last)) if first.ident == "anyhow" && last.ident == name => true,
        (Some(first), _) if imports_anyhow_name && first.ident == name => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_backstop_rejects_explicit_reads_even_alongside_owner_calls() {
        for key in [
            "CONTENT_LENGTH",
            "http::header::CONTENT_LENGTH",
            "&CONTENT_LENGTH",
            "(CONTENT_LENGTH)",
            r#""Content-Length""#,
            r#"r"cOnTeNt-LeNgTh""#,
            r#"http::HeaderName::from_static("Content-Length")"#,
            r#"http::HeaderName::from_bytes(b"content-length").unwrap()"#,
            r#"http::HeaderName::from_static("content-length").clone()"#,
            r#"http::HeaderName::try_from("content-length").unwrap()"#,
            r#"http::HeaderName::from_lowercase(b"content-length").unwrap()"#,
            r#"http::HeaderName::from_bytes(b"content-length")?"#,
            r#"http::HeaderName::from_static("Content-Length").expect("name")"#,
            r#"CONTENT_LENGTH.to_owned()"#,
            r#""content-length".to_owned()"#,
            r#"http::HeaderName::from_static("content-length").to_owned()"#,
        ] {
            for read in [
                format!("h.get({key})"),
                format!("h.get_all({key})"),
                format!("h[{key}]"),
            ] {
                let source = format!(
                    "fn reader() {{ let _ = declared_content_length(h); let _ = {read}; }}"
                );
                assert_eq!(
                    content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                        .unwrap()
                        .len(),
                    1,
                    "{read}"
                );
                assert!(
                    content_length_direct_read_violations(CONTENT_LENGTH_OWNER, &source)
                        .unwrap()
                        .is_empty()
                );
            }
        }
        assert!(content_length_direct_read_violations("qpx-http/src/codec.rs", "fn {").is_err());
    }

    #[test]
    fn content_length_backstop_ignores_dynamic_and_unrelated_keys() {
        for key in [
            "name",
            "name.unwrap()",
            "compute_header_name()",
            "compute_header_name(runtime)",
            r#"http::HeaderName::from_bytes(runtime_bytes).unwrap()"#,
            r#"http::HeaderName::from_static(runtime_str)"#,
            r#"http::HeaderName::try_from(runtime_str)?"#,
            r#""content-type""#,
            r#"b"content-length-extra""#,
            r#"http::HeaderName::from_static("content-type").unwrap()"#,
        ] {
            for read in [
                format!("h.get({key})"),
                format!("h.get_all({key})"),
                format!("h[{key}]"),
            ] {
                let source = format!("fn reader() {{ let _ = {read}; }}");
                assert!(
                    content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                        .unwrap()
                        .is_empty(),
                    "{read}"
                );
            }
        }
    }

    #[test]
    fn content_length_backstop_preserves_generic_boundaries_and_non_value_operations() {
        let source = r#"
            fn boundary() {
                h.contains_key(CONTENT_LENGTH);
                h.insert(CONTENT_LENGTH, value);
                h.remove(CONTENT_LENGTH);
                h.append(name, value);
                let _ = h.iter();
                let _ = h.get("content-type");
                let _ = h.get_all(CONTENT_TYPE);
                let _ = h["x-content-length"];
                let _ = declared_content_length(h);
                let _ = owned.declared_content_length();
                let _ = http::Response::from_parts(parts, body);
            }
        "#;
        assert!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", source)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn content_length_backstop_uses_shared_test_predicate_not_module_spelling() {
        let source = r#"
            #[cfg(test)] mod arbitrary { fn helper() { h.get(CONTENT_LENGTH); } }
            #[cfg(all(test, feature = "http3"))]
            fn helper() { h.get_all("CONTENT-LENGTH"); }
            #[test] fn assertion() { h[CONTENT_LENGTH]; }
            impl Head {
                #[cfg(test)] fn helper() { h[CONTENT_LENGTH]; }
            }
            #[cfg(test)] impl Other { fn helper() { h[CONTENT_LENGTH]; } }
            trait HeadTrait {
                #[cfg(test)] fn helper() { h[CONTENT_LENGTH]; }
            }
            #[cfg(any(test, feature = "http3"))]
            mod enabled { fn production() { h.get(CONTENT_LENGTH); } }
            #[cfg(not(test))] fn production() { h.get_all("Content-Length"); }
        "#;
        assert_eq!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", source)
                .unwrap()
                .len(),
            2
        );
        for path in ["qpx-http/src/tests.rs", "qpx-http/tests/framing.rs"] {
            assert!(
                content_length_direct_read_violations(path, source)
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(
            content_length_direct_read_violations(
                "qpx-http/src/helper.rs",
                "#![cfg(all(test, feature = \"http3\"))]\nfn helper() { h[CONTENT_LENGTH]; }"
            )
            .unwrap()
            .is_empty()
        );
    }

    fn unwrap_key(path: &str, function: &str, method: &str) -> ProductionUnwrapKey {
        (path.to_string(), function.to_string(), method.to_string())
    }

    #[test]
    fn production_unwrap_ratchet_flags_new_and_raised_sites() {
        let baseline = BTreeMap::from([(unwrap_key("a.rs", "f", "expect"), 2usize)]);
        let actual = BTreeMap::from([
            (unwrap_key("a.rs", "f", "expect"), 3usize),
            (unwrap_key("b.rs", "g", "unwrap"), 1usize),
        ]);
        let (added, stale) = ratchet_differences(&actual, &baseline);
        assert_eq!(added.len(), 2);
        assert!(stale.is_empty());
    }

    #[test]
    fn production_unwrap_ratchet_scans_every_workspace_member() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "qpx-xtask-member-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let source = root.join("sample-member/src");
        fs::create_dir_all(&source).expect("create the fixture workspace member");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"sample-member\"]\n",
        )
        .expect("write the fixture workspace manifest");
        fs::write(
            source.join("lib.rs"),
            "pub fn authority_host(authority: &str) -> &str {\n    authority.split(':').next().unwrap()\n}\n",
        )
        .expect("write the fixture source");
        let error = check_production_unwraps(&root).expect_err("a member unwrap must be ratcheted");
        fs::remove_dir_all(&root).expect("remove the fixture workspace");
        let message = error.to_string();
        assert!(
            message.contains("sample-member") && message.contains("unwrap() in authority_host"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn workspace_member_crates_rejects_unreadable_members() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "qpx-xtask-members-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).expect("create the fixture workspace");
        let manifest = root.join("Cargo.toml");
        fs::write(&manifest, "[workspace]\nmembers = [\"crates/*\"]\n")
            .expect("write the pattern manifest");
        let error = workspace_member_crates(&root).expect_err("a pattern member must fail closed");
        assert!(
            error.to_string().contains("crates/*"),
            "unexpected error: {error}"
        );
        fs::write(&manifest, "[workspace]\nmembers = [\"missing-member\"]\n")
            .expect("write the missing-member manifest");
        let error =
            workspace_member_crates(&root).expect_err("a missing directory must fail closed");
        assert!(
            error.to_string().contains("missing-member"),
            "unexpected error: {error}"
        );
        fs::remove_dir_all(&root).expect("remove the fixture workspace");
    }

    #[test]
    fn production_unwrap_ratchet_flags_stale_entries() {
        let baseline = BTreeMap::from([
            (unwrap_key("a.rs", "f", "expect"), 2usize),
            (unwrap_key("b.rs", "g", "unwrap"), 1usize),
        ]);
        let actual = BTreeMap::from([(unwrap_key("a.rs", "f", "expect"), 1usize)]);
        let (added, stale) = ratchet_differences(&actual, &baseline);
        assert!(added.is_empty());
        assert_eq!(stale.len(), 2);
    }

    #[test]
    fn http_token_vocabulary_violations_flag_a_local_definition() {
        assert_eq!(
            http_token_vocabulary_violations("fn is_http_token(value: &str) -> bool {"),
            vec!["fn is_http_token("]
        );
        assert_eq!(
            http_token_vocabulary_violations("fn is_token(value: &str) -> bool {"),
            vec!["fn is_token("]
        );
        assert_eq!(
            http_token_vocabulary_violations(
                "fn has_connection_token(headers: &HeaderMap) -> bool {"
            ),
            vec!["fn has_connection_token("]
        );
    }

    #[test]
    fn http_token_vocabulary_violations_flag_the_search_idiom_under_any_name() {
        assert_eq!(
            http_token_vocabulary_violations(
                "let present = values\n    .split(',')\n    .any(|part| part.trim().eq_ignore_ascii_case(\"100-continue\"));\n"
            ),
            vec!["the header token search idiom (a comma split compared case-insensitively)"]
        );
    }

    #[test]
    fn http_token_vocabulary_violations_flag_the_search_idiom_in_either_spelling() {
        assert_eq!(
            http_token_vocabulary_violations(
                "let present = values\n    .split(\",\")\n    .any(|part| part.trim().eq_ignore_ascii_case(\"100-continue\"));\n"
            ),
            vec!["the header token search idiom (a comma split compared case-insensitively)"]
        );
    }

    #[test]
    fn http_token_vocabulary_violations_accept_the_shared_owner() {
        assert!(
            http_token_vocabulary_violations(
                "use qpx_core::http_token::{header_values_contain_token, is_http_token};"
            )
            .is_empty()
        );
        assert!(
            http_token_vocabulary_violations(
                "let upgrade = qpx_core::http_token::header_values_contain_token(headers, CONNECTION, \"upgrade\");"
            )
            .is_empty()
        );
    }

    const TEST_HELPERS: &[&str] = &["spawn_qpxd", "wait_for_qpxd"];

    fn public_anyhow_violations(source: &str) -> Vec<String> {
        let syntax = syn::parse_file(source).expect("test source should parse");
        let mut violations = Vec::new();
        collect_public_anyhow_boundaries(
            &syntax,
            imports_anyhow_result(&syntax),
            imports_anyhow_error(&syntax),
            "test.rs",
            &mut violations,
        );
        violations
    }

    #[test]
    fn duplicate_helper_gate_matches_async_helpers() {
        let syntax = syn::parse_file(
            r#"
            fn spawn_qpxd() {}
            async fn spawn_qpxd() {}
            pub fn spawn_qpxd() {}
            pub async fn spawn_qpxd() {}
            pub(crate) fn spawn_qpxd() {}
            pub(crate) async fn spawn_qpxd() {}
            "#,
        )
        .expect("test source should parse");
        assert_eq!(
            duplicate_helper_definitions(&syntax, TEST_HELPERS, DuplicateHelperScope::AllFunctions),
            vec![
                "spawn_qpxd",
                "spawn_qpxd",
                "spawn_qpxd",
                "spawn_qpxd",
                "spawn_qpxd",
                "spawn_qpxd"
            ]
        );
    }

    #[test]
    fn duplicate_helper_gate_ignores_non_definitions() {
        let syntax = syn::parse_file(
            r#"
            fn unrelated() {
                let _ = spawn_qpxd();
            }
            "#,
        )
        .expect("test source should parse");
        assert!(
            duplicate_helper_definitions(&syntax, TEST_HELPERS, DuplicateHelperScope::AllFunctions)
                .is_empty()
        );
    }

    #[test]
    fn duplicate_helper_gate_scans_cfg_test_modules_in_src() {
        let syntax = syn::parse_file(
            r#"
            #[cfg(test)]
            mod tests {
                fn spawn_qpxd() {}
                async fn wait_for_qpxd() {}
            }

            mod production {
                fn spawn_qpxd() {}
            }
            "#,
        )
        .expect("test source should parse");
        assert_eq!(
            duplicate_helper_definitions(&syntax, TEST_HELPERS, DuplicateHelperScope::CfgTestOnly),
            vec!["spawn_qpxd", "wait_for_qpxd"]
        );
    }

    #[test]
    fn duplicate_helper_gate_scans_cfg_test_functions_in_src() {
        let syntax = syn::parse_file(
            r#"
            #[cfg(test)]
            fn spawn_qpxd() {}

            fn wait_for_qpxd() {}
            "#,
        )
        .expect("test source should parse");
        assert_eq!(
            duplicate_helper_definitions(&syntax, TEST_HELPERS, DuplicateHelperScope::CfgTestOnly),
            vec!["spawn_qpxd"]
        );
    }

    #[test]
    fn reverse_debug_cache_key_gate_detects_debug_format_allocation() {
        assert_eq!(
            reverse_debug_cache_key_violations(
                r#"let key = format!("{:?}", resolution_override);"#
            ),
            vec!["format!(\"{:?}\")"]
        );
        assert!(reverse_debug_cache_key_violations("cache.get(&resolution_override)").is_empty());
    }

    #[test]
    fn duplicate_helper_gate_ignores_non_test_src_modules() {
        let syntax = syn::parse_file(
            r#"
            mod production {
                pub(crate) async fn spawn_qpxd() {}
            }
            "#,
        )
        .expect("test source should parse");
        assert!(
            duplicate_helper_definitions(&syntax, TEST_HELPERS, DuplicateHelperScope::CfgTestOnly)
                .is_empty()
        );
    }

    fn raw_metric_macro_count(source: &str) -> usize {
        let syntax = syn::parse_file(source).expect("test source should parse");
        let mut visitor = RawMetricMacroVisitor::default();
        visitor.visit_file(&syntax);
        visitor.count
    }

    #[test]
    fn raw_metric_gate_counts_direct_and_qualified_macros() {
        let count = raw_metric_macro_count(
            r#"
            fn emit() {
                counter!("a").increment(1);
                metrics::gauge!("b").set(1.0);
                ::metrics::histogram!("c").record(1.0);
            }
            "#,
        );
        assert_eq!(count, 3);
    }

    #[test]
    fn raw_metric_gate_ignores_comments_and_other_macros() {
        let count = raw_metric_macro_count(
            r#"
            fn emit() {
                // counter!("commented");
                not_counter!("a");
            }
            "#,
        );
        assert_eq!(count, 0);
    }

    #[test]
    fn metric_cardinality_policy_flags_forbidden_labels() {
        let path = Path::new("qpxd/src/metrics.rs");
        assert_eq!(
            metric_cardinality_policy_violations_for_file(
                path,
                r#"
                match label {
                    "route" => allowed,
                    "grpc_method" => forbidden,
                    "header_value" => forbidden,
                }
                "grpc_method" // documentation alone is ignored
                "#,
            ),
            [
                "qpxd/src/metrics.rs uses forbidden metric label grpc_method",
                "qpxd/src/metrics.rs uses forbidden metric label header_value",
            ]
        );
        assert!(
            metric_cardinality_policy_violations_for_file(
                path,
                r#""listener" => a, "route" => b, "protocol" => c, "stage" => d"#
            )
            .is_empty()
        );
    }

    #[test]
    fn phase3_pool_struct_gate_counts_pool_types() {
        let syntax = syn::parse_file(
            r#"
            struct UpstreamProxyPool;
            struct H3OriginPoolShard;
            struct PacketBuffer;
            "#,
        )
        .expect("test source should parse");
        let mut visitor = PoolStructVisitor::default();
        visitor.visit_file(&syntax);
        assert_eq!(visitor.count, 2);
    }

    #[test]
    fn phase3_tls_type_gate_counts_module_visible_types() {
        let syntax = syn::parse_file(
            r#"
            pub(crate) struct CompiledUpstreamTlsTrust;
            pub type BoxTlsStream = ();
            struct InternalParser;
            enum PrivateState {}
            "#,
        )
        .expect("test source should parse");
        let mut visitor = PublicOrCrateTypeVisitor::default();
        visitor.visit_file(&syntax);
        assert_eq!(visitor.count, 2);
    }

    #[test]
    fn phase3_response_policy_gate_ignores_cfg_test_engine_use() {
        let syntax = syn::parse_file(
            r#"
            #[cfg(test)]
            fn test_only() -> ListenerResponsePolicyDecision {
                apply_listener_response_policy();
                todo!()
            }

            fn production() {
                apply_dispatch_response_policy();
            }
            "#,
        )
        .expect("test source should parse");
        let mut visitor = DirectResponsePolicyEngineVisitor::default();
        visitor.visit_file(&syntax);
        assert_eq!(visitor.count, 0);
    }

    #[test]
    fn phase3_response_policy_gate_counts_production_engine_use() {
        let syntax = syn::parse_file(
            r#"
            fn production(_: ListenerResponsePolicyDecision) {
                apply_listener_response_policy();
            }
            "#,
        )
        .expect("test source should parse");
        let mut visitor = DirectResponsePolicyEngineVisitor::default();
        visitor.visit_file(&syntax);
        assert_eq!(visitor.count, 2);
    }

    #[test]
    fn phase3_reverse_response_rules_gate_allows_cfg_test_direct_engine() {
        let content = r#"
            use crate::http::dispatch::{DispatchResponsePolicyInput, apply_dispatch_response_policy};
            #[cfg(test)]
            use crate::http::policy::response_policy::{
                ListenerResponsePolicyDecision, apply_listener_response_policy,
            };

            fn response_policy_parts() {}

            #[cfg(test)]
            pub(super) async fn apply_response_rules() -> Result<ListenerResponsePolicyDecision> {
                apply_listener_response_policy().await
            }

            pub(super) async fn apply_dispatch_response_rules() {
                apply_dispatch_response_policy(DispatchResponsePolicyInput {}).await;
            }
        "#;
        assert!(reverse_response_rules_dispatch_boundary_violations(content).is_empty());
    }

    #[test]
    fn phase3_reverse_response_rules_gate_rejects_production_direct_engine() {
        let content = r#"
            use crate::http::dispatch::{DispatchResponsePolicyInput, apply_dispatch_response_policy};
            use crate::http::policy::response_policy::ListenerResponsePolicyDecision;
            fn response_policy_parts() {}
            pub(super) async fn apply_dispatch_response_rules() -> Result<ListenerResponsePolicyDecision> {
                apply_listener_response_policy().await
            }
            fn dispatch() {
                let _ = response.headers().clone();
                apply_dispatch_response_policy(DispatchResponsePolicyInput {});
            }
        "#;
        assert_eq!(
            reverse_response_rules_dispatch_boundary_violations(content),
            [
                "apply_listener_response_policy",
                "ListenerResponsePolicyDecision",
                "response.headers().clone()",
            ]
        );
    }

    #[test]
    fn phase3_dispatch_access_gate_requires_shared_helpers() {
        assert!(
            dispatch_access_commonality_violations(
                "build_dispatch_audit_context(input); apply_decision_service_http_access(input);"
            )
            .is_empty()
        );
        assert_eq!(
            dispatch_access_commonality_violations(
                "DispatchAuditContext::new(state); decision.policy_id(); DecisionServiceEnforcement::Deny(deny);"
            ),
            [
                "missing build_dispatch_audit_context",
                "missing apply_decision_service_http_access",
                "DispatchAuditContext::new(",
                ".policy_id()",
                "DecisionServiceEnforcement::Deny",
            ]
        );
    }

    #[test]
    fn phase3_dispatch_audit_builder_gate_rejects_direct_context_new() {
        assert!(
            dispatch_audit_builder_commonality_violations(
                "let audit = build_dispatch_audit_context(input);",
                true,
            )
            .is_empty()
        );
        assert!(
            dispatch_audit_builder_commonality_violations("let audit = access.audit_ctx;", false,)
                .is_empty()
        );
        assert_eq!(
            dispatch_audit_builder_commonality_violations(
                "let audit = DispatchAuditContext::new(state);",
                true,
            ),
            [
                "missing build_dispatch_audit_context",
                "DispatchAuditContext::new(",
            ]
        );
        assert_eq!(
            dispatch_audit_builder_commonality_violations(
                "let audit = DispatchAuditContext::new(state);",
                false,
            ),
            ["DispatchAuditContext::new("]
        );
    }

    #[test]
    fn phase3_dispatch_cache_collapse_gate_requires_shared_helpers() {
        assert!(
            dispatch_cache_collapse_commonality_violations(
                "dispatch_cache_collapse_continue(state, guard); dispatch_cache_collapse_response(response); finalize_dispatch_collapsed_cache_decision(input);"
            )
            .is_empty()
        );
        assert_eq!(
            dispatch_cache_collapse_commonality_violations(
                "finalize_dispatch_cache_decision(DispatchCacheDecisionInput { hit_outcome: DispatchOutcome::CacheCollapsedHit, stale_outcome: DispatchOutcome::CacheCollapsedStale });"
            ),
            [
                "missing dispatch_cache_collapse_continue",
                "missing dispatch_cache_collapse_response",
                "missing finalize_dispatch_collapsed_cache_decision",
                "DispatchOutcome::CacheCollapsedHit",
                "DispatchOutcome::CacheCollapsedStale",
            ]
        );
    }

    #[test]
    fn phase3_dispatch_limit_response_gate_rejects_direct_construction() {
        assert!(
            present_needles(
                "rate_limit_response_for_parts(method, version, proxy_name, retry_after, audit); concurrency_limited_response_for_parts(method, version, proxy_name, audit);",
                DISPATCH_LIMIT_RESPONSE_FORBIDDEN,
                )
            .is_empty()
        );
        assert_eq!(
            present_needles(
                "too_many_requests_response(retry_after); DispatchOutcome::RateLimited; DispatchOutcome::ConcurrencyLimited;",
                DISPATCH_LIMIT_RESPONSE_FORBIDDEN,
            ),
            [
                "too_many_requests_response(",
                "DispatchOutcome::RateLimited",
                "DispatchOutcome::ConcurrencyLimited",
            ]
        );
    }

    #[test]
    fn phase3_http_response_body_hard_cap_gate_requires_downstream_cap() {
        let good = [
            "pub(crate) fn limit_response_body_for_plan",
            "plan.streaming.max_response_body_bytes",
            "body.limit_bytes(max_bytes)",
            "emit_optional_response_for_export(response, selected_plan",
            "emit_optional_response_for_export(",
            "capture_reverse_response_outcome",
            "finalize_dispatch_cached_response",
            "plan: &'a crate::runtime::ExecutionPlan",
            "limit_response_body_for_plan(\n        response, plan,",
            "limit_response_body_for_plan(response, &selected_plan)",
            "limit_response_body_for_plan(response, selected_plan)",
            "input.selected_plan",
        ]
        .join("\n");
        assert!(http_response_body_hard_cap_violations(&good).is_empty());
        assert_eq!(
            http_response_body_hard_cap_violations("pub(crate) fn limit_response_body_for_plan"),
            [
                "plan.streaming.max_response_body_bytes",
                "body.limit_bytes(max_bytes)",
                "emit_optional_response_for_export(response, selected_plan",
                "emit_optional_response_for_export(",
                "capture_reverse_response_outcome",
                "finalize_dispatch_cached_response",
                "plan: &'a crate::runtime::ExecutionPlan",
                "limit_response_body_for_plan(\n        response, plan,",
                "limit_response_body_for_plan(response, &selected_plan)",
                "limit_response_body_for_plan(response, selected_plan)",
                "input.selected_plan",
            ]
        );
    }

    #[test]
    fn phase3_body_spool_failure_gate_requires_typed_errors_and_metrics() {
        let good = [
            "pub(crate) enum ObservedBodySpoolError",
            "Create {",
            "operation: &'static str",
            "is_observed_body_spool_error",
            "record_body_spool_error(direction, reason, \"create\")",
            "record_body_spool_error(direction, reason, \"write\")",
            "record_body_spool_error(direction, reason, \"flush\")",
            "write_observed_body_spool(",
            "flush_observed_body_spool(",
        ]
        .join("\n");
        assert!(missing_needles(&good, HTTP_BODY_SPOOL_FAILURE_REQUIRED).is_empty());
        assert_eq!(
            missing_needles(
                "record_body_spool_error(direction, reason, \"create\")",
                HTTP_BODY_SPOOL_FAILURE_REQUIRED,
            ),
            [
                "pub(crate) enum ObservedBodySpoolError",
                "Create {",
                "operation: &'static str",
                "is_observed_body_spool_error",
                "record_body_spool_error(direction, reason, \"write\")",
                "record_body_spool_error(direction, reason, \"flush\")",
                "write_observed_body_spool(",
                "flush_observed_body_spool(",
            ]
        );
    }

    #[test]
    fn phase3_rpc_frame_boundary_gate_requires_deterministic_split_tests() {
        let good = [
            "grpc_observer_parses_five_byte_header_split_one_byte_at_a_time",
            "grpc_web_text_observer_parses_base64_quantum_split_one_byte_at_a_time",
            "connect_streaming_observer_reassembles_eos_metadata_split_one_byte_at_a_time",
            "for byte in body",
            "for byte in encoded.bytes()",
        ]
        .join("\n");
        assert!(missing_needles(&good, RPC_FRAME_BOUNDARY_TEST_REQUIRED).is_empty());
        assert_eq!(
            missing_needles(
                "grpc_observer_parses_five_byte_header_split_one_byte_at_a_time",
                RPC_FRAME_BOUNDARY_TEST_REQUIRED,
            ),
            [
                "grpc_web_text_observer_parses_base64_quantum_split_one_byte_at_a_time",
                "connect_streaming_observer_reassembles_eos_metadata_split_one_byte_at_a_time",
                "for byte in body",
                "for byte in encoded.bytes()",
            ]
        );
    }

    #[test]
    fn phase3_annotated_local_response_gate_rejects_direct_finalized_local_response() {
        assert!(
            dispatch_annotated_local_response_commonality_violations(
                "annotated_local_response(method, version, proxy_name, local, headers, audit, DispatchOutcome::Respond)?;"
            )
            .is_empty()
        );
        assert_eq!(
            dispatch_annotated_local_response_commonality_violations(
                "let mut response = finalized_local_response(method, version, proxy_name, local, headers)?; annotate_dispatch_response(&mut response, audit, DispatchOutcome::Respond, &[]);"
            ),
            ["finalized_local_response("]
        );
    }

    #[test]
    fn phase3_max_forwards_gate_rejects_direct_handler() {
        assert!(
            dispatch_max_forwards_response_commonality_violations(
                "if let Some(response) = annotated_max_forwards_response(req, proxy_name, trace, max, timeout, audit).await {}"
            )
            .is_empty()
        );
        assert_eq!(
            dispatch_max_forwards_response_commonality_violations(
                "let mut response = handle_max_forwards_in_place(req, proxy_name, trace, max, timeout).await?; annotate_dispatch_response(&mut response, audit, DispatchOutcome::MaxForwards, &[]);"
            ),
            [
                "missing annotated_max_forwards_response",
                "handle_max_forwards_in_place(",
            ]
        );
    }

    #[test]
    fn phase3_body_too_large_gate_rejects_direct_payload_response() {
        assert!(
            dispatch_body_too_large_response_commonality_violations(
                "return Ok(request_body_too_large_response(method, version, proxy_name, Some(audit))?);"
            )
            .is_empty()
        );
        assert_eq!(
            dispatch_body_too_large_response_commonality_violations(
                "Response::builder().status(StatusCode::PAYLOAD_TOO_LARGE).body(Body::from(\"request body too large\"))?;"
            ),
            [
                "missing request_body_too_large_response",
                "StatusCode::PAYLOAD_TOO_LARGE",
                "Body::from(\"request body too large\")",
            ]
        );
    }

    #[test]
    fn phase3_header_transform_gate_counts_request_and_response_entrypoints() {
        let needles = &["apply_request_headers(", "apply_response_headers("];

        assert!(has_direct_response_transform_needle(
            "apply_request_headers(request.headers_mut(), headers);",
            needles
        ));
        assert!(has_direct_response_transform_needle(
            "apply_response_headers(response.headers_mut(), headers);",
            needles
        ));
        assert!(!has_direct_response_transform_needle(
            "self.apply_subrequest_response_headers(&subresponse, ctx, &mut response);",
            needles
        ));
    }

    #[test]
    fn phase3_header_transform_trait_gate_requires_protocol_trait_boundary() {
        assert!(
            header_transform_trait_violations(
                r#"
                trait HeaderTransform {
                    fn apply_request_transform(&self, headers: &mut qpx_core::http_message::Headers);
                }
                impl HeaderTransform for CompiledHeaderControl {
                    fn apply_request_transform(&self, headers: &mut qpx_core::http_message::Headers) {}
                }
                fn apply_request_headers(headers: &mut qpx_core::http_message::Headers, control: Option<&CompiledHeaderControl>) {
                    control.apply_request_transform(headers)
                }
                fn apply_response_headers(headers: &mut qpx_core::http_message::Headers, control: Option<&CompiledHeaderControl>) {
                    control.apply_response_owned(headers)
                }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            header_transform_trait_violations(
                r#"
                fn apply_request_headers(headers: &mut http::HeaderMap, control: Option<&CompiledHeaderControl>) {
                    apply_header_mutations(headers, control.request_set(), control.request_add(), control.request_remove(), control.request_regex_replace())
                }
                "#,
            ),
            ["CompiledHeaderControl must implement HeaderTransform behind protocol entrypoints"]
        );
    }

    #[test]
    fn phase3_response_transform_trait_gate_rejects_inline_decision_matching() {
        assert!(
            response_transform_trait_violations(
                r#"
                struct DispatchResponseTransformContext<'a> {
                    audit: &'a DispatchAuditContext,
                }
                trait ResponseTransform {
                    async fn apply_dispatch_transform(self, ctx: DispatchResponseTransformContext<'_>) -> Result<DispatchResponsePolicyOutcome>;
                }
                impl ResponseTransform for ListenerResponsePolicyDecision {
                    async fn apply_dispatch_transform(self, ctx: DispatchResponseTransformContext<'_>) -> Result<DispatchResponsePolicyOutcome> {
                        Ok(DispatchResponsePolicyOutcome::Response(response))
                    }
                }
                pub(crate) async fn apply_dispatch_response_policy(input: DispatchResponsePolicyInput<'_>) -> Result<DispatchResponsePolicyOutcome> {
                    decision.apply_dispatch_transform(DispatchResponseTransformContext { audit }).await
                }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            response_transform_trait_violations(
                r#"
                pub(crate) async fn apply_dispatch_response_policy(input: DispatchResponsePolicyInput<'_>) -> Result<DispatchResponsePolicyOutcome> {
                    match apply_listener_response_policy().await? {
                        ListenerResponsePolicyDecision::Continue { response, .. } => Ok(DispatchResponsePolicyOutcome::Continue { response }),
                        ListenerResponsePolicyDecision::LocalResponse { response, .. } => Ok(DispatchResponsePolicyOutcome::Response(response)),
                    }
                }
                "#,
            ),
            [
                "ListenerResponsePolicyDecision must transform through ResponseTransform",
                "apply_dispatch_response_policy must not inline listener decision matching",
            ]
        );
    }

    #[test]
    fn phase3_proxy_authorization_header_gate_rejects_direct_mutation() {
        assert!(
            present_needles(
                "set_proxy_authorization_header(req.headers_mut(), endpoint.proxy_authorization.as_ref());",
                PROXY_AUTHORIZATION_HEADER_FORBIDDEN,
                )
            .is_empty()
        );
        assert_eq!(
            present_needles(
                "headers.remove(http::header::PROXY_AUTHORIZATION); headers.insert(::http::header::PROXY_AUTHORIZATION, value);",
                PROXY_AUTHORIZATION_HEADER_FORBIDDEN,
            ),
            [
                ".insert(::http::header::PROXY_AUTHORIZATION",
                ".remove(http::header::PROXY_AUTHORIZATION",
            ]
        );
    }

    #[test]
    fn phase3_manual_session_shard_modulo_gate_counts_only_session_patterns() {
        assert_eq!(
            manual_session_shard_modulo_needles(
                "&self.shards[(session_id as usize) % self.shards.len()]"
            ),
            ["(session_id as usize) % self.shards.len()"]
        );
        assert_eq!(
            manual_session_shard_modulo_needles(
                "&self.streams[(stream_id as usize) % self.streams.len()]"
            ),
            ["(stream_id as usize) % self.streams.len()"]
        );
        assert_eq!(
            manual_session_shard_modulo_needles(
                "&self.shards[(session_id as usize)\n    % self.shards.len()]"
            ),
            ["(session_id as usize) % self.shards.len()"]
        );
        assert!(
            manual_session_shard_modulo_needles(
                "let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % candidates.len();"
            )
            .is_empty()
        );
        assert_eq!(
            manual_session_shard_modulo_needles(
                "let worker_idx = session_id as usize % self.workers.len();"
            ),
            ["session_id as usize % self.workers.len()"]
        );
    }

    #[test]
    fn phase3_qpx_h3_datagram_send_gate_rejects_ambiguous_api() {
        assert!(
            qpx_h3_datagram_send_boundary_violations(
                r#"
                pub fn send_prefixed_datagram(&mut self, datagram: Bytes, payload_len: usize) -> Result<()> { Ok(()) }
                pub fn send_unprefixed_datagram_with_scratch(&mut self, payload: Bytes, scratch: &mut BytesMut) -> Result<()> { Ok(()) }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            qpx_h3_datagram_send_boundary_violations(
                r#"
                pub fn send_prefixed_datagram(&mut self, datagram: Bytes, payload_len: usize) -> Result<()> { Ok(()) }
                pub fn send_datagram(&mut self, payload: Bytes) -> Result<()> { Ok(()) }
                "#,
            ),
            [
                "missing explicit datagram send boundary",
                "ambiguous unprefixed send_datagram API",
            ]
        );
    }

    #[test]
    fn phase3_shard_initialization_gate_requires_shared_helpers() {
        assert!(
            shard_initialization_helper_violations(
                "fn sync_mutex_shards() {} fn async_mutex_shards() {} struct AsyncShardMap;"
            )
            .is_empty()
        );
        assert_eq!(
            shard_initialization_helper_violations("fn sync_mutex_shards() {}"),
            [
                "missing fn async_mutex_shards",
                "missing struct AsyncShardMap",
            ]
        );
        assert!(
            shard_initialization_loop_violations(
                "shards: crate::sharding::AsyncShardMap<String, Slot>"
            )
            .is_empty()
        );
        assert_eq!(
            shard_initialization_loop_violations(
                "let mut out = Vec::with_capacity(shards); for _ in 0..shards { out.push(Mutex::new(HashMap::new())); }"
            ),
            [
                "manual shard Vec::with_capacity(shards)",
                "manual shard initialization loop",
            ]
        );
        assert_eq!(
            async_shard_map_field_violations(
                "struct Pool { shards: Vec<Mutex<HashMap<String, Slot>>> }"
            ),
            ["manual async sharded HashMap field"]
        );
    }

    #[test]
    fn phase3_canonical_sample_config_gate_requires_real_loader_coverage() {
        assert!(
            canonical_sample_config_guard_violations(
                r#"
                fn sample_qpxd_configs_load() {
                    let root = workspace_root();
                    let mut files = vec![root.join("config/qpx.example.yaml")];
                    collect_yaml_files(&root.join("config/usecases"), &mut files);
                    files.retain(|path| is_qpxd_sample_config(path));
                    let expanded = expand_sample_env(&raw)?;
                    copy_sample_fragments(&root, &dir);
                    load_config(&config)?;
                }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            canonical_sample_config_guard_violations(
                r#"
                fn sample_qpxd_configs_load() {
                    Config::default();
                }
                "#,
            ),
            ["sample config guard must load qpx.example and qpxd usecases through the real loader"]
        );
    }

    #[test]
    fn phase3_h3_open_queue_gate_requires_bounded_send() {
        assert!(
            h3_open_queue_backpressure_violations(
                "match timeout(timeout_dur, request_open_tx.send(job)).await { Ok(Ok(())) => Ok(()) }"
            )
            .is_empty()
        );
        assert_eq!(
            h3_open_queue_backpressure_violations("request_open_tx.try_send(job)?;"),
            [
                "missing bounded request_open_tx.send(job)",
                "request open queue uses try_send"
            ]
        );
        assert_eq!(
            h3_open_queue_backpressure_violations("fn open() {}"),
            ["missing bounded request_open_tx.send(job)"]
        );
        assert_eq!(
            h3_open_queue_backpressure_violations(
                "struct H3PooledConnection { sender: Mutex<H3SendRequest> }"
            ),
            [
                "missing bounded request_open_tx.send(job)",
                "request open uses sender mutex",
            ]
        );
    }

    #[test]
    fn phase3_connection_pool_trait_gate_requires_acquire_release_health_contract() {
        assert!(
            connection_pool_trait_boundary_violations(
                r#"
                trait ConnectionPool<T> {
                    type Acquire;
                    fn acquire_connection(&self, request: Self::Acquire) -> Result<T>;
                }
                "#,
                r#"
                impl ConnectionPool<ResolvedUpstreamProxy> for Arc<UpstreamProxyCluster> {
                    fn acquire_connection(&self, (): Self::Acquire) -> Result<ResolvedUpstreamProxy> {
                        self.select()
                    }
                }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            connection_pool_trait_boundary_violations(
                "trait ConnectionPool<T> { async fn acquire_connection(&self); }",
                "impl UpstreamProxyCluster {}",
            ),
            [
                "missing ConnectionPool acquire contract",
                "UpstreamProxyCluster must implement ConnectionPool acquisition without changing selection semantics",
            ]
        );
    }

    #[test]
    fn phase3_h3_pool_load_gate_rejects_open_queue_double_counting() {
        let good = r#"
            fn h3_connection_effective_load(conn: &H3PooledConnection) -> usize {
                conn.inflight_streams.load(Ordering::Relaxed)
            }
            fn h3_connection_stream_capacity_for_limits(
                max_inflight_streams_per_connection: usize,
                open_queue_capacity: usize,
            ) -> usize {
                max_inflight_streams_per_connection.min(open_queue_capacity)
            }
        "#;
        assert!(h3_origin_pool_load_semantics_violations(good).is_empty());

        let bad = r#"
            fn h3_connection_effective_load(conn: &H3PooledConnection) -> usize {
                conn.inflight_streams.load(Ordering::Relaxed)
                    + conn.open_queue_depth.load(Ordering::Relaxed)
            }
            fn h3_connection_stream_capacity_for_limits(
                max_inflight_streams_per_connection: usize,
                open_queue_capacity: usize,
            ) -> usize {
                max_inflight_streams_per_connection
            }
        "#;
        assert_eq!(
            h3_origin_pool_load_semantics_violations(bad),
            [
                "effective load must not double count open queue depth",
                "stream capacity must be capped by open queue capacity",
            ]
        );
    }

    #[test]
    fn phase3_reverse_mirror_gate_requires_permit_before_spawn() {
        assert!(
            reverse_mirror_spawn_backpressure_violations(
                r#"
                pub(super) fn dispatch_mirrors() {
                    let Some(_mirror_permit) = try_acquire_mirror_permit(upstream.as_ref()) else { return; };
                    tokio::spawn(async move {});
                }
                pub(super) fn dispatch_streaming_mirrors() {
                    let Some(_mirror_permit) = try_acquire_mirror_permit(upstream.as_ref()) else { return; };
                    tokio::spawn(async move {});
                }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            reverse_mirror_spawn_backpressure_violations(
                r#"
                pub(super) fn dispatch_mirrors() {
                    tokio::spawn(async move {});
                    let _permit = try_acquire_mirror_permit(upstream.as_ref());
                }
                pub(super) fn dispatch_streaming_mirrors() {
                    tokio::spawn(async move {});
                }
                "#,
            ),
            [
                "mirror spawn count exceeds permit acquisition count",
                "mirror task spawned before permit acquisition",
                "mirror task spawned without permit acquisition",
            ]
        );
    }

    #[test]
    fn phase3_decision_service_gate_rejects_collecting_response_body() {
        assert!(
            decision_service_response_buffering_violations(
                r#"
                async fn collect_decision_service_response_body(mut body: Body, max_bytes: usize) -> Result<Vec<u8>> {
                    let mut out = Vec::new();
                    while let Some(frame) = body.frame().await {
                        let data = frame?.into_data().unwrap();
                        let next = out.len().checked_add(data.len()).unwrap();
                        if next > max_bytes { return Err(anyhow!("too large")); }
                        out.extend_from_slice(&data);
                    }
                    Ok(out)
                }
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            decision_service_response_buffering_violations(
                r#"
                async fn collect_decision_service_response_body(body: Body) -> Result<Bytes> {
                    crate::http::body::to_bytes_limited(body, 1024).await
                }
                "#,
            ),
            [
                "missing cancellable bounded decision_service response collector",
                "decision_service response collector uses to_bytes_limited",
            ]
        );
        assert_eq!(
            decision_service_response_buffering_violations(
                r#"
                async fn collect_decision_service_response_body(mut body: Body, max_bytes: usize) -> Result<Vec<u8>> {
                    let bytes = body.collect().await?.to_bytes();
                    let mut out = Vec::new();
                    while let Some(frame) = body.frame().await {
                        let data = frame?.into_data().unwrap();
                        let next = out.len().checked_add(data.len()).unwrap();
                        if next > max_bytes { return Err(anyhow!("too large")); }
                        out.extend_from_slice(&data);
                    }
                    Ok(out)
                }
                "#,
            ),
            ["decision_service response collector uses collect().await"]
        );
        assert_eq!(
            decision_service_response_buffering_violations(
                r#"
                async fn parse_decision_service_response_body(body: Body) {
                    tokio::task::spawn_blocking(move || {
                        let bridge = SyncIoBridge::new(reader);
                    });
                }
                "#,
            ),
            [
                "missing cancellable bounded decision_service response collector",
                "decision_service response collector uses non-cancellable blocking parser",
            ]
        );
    }

    #[test]
    fn phase3_response_compression_worker_gate_rejects_blocking_result_send() {
        assert!(
            response_compression_worker_backpressure_violations(
                "let (result_tx, result_rx) = mpsc::channel(COMPRESSION_PIPELINE_DEPTH.max(1)); send_compression_worker_result(&result_tx, result);"
            )
            .is_empty()
        );
        assert_eq!(
            response_compression_worker_backpressure_violations("result_tx.blocking_send(result);"),
            [
                "compression worker must not block on async result channels",
                "compression worker results must go through nonblocking helper",
                "compression result channel must remain bounded",
            ]
        );
    }

    #[test]
    fn phase3_reverse_retry_template_gate_requires_bounded_known_length_body() {
        let good_template = r#"
            fn request_is_retryable(req: &Request<Body>, body_threshold_bytes: usize) -> bool {
                !request_may_have_body(req)
                    || content_length(req).is_some_and(|len| len <= body_threshold_bytes as u64)
            }
            fn content_length(req: &Request<Body>) -> Option<u64> {
                if req.headers().contains_key(
                    &OrdinaryHeaderName::try_from(http::header::TRANSFER_ENCODING)
                        .expect("transfer-encoding is ordinary"),
                ) {
                    return None;
                }
                return None;
            }
            async fn collect_body_template() -> Result<()> {
                if next > max_body_bytes {
                    return Err(anyhow!("too large"));
                }
                create_template_spool().await?;
                Ok(())
            }
        "#;
        let good_validate = r#"
            if retry.retry_body_threshold_bytes
                > config.runtime.max_reverse_retry_template_body_bytes
            {
                return Err(anyhow!("retry_body_threshold_bytes too large"));
            }
        "#;
        let good_prepare = "ReverseReplayRecorder::wrap_first_request(req, max, timeout, cap);";
        assert!(
            reverse_retry_template_bounded_body_violations(
                good_template,
                good_prepare,
                good_validate
            )
            .is_empty()
        );
        assert_eq!(
            reverse_retry_template_bounded_body_violations(
                "fn request_is_retryable(req: &Request<Body>) -> bool { request_may_have_body(req) || true }",
                good_prepare,
                good_validate,
            ),
            [
                "reverse retry template must stay explicitly bounded",
                "reverse retry template accepts unknown body length",
            ]
        );
        assert_eq!(
            reverse_retry_template_bounded_body_violations(
                "fn request_is_retryable(req: &Request<Body>) -> bool { content_length(req).is_some_and(|len| len <= body_threshold_bytes as u64) } async fn collect_body_template(body: Body) { body.collect().await; }",
                "ReverseRequestTemplate::from_request(req, max, timeout).await;",
                "",
            ),
            [
                "reverse retry template must stay explicitly bounded",
                "reverse retry template uses whole-body collection helper",
                "reverse retry prepare must stream first attempt through replay recorder",
                "reverse retry body threshold is not capped by runtime template limit",
            ]
        );
    }

    #[test]
    fn phase3_http_module_body_mode_gate_requires_explainable_modes() {
        let traits = r#"
            impl BodyAccess {
                pub fn mode_label(self) -> &'static str { "headers_only" }
                pub fn streaming_safe(self) -> bool { true }
                pub fn request_buffer_bytes(self) -> Option<usize> { None }
                pub fn response_buffer_bytes(self) -> Option<usize> { None }
            }
        "#;
        let chain = r#"
            format!("body_mode={}", capabilities.body_access.mode_label());
            format!("streaming_safe={}", capabilities.body_access.streaming_safe());
            format!("request_buffer_max_bytes={max_bytes}");
            format!("response_buffer_max_bytes={max_bytes}");
            pub(crate) fn buffering_modules(&self) -> Vec<String> { Vec::new() }
        "#;
        let streaming = r#"
            let modules = modules.buffering_modules();
            "requires body buffering: {}";
        "#;
        let cli = "body_access.mode_label()";
        assert!(
            http_module_body_mode_contract_violations(traits, chain, streaming, cli).is_empty()
        );
        assert_eq!(
            http_module_body_mode_contract_violations("", "", "", ""),
            [
                "BodyAccess must expose explicit body mode metadata",
                "compiled HTTP modules must explain body mode per module",
                "streaming requirement errors must identify buffering modules",
                "explain JSON must use canonical body mode labels",
            ]
        );
    }

    #[test]
    fn phase3_qpxf_cgi_header_parser_gate_rejects_leftover_materialization() {
        let good = r#"
            use memchr::memmem;
            struct ParsedCgiOutputHead {
                body_leftover: Bytes,
            }
            fn consume_cgi_stdout_header(header_buf: &mut BytesMut, chunk: Bytes) {
                ParsedCgiOutputHead {
                    body_leftover: chunk.slice(chunk_header_end..),
                };
            }
            fn find_cgi_header_terminator(chunk: &[u8]) {
                memmem::find(chunk, b"\n\n");
                memmem::find(chunk, b"\r\n\r\n");
            }
        "#;
        assert!(qpxf_cgi_header_parser_zero_copy_violations(good).is_empty());
        assert_eq!(
            qpxf_cgi_header_parser_zero_copy_violations(
                r#"
                use memchr::memmem;
                struct ParsedCgiOutputHead {
                    body_leftover: Bytes,
                }
                fn consume_cgi_stdout_header(header_buf: &mut BytesMut, chunk: Bytes) {
                    ParsedCgiOutputHead {
                        body_leftover: Bytes::copy_from_slice(&chunk[chunk_header_end..]),
                    };
                }
                fn find_cgi_header_terminator(chunk: &[u8]) {
                    memmem::find(chunk, b"\n\n");
                    memmem::find(chunk, b"\r\n\r\n");
                }
                "#
            ),
            [
                "CGI parser must keep memmem search and Bytes-sliced body leftovers",
                "CGI parser must not materialize initial body leftover",
            ]
        );
    }

    #[test]
    fn phase3_qpxf_ipc_cleanup_gate_rejects_unbounded_or_unclean_error_paths() {
        let good = r#"
            async fn drain_req_ring(max_drain_bytes: usize) {
                drained = drained.saturating_add(data.len());
                if drained > max_drain_bytes {}
            }
            pub(super) async fn handle_one_request_shm() {
                drain_req_ring(input_idle, shm_reusable, max_stdin_bytes,).await;
                drain_req_ring(input_idle, shm_reusable, max_stdin_bytes,).await;
                drain_req_ring(input_idle, shm_reusable, max_stdin_bytes,).await;
                let forwarding_result: Result<()> = async {
                    if !prepared.body_leftover.is_empty() {
                        push_ring_bytes(&mut res_ring, &prepared.body_leftover, input_idle).await?;
                    }
                    push_ring_eof(&mut res_ring, input_idle).await
                }
                .await;
                if forwarding_result.is_err() {
                    abort_execution(exec_abort, stdin_task, exec_done).await;
                } else {
                    let _ = exec_done.await;
                    let _ = stdin_task.await;
                }
                let _ = stderr_task.await;
                drop(res_ring);
                release_ipc_shm_path(&res_path, shm_reusable);
                forwarding_result
            }
            pub(super) async fn handle_one_request_tcp() {
                drained = drained.saturating_add(n);
                if drained > max_stdin_bytes {
                    warn!("IPC TCP rejected request drain exceeded limit");
                }
                if parsed_res.is_none() {
                    write_all_with_timeout(&mut tx, b"bad gateway (no output)", output_idle).await?;
                    abort_execution(exec_abort, stdin_task, exec_done).await;
                }
            }
        "#;
        assert!(qpxf_ipc_cleanup_backpressure_violations(good).is_empty());

        let bad = r#"
            async fn drain_req_ring() {
                while ring.try_pop_into(&mut data)? {}
            }
            pub(super) async fn handle_one_request_shm() {
                drain_req_ring(input_idle, shm_reusable).await;
                let forwarding_result: Result<()> = async {
                    if !prepared.body_leftover.is_empty() {
                        let _ = push_ring_bytes(&mut res_ring, &prepared.body_leftover, input_idle).await;
                    }
                    push_ring_eof(&mut res_ring, input_idle).await
                }
                .await;
                if forwarding_result.is_err() {
                    // Missing executor abort.
                } else {
                    let _ = exec_done.await;
                }
                drop(res_ring);
                release_ipc_shm_path(&res_path, shm_reusable);
            }
            pub(super) async fn handle_one_request_tcp() {
                loop {
                    let n = stream.read(&mut buf).await?;
                    drained = drained.saturating_add(n);
                }
                if parsed_res.is_none() {
                    write_all_with_timeout(&mut tx, b"bad gateway (no output)", output_idle).await?;
                    return Ok(());
                }
            }
        "#;
        assert_eq!(
            qpxf_ipc_cleanup_backpressure_violations(bad),
            [
                "SHM rejected-request drain must enforce a byte ceiling",
                "SHM rejection/overload/startup-error drains must pass max_stdin_bytes",
                "TCP rejected-request drain must enforce max_stdin_bytes",
                "TCP incomplete CGI headers must abort executor and stdin relay",
                "SHM body_leftover push failures must propagate to forwarding cleanup",
                "SHM body_leftover push failures must abort execution and release response ring",
            ]
        );
    }

    #[test]
    fn phase3_secure_file_gate_rejects_path_chmod_and_missing_fd_validation() {
        let secure_file = r#"
            fn open_secure_options() {
                validate_secure_file_handle(&file, path)?;
                file.set_permissions(mode)?;
            }
            pub fn validate_secure_file_handle() {
                meta.file_type().is_file();
                if meta.nlink() != 1 {}
                meta.uid();
            }
        "#;
        let tls_ca = r#"
            fn write_text_file() {
                crate::secure_file::open_secure_output_file(path)?;
                file.set_permissions(mode)?;
            }
            fn enforce_private_key_permissions() {
                validate_secure_file_handle(&file, path)?;
                file.set_permissions(mode)?;
            }
        "#;
        let acme = r#"
            fn write_bytes_file() {
                qpx_core::secure_file::open_secure_output_file(path)?;
                file.set_permissions(mode)?;
            }
        "#;
        let shm = r#"
            fn open_shm_file() {
                validate_secure_shm_file(&file, path)?;
                file.set_permissions(mode)?;
            }
        "#;
        let qpxr = r#"
            fn open_secure_file() {
                qpx_core::secure_file::open_secure_output_file(path)?;
            }
        "#;
        assert!(
            secure_file_write_boundary_violations(secure_file, tls_ca, acme, shm, qpxr).is_empty()
        );

        let bad_secure_file = r#"
            fn open_secure_options() {
                validate_secure_file_handle(&file, path)?;
                fs::set_permissions(path, mode)?;
            }
            pub fn validate_secure_file_handle() {
                meta.file_type().is_file();
            }
        "#;
        let bad_tls_ca = r#"
            fn write_text_file() {
                crate::secure_file::open_secure_output_file(path)?;
                fs::set_permissions(path, mode)?;
            }
            fn enforce_private_key_permissions() {
                fs::set_permissions(path, mode)?;
            }
        "#;
        let bad_acme = r#"
            fn write_bytes_file() {
                qpx_core::secure_file::open_secure_output_file(path)?;
                fs::set_permissions(path, mode)?;
            }
        "#;
        let bad_shm = r#"
            fn open_shm_file() {
                file.set_permissions(mode)?;
                validate_secure_shm_file(&file, path)?;
            }
        "#;
        let bad_qpxr = r#"
            fn open_secure_file() {
                OpenOptions::new().create(true).truncate(true).open(path)?;
                fs::set_permissions(path, mode)?;
            }
        "#;
        assert_eq!(
            secure_file_write_boundary_violations(
                bad_secure_file,
                bad_tls_ca,
                bad_acme,
                bad_shm,
                bad_qpxr,
            ),
            [
                "secure_file validation must reject non-regular, hardlinked, or foreign-owned files",
                "secure output helper must validate and chmod the opened fd",
                "MITM CA material writes must use secure fd helper and fd chmod",
                "MITM CA existing key chmod must validate and chmod the opened fd",
                "ACME material writes must use secure fd helper and fd chmod",
                "SHM ring file must validate the opened fd before fd chmod",
                "qpxr pcapng writer must use secure output helper without path chmod",
            ]
        );
    }

    #[test]
    fn phase3_qpx_h3_static_response_gate_requires_owner_and_rejects_vec_materialization() {
        let good = r#"
            pub(super) async fn send_qpx_static_response() -> Result<()> {
                let response = qpx_static_response(status, body)?;
                Ok(())
            }
            fn qpx_static_response(status: StatusCode, body: &[u8]) -> Result<OwnerResponse<Body>> {
                let content_length = u64::try_from(body.len())?;
                let mut response = OwnerResponse::new(Body::from(Bytes::copy_from_slice(body)));
                *response.status_mut() = status;
                response.headers_mut().set_content_length(content_length);
                Ok(response)
            }
        "#;
        assert!(qpx_h3_static_response_boundary_violations(good).is_empty());
        assert_eq!(
            qpx_h3_static_response_boundary_violations(
                r#"
                pub(super) async fn send_qpx_static_response() -> Result<()> {
                    let response = Response::builder().body(Body::from(body.to_vec()))?;
                    Ok(())
                }
                fn qpx_static_response(status: StatusCode, body: &[u8]) -> Result<OwnerResponse<Body>> {
                    let mut response = OwnerResponse::new(Body::from(body.to_vec()));
                    *response.status_mut() = status;
                    response.headers_mut().set_content_length(1);
                    Ok(response)
                }
                "#
            ),
            [
                "send_qpx_static_response must delegate response construction",
                "qpx_static_response must return an owner with exact Content-Length and Bytes body",
                "qpx_static_response must not materialize through Vec",
            ]
        );
    }

    #[test]
    fn phase3_qpxr_capture_publish_gate_requires_live_before_file_try_send() {
        assert!(
            qpxr_capture_publish_order_violations(
                "self.push_history_locked(&mut history, ts, encoded.clone()); self.live_tx.send(encoded.clone()); tx.try_send(encoded);"
            )
            .is_empty()
        );
        assert_eq!(
            qpxr_capture_publish_order_violations(
                "tx.send(encoded.clone()).await; self.push_history_locked(&mut history, ts, encoded.clone()); self.live_tx.send(encoded.clone());"
            ),
            [
                "file sink must use try_send",
                "file sink must not await downstream I/O",
            ]
        );
        assert_eq!(
            qpxr_capture_publish_order_violations(
                "tx.try_send(encoded); self.push_history_locked(&mut history, ts, encoded.clone()); self.live_tx.send(encoded.clone());"
            ),
            [
                "file sink publish occurs before history publish",
                "file sink publish occurs before live publish",
            ]
        );
    }

    #[test]
    fn phase3_response_capture_gate_requires_finalize_before_capture() {
        let rule = ResponseCaptureOrderRule {
            name: "test response",
            finalize: "finalize_response_with_headers_in_place(",
            capture: "emit_optional_response_for_export(response",
        };
        assert!(
            response_capture_order_violations(
                "finalize_response_with_headers_in_place(...); emit_optional_response_for_export(response);",
                &rule,
            )
            .is_empty()
        );
        assert_eq!(
            response_capture_order_violations(
                "emit_optional_response_for_export(response); finalize_response_with_headers_in_place(...);",
                &rule,
            ),
            ["test response captures before finalization"]
        );
        assert_eq!(
            response_capture_order_violations(
                "finalize_response_with_headers_in_place(...);",
                &rule
            ),
            ["test response missing response capture marker"]
        );
    }

    #[test]
    fn phase3_reverse_shared_finalizer_call_order() {
        let success_rule = ResponseCaptureOrderRule {
            name: "reverse normal-success shared finalizer call",
            finalize: "finalize_reverse_dispatch_response(ReverseFinalizeResponseInput",
            capture: "Box::new((interim, resp))",
        };
        assert!(
            response_capture_order_violations(
                "finalize_reverse_dispatch_response(ReverseFinalizeResponseInput { }); Box::new((interim, resp))",
                &success_rule,
            )
            .is_empty()
        );
        assert_eq!(
            response_capture_order_violations("Box::new((interim, resp))", &success_rule),
            ["reverse normal-success shared finalizer call missing finalization marker"]
        );
        assert_eq!(
            response_capture_order_violations(
                "finalize_reverse_dispatch_response(ReverseFinalizeResponseInput { });",
                &success_rule
            ),
            ["reverse normal-success shared finalizer call missing response capture marker"]
        );
        assert_eq!(
            response_capture_order_violations(
                "Box::new((interim, resp)); finalize_reverse_dispatch_response(ReverseFinalizeResponseInput { });",
                &success_rule,
            ),
            ["reverse normal-success shared finalizer call captures before finalization"]
        );
    }

    #[test]
    fn ci_acceptance_gate_rejects_missing_required_workflow_commands() {
        let ci = r#"
            on:
              workflow_dispatch:
                inputs:
                  release_target_preflight_only:
                    description: Run only archive preflight; this does not run the HTTP RFC release gate.
                    type: boolean
                    required: false
                    default: false
            jobs:
              fmt:
                if: github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true
                runs-on: ubuntu-latest
              release_target_preflight:
                uses: ./.github/workflows/release-preflight.yml
              runner_minutes:
                if: always() && (github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true)
              http_rfc_compliance:
                name: ${{ inputs.release_target_preflight_only == true && 'Archive preflight only (not release gate)' || 'HTTP RFC compliance release gate' }}
                if: always() && (github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true)
                needs:
                  - perf_audit_qpx
                  - perf_audit_proxy
                  - perf_audit_protocol
                  - release_target_preflight
                steps:
                  - name: require every HTTP RFC gate
                    env:
                      NEEDS_CONTEXT: ${{ toJSON(needs) }}
                    run: |
                      python3 - <<'PYEOF'
                      import json, os, sys
                      needs = json.loads(os.environ["NEEDS_CONTEXT"])
                      failed = [
                          (name, value.get("result", "missing"))
                          for name, value in needs.items()
                          if value.get("result") != "success"
                      ]
                      for name, result in failed:
                          print(f"HTTP RFC prerequisite {name}: {result}", file=sys.stderr)
                      sys.exit(1 if failed else 0)
                      PYEOF
            dtolnay/rust-toolchain@1.97
            cargo fmt --all -- --check
            cargo check --workspace --locked
            cargo build --workspace --all-targets --locked
            cargo test --workspace --locked -- --test-threads=1
            cargo doc --workspace --locked --no-deps --document-private-items
            cargo llvm-cov --workspace --locked --fail-under-lines 20
            bash ./scripts/check-public-api.sh
            cargo clippy --workspace --all-targets --locked -- -D warnings
            cargo clippy -p "${pkg}" --locked --all-targets --no-default-features --features "${features}" -- -D warnings
            cargo audit
            cargo deny check
            bash ./scripts/e2e-control-plane.sh
            bash ./scripts/e2e-control-plane-soak.sh
            bash ./scripts/e2e-config-samples.sh
            bash ./scripts/e2e-local-response.sh
            bash ./scripts/e2e-http2.sh
            bash ./scripts/check-config-samples.sh
            bash ./scripts/audit-config-usecases.sh
            bash ./scripts/audit-config-behavior.sh
            cargo test -p qpxd --release --test advanced_transport_perf --locked --features http3-backend-qpx,mitm -- --nocapture
            stage perf smoke compatibility artifact
            target/perf/perf-smoke.jsonl
            target/perf/advanced-transport-perf.jsonl
            qpx-perf-smoke-jsonl
            qpx-perf-audit-jsonl-qpx
            - perf_audit_qpx
            cargo bench -p qpxd --bench streaming_throughput --locked -- --sample-size 10
            target/perf/perf-audit-protocol-h3-crate-perf.jsonl
            target/perf/perf-audit-protocol-qpx-h3-perf.jsonl
            target/perf/perf-audit-advanced-transport-perf.jsonl
            cargo test -p qpxd --release --test perf_smoke --locked --features http3-backend-h3 -- --nocapture
            cargo test -p qpxd --release --test perf_smoke --locked --features http3-backend-qpx -- --nocapture
            runs-on: ubuntu-latest
            scripts/check-perf-runner.sh
            target/perf/runner.jsonl
            scripts/ci-ubuntu-tools.sh apache2 apache2-utils iproute2 lighttpd nginx nghttp2-client openssl squid valgrind wrk jq
            cargo build -p qpxd --release --locked
            target/perf/http2-compare-logs/**
            scripts/perf-audit-streaming-compare.sh "$QPX_STREAMING_COMPARE_JSON"
            target/perf/perf-audit-streaming-compare.jsonl
            target/perf/streaming-compare-logs/**
            scripts/perf-audit-allocation-profile.sh
            target/perf/perf-audit-allocation-profile.jsonl
            target/perf/allocations/**
            scripts/check-allocation-budget.sh target/perf/perf-audit-allocation-profile.jsonl perf/allocation-budget.json
            scripts/perf-audit-netem-compare.sh "$QPX_NETEM_COMPARE_JSON"
            target/perf/perf-audit-netem-proxy-compare.jsonl
            target/perf/perf-audit-netem-profile.jsonl
            target/perf/netem-proxy-compare-logs/**
            scripts/h3-interop/run.sh all
            target/perf/qpx-h3-interop-matrix.json
            target/perf/proxy-compare-logs/**
            python3 scripts/test-perf-policy.py
            python3 scripts/test-streaming-reference-comparison.py
            python3 scripts/test-streaming-gap-percentile.py
            checkout pinned previous release
            d67a148e7ccbbd272750415213601005af0f38c5
            python3 scripts/perf-audit-policy.py run proxy
            ${{ runner.temp }}/qpx-perf-policy/proxy/**
            python3 scripts/perf-audit-policy.py run http2
            ${{ runner.temp }}/qpx-perf-policy/http2/**
            QPX_PERF_ASSESSMENT: shared
            scripts/perf-audit-profile.sh
            target/perf/perf-audit-profile-summary.jsonl
            target/perf/perf-audit-profile-events.jsonl
            target/perf/profiles/**
            CARGO_PROFILE_RELEASE_DEBUG: "1"
            CARGO_PROFILE_RELEASE_STRIP: "none"
            workflow_dispatch:
            release:
            types: [published]
            tags:
            "v*"
            scripts/ci-runner-minutes.py collect
            scripts/ci-runner-minutes.py report
        "#;
        let security = r#"
            RUSTFLAGS: -Zsanitizer=address
            cargo test -Zbuild-std --target x86_64-unknown-linux-gnu -p qpx-core --lib shm_ring --no-default-features --features ipc-support -- --nocapture
            cargo test -Zbuild-std --target x86_64-unknown-linux-gnu -p qpxd ready_notifier_from_env_writes_readiness_byte -- --nocapture
            cargo fuzz run "${target}"
            config_canonical_loader
            connect_frame_observer
            datagram_capsule_parser
            grpc_frame_observer
            grpc_web_binary_frame_observer
            grpc_web_text_base64_observer
            h3_content_length_state
            h3_trailer_sanitizer
            reverse_target_input_deserializer
            sse_event_observer
            streaming_requirement_config_validator
        "#;
        let codeql = "github/codeql-action/init@v4\ngithub/codeql-action/analyze@v4";
        let structure = "bash ./scripts/check-ci-acceptance-gates.sh\ncargo xtask structure\ncargo xtask budget";
        let release =
            normalize_workflow_line_endings(include_str!("../../.github/workflows/release.yml"));
        let preflight = normalize_workflow_line_endings(include_str!(
            "../../.github/workflows/release-preflight.yml"
        ));
        let about = r#"
            accepted = [
                "MIT",
                "MIT-0",
            ]
        "#;
        let public_api = "check_crate qpx-core\ncheck_crate qpx-auth\ncheck_crate qpx-h3\ncheck_crate qpx-acme\ncheck_crate qpx-observability";
        let violations = ci_acceptance_violations(
            ci, security, codeql, structure, &release, &preflight, about, public_api,
        );
        assert!(violations.is_empty(), "{violations:#?}");
        let actual_ci =
            normalize_workflow_line_endings(include_str!("../../.github/workflows/ci.yml"));
        let actual_violations = ci_preflight_dispatch_violations(&actual_ci);
        assert!(actual_violations.is_empty(), "{actual_violations:#?}");
        let unguarded_ci = ci.replacen(
            "if: github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true",
            "if: true",
            1,
        );
        assert!(
            ci_acceptance_violations(
                &unguarded_ci,
                security,
                codeql,
                structure,
                &release,
                &preflight,
                about,
                public_api
            )
            .contains(
                &"ci.yml job fmt must skip when release-target-preflight-only is selected"
                    .to_string()
            )
        );
        let inline_arm64 = ci.replace(
            "              runner_minutes:",
            "              release_target_preflight_arm64_smoke:\n                needs: release_target_preflight\n              runner_minutes:",
        );
        assert!(
            ci_preflight_dispatch_violations(&inline_arm64).contains(
                &"CI must call the reusable preflight unconditionally, with no inline ARM64 job"
                    .to_string()
            )
        );
        let colliding_ci_name = ci.replace(
            "name: ${{ inputs.release_target_preflight_only == true && 'Archive preflight only (not release gate)' || 'HTTP RFC compliance release gate' }}",
            "name: HTTP RFC compliance release gate",
        );
        assert!(
            ci_preflight_dispatch_violations(&colliding_ci_name).contains(
                &"ci.yml scoped preflight must use a check name distinct from the release gate"
                    .to_string()
            )
        );
        let wrong_preflight_runner = preflight.replace(
            "os: ubuntu-latest\n            use_cross: true\n            smoke: false",
            "os: ubuntu-24.04-arm\n            use_cross: true\n            smoke: true",
        );
        assert_ne!(wrong_preflight_runner, preflight);
        assert!(
            ci_acceptance_violations(
                ci,
                security,
                codeql,
                structure,
                &release,
                &wrong_preflight_runner,
                about,
                public_api,
            )
            .contains(
                &"release-preflight.yml wrong runner, build mode or inline smoke setting for aarch64-unknown-linux-musl"
                    .to_string()
            )
        );
        assert_eq!(
            ci_acceptance_violations(
                "cargo fmt --all -- --check",
                "cargo fuzz run \"${target}\"",
                "github/codeql-action/init@v4",
                "cargo xtask structure",
                "softprops/action-gh-release@v3",
                "",
                "",
                "check_crate qpx-core",
            ),
            [
                "ci.yml workflow_dispatch must expose release_target_preflight_only as an opt-in boolean defaulting to false",
                "ci.yml is missing its jobs section",
                "release-preflight.yml must be reusable-only with no workflow_dispatch trigger",
                "release-preflight.yml must expose a toolchain input defaulting to stable",
                "release-preflight.yml must be read-only and must not publish or attest",
                "release-preflight.yml must only run the target matrix and the native ARM64 smoke",
                "ci.yml missing required job or command: dtolnay/rust-toolchain@1.97",
                "security-qa.yml missing ASAN or fuzz smoke coverage",
                "codeql.yml missing CodeQL init/analyze",
                "structure.yml must run acceptance, structure, and budget gates together",
                "release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher",
                "about.toml missing MIT-0 license allowance",
                "public API script missing library crate snapshot check",
            ]
        );
    }

    #[test]
    fn release_workflow_requires_complete_staging_before_a_single_tag_publish() {
        let release =
            normalize_workflow_line_endings(include_str!("../../.github/workflows/release.yml"));
        assert_eq!(release_workflow_violations(&release), Vec::<String>::new());
        for (original, replacement, expected) in [
            (
                "- target: x86_64-apple-darwin",
                "- target: extra",
                "all six release targets",
            ),
            (
                "- target: aarch64-unknown-linux-musl\n            os: ubuntu-latest\n            use_cross: true\n            smoke: false",
                "- target: aarch64-unknown-linux-musl\n            os: ubuntu-24.04-arm\n            use_cross: true\n            smoke: true",
                "aarch64 musl Cross build must run on the x64 runner",
            ),
            (
                "${{ env.ASSET_SHA256 }}",
                "other.txt",
                "stage each archive and sidecar",
            ),
            (
                "checks: read",
                "checks: write",
                "tag gate must run with minimal read permissions",
            ),
            (
                "permissions: {}",
                "permissions: write-all",
                "build must be read-only",
            ),
            (
                "uses: actions/upload-artifact@v7",
                "uses: actions/attest@v4",
                "must not publish or attest",
            ),
            (
                "    needs: [build, smoke_arm64, smoke_tagged_archives]",
                "    needs: build",
                "require successful builds",
            ),
            (
                "    if: startsWith(github.ref, 'refs/tags/')\n    runs-on:",
                "    if: always() && startsWith(github.ref, 'refs/tags/')\n    runs-on:",
                "publish must be tag-only",
            ),
            (
                "merge-multiple: true",
                "merge-multiple: false",
                "verify the merged assets",
            ),
            (
                "run: python ./scripts/release_archive.py verify-set release-assets",
                "run: 'true'",
                "verify the merged assets",
            ),
            (
                "--method GET",
                "--method POST",
                "tag gate must run with minimal read permissions",
            ),
            (
                "main receives releases only",
                "main receives nothing",
                "tag gate must run with minimal read permissions",
            ),
            (
                "          - target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n          - target: aarch64-apple-darwin",
                "          - target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n            extra: true\n          - target: aarch64-apple-darwin",
                "must smoke the five exact staged non-ARM64 archives",
            ),
            (
                "tool: cargo-about",
                "uses: softprops/action-gh-release@v3",
                "must not publish or attest",
            ),
            (
                "          fail_on_unmatched_files: true",
                "          fail_on_unmatched_files: true\n      - uses: softprops/action-gh-release@v3",
                "publishing them once",
            ),
        ] {
            assert!(
                release.contains(original),
                "stale test mutation: {original}"
            );
            let violations = release_workflow_violations(&release.replace(original, replacement));
            assert!(
                violations
                    .iter()
                    .any(|violation| violation.contains(expected)),
                "{replacement}: expected {expected:?}, got {violations:?}",
            );
        }

        let wrong_smoke_runner = release.replace(
            "    runs-on: ubuntu-24.04-arm\n    steps:",
            "    runs-on: ubuntu-latest\n    steps:",
        );
        assert!(
            release_workflow_violations(&wrong_smoke_runner).contains(
                &"release.yml must smoke the exact staged ARM64 archive on ubuntu-24.04-arm"
                    .to_string()
            )
        );
        let build_without_shared_gate = release.replace(
            "    needs: tag_preconditions\n",
            "    needs: unrelated_job\n",
        );
        assert!(release_workflow_violations(&build_without_shared_gate).contains(
            &"release.yml target builds must depend on the shared gate without repeating it or fetching full history".to_string()
        ));
        let changed_gate_timeout = release.replace("seq 1 90", "seq 1 89");
        assert!(release_workflow_violations(&changed_gate_timeout).contains(
            &"release.yml tag gate must run with minimal read permissions and preserve the ancestry/RFC checks once before builds".to_string()
        ));
        let publisher_without_smoke = release.replace(
            "    needs: [build, smoke_arm64, smoke_tagged_archives]",
            "    needs: build",
        );
        assert!(
            release_workflow_violations(&publisher_without_smoke).contains(
                &"release.yml publish must be tag-only, require successful builds, and have minimal write permissions"
                    .to_string()
            )
        );
        let writable_manual_preflight = release.replace(
            "    permissions:\n      contents: read\n",
            "    permissions:\n      contents: write\n",
        );
        assert!(
            release_workflow_violations(&writable_manual_preflight).contains(
                &"release.yml manual dispatch must call the reusable preflight with Rust 1.97"
                    .to_string()
            )
        );
        let with_extra_job = release.replace(
            "  publish:",
            "  extra_job:\n    runs-on: ubuntu-latest\n  publish:",
        );
        assert!(release_workflow_violations(&with_extra_job).contains(
            &"release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher"
                .to_string()
        ));
        let tagged_with_extra_matrix_key = release.replace(
            "    name: smoke tagged archive (${{ matrix.target }})\n    needs: build\n    runs-on: ${{ matrix.os }}\n    strategy:\n      fail-fast: false\n      matrix:\n        include:",
            "    name: smoke tagged archive (${{ matrix.target }})\n    needs: build\n    runs-on: ${{ matrix.os }}\n    strategy:\n      fail-fast: false\n      matrix:\n        extra: true\n        include:",
        );
        assert!(release.contains(
            "    name: smoke tagged archive (${{ matrix.target }})\n    needs: build\n    runs-on: ${{ matrix.os }}"
        ));
        assert!(release_workflow_violations(&tagged_with_extra_matrix_key).contains(
            &"release.yml must smoke the five exact staged non-ARM64 archives on native runners"
                .to_string()
        ));
    }

    #[test]
    fn structure_command_reaches_the_single_rust_release_validator() {
        let main = include_str!("main.rs");
        assert!(xtask_structure_dispatch_violations(main).is_empty());
        let without_owner = main.replace(
            "check_ci_acceptance_gates(&root)?;",
            "check_architecture_baselines(&root)?;",
        );
        assert_ne!(without_owner, main);
        assert!(
            xtask_structure_dispatch_violations(&without_owner)
                .iter()
                .any(|violation| violation.contains("single Rust owner"))
        );
    }

    #[test]
    fn preflight_workflow_preserves_shell_only_contracts() {
        let preflight = normalize_workflow_line_endings(include_str!(
            "../../.github/workflows/release-preflight.yml"
        ));
        assert_eq!(
            preflight_workflow_violations(&preflight),
            Vec::<String>::new()
        );
        for (original, replacement, expected) in [
            (
                "type: string",
                "type: boolean",
                "expose a toolchain input defaulting to stable",
            ),
            (
                "required: false",
                "required: true",
                "expose a toolchain input defaulting to stable",
            ),
            (
                "    runs-on: ${{ matrix.os }}",
                "    runs-on: ubuntu-latest",
                "build exactly the six release targets",
            ),
            (
                "run: python ./scripts/release_archive.py package \"${{ matrix.target }}\"",
                "run: echo no-package",
                "package each target before verifying",
            ),
            (
                "if [ \"$RELEASE_ARCHIVE_SMOKE\" = \"true\" ]; then",
                "if true; then",
                "smoke four archives inline",
            ),
            (
                "          else\n            python ./scripts/release_archive.py verify \"${{ matrix.target }}\"",
                "          elif false; then\n            python ./scripts/release_archive.py verify \"${{ matrix.target }}\"",
                "smoke four archives inline",
            ),
            (
                "retention-days: 7",
                "retention-days: 1",
                "stage all six archives",
            ),
            (
                "QPXD_SAMPLE_NATIVE_FEATURES: auth-digest,auth-ldap",
                "QPXD_SAMPLE_NATIVE_FEATURES: auth-basic",
                "alternate qpxd feature variant",
            ),
            (
                "CARGO_TARGET_DIR: target/alternate-features-preflight",
                "CARGO_TARGET_DIR: target/other",
                "alternate qpxd feature variant",
            ),
        ] {
            assert!(
                preflight.contains(original),
                "stale preflight mutation: {original}"
            );
            let violations =
                preflight_workflow_violations(&preflight.replace(original, replacement));
            assert!(
                violations
                    .iter()
                    .any(|violation| violation.contains(expected)),
                "{replacement}: expected {expected:?}, got {violations:?}",
            );
        }
        let toolchain_fields_elsewhere = preflight
            .replacen("        required: false\n", "        required: true\n", 1)
            .replacen(
                "permissions:\n  contents: read",
                "unrelated:\n  type: string\n  required: false\n  default: stable\npermissions:\n  contents: read",
                1,
            );
        assert!(
            preflight_workflow_violations(&toolchain_fields_elsewhere).contains(
                &"release-preflight.yml must expose a toolchain input defaulting to stable"
                    .to_string()
            )
        );
        let with_extra_job = preflight.replace(
            "  release_target_preflight_arm64_smoke:",
            "  extra_job:\n    runs-on: ubuntu-latest\n  release_target_preflight_arm64_smoke:",
        );
        assert!(
            preflight_workflow_violations(&with_extra_job).contains(
                &"release-preflight.yml must only run the target matrix and the native ARM64 smoke"
                    .to_string()
            )
        );
        let with_gated_job = preflight.replace(
            "  release_target_preflight:\n    name:",
            "  release_target_preflight:\n    if: always()\n    name:",
        );
        assert!(preflight_workflow_violations(&with_gated_job).contains(
            &"release-preflight.yml neither job may skip or ignore failures".to_string()
        ));
        let with_extra_matrix_field = preflight.replace(
            "- target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n            use_cross: true\n            smoke: true",
            "- target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n            use_cross: true\n            smoke: true\n            extra: true",
        );
        assert!(preflight_workflow_violations(&with_extra_matrix_field).contains(
            &"release-preflight.yml wrong runner, build mode or inline smoke setting for x86_64-unknown-linux-musl"
                .to_string()
        ));
        let without_alternate = preflight.replace(
            "      - name: build alternate qpxd feature variant (no warnings)",
            "      - name: removed alternate variant",
        );
        assert!(preflight_workflow_violations(&without_alternate).contains(
            &"release-preflight.yml must build the alternate qpxd feature variant without warnings"
                .to_string()
        ));
        let with_job_permissions = preflight.replace(
            "  release_target_preflight:\n    name:",
            "  release_target_preflight:\n    permissions:\n      contents: write\n    name:",
        );
        assert!(
            preflight_workflow_violations(&with_job_permissions).contains(
                &"release-preflight.yml must be read-only and must not publish or attest"
                    .to_string()
            )
        );
    }

    #[test]
    fn workflow_gates_accept_crlf_line_endings() {
        let ci = include_str!("../../.github/workflows/ci.yml");
        let release = include_str!("../../.github/workflows/release.yml");
        let preflight = include_str!("../../.github/workflows/release-preflight.yml");
        let with_crlf = |workflow: &str| workflow.replace("\r\n", "\n").replace('\n', "\r\n");

        assert!(ci_preflight_dispatch_violations(&with_crlf(ci)).is_empty());
        assert!(release_workflow_violations(&with_crlf(release)).is_empty());
        assert!(preflight_workflow_violations(&with_crlf(preflight)).is_empty());
    }

    #[test]
    fn ci_preflight_dispatch_requires_unique_unconditional_reusable_preflight() {
        let ci = normalize_workflow_line_endings(include_str!("../../.github/workflows/ci.yml"));
        assert_eq!(ci_preflight_dispatch_violations(&ci), Vec::<String>::new());
        let with_extra_preflight_input = ci.replace(
            "  release_target_preflight:\n    uses: ./.github/workflows/release-preflight.yml",
            "  release_target_preflight:\n    uses: ./.github/workflows/release-preflight.yml\n    with:\n      extra: true",
        );
        assert!(ci.contains(
            "  release_target_preflight:\n    uses: ./.github/workflows/release-preflight.yml"
        ));
        assert!(
            ci_preflight_dispatch_violations(&with_extra_preflight_input).contains(
                &"CI must call the reusable preflight unconditionally, with no inline ARM64 job"
                    .to_string()
            )
        );

        let without_required_false =
            ci.replacen("        required: false\n", "        required: true\n", 1);
        assert!(
            ci_preflight_dispatch_violations(&without_required_false)
                .iter()
                .any(|violation| violation.contains("opt-in boolean defaulting to false"))
        );

        let wrong_job_guard = ci.replacen(
            "if: github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true",
            "if: always()",
            1,
        );
        assert!(
            ci_preflight_dispatch_violations(&wrong_job_guard)
                .iter()
                .any(|violation| {
                    violation.contains(
                        "ci.yml job fmt must skip when release-target-preflight-only is selected",
                    )
                })
        );

        let wrong_gate_guard = ci.replacen(
            "    if: always() && (github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true)\n    needs:\n      - audit",
            "    if: github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true\n    needs:\n      - audit",
            1,
        );
        assert!(
            ci_preflight_dispatch_violations(&wrong_gate_guard)
                .iter()
                .any(|violation| {
                    violation.contains("HTTP RFC gate must require all performance audits")
                })
        );

        let missing_failure_exit = ci.replace(
            "          sys.exit(1 if failed else 0)\n",
            "          sys.exit(0)\n",
        );
        assert!(
            ci_preflight_dispatch_violations(&missing_failure_exit)
                .iter()
                .any(|violation| {
                    violation.contains("HTTP RFC gate must require all performance audits")
                })
        );
    }

    #[test]
    fn public_api_snapshot_gate_requires_expected_crates_and_hashes() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let good = format!(
            "\
            check_crate qpx-core {hash}\n\
            check_crate qpx-auth {hash}\n\
            check_crate qpx-h3 {hash}\n\
            check_crate qpx-acme {hash}\n\
            check_crate qpx-observability {hash}\n"
        );
        assert!(public_api_snapshot_script_violations(&good).is_empty());

        let variable_good = format!(
            "\
            qpx_core_api_hash={hash}\n\
            qpx_h3_api_hash={hash}\n\
            check_crate qpx-core \"$qpx_core_api_hash\"\n\
            check_crate qpx-auth {hash}\n\
            check_crate qpx-h3 \"$qpx_h3_api_hash\"\n\
            check_crate qpx-acme {hash}\n\
            check_crate qpx-observability {hash}\n"
        );
        assert!(public_api_snapshot_script_violations(&variable_good).is_empty());

        let bad = format!(
            "\
            check_crate qpx-core {hash}\n\
            check_crate qpx-auth short\n\
            check_crate qpx-h3\n\
            check_crate qpx-acme {hash} extra\n\
            check_crate qpx-extra {hash}\n"
        );
        assert_eq!(
            public_api_snapshot_script_violations(&bad),
            [
                "check_crate qpx-auth expected hash must be 64 hex chars",
                "check_crate qpx-h3 missing expected hash",
                "check_crate qpx-acme has unexpected extra fields",
                "missing public API snapshot for qpx-h3",
                "missing public API snapshot for qpx-acme",
                "missing public API snapshot for qpx-observability",
                "unexpected public API snapshot for qpx-extra",
            ]
        );
    }

    #[test]
    fn security_qa_fuzz_target_gate_requires_workflow_entries() {
        let good = format!(
            "cargo fuzz run \"${{target}}\"\n{}",
            PLAN_P3_FUZZ_TARGETS.join("\n")
        );
        assert!(security_qa_fuzz_target_violations(&good).is_empty());

        assert_eq!(
            security_qa_fuzz_target_violations("config_canonical_loader"),
            [
                "security-qa workflow must run cargo fuzz for each target",
                "security-qa workflow missing fuzz target auth_credential_parser",
                "security-qa workflow missing fuzz target cache_key",
                "security-qa workflow missing fuzz target client_hello_sniff",
                "security-qa workflow missing fuzz target connect_frame_observer",
                "security-qa workflow missing fuzz target datagram_capsule_parser",
                "security-qa workflow missing fuzz target dispatch_policy_match",
                "security-qa workflow missing fuzz target ftp_response_parser",
                "security-qa workflow missing fuzz target grpc_frame_observer",
                "security-qa workflow missing fuzz target grpc_web_binary_frame_observer",
                "security-qa workflow missing fuzz target grpc_web_text_base64_observer",
                "security-qa workflow missing fuzz target h3_content_length_state",
                "security-qa workflow missing fuzz target h3_trailer_sanitizer",
                "security-qa workflow missing fuzz target http1_request_head",
                "security-qa workflow missing fuzz target ipc_meta_frame",
                "security-qa workflow missing fuzz target proxy_v2_parser",
                "security-qa workflow missing fuzz target qpack_decoder",
                "security-qa workflow missing fuzz target reverse_target_input_deserializer",
                "security-qa workflow missing fuzz target shm_ring_ops",
                "security-qa workflow missing fuzz target sse_event_observer",
                "security-qa workflow missing fuzz target streaming_requirement_config_validator",
            ]
        );
    }

    #[test]
    fn secret_zeroize_gate_requires_hmac_and_auth_digest_zeroization() {
        let util = r#"
            use zeroize::Zeroizing;
            fn load() {
                let secret = Zeroizing::new(std::env::var("K").unwrap().into_bytes());
                let _ = Arc::<[u8]>::from(secret.as_slice());
            }
        "#;
        let local = r#"
            use zeroize::Zeroize;
            struct LocalPasswordDigest([u8; 32]);
            impl Drop for LocalPasswordDigest {
                fn drop(&mut self) { self.0.zeroize(); }
            }
            struct LocalDigestHa1(String);
            impl Drop for LocalDigestHa1 {
                fn drop(&mut self) { self.0.zeroize(); }
            }
        "#;
        let cargo = r#"zeroize = "1""#;
        assert!(secret_zeroize_boundary_violations(util, local, cargo).is_empty());

        assert_eq!(
            secret_zeroize_boundary_violations("", "", ""),
            [
                "zeroize = \"1\"",
                "use zeroize::Zeroizing;",
                "let secret = Zeroizing::new(",
                "Arc::<[u8]>::from(secret.as_slice())",
                "use zeroize::Zeroize;",
                "struct LocalPasswordDigest",
                "impl Drop for LocalPasswordDigest",
                "self.0.zeroize();",
                "struct LocalDigestHa1",
                "impl Drop for LocalDigestHa1",
            ]
        );
    }

    #[test]
    fn dependency_policy_gate_rejects_weak_deny_config() {
        let good: toml::Value = toml::from_str(
            r#"
            [bans]
            multiple-versions = "deny"
            wildcards = "allow"
            skip = [
              { crate = "legacy@1.0.0", reason = "documented transitive holdback" },
            ]
            skip-tree = []

            [sources]
            unknown-registry = "deny"
            unknown-git = "deny"
            "#,
        )
        .expect("parse good deny config");
        assert!(dependency_policy_config_violations(&good).is_empty());

        let bad: toml::Value = toml::from_str(
            r#"
            [bans]
            multiple-versions = "warn"
            wildcards = "deny"
            skip = [
              { crate = "legacy@1.0.0" },
            ]
            skip-tree = [
              { crate = "legacy@1.0.0" },
            ]

            [sources]
            unknown-registry = "warn"
            unknown-git = "allow"
            "#,
        )
        .expect("parse bad deny config");
        assert_eq!(
            dependency_policy_config_violations(&bad),
            [
                "deny.toml bans.multiple-versions must be deny",
                "deny.toml bans.wildcards must be allow; xtask rejects external wildcard dependencies",
                "deny.toml bans.skip-tree must stay empty",
                "deny.toml bans.skip[0] missing reason",
                "deny.toml sources.unknown-registry must be deny",
                "deny.toml sources.unknown-git must be deny",
            ]
        );
    }

    #[test]
    fn workspace_lint_posture_gate_rejects_weakened_lints() {
        let good: toml::Value = toml::from_str(
            r#"
            [workspace.package]
            rust-version = "1.97"

            [workspace.lints.rust]
            dead_code = "deny"
            unsafe_op_in_unsafe_fn = "deny"
            unused = "deny"

            [workspace.lints.clippy]
            undocumented_unsafe_blocks = "deny"
            "#,
        )
        .expect("parse good workspace lint config");
        assert!(workspace_lint_posture_violations(&good).is_empty());

        let bad: toml::Value = toml::from_str(
            r#"
            [workspace.package]
            rust-version = "1.91"

            [workspace.lints.rust]
            dead_code = "warn"
            unsafe_op_in_unsafe_fn = "allow"

            [workspace.lints.clippy]
            undocumented_unsafe_blocks = "warn"
            "#,
        )
        .expect("parse bad workspace lint config");
        assert_eq!(
            workspace_lint_posture_violations(&bad),
            [
                "workspace.package.rust-version must be 1.97",
                "workspace rust lint dead_code must be deny",
                "workspace rust lint unsafe_op_in_unsafe_fn must be deny",
                "workspace rust lint unused must be deny",
                "workspace clippy lint undocumented_unsafe_blocks must be deny",
            ]
        );
    }

    #[test]
    fn refactor_docs_gate_requires_forward_reverse_boundaries_and_non_goals() {
        assert!(
            forward_reverse_refactor_doc_violations(
                r#"
                forward and reverse should not be fully merged.
                shared HTTP dispatch modules own reusable policy, audit, response, cache, and limit primitives.
                forward/reverse/transparent modules own mode-specific orchestration and upstream selection.
                any new shared helper must remove real duplicated behavior, improve a responsibility boundary, or enforce a new mechanical gate without adding a compatibility branch.
                The following are not extraction targets:
                the full forward/reverse request state machine;
                route selection and body-observation ordering;
                retry template creation and replay;
                WebSocket/CONNECT special cases.
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            forward_reverse_refactor_doc_violations(
                "forward and reverse share a generic RequestDispatch facade"
            ),
            ["missing forward/reverse commonality boundary or non-goal"]
        );
    }

    #[test]
    fn refactor_docs_gate_requires_crate_boundary_decision() {
        assert!(
            crate_boundary_refactor_doc_violations(
                r#"
                do not split qpxd solely to move LOC.
                no feature loss.
                no default hot-path performance regression.
                Cargo-enforced dependency direction.
                extract only acyclic boundaries.
                keep qpxd as wiring.
                "#,
            )
            .is_empty()
        );
        assert_eq!(
            crate_boundary_refactor_doc_violations("split qpxd to reduce line count"),
            [
                "do not split qpxd solely to move LOC",
                "no feature loss",
                "no default hot-path performance regression",
                "Cargo-enforced dependency direction",
                "extract only acyclic boundaries",
                "keep qpxd as wiring",
            ]
        );
    }

    #[test]
    fn library_anyhow_gate_rejects_public_result_aliases() {
        let violations = public_anyhow_violations(
            r#"
            pub type BadAlias<T> = anyhow::Result<T>;
            "#,
        );
        assert_eq!(violations, ["test.rs: pub type BadAlias"]);
    }

    #[test]
    fn library_anyhow_gate_rejects_imported_public_result_aliases() {
        let violations = public_anyhow_violations(
            r#"
            use anyhow::Result;
            pub type BadAlias<T> = Result<T>;
            "#,
        );
        assert_eq!(violations, ["test.rs: pub type BadAlias"]);
    }

    #[test]
    fn library_anyhow_gate_rejects_public_anyhow_reexports() {
        let violations = public_anyhow_violations(
            r#"
            pub use anyhow::{Error, Result};
            "#,
        );
        assert_eq!(
            violations,
            [
                "test.rs: pub use anyhow::Result",
                "test.rs: pub use anyhow::Error"
            ]
        );
    }

    #[test]
    fn library_anyhow_gate_rejects_public_result_with_anyhow_error() {
        let violations = public_anyhow_violations(
            r#"
            pub fn bad() -> std::result::Result<(), anyhow::Error> {
                Ok(())
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub fn bad"]);
    }

    #[test]
    fn library_anyhow_gate_rejects_public_trait_methods_with_anyhow() {
        let violations = public_anyhow_violations(
            r#"
            pub trait Bad {
                fn bad(&self) -> anyhow::Result<()>;
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub trait method bad"]);
    }

    #[test]
    fn library_anyhow_gate_rejects_public_trait_associated_types_with_anyhow() {
        let violations = public_anyhow_violations(
            r#"
            pub trait Bad {
                type Error = anyhow::Error;
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub trait associated type Error"]);
    }

    #[test]
    fn library_anyhow_gate_rejects_inline_public_module_items() {
        let violations = public_anyhow_violations(
            r#"
            pub mod api {
                pub fn bad() -> anyhow::Result<()> {
                    Ok(())
                }
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub fn api::bad"]);
    }

    #[test]
    fn library_anyhow_gate_rejects_inline_public_module_reexports() {
        let violations = public_anyhow_violations(
            r#"
            pub mod api {
                pub use anyhow::Error;
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub use api::anyhow::Error"]);
    }

    #[test]
    fn library_anyhow_gate_allows_inline_private_module_items() {
        let violations = public_anyhow_violations(
            r#"
            mod internal {
                pub fn bad() -> anyhow::Result<()> {
                    Ok(())
                }
            }
            "#,
        );
        assert!(violations.is_empty());
    }

    #[test]
    fn library_anyhow_gate_rejects_public_struct_fields_with_anyhow() {
        let violations = public_anyhow_violations(
            r#"
            pub struct Bad {
                pub error: Option<anyhow::Error>,
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub struct field Bad::error"]);
    }

    #[test]
    fn library_anyhow_gate_allows_private_struct_fields_with_anyhow() {
        let violations = public_anyhow_violations(
            r#"
            pub struct Wrapper {
                error: anyhow::Error,
            }
            "#,
        );
        assert!(violations.is_empty());
    }

    #[test]
    fn library_anyhow_gate_rejects_public_enum_variants_with_anyhow() {
        let violations = public_anyhow_violations(
            r#"
            pub enum Bad {
                Backend(anyhow::Error),
            }
            "#,
        );
        assert_eq!(violations, ["test.rs: pub enum variant Bad::Backend::0"]);
    }

    #[test]
    fn library_anyhow_gate_allows_crate_specific_results() {
        let violations = public_anyhow_violations(
            r#"
            pub enum LocalError {
                Backend(#[from] anyhow::Error),
            }
            pub type LocalResult<T> = std::result::Result<T, LocalError>;
            pub fn ok() -> LocalResult<()> {
                Ok(())
            }
            "#,
        );
        assert!(violations.is_empty());
    }
}

#[cfg(test)]
mod loc_tests {
    use super::{count_code_lines, split_inline_test_code_lines};

    #[test]
    fn deref_assignment_counts_as_code() {
        assert_eq!(count_code_lines("*request.method_mut() = self.method;"), 1);
    }

    #[test]
    fn block_comment_continuations_do_not_count() {
        assert_eq!(count_code_lines("/* comment\n * continuation\n */"), 0);
        assert_eq!(count_code_lines("/* comment */"), 0);
    }

    #[test]
    fn inline_block_comments_keep_real_code() {
        assert_eq!(count_code_lines("let x = 1; /* trailing */"), 1);
        assert_eq!(count_code_lines("/* leading */ let x = 1;"), 1);
    }

    #[test]
    fn string_literals_do_not_open_comments() {
        assert_eq!(count_code_lines("let p = \"/*\"; let x = 1;"), 1);
        assert_eq!(count_code_lines("let p = r#\"/*\"#;"), 1);
        assert_eq!(count_code_lines("let p = \"*/\";"), 1);
    }

    #[test]
    fn test_module_split_uses_the_same_rule() {
        let (production, tests) =
            split_inline_test_code_lines("#[cfg(test)]\nmod tests {\n *x = 1;\n}\nfn f() {}\n");
        assert_eq!((production, tests), (1, 2));
    }

    #[test]
    fn string_braces_do_not_end_the_test_module() {
        let source = "#[cfg(test)]\nmod tests {\n    fn a() {\n        let s = \"}\";\n    }\n    fn b() {}\n}\n";
        assert_eq!(split_inline_test_code_lines(source), (0, 5));
    }
}
