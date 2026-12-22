use super::*;

// Recorded existing production panic debt. `cargo xtask structure` fails on a new or
// raised occurrence and on a stale count, so this inventory only ratchets down.
const PRODUCTION_UNWRAP_BASELINE: &str = include_str!("../../production-unwraps-baseline.tsv");

pub(crate) type ProductionUnwrapKey = (String, String, String);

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
