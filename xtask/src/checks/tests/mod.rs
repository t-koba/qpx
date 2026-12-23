use super::*;

#[cfg(test)]
mod content_length;

#[cfg(test)]
mod external_wildcard;

#[cfg(test)]
mod helper_gates;

#[cfg(test)]
mod metric_gates;

#[cfg(test)]
mod phase3;

#[cfg(test)]
mod production_unwrap;

#[cfg(test)]
mod workflows;

fn unwrap_key(path: &str, function: &str, method: &str) -> ProductionUnwrapKey {
    (path.to_string(), function.to_string(), method.to_string())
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

fn raw_metric_macro_count(source: &str) -> usize {
    let syntax = syn::parse_file(source).expect("test source should parse");
    let mut visitor = RawMetricMacroVisitor::default();
    visitor.visit_file(&syntax);
    visitor.count
}
