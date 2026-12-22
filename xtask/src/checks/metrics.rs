use super::*;

const LIBRARY_ANYHOW_BOUNDARY_MAX: usize = 0;
const RAW_METRIC_MACRO_MAX: usize = 0;
const TEST_HELPER_DUPLICATE_MAX: usize = 0;

fn duplicate_test_helpers() -> impl Iterator<Item = &'static str> {
    include_str!("../../duplicate-test-helpers.txt").lines()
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
            if is_test_file(&path) || name.is_some_and(|name| name == "metrics.rs") {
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

pub(crate) const METRIC_CARDINALITY_FORBIDDEN_LABELS: &[&str] = &[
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

pub(crate) fn metric_cardinality_policy_violations_for_file(
    path: &Path,
    content: &str,
) -> Vec<String> {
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
pub(crate) struct RawMetricMacroVisitor {
    pub(crate) count: usize,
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
pub(crate) enum DuplicateHelperScope {
    AllFunctions,
    CfgTestOnly,
}

pub(crate) fn duplicate_helper_definitions<'a>(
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

pub(crate) fn collect_public_anyhow_boundaries(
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
                    && (type_path_is_anyhow_result(item.ty.as_ref(), imports_anyhow_result)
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

pub(crate) fn imports_anyhow_result(syntax: &syn::File) -> bool {
    imports_anyhow_name(syntax, "Result")
}

pub(crate) fn imports_anyhow_error(syntax: &syn::File) -> bool {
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
