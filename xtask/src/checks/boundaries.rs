use super::*;

fn qpx_core_tls_allowed() -> impl Iterator<Item = &'static str> {
    include_str!("../../qpx-core-tls-allowed.txt").lines()
}

struct FinalizeRule {
    path: &'static str,
    allowed_functions: Vec<&'static str>,
}

fn finalize_rules() -> impl Iterator<Item = FinalizeRule> {
    include_str!("../../finalize-rules.tsv")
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
        let is_tlsish =
            name.contains("tls") || matches!(name.as_str(), "rcgen" | "webpki-roots" | "lru");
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
    Ok(())
}

pub(crate) fn check_architecture_baselines(root: &Path) -> Result<()> {
    check_proxy_authorization_header_boundary(root)?;
    check_secure_file_write_boundaries(root)?;
    check_content_length_single_owner(root)?;
    Ok(())
}

pub(crate) fn check_secret_zeroize_boundaries(root: &Path) -> Result<()> {
    let signature =
        fs::read_to_string(root.join("qpxd/src/policy_context/decision_service/signature.rs"))?;
    let local = fs::read_to_string(root.join("qpx-auth/src/auth/local.rs"))?;
    let violations = secret_zeroize_boundary_violations(&signature, &local);
    if !violations.is_empty() {
        bail!(
            "secret zeroize boundary violations:\n{}",
            violations.join("\n")
        );
    }
    Ok(())
}

pub(crate) fn secret_zeroize_boundary_violations(
    decision_signature: &str,
    auth_local: &str,
) -> Vec<String> {
    let mut violations = missing_needles(
        decision_signature,
        &[
            "type ProtectedKey = Zeroizing<Vec<u8>>;",
            "secret: ProtectedKey",
            "pkcs8: ProtectedKey",
            "let secret = Zeroizing::new(",
            ".into_bytes()",
            "let encoded_key = Zeroizing::new(",
            "decode(encoded_key.as_bytes())",
            "let pkcs8 = Zeroizing::new(",
        ],
    );
    violations.extend(missing_needles(
        auth_local,
        &["impl Drop for LocalPasswordDigest", "self.0.zeroize();"],
    ));
    violations
}
/// Parsing and canonicalization live here; opaque `Headers` enforce ownership
/// in-domain. This is only a syntactic backstop at raw codec/library boundaries:
/// no aliases, helper-name inventory, macro expansion or dataflow inference.
/// Module that owns Content-Length parsing and canonicalization; every file
/// under it is exempt from the direct-read backstop.
const CONTENT_LENGTH_OWNER: &str = "qpx-core/src/http_content_length";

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

pub(crate) fn content_length_direct_read_violations(
    path: &str,
    content: &str,
) -> Result<Vec<String>> {
    if Path::new(path).starts_with(CONTENT_LENGTH_OWNER) || is_test_file(Path::new(path)) {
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

/// Concatenate every Rust source file of a module directory so a boundary check
/// follows its concern across module splits instead of one fixed file name.
fn read_module_sources(dir: &Path) -> Result<String> {
    let mut paths = fs::read_dir(dir)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect::<Vec<_>>();
    paths.sort();
    let mut sources = String::new();
    for path in paths {
        sources.push_str(&fs::read_to_string(path)?);
        sources.push('\n');
    }
    Ok(sources)
}

fn check_secure_file_write_boundaries(root: &Path) -> Result<()> {
    let secure_file = fs::read_to_string(root.join("qpx-core/src/secure_file.rs"))?;
    let tls_ca = fs::read_to_string(root.join("qpx-core/src/tls/ca.rs"))?;
    let acme = fs::read_to_string(root.join("qpx-acme/src/paths.rs"))?;
    let shm_ring = read_module_sources(&root.join("qpx-core/src/shm_ring"))?;
    let qpxr_hub = fs::read_to_string(root.join("qpxr/src/hub/mod.rs"))?;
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

pub(crate) fn secure_file_write_boundary_violations(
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

pub(crate) const PROXY_AUTHORIZATION_HEADER_FORBIDDEN: &[&str] = &[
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
