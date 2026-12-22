use super::*;

#[test]
fn external_wildcard_classification_keeps_each_distinct_case() {
    // (dependency spec, rejected because it is an external wildcard)
    let cases = [
        ("\"*\"", true),
        ("\" * \"", true),
        ("\"1\"", false),
        ("{}", true), // no version: a git or bare table has nothing pinned
        ("{ version = \"*\" }", true),
        ("{ version = \"1\" }", false),
        ("{ version = 1 }", true), // malformed version fails closed
        ("{ workspace = true }", false),
        ("{ path = \"../qpx-core\" }", false),
        (
            "{ git = \"https://example.invalid/qpx\", rev = \"abc\" }",
            true,
        ),
        (
            "{ git = \"https://example.invalid/qpx\", version = \"1\" }",
            false,
        ),
        (
            "{ package = \"renamed\", version = \"*\", optional = true }",
            true,
        ),
    ];
    for (spec, expected) in cases {
        let document: toml::Value = toml::from_str(&format!("dep = {spec}")).unwrap();
        assert_eq!(
            dependency_is_external_wildcard(&document["dep"]),
            expected,
            "{spec}"
        );
    }
}

#[test]
fn external_wildcard_violations_cover_every_manifest_dependency_section() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "qpx-xtask-wildcards-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let member = root.join("member");
    fs::create_dir_all(&member).expect("create the fixture workspace");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"member\"]\n\n[workspace.dependencies]\nworkspace-loose = \"*\"\nworkspace-pinned = \"1\"\n",
    )
    .expect("write the workspace manifest");
    fs::write(
        member.join("Cargo.toml"),
        r#"
            [dependencies]
            loose = "*"
            inherited = { workspace = true }
            local = { path = "../member" }

            [dev-dependencies]
            dev-loose = { version = "*" }

            [build-dependencies]
            build-loose = { git = "https://example.invalid/qpx", rev = "abc" }

            [target.'cfg(unix)'.dependencies]
            target-loose = "*"
            "#,
    )
    .expect("write the member manifest");
    let violations =
        external_wildcard_dependency_violations(&root).expect("the fixture is readable");
    assert_eq!(
        violations,
        [
            "member/Cargo.toml dependencies.loose must use workspace, path, or an explicit version",
            "member/Cargo.toml dev-dependencies.dev-loose must use workspace, path, or an explicit version",
            "member/Cargo.toml build-dependencies.build-loose must use workspace, path, or an explicit version",
            "member/Cargo.toml target.cfg(unix).dependencies.target-loose must use workspace, path, or an explicit version",
            "Cargo.toml workspace.dependencies.workspace-loose must use workspace, path, or an explicit version",
        ]
    );

    // A member directory without a manifest must fail closed, not be skipped.
    fs::remove_file(member.join("Cargo.toml")).expect("remove the member manifest");
    let error = external_wildcard_dependency_violations(&root)
        .expect_err("a member without a manifest must fail closed");
    let manifest = member.join("Cargo.toml");
    assert!(
        error.to_string().contains(&manifest.display().to_string()),
        "unexpected error: {error}"
    );
    fs::remove_dir_all(&root).expect("remove the fixture workspace");
}

#[test]
fn content_length_backstop_rejects_explicit_reads_even_alongside_owner_calls() {
    // One spelling per accepted key form: a path's last segment, a
    // case-insensitive literal, each field-name constructor, and each
    // wrapper the backstop looks through.
    for key in [
        "http::header::CONTENT_LENGTH",
        "&CONTENT_LENGTH",
        "(CONTENT_LENGTH)",
        r#""Content-Length""#,
        r#"http::HeaderName::from_lowercase(b"content-length")"#,
        r#"http::HeaderName::try_from("content-length")"#,
        r#"http::HeaderName::from_bytes(b"content-length").unwrap()"#,
        r#"http::HeaderName::from_static("content-length").expect("name")"#,
        r#"http::HeaderName::from_static("content-length").clone()"#,
        r#"CONTENT_LENGTH.to_owned()"#,
        r#"http::HeaderName::from_bytes(b"content-length")?"#,
    ] {
        let source =
            format!("fn reader() {{ let _ = declared_content_length(h); let _ = h.get({key}); }}");
        assert_eq!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                .unwrap()
                .len(),
            1,
            "{key}"
        );
    }
    // Every read entry point reaches the same key predicate.
    for read in ["h.get_all(CONTENT_LENGTH)", "h[CONTENT_LENGTH]"] {
        let source = format!("fn reader() {{ let _ = {read}; }}");
        assert_eq!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                .unwrap()
                .len(),
            1,
            "{read}"
        );
    }
    let owner_source = "fn reader() { let _ = h.get(CONTENT_LENGTH); }";
    assert!(
        content_length_direct_read_violations(
            "qpx-core/src/http_content_length/mod.rs",
            owner_source,
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        content_length_direct_read_violations(
            "qpx-core/src/http_content_length_extra.rs",
            owner_source
        )
        .unwrap()
        .len()
            == 1
    );
    assert!(content_length_direct_read_violations("qpx-http/src/codec.rs", "fn {").is_err());
}

#[test]
fn content_length_backstop_ignores_dynamic_and_unrelated_keys() {
    for key in [
        "name",
        "compute_header_name()",
        r#"http::HeaderName::from_static(runtime_str)"#,
        r#""content-type""#,
        r#"b"content-length-extra""#,
        r#"http::HeaderName::from_static("content-type").unwrap()"#,
    ] {
        let source = format!("fn reader() {{ let _ = h.get({key}); }}");
        assert!(
            content_length_direct_read_violations("qpx-http/src/codec.rs", &source)
                .unwrap()
                .is_empty(),
            "{key}"
        );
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
    let error = workspace_member_crates(&root).expect_err("a missing directory must fail closed");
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
fn duplicate_helper_gate_scopes_definitions() {
    let cases = [
        (
            "all functions, any visibility or async",
            DuplicateHelperScope::AllFunctions,
            "fn spawn_qpxd() {}\nasync fn spawn_qpxd() {}\npub fn spawn_qpxd() {}\npub async fn spawn_qpxd() {}\npub(crate) fn spawn_qpxd() {}\npub(crate) async fn spawn_qpxd() {}",
            &["spawn_qpxd"; 6][..],
        ),
        (
            "call is not a definition",
            DuplicateHelperScope::AllFunctions,
            "fn unrelated() { let _ = spawn_qpxd(); }",
            &[],
        ),
        (
            "cfg(test) module in src",
            DuplicateHelperScope::CfgTestOnly,
            "#[cfg(test)]\nmod tests { fn spawn_qpxd() {}\nasync fn wait_for_qpxd() {} }\nmod production { fn spawn_qpxd() {} }",
            &["spawn_qpxd", "wait_for_qpxd"],
        ),
        (
            "cfg(test) function in src",
            DuplicateHelperScope::CfgTestOnly,
            "#[cfg(test)]\nfn spawn_qpxd() {}\nfn wait_for_qpxd() {}",
            &["spawn_qpxd"],
        ),
        (
            "non-test src module",
            DuplicateHelperScope::CfgTestOnly,
            "mod production { pub(crate) async fn spawn_qpxd() {} }",
            &[],
        ),
    ];
    for (name, scope, source, expected) in cases {
        let syntax = syn::parse_file(source).expect("test source should parse");
        let actual = duplicate_helper_definitions(&syntax, TEST_HELPERS, scope);
        let expected: Vec<&str> = expected.to_vec();
        assert_eq!(actual, expected, "{name}");
    }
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
    let path = Path::new("metrics.rs");
    // Keep this table independent of METRIC_CARDINALITY_FORBIDDEN_LABELS:
    // dropping a label from the policy must fail here instead of silently
    // shrinking the test with it.
    let forbidden = [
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
    assert_eq!(METRIC_CARDINALITY_FORBIDDEN_LABELS, forbidden.as_slice());
    for label in forbidden {
        assert_eq!(
            metric_cardinality_policy_violations_for_file(
                path,
                &format!("match label {{ \"{label}\" => value }}"),
            ),
            [format!("metrics.rs uses forbidden metric label {label}")],
            "{label}"
        );
    }
    assert!(
        metric_cardinality_policy_violations_for_file(
            path,
            r#"
                match label {
                    "route" => allowed,
                    "listener" => a,
                    "protocol" => c,
                    "stage" => d,
                }
                "grpc_method" // documentation alone is ignored
                "#,
        )
        .is_empty()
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
    assert!(secure_file_write_boundary_violations(secure_file, tls_ca, acme, shm, qpxr).is_empty());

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
        "#;
    let release =
        normalize_workflow_line_endings(include_str!("../../../.github/workflows/release.yml"));
    let preflight = normalize_workflow_line_endings(include_str!(
        "../../../.github/workflows/release-preflight.yml"
    ));
    let violations = ci_acceptance_violations(ci, &release, &preflight);
    assert!(violations.is_empty(), "{violations:#?}");
    let actual_ci =
        normalize_workflow_line_endings(include_str!("../../../.github/workflows/ci.yml"));
    let actual_violations = ci_preflight_dispatch_violations(&actual_ci);
    assert!(actual_violations.is_empty(), "{actual_violations:#?}");
    let unguarded_ci = ci.replacen(
        "if: github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true",
        "if: true",
        1,
    );
    assert!(
        ci_acceptance_violations(&unguarded_ci, &release, &preflight).contains(
            &"ci.yml job fmt must skip when release-target-preflight-only is selected".to_string()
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
        ci_acceptance_violations(ci, &release, &wrong_preflight_runner).contains(
            &"release-preflight.yml must build exactly the six release targets on their matrix runners"
                .to_string()
        )
    );
    assert_eq!(
        ci_acceptance_violations(
            "cargo fmt --all -- --check",
            "softprops/action-gh-release@v3",
            "",
        ),
        [
            "ci.yml workflow_dispatch must expose release_target_preflight_only as an opt-in boolean defaulting to false",
            "ci.yml is missing its jobs section",
            "release-preflight.yml must be reusable-only with no workflow_dispatch trigger",
            "release-preflight.yml must expose a toolchain input defaulting to stable",
            "release-preflight.yml must be read-only and must not publish or attest",
            "release-preflight.yml must only run the target matrix and the native ARM64 smoke",
            "release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher",
        ]
    );
}

#[test]
fn release_workflow_requires_complete_staging_before_a_single_tag_publish() {
    let release =
        normalize_workflow_line_endings(include_str!("../../../.github/workflows/release.yml"));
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
            "all six release targets",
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
            "stage each archive and sidecar",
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
            "run: python ./scripts/release_archive.py verify-set release-assets",
            "run: 'true'",
            "verify the merged assets",
        ),
        (
            "          - target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n          - target: aarch64-apple-darwin",
            "          - target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n            extra: true\n          - target: aarch64-apple-darwin",
            "must smoke the five exact staged non-ARM64 archives",
        ),
        (
            "tool: cargo-about",
            "uses: softprops/action-gh-release@v3",
            "publishing them once",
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
    assert!(release_workflow_violations(&wrong_smoke_runner).contains(
        &"release.yml must smoke the exact staged ARM64 archive on ubuntu-24.04-arm".to_string()
    ));
    let build_without_shared_gate = release.replace(
        "    needs: tag_preconditions\n",
        "    needs: unrelated_job\n",
    );
    assert!(
        release_workflow_violations(&build_without_shared_gate)
            .contains(&"release.yml target builds must depend on the shared tag gate".to_string())
    );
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
    let tagged_with_extra_matrix_key = release.replace(
        "    name: smoke tagged archive (${{ matrix.target }})\n    needs: build\n    runs-on: ${{ matrix.os }}\n    strategy:\n      fail-fast: false\n      matrix:\n        include:",
        "    name: smoke tagged archive (${{ matrix.target }})\n    needs: build\n    runs-on: ${{ matrix.os }}\n    strategy:\n      fail-fast: false\n      matrix:\n        extra: true\n        include:",
    );
    assert!(release.contains(
        "    name: smoke tagged archive (${{ matrix.target }})\n    needs: build\n    runs-on: ${{ matrix.os }}"
    ));
    assert!(
        release_workflow_violations(&tagged_with_extra_matrix_key).contains(
            &"release.yml must smoke the five exact staged non-ARM64 archives on native runners"
                .to_string()
        )
    );
}

#[test]
fn preflight_workflow_preserves_shell_only_contracts() {
    let preflight = normalize_workflow_line_endings(include_str!(
        "../../../.github/workflows/release-preflight.yml"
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
            "QPXD_SAMPLE_NATIVE_FEATURES: auth-basic",
            "QPXD_SAMPLE_NATIVE_FEATURES: auth-digest,auth-ldap",
            "alternate qpxd feature variant",
        ),
    ] {
        assert!(
            preflight.contains(original),
            "stale preflight mutation: {original}"
        );
        let violations = preflight_workflow_violations(&preflight.replace(original, replacement));
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains(expected)),
            "{replacement}: expected {expected:?}, got {violations:?}",
        );
    }
    let toolchain_fields_elsewhere = preflight
        .replacen("        type: string\n", "        type: number\n", 1)
        .replacen(
            "permissions:\n  contents: read",
            "unrelated:\n  type: string\n  default: stable\npermissions:\n  contents: read",
            1,
        );
    assert!(
        preflight_workflow_violations(&toolchain_fields_elsewhere).contains(
            &"release-preflight.yml must expose a toolchain input defaulting to stable".to_string()
        )
    );
    let with_gated_job = preflight.replace(
        "  release_target_preflight:\n    name:",
        "  release_target_preflight:\n    if: always()\n    name:",
    );
    assert!(
        preflight_workflow_violations(&with_gated_job)
            .contains(&"release-preflight.yml neither job may skip or ignore failures".to_string())
    );
    let with_extra_matrix_field = preflight.replace(
        "- target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n            use_cross: true\n            smoke: true",
        "- target: x86_64-unknown-linux-musl\n            os: ubuntu-latest\n            use_cross: true\n            smoke: true\n            extra: true",
    );
    assert!(preflight_workflow_violations(&with_extra_matrix_field).contains(
        &"release-preflight.yml must build exactly the six release targets on their matrix runners"
            .to_string()
    ));
    let without_alternate = preflight.replace(
        "      - name: build alternate qpxd feature variant (no warnings)",
        "      - name: removed alternate variant",
    );
    assert!(
        preflight_workflow_violations(&without_alternate).contains(
            &"release-preflight.yml must build the alternate qpxd feature variant without warnings"
                .to_string()
        )
    );
    let with_job_permissions = preflight.replace(
        "  release_target_preflight:\n    name:",
        "  release_target_preflight:\n    permissions:\n      contents: write\n    name:",
    );
    assert!(
        preflight_workflow_violations(&with_job_permissions).contains(
            &"release-preflight.yml must be read-only and must not publish or attest".to_string()
        )
    );
}

#[test]
fn workflow_gates_accept_crlf_line_endings() {
    let ci = include_str!("../../../.github/workflows/ci.yml");
    let release = include_str!("../../../.github/workflows/release.yml");
    let preflight = include_str!("../../../.github/workflows/release-preflight.yml");
    let with_crlf = |workflow: &str| workflow.replace("\r\n", "\n").replace('\n', "\r\n");

    assert!(ci_preflight_dispatch_violations(&with_crlf(ci)).is_empty());
    assert!(release_workflow_violations(&with_crlf(release)).is_empty());
    assert!(preflight_workflow_violations(&with_crlf(preflight)).is_empty());
}

#[test]
fn ci_preflight_dispatch_requires_unique_unconditional_reusable_preflight() {
    let ci = normalize_workflow_line_endings(include_str!("../../../.github/workflows/ci.yml"));
    assert_eq!(ci_preflight_dispatch_violations(&ci), Vec::<String>::new());
    let cancellation_does_not_guard_dispatch = ci.replace(
        "if: ${{ !cancelled() && (github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true) }}",
        "if: ${{ !cancelled() || (github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true) }}",
    );
    assert!(
        ci_preflight_dispatch_violations(&cancellation_does_not_guard_dispatch)
            .iter()
            .any(|violation| violation.contains(
                "ci.yml job external_h3_interop must skip when release-target-preflight-only is selected"
            ))
    );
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

    let without_boolean_type = ci.replacen("        type: boolean\n", "        type: string\n", 1);
    assert!(
        ci_preflight_dispatch_violations(&without_boolean_type)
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
        check_crate qpx-observability {hash}\n\
        check_crate qpx-core {hash} # pinned comment\n"
    );
    assert!(public_api_snapshot_script_violations(&variable_good).is_empty());

    let bad = format!(
        "\
        check_crate qpx-core {hash}\n\
        check_crate qpx-auth short\n\
        check_crate qpx-h3\n\
        check_crate qpx-acme {hash} extra\n\
        check_crate qpx-core {hash} || true\n\
        check_crate qpx-extra {hash}\n"
    );
    assert_eq!(
        public_api_snapshot_script_violations(&bad),
        [
            "check_crate qpx-auth expected hash must be 64 hex chars",
            "check_crate qpx-acme has unexpected trailing token: extra",
            "check_crate qpx-core has unexpected trailing token: ||",
            "missing public API snapshot for qpx-h3",
            "missing public API snapshot for qpx-observability",
            "unexpected public API snapshot for qpx-extra",
        ]
    );

    // A computed fingerprint would keep passing CI while the pin is gone.
    let variable_bad = format!(
        "\
        qpx_core_api_hash=$(compute_hash)\n\
        check_crate qpx-core \"$qpx_core_api_hash\"\n\
        check_crate qpx-auth {hash}\n\
        check_crate qpx-h3 {hash}\n\
        check_crate qpx-acme {hash}\n\
        check_crate qpx-observability {hash}\n"
    );
    assert_eq!(
        public_api_snapshot_script_violations(&variable_bad),
        ["check_crate qpx-core expected hash must be 64 hex chars"]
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
fn secret_zeroize_gate_requires_signing_keys_and_local_password_digest_zeroization() {
    let signature = r#"
            use zeroize::Zeroizing;
            type ProtectedKey = Zeroizing<Vec<u8>>;
            enum CompiledSignature {
                HmacSha256 { secret: ProtectedKey },
                Ed25519 { pkcs8: ProtectedKey },
            }
            fn load() {
                let secret = Zeroizing::new(std::env::var("K").unwrap().into_bytes());
                let encoded_key = Zeroizing::new(std::env::var("P").unwrap());
                let pkcs8 = Zeroizing::new(BASE64.decode(encoded_key.as_bytes()).unwrap());
                let _ = Ok(pkcs8);
            }
        "#;
    let local = r#"
            use zeroize::Zeroize;
            struct LocalPasswordDigest([u8; 32]);
            impl Drop for LocalPasswordDigest {
                fn drop(&mut self) { self.0.zeroize(); }
            }
        "#;
    assert!(secret_zeroize_boundary_violations(signature, local).is_empty());

    assert_eq!(
        secret_zeroize_boundary_violations("", ""),
        [
            "type ProtectedKey = Zeroizing<Vec<u8>>;",
            "secret: ProtectedKey",
            "pkcs8: ProtectedKey",
            "let secret = Zeroizing::new(",
            ".into_bytes()",
            "let encoded_key = Zeroizing::new(",
            "decode(encoded_key.as_bytes())",
            "let pkcs8 = Zeroizing::new(",
            "impl Drop for LocalPasswordDigest",
            "self.0.zeroize();",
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
fn library_anyhow_gate_classifies_public_surface() {
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "public result alias",
            "pub type BadAlias<T> = anyhow::Result<T>;",
            &["test.rs: pub type BadAlias"],
        ),
        (
            "imported public result alias",
            "use anyhow::Result;\npub type BadAlias<T> = Result<T>;",
            &["test.rs: pub type BadAlias"],
        ),
        (
            "public anyhow error alias",
            "pub type Bad = anyhow::Error;",
            &["test.rs: pub type Bad"],
        ),
        (
            "public anyhow reexport",
            "pub use anyhow::{Error, Result};",
            &[
                "test.rs: pub use anyhow::Result",
                "test.rs: pub use anyhow::Error",
            ],
        ),
        (
            "public result with anyhow error",
            "pub fn bad() -> std::result::Result<(), anyhow::Error> { Ok(()) }",
            &["test.rs: pub fn bad"],
        ),
        (
            "public trait method",
            "pub trait Bad { fn bad(&self) -> anyhow::Result<()>; }",
            &["test.rs: pub trait method bad"],
        ),
        (
            "public trait associated type",
            "pub trait Bad { type Error = anyhow::Error; }",
            &["test.rs: pub trait associated type Error"],
        ),
        (
            "inline public module item",
            "pub mod api { pub fn bad() -> anyhow::Result<()> { Ok(()) } }",
            &["test.rs: pub fn api::bad"],
        ),
        (
            "inline public module reexport",
            "pub mod api { pub use anyhow::Error; }",
            &["test.rs: pub use api::anyhow::Error"],
        ),
        (
            "inline private module item",
            "mod internal { pub fn bad() -> anyhow::Result<()> { Ok(()) } }",
            &[],
        ),
        (
            "public struct field",
            "pub struct Bad { pub error: Option<anyhow::Error> }",
            &["test.rs: pub struct field Bad::error"],
        ),
        (
            "private struct field",
            "pub struct Wrapper { error: anyhow::Error }",
            &[],
        ),
        (
            "public enum variant",
            "pub enum Bad { Backend(anyhow::Error) }",
            &["test.rs: pub enum variant Bad::Backend::0"],
        ),
        (
            "crate-specific error type",
            "pub enum LocalError { Backend(#[from] anyhow::Error) }\npub type LocalResult<T> = std::result::Result<T, LocalError>;\npub fn ok() -> LocalResult<()> { Ok(()) }",
            &[],
        ),
    ];
    for (name, source, expected) in cases {
        let actual = public_anyhow_violations(source);
        let expected: Vec<String> = expected.iter().map(|entry| entry.to_string()).collect();
        assert_eq!(actual, expected, "{name}");
    }
}
