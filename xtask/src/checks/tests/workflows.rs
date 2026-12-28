use super::*;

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
        normalize_workflow_line_endings(include_str!("../../../../.github/workflows/release.yml"));
    let preflight = normalize_workflow_line_endings(include_str!(
        "../../../../.github/workflows/release-preflight.yml"
    ));
    let violations = ci_acceptance_violations(ci, &release, &preflight);
    assert!(violations.is_empty(), "{violations:#?}");
    let actual_ci =
        normalize_workflow_line_endings(include_str!("../../../../.github/workflows/ci.yml"));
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
            "release-preflight.yml must run the archive matrix, independent alternate-feature matrix, and native ARM64 smoke",
            "release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher",
        ]
    );
}

#[test]
fn release_workflow_requires_complete_staging_before_a_single_tag_publish() {
    let release =
        normalize_workflow_line_endings(include_str!("../../../../.github/workflows/release.yml"));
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
        "../../../../.github/workflows/release-preflight.yml"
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
    let archive_condition = "    if: ${{ github.event_name == 'workflow_dispatch' || (github.event_name != 'release' && !startsWith(github.ref, 'refs/tags/')) }}";
    let with_gated_job = preflight.replace(archive_condition, "    if: always()");
    assert!(
        preflight_workflow_violations(&with_gated_job)
            .contains(&"release-preflight.yml may skip archives only on tags/releases; alternate features must always run and failures must remain fatal".to_string())
    );
    let without_archive_condition = preflight.replace(&format!("{archive_condition}\n"), "");
    assert!(
        preflight_workflow_violations(&without_archive_condition).contains(
            &"release-preflight.yml may skip archives only on tags/releases; alternate features must always run and failures must remain fatal".to_string()
        )
    );
    let alternate_with_skip = preflight.replace(
        "  release_alternate_feature_preflight:\n    name:",
        "  release_alternate_feature_preflight:\n    if: false\n    name:",
    );
    assert!(
        preflight_workflow_violations(&alternate_with_skip).contains(
            &"release-preflight.yml may skip archives only on tags/releases; alternate features must always run and failures must remain fatal".to_string()
        )
    );
    let alternate_depends_on_archive = preflight.replace(
        "  release_alternate_feature_preflight:\n    name:",
        "  release_alternate_feature_preflight:\n    needs: release_target_preflight\n    name:",
    );
    assert!(
        preflight_workflow_violations(&alternate_depends_on_archive).contains(
            &"release-preflight.yml may skip archives only on tags/releases; alternate features must always run and failures must remain fatal".to_string()
        )
    );
    let alternate_ignores_failure = preflight.replace(
        "  release_alternate_feature_preflight:\n    name:",
        "  release_alternate_feature_preflight:\n    continue-on-error: true\n    name:",
    );
    assert!(
        preflight_workflow_violations(&alternate_ignores_failure).contains(
            &"release-preflight.yml may skip archives only on tags/releases; alternate features must always run and failures must remain fatal".to_string()
        )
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
            &"release-preflight.yml must build the alternate qpxd feature variant on ARM64 macOS and Windows without warnings"
                .to_string()
        )
    );
    let with_job_permissions = preflight.replace(
        "    name: release preflight (${{ matrix.target }})",
        "    permissions:\n      contents: write\n    name: release preflight (${{ matrix.target }})",
    );
    assert!(
        preflight_workflow_violations(&with_job_permissions).contains(
            &"release-preflight.yml must be read-only and must not publish or attest".to_string()
        )
    );
}

#[test]
fn workflow_gates_accept_crlf_line_endings() {
    let ci = include_str!("../../../../.github/workflows/ci.yml");
    let release = include_str!("../../../../.github/workflows/release.yml");
    let preflight = include_str!("../../../../.github/workflows/release-preflight.yml");
    let with_crlf = |workflow: &str| workflow.replace("\r\n", "\n").replace('\n', "\r\n");

    assert!(ci_preflight_dispatch_violations(&with_crlf(ci)).is_empty());
    assert!(release_workflow_violations(&with_crlf(release)).is_empty());
    assert!(preflight_workflow_violations(&with_crlf(preflight)).is_empty());
}

#[test]
fn ci_preflight_dispatch_requires_unique_unconditional_reusable_preflight() {
    let ci = normalize_workflow_line_endings(include_str!("../../../../.github/workflows/ci.yml"));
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
