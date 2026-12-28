use super::*;

pub(crate) fn check_ci_acceptance_gates(root: &Path) -> Result<()> {
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml"))?;
    let release = fs::read_to_string(root.join(".github/workflows/release.yml"))?;
    let preflight = fs::read_to_string(root.join(".github/workflows/release-preflight.yml"))?;
    let violations = ci_acceptance_violations(&ci, &release, &preflight);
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

pub(crate) const PLAN_P3_FUZZ_TARGETS: &[&str] = &[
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

pub(crate) fn security_qa_fuzz_target_violations(security_workflow: &str) -> Vec<String> {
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

pub(crate) fn public_api_snapshot_script_violations(content: &str) -> Vec<String> {
    let expected = [
        "qpx-core",
        "qpx-auth",
        "qpx-h3",
        "qpx-acme",
        "qpx-observability",
    ];
    let mut violations = Vec::new();
    let mut seen = BTreeSet::new();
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
            continue;
        };
        if !is_sha256_hex(hash) && !is_valid_public_api_hash_var(hash, &hash_vars) {
            violations.push(format!(
                "check_crate {crate_name} expected hash must be 64 hex chars"
            ));
        }
        // Only a trailing comment may follow the hash: a shell operator there
        // (`|| true`, `;`, a redirect) would let the pin fail open while this
        // meta-check stays green.
        match parts.next() {
            None | Some("#") => {}
            Some(extra) => violations.push(format!(
                "check_crate {crate_name} has unexpected trailing token: {extra}"
            )),
        }
        seen.insert(crate_name.to_string());
    }
    for crate_name in expected {
        if !seen.contains(crate_name) {
            violations.push(format!("missing public API snapshot for {crate_name}"));
        }
    }
    for crate_name in &seen {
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

/// The lines nested under the first line equal to `header`, independent of the
/// surrounding indentation, ending before the next non-blank line at the same
/// or lower indentation.
fn block<'a>(content: &'a str, header: &str) -> Option<&'a str> {
    let header = header.trim();
    let mut offset = 0;
    let mut body = None;
    for line in content.split_inclusive('\n') {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        match body {
            None if trimmed == header => body = Some((offset + line.len(), indent)),
            Some((start, header_indent)) if !trimmed.is_empty() && indent <= header_indent => {
                return Some(&content[start..offset]);
            }
            _ => {}
        }
        offset += line.len();
    }
    body.map(|(start, _)| &content[start..])
}

/// Trimmed non-empty lines of a block, sorted so assertions ignore order and
/// indentation while still pinning the exact content.
fn block_lines(content: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    lines.sort_unstable();
    lines
}

fn ci_gate_results_fail_on_unsuccessful_needs(gate: &str) -> bool {
    let Some(step) = block(gate, "- name: require every HTTP RFC gate") else {
        return false;
    };
    [
        "NEEDS_CONTEXT: ${{ toJSON(needs) }}",
        "value.get(\"result\") != \"success\"",
        "sys.exit(1 if failed else 0)",
    ]
    .iter()
    .all(|required| step.contains(required))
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

pub(crate) fn normalize_workflow_line_endings(workflow: &str) -> String {
    workflow.replace("\r\n", "\n")
}

pub(crate) fn ci_preflight_dispatch_violations(ci: &str) -> Vec<String> {
    let normalized = normalize_workflow_line_endings(ci);
    let ci = normalized.as_str();
    let mut violations = Vec::new();
    let dispatch = ci
        .split("permissions:")
        .next()
        .unwrap_or(ci)
        .split("workflow_dispatch:")
        .nth(1)
        .unwrap_or("");
    let preflight_only = block(dispatch, "release_target_preflight_only:").unwrap_or_default();
    if !["type: boolean", "default: false"]
        .iter()
        .all(|field| preflight_only.lines().any(|line| line.trim() == *field))
    {
        violations.push(
            "ci.yml workflow_dispatch must expose release_target_preflight_only as an opt-in boolean defaulting to false".to_string(),
        );
    }

    let Some(jobs) = block(ci, "jobs:") else {
        violations.push("ci.yml is missing its jobs section".to_string());
        return violations;
    };
    let job_indent = jobs
        .lines()
        .find(|line| !line.trim().is_empty())
        .map_or(2, |line| line.len() - line.trim_start().len());
    let dispatch_guard =
        "github.event_name != 'workflow_dispatch' || inputs.release_target_preflight_only != true";
    let is_dispatch_guard = |line: &str| {
        line == format!("if: {dispatch_guard}")
            || line == format!("if: always() && ({dispatch_guard})")
            || line == format!("if: ${{{{ !cancelled() && ({dispatch_guard}) }}}}")
    };
    let mut jobs_seen = Vec::<(String, bool)>::new();
    let mut saw_inline_arm64 = false;
    let mut release_gate_name_is_scoped = false;
    let mut gate_needs = [false; 4];
    for line in jobs.lines() {
        let indent = line.len() - line.trim_start().len();
        let content = line.trim();
        if content.is_empty() {
            continue;
        }
        if indent == job_indent && content.ends_with(':') {
            let job = content.trim_end_matches(':');
            saw_inline_arm64 |= job == "release_target_preflight_arm64_smoke";
            jobs_seen.push((job.to_string(), false));
            continue;
        }
        let Some((job, guarded)) = jobs_seen.last_mut() else {
            continue;
        };
        if indent == job_indent + 2
            && content.starts_with("if:")
            && job != "release_target_preflight"
            && job != "release_target_preflight_arm64_smoke"
        {
            *guarded |= is_dispatch_guard(content);
        }
        if job == "http_rfc_compliance" {
            release_gate_name_is_scoped |= content
                == "name: ${{ inputs.release_target_preflight_only == true && 'Archive preflight only (not release gate)' || 'HTTP RFC compliance release gate' }}";
            for (index, dependency) in [
                "- perf_audit_qpx",
                "- perf_audit_proxy",
                "- perf_audit_protocol",
                "- release_target_preflight",
            ]
            .iter()
            .enumerate()
            {
                gate_needs[index] |= content == *dependency;
            }
        }
    }

    if saw_inline_arm64 {
        violations.push(
            "CI must call the reusable preflight unconditionally, with no inline ARM64 job"
                .to_string(),
        );
    }
    for (job, guarded) in jobs_seen {
        if job != "release_target_preflight" && !guarded {
            violations.push(format!(
                "ci.yml job {job} must skip when release-target-preflight-only is selected"
            ));
        }
    }
    let preflight_job = block(ci, "release_target_preflight:").unwrap_or_default();
    if block_lines(preflight_job) != ["uses: ./.github/workflows/release-preflight.yml"] {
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
    let gate = block(ci, "http_rfc_compliance:").unwrap_or_default();
    if !gate_needs.into_iter().all(|dependency| dependency)
        || !gate
            .lines()
            .any(|line| line.trim() == format!("if: always() && ({dispatch_guard})"))
        || !ci_gate_results_fail_on_unsuccessful_needs(gate)
    {
        violations.push(
            "ci.yml HTTP RFC gate must require all performance audits and the reusable preflight result"
                .to_string(),
        );
    }
    violations
}

fn release_steps_in_order(job: &str, required: &[&[&str]]) -> bool {
    let mut steps = job.split("\n      - ").skip(1);
    required.iter().all(|fields| {
        steps.any(|step| {
            let lines = block_lines(step);
            fields.iter().all(|field| lines.contains(field))
                && !step.lines().any(|line| {
                    line.starts_with("        if:")
                        || line.starts_with("        continue-on-error:")
                })
        })
    })
}

pub(crate) fn release_workflow_violations(release: &str) -> Vec<String> {
    let normalized = normalize_workflow_line_endings(release);
    let release = normalized.as_str();
    let mut violations = Vec::new();
    let jobs = block(release, "jobs:").unwrap_or_default();
    let (
        Some(caller),
        Some(tag_gate),
        Some(build),
        Some(smoke_arm64),
        Some(smoke_tagged),
        Some(publish),
    ) = (
        block(jobs, "  preflight:"),
        block(jobs, "  tag_preconditions:"),
        block(jobs, "  build:"),
        block(jobs, "  smoke_arm64:"),
        block(jobs, "  smoke_tagged_archives:"),
        block(jobs, "  publish:"),
    )
    else {
        return vec![
            "release.yml must have a shared tag gate, matrix build, native archive smokes, and publisher"
                .to_string(),
        ];
    };
    if !caller.contains(
        "if: github.event_name == 'workflow_dispatch' && !startsWith(github.ref, 'refs/tags/')",
    ) || !caller.contains("uses: ./.github/workflows/release-preflight.yml")
        || !caller
            .lines()
            .any(|line| line.contains("toolchain:") && line.contains("1.97"))
        || block(caller, "    permissions:").map(str::trim_end) != Some("      contents: read")
    {
        violations.push(
            "release.yml manual dispatch must call the reusable preflight with Rust 1.97"
                .to_string(),
        );
    }
    let tag_condition = "    if: startsWith(github.ref, 'refs/tags/')";
    if !tag_gate.lines().any(|line| line == tag_condition)
        || !build.lines().any(|line| line == tag_condition)
        || !smoke_arm64.lines().any(|line| line == tag_condition)
        || !smoke_tagged.lines().any(|line| line == tag_condition)
    {
        violations.push(
            "release.yml tag preconditions, builds, and archive smokes must be tag-only"
                .to_string(),
        );
    }
    if block(tag_gate, "    permissions:").map(str::trim_end)
        != Some("      contents: read\n      checks: read")
        || !release_steps_in_order(
            tag_gate,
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
        || !missing_needles(
            tag_gate,
            &[
                "git merge-base --is-ancestor HEAD origin/main",
                "check_name='HTTP RFC compliance release gate'",
                "completed/success",
            ],
        )
        .is_empty()
    {
        violations.push(
            "release.yml tag gate must run with minimal read permissions and preserve the ancestry/RFC checks once before builds"
                .to_string(),
        );
    }
    if !build
        .lines()
        .any(|line| line == "    needs: tag_preconditions")
    {
        violations.push("release.yml target builds must depend on the shared tag gate".to_string());
    }
    if !missing_needles(release, &["workflow_dispatch:", "tags:", "v*"]).is_empty()
        || !build.contains("dtolnay/rust-toolchain@1.97")
    {
        violations.push("release.yml missing release trigger or build configuration".to_string());
    }
    const RELEASE_MATRIX: &str = "\
include:
- target: x86_64-unknown-linux-gnu
  os: ubuntu-latest
  use_cross: false
  smoke: true
- target: x86_64-unknown-linux-musl
  os: ubuntu-latest
  use_cross: true
  smoke: false
- target: aarch64-unknown-linux-musl
  os: ubuntu-latest
  use_cross: true
  smoke: false
- target: aarch64-apple-darwin
  os: macos-15
  use_cross: false
  smoke: false
- target: x86_64-apple-darwin
  os: macos-15-intel
  use_cross: false
  smoke: false
- target: x86_64-pc-windows-msvc
  os: windows-2022
  use_cross: false
  smoke: false
";
    let matrix = block(build, "      matrix:").unwrap_or_default();
    if block_lines(matrix) != block_lines(RELEASE_MATRIX) {
        violations.push("release.yml build must stage all six release targets".to_string());
    }
    if !smoke_arm64.contains("needs: build")
        || !smoke_arm64.contains("runs-on: ubuntu-24.04-arm")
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
    const TAGGED_SMOKE_MATRIX: &str = "\
include:
- target: x86_64-unknown-linux-musl
  os: ubuntu-latest
- target: aarch64-apple-darwin
  os: macos-15
- target: x86_64-apple-darwin
  os: macos-15-intel
- target: x86_64-pc-windows-msvc
  os: windows-2022
- target: x86_64-unknown-linux-gnu
  os: ubuntu-latest
";
    let tagged_matrix = block(smoke_tagged, "      matrix:").unwrap_or_default();
    if block_lines(tagged_matrix) != block_lines(TAGGED_SMOKE_MATRIX)
        || !smoke_tagged.contains("needs: build")
        || !smoke_tagged.contains("runs-on: ${{ matrix.os }}")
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
    {
        violations.push(
            "release.yml must smoke the five exact staged non-ARM64 archives on native runners"
                .to_string(),
        );
    }
    if !release.lines().any(|line| line == "permissions: {}")
        || block(build, "    permissions:").map(str::trim_end) != Some("      contents: read")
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
        || block(publish, "    permissions:").map(str::trim_end)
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

pub(crate) fn preflight_workflow_violations(preflight: &str) -> Vec<String> {
    let normalized = normalize_workflow_line_endings(preflight);
    let preflight = normalized.as_str();
    let mut violations = Vec::new();
    let on = block(preflight, "on:").unwrap_or_default();
    if !on.contains("workflow_call:") || on.contains("workflow_dispatch:") {
        violations.push(
            "release-preflight.yml must be reusable-only with no workflow_dispatch trigger"
                .to_string(),
        );
    }
    let workflow_call = block(on, "  workflow_call:").unwrap_or_default();
    let inputs = block(workflow_call, "    inputs:").unwrap_or_default();
    let toolchain = block(inputs, "      toolchain:").unwrap_or_default();
    let toolchain_lines = block_lines(toolchain);
    if !["type: string", "default: stable"]
        .iter()
        .all(|field| toolchain_lines.contains(field))
        || !preflight.contains("toolchain: ${{ inputs.toolchain }}")
        || !preflight.contains("dtolnay/rust-toolchain@stable")
    {
        violations.push(
            "release-preflight.yml must expose a toolchain input defaulting to stable".to_string(),
        );
    }
    if block(preflight, "permissions:").map(str::trim_end) != Some("  contents: read") {
        violations.push(
            "release-preflight.yml must be read-only and must not publish or attest".to_string(),
        );
    }
    let jobs = block(preflight, "jobs:").unwrap_or_default();
    let (Some(build), Some(alternate), Some(smoke)) = (
        block(jobs, "  release_target_preflight:"),
        block(jobs, "  release_alternate_feature_preflight:"),
        block(jobs, "  release_target_preflight_arm64_smoke:"),
    ) else {
        violations.push(
            "release-preflight.yml must run the archive matrix, independent alternate-feature matrix, and native ARM64 smoke"
                .to_string(),
        );
        return violations;
    };
    const ARCHIVE_PREFLIGHT_IF: &str = "    if: ${{ github.event_name == 'workflow_dispatch' || (github.event_name != 'release' && !startsWith(github.ref, 'refs/tags/')) }}";
    let build_conditions: Vec<&str> = build
        .lines()
        .filter(|line| line.starts_with("    if:"))
        .collect();
    let build_condition_is_exact =
        build_conditions.len() == 1 && build_conditions[0] == ARCHIVE_PREFLIGHT_IF;
    let other_jobs_skip_or_ignore = [alternate, smoke].iter().any(|job| {
        job.lines()
            .any(|line| line.starts_with("    if:") || line.starts_with("    continue-on-error:"))
    });
    let alternate_depends_on_archives =
        alternate.lines().any(|line| line.starts_with("    needs:"));
    let build_ignores_failure = build
        .lines()
        .any(|line| line.starts_with("    continue-on-error:"));
    if !build_condition_is_exact
        || other_jobs_skip_or_ignore
        || alternate_depends_on_archives
        || build_ignores_failure
    {
        violations.push(
            "release-preflight.yml may skip archives only on tags/releases; alternate features must always run and failures must remain fatal"
                .to_string(),
        );
    }
    const PREFLIGHT_MATRIX: &str = "\
include:
- target: x86_64-unknown-linux-gnu
  os: ubuntu-latest
  use_cross: false
  smoke: true
- target: x86_64-unknown-linux-musl
  os: ubuntu-latest
  use_cross: true
  smoke: true
- target: aarch64-unknown-linux-musl
  os: ubuntu-latest
  use_cross: true
  smoke: false
- target: aarch64-apple-darwin
  os: macos-15
  use_cross: false
  smoke: true
- target: x86_64-apple-darwin
  os: macos-15-intel
  use_cross: false
  smoke: true
- target: x86_64-pc-windows-msvc
  os: windows-2022
  use_cross: false
  smoke: true
";
    let matrix = block(build, "      matrix:").unwrap_or_default();
    if block_lines(matrix) != block_lines(PREFLIGHT_MATRIX)
        || !build.contains("    runs-on: ${{ matrix.os }}")
    {
        violations.push(
            "release-preflight.yml must build exactly the six release targets on their matrix runners"
                .to_string(),
        );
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
    let verify = block(build, "      - name: Verify packaged release").unwrap_or_default();
    let verify_run = block(verify, "        run: |").unwrap_or_default();
    if !verify_preflight_branches_in_order(verify_run) {
        violations.push(
            "release-preflight.yml must smoke four archives inline and verify the fifth"
                .to_string(),
        );
    }
    if !release_steps_in_order(
        build,
        &[&[
            "uses: actions/upload-artifact@v7",
            "name: release-target-preflight-${{ matrix.target }}",
            "${{ env.ASSET }}",
            "${{ env.ASSET_SHA256 }}",
            "if-no-files-found: error",
        ]],
    ) || !smoke.contains("needs: release_target_preflight")
        || !smoke.contains("runs-on: ubuntu-24.04-arm")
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
    const ALTERNATE_MATRIX: &str = "\
include:
- target: aarch64-apple-darwin
  os: macos-15
- target: x86_64-pc-windows-msvc
  os: windows-2022
";
    let alternate_matrix = block(alternate, "      matrix:").unwrap_or_default();
    let alternate_build = block(
        alternate,
        "      - name: build alternate qpxd feature variant (no warnings)",
    )
    .unwrap_or_default();
    if block_lines(alternate_matrix) != block_lines(ALTERNATE_MATRIX)
        || !alternate.contains("    runs-on: ${{ matrix.os }}")
        || alternate_build.is_empty()
        || !alternate_build.contains("shell: bash")
        || !alternate_build.contains("RUSTFLAGS: \"-D warnings\"")
        || !alternate_build.contains("QPXD_SAMPLE_NATIVE_FEATURES: auth-basic")
        || !alternate_build.contains("run: cargo build -p qpxd --release --locked --target ${{ matrix.target }} --no-default-features --features \"${QPXD_SAMPLE_NATIVE_FEATURES}\"")
    {
        violations.push(
            "release-preflight.yml must build the alternate qpxd feature variant on ARM64 macOS and Windows without warnings"
                .to_string(),
        );
    }
    if !present_needles(
        preflight,
        &[
            "action-gh-release@",
            "actions/attest",
            "secrets.",
            "gh release",
            "gh attestation",
        ],
    )
    .is_empty()
        || jobs.contains("    permissions:")
    {
        violations.push(
            "release-preflight.yml must be read-only and must not publish or attest".to_string(),
        );
    }
    violations
}

pub(crate) fn ci_acceptance_violations(ci: &str, release: &str, preflight: &str) -> Vec<String> {
    let mut violations = ci_preflight_dispatch_violations(ci);
    violations.extend(preflight_workflow_violations(preflight));
    violations.extend(release_workflow_violations(release));
    violations
}
