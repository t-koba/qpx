#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

while IFS= read -r script; do
  bash -n "$script"
done < <(find scripts -type f -name '*.sh' -print)

require() {
  local file="$1"
  local needle="$2"
  if ! grep -Fq -- "$needle" "$file"; then
    echo "ci acceptance gate missing in ${file}: ${needle}" >&2
    exit 1
  fi
}

reject() {
  local file="$1"
  local needle="$2"
  if grep -Fq -- "$needle" "$file"; then
    echo "ci acceptance gate must not contain in ${file}: ${needle}" >&2
    exit 1
  fi
}

check_step_value() {
  local mode="$1"
  local file="$2"
  local step_name="$3"
  local needle="$4"
  python3 - "$mode" "$file" "$step_name" "$needle" <<'PY'
import sys

mode, path, step_name, needle = sys.argv[1:5]
lines = open(path, "r", encoding="utf-8").readlines()
marker = f"- name: {step_name}"
for index, line in enumerate(lines):
    if line.strip() != marker:
        continue
    indent = len(line) - len(line.lstrip())
    end = index + 1
    while end < len(lines):
        candidate = lines[end]
        candidate_indent = len(candidate) - len(candidate.lstrip())
        if candidate_indent == indent and candidate.strip().startswith("- name:"):
            break
        end += 1
    found = any(needle in candidate for candidate in lines[index:end])
    if mode == "require" and not found:
        raise SystemExit(
            f"{path}: step {step_name!r} is missing required value {needle!r}"
        )
    if mode == "reject" and found:
        raise SystemExit(
            f"{path}: step {step_name!r} contains forbidden value {needle!r}"
        )
    break
else:
    raise SystemExit(f"{path}: workflow step not found: {step_name}")
PY
}

reject_step_value() {
  check_step_value reject "$@"
}

require_step_value() {
  check_step_value require "$@"
}

require_performance_correctness_gate() {
  python3 - .github/workflows/ci.yml <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(encoding="utf-8")
expected = {
    "perf_audit_qpx": {"fmt", "audit", "http_rfc_all_features"},
    "perf_audit_proxy": {
        "fmt", "audit", "http_rfc_all_features",
        "perf_previous_release_binary", "perf_current_qpxd_binary",
    },
    "perf_audit_protocol": {
        "fmt", "audit", "http_rfc_all_features",
        "perf_previous_release_binary", "perf_current_qpxd_binary",
    },
}
for job, required in expected.items():
    match = re.search(
        rf"(?ms)^  {re.escape(job)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:|\Z)",
        text,
    )
    if not match:
        raise SystemExit(f"ci.yml: missing performance job {job}")
    needs = re.search(r"(?m)^    needs:\n((?:^      - [A-Za-z0-9_-]+\n)+)", match.group(1))
    if not needs:
        raise SystemExit(f"ci.yml: {job} has no needs gate")
    dependencies = set(re.findall(r"(?m)^      - ([A-Za-z0-9_-]+)$", needs.group(1)))
    missing = required - dependencies
    if missing:
        raise SystemExit(f"ci.yml: {job} is missing needs: {', '.join(sorted(missing))}")
    if "build_test" in dependencies:
        raise SystemExit(f"ci.yml: {job} must not wait for the full platform matrix")
PY
}

require_json_number_at_least() {
  local file="$1"
  local path="$2"
  local minimum="$3"
  python3 - "$file" "$path" "$minimum" <<'PY'
import json
import math
import sys

file_name, dotted_path, minimum_raw = sys.argv[1:4]
with open(file_name, "r", encoding="utf-8") as handle:
    value = json.load(handle)
for component in dotted_path.split("."):
    if not isinstance(value, dict) or component not in value:
        raise SystemExit(f"{file_name}: missing numeric objective {dotted_path}")
    value = value[component]
try:
    number = float(value)
    minimum = float(minimum_raw)
except (TypeError, ValueError):
    raise SystemExit(f"{file_name}: objective {dotted_path} is not numeric")
if not math.isfinite(number) or number < minimum:
    raise SystemExit(
        f"{file_name}: objective {dotted_path}={number} is below required {minimum}"
    )
PY
}

require_json_number_at_most() {
  local file="$1"
  local path="$2"
  local maximum="$3"
  python3 - "$file" "$path" "$maximum" <<'PY'
import json
import math
import sys

file_name, dotted_path, maximum_raw = sys.argv[1:4]
with open(file_name, "r", encoding="utf-8") as handle:
    value = json.load(handle)
for component in dotted_path.split("."):
    if not isinstance(value, dict) or component not in value:
        raise SystemExit(f"{file_name}: missing numeric objective {dotted_path}")
    value = value[component]
try:
    number = float(value)
    maximum = float(maximum_raw)
except (TypeError, ValueError):
    raise SystemExit(f"{file_name}: objective {dotted_path} is not numeric")
if not math.isfinite(number) or number > maximum:
    raise SystemExit(
        f"{file_name}: objective {dotted_path}={number} exceeds allowed {maximum}"
    )
PY
}

require perf/http2-performance-objectives.json '"shared_competitive": "report_only"'
require perf/origin-cache-performance-objectives.json '"shared_competitive": "report_only"'
require perf/proxy-performance-objectives.json '"shared_competitive": "report_only"'
require perf/http2-performance-objectives.json '"scheduler_queue_delay": "diagnostic_only"'
require perf/origin-cache-performance-objectives.json '"scheduler_queue_delay": "diagnostic_only"'
require perf/proxy-performance-objectives.json '"scheduler_queue_delay": "diagnostic_only"'
require docs/performance.md 'lane unmeasured — reported visibly, not failed'

check_deprecated_node_actions() {
  local deprecated
  deprecated="$(grep -REn \
    -e 'actions/(upload|download)-artifact@v([1-5])([^0-9]|$)' \
    -e 'actions-rs/' \
    -e 'bnjbvr/cargo-machete@' \
    .github/workflows || true)"
  if [ -n "$deprecated" ]; then
    echo "workflow contains an action with a deprecated Node.js runtime:" >&2
    echo "$deprecated" >&2
    exit 1
  fi
}

require docs/http-rfc-compliance.md '# qpx HTTP RFC compliance matrix'
require docs/http-rfc-compliance.md '## Complete RFC inventory'
require docs/http-rfc-compliance.md '## Product-role applicability'
require docs/http-rfc-compliance.md 'native'
require docs/http-rfc-compliance.md 'external-authority'
require docs/http-rfc-compliance.md 'transport-library-with-contract'

check_deny_skip_baseline() {
  local max_entries=53
  local entries
  entries="$(awk '
    $0 ~ /^skip = \[/ { in_skip = 1; next }
    in_skip && $0 ~ /^\]/ { in_skip = 0; next }
    in_skip && $0 ~ /^  \{ crate = / {
      entries += 1
      if ($0 !~ /reason = /) missing_reason += 1
    }
    END { printf "%d %d\n", entries, missing_reason }
  ' deny.toml)"
  local count missing_reason
  count="${entries%% *}"
  missing_reason="${entries##* }"
  if [ "$count" -gt "$max_entries" ]; then
    echo "deny.toml skip baseline exceeded: ${count} > ${max_entries}" >&2
    exit 1
  fi
  if [ "$missing_reason" -ne 0 ]; then
    echo "deny.toml skip entries missing reason: ${missing_reason}" >&2
    exit 1
  fi
}

require Cargo.toml 'rust-version = "1.97"'
require Cargo.toml 'dead_code = "deny"'
require Cargo.toml 'unused = "deny"'
require Cargo.toml 'unsafe_op_in_unsafe_fn = "deny"'
require Cargo.toml 'undocumented_unsafe_blocks = "deny"'
# Behavior tests and the public API gate own Rust contracts; retain only crate-level
# safety and documentation policy here.
require qpx-acme/src/lib.rs '#![warn(missing_docs)]'
require qpx-auth/src/lib.rs '#![warn(missing_docs)]'
require qpx-auth/src/lib.rs '#![forbid(unsafe_code)]'
require qpx-core/src/lib.rs '#![warn(missing_docs)]'
require qpx-h3/src/lib.rs '#![warn(missing_docs)]'
require qpx-h3/src/lib.rs '#![forbid(unsafe_code)]'
require qpx-http/src/lib.rs '#![warn(missing_docs)]'
require qpxd/src/lib.rs '#![warn(missing_docs)]'
require qpxd-cache/src/lib.rs '#![warn(missing_docs)]'
require qpxf/src/lib.rs '#![warn(missing_docs)]'
require qpx-observability/src/lib.rs '#![warn(missing_docs)]'
require qpx-wasm/src/lib.rs '#![warn(missing_docs)]'
require qpx-wasm/src/lib.rs '#![forbid(unsafe_code)]'
require qpx-webdav/src/lib.rs '#![warn(missing_docs)]'
require qpxc/src/main.rs '#![forbid(unsafe_code)]'
require qpxf/Cargo.toml 'memchr.workspace = true'
require docs/refactor-fwd-rev.md 'should not be fully merged'
require docs/refactor-fwd-rev.md 'the full forward/reverse request state machine'
require docs/refactor-crate-boundaries.md 'do not split qpxd solely to move LOC'
require docs/refactor-crate-boundaries.md 'no feature loss'
require docs/refactor-crate-boundaries.md 'Cargo-enforced dependency direction'
require deny.toml 'multiple-versions = "deny"'
require deny.toml 'wildcards = "allow"'
require deny.toml 'skip-tree = []'
require deny.toml 'unknown-registry = "deny"'
require deny.toml 'unknown-git = "deny"'
require .github/workflows/ci.yml 'workflow_dispatch:'
require .github/workflows/ci.yml 'release:'
require .github/workflows/ci.yml 'types: [published]'
require .github/workflows/ci.yml 'tags:'
require .github/workflows/ci.yml '"v*"'
require .github/workflows/ci.yml 'dtolnay/rust-toolchain@1.97'
require .github/workflows/ci.yml 'cargo fmt --all -- --check'
require .github/workflows/ci.yml 'cargo check --workspace --locked'
require .github/workflows/ci.yml 'cargo build --workspace --all-targets --locked'
require .github/workflows/ci.yml 'cargo test --workspace --locked -- --test-threads=1'
require .github/workflows/ci.yml 'cargo doc --workspace --locked --no-deps --document-private-items'
require .github/workflows/ci.yml 'cargo llvm-cov --workspace --locked --fail-under-lines 20'
require .github/workflows/ci.yml 'bash ./scripts/check-public-api.sh'
require .github/workflows/ci.yml 'dtolnay/rust-toolchain@nightly'
require .github/workflows/ci.yml 'toolchain: nightly-2026-07-15'
require .github/workflows/ci.yml 'cargo install cargo-public-api --version 0.52.0 --locked'
require .github/workflows/ci.yml 'cargo clippy --workspace --all-targets --locked -- -D warnings'
require .github/workflows/ci.yml 'cargo clippy -p "${pkg}" --locked --all-targets --no-default-features --features "${features}" -- -D warnings'
require .github/workflows/ci.yml '"http3,mitm,acme"'
require .github/workflows/ci.yml 'run_clippy qpx-http "${feats}"'
require .github/workflows/ci.yml 'run_clippy qpxd-cache "${feats}"'
require .github/workflows/ci.yml 'qpx-wasm qpx-h3 qpx-webdav qpx-observability xtask'
require .github/workflows/ci.yml 'cargo install cargo-machete --version 0.6.0 --locked'
require .github/workflows/ci.yml 'cargo machete'
require .github/workflows/ci.yml 'cargo audit'
require .github/workflows/ci.yml 'cargo deny check'
require .github/workflows/ci.yml 'bash ./scripts/e2e-control-plane.sh'
require .github/workflows/ci.yml 'bash ./scripts/e2e-control-plane-soak.sh'
require .github/workflows/ci.yml 'bash ./scripts/e2e-config-samples.sh'
require .github/workflows/ci.yml 'bash ./scripts/e2e-local-response.sh'
require .github/workflows/ci.yml 'bash ./scripts/e2e-http2.sh'
require .github/workflows/ci.yml './scripts/e2e-control-plane.ps1'
require .github/workflows/ci.yml 'bash ./scripts/check-config-samples.sh'
require .github/workflows/ci.yml 'bash ./scripts/audit-config-usecases.sh'
require .github/workflows/ci.yml 'bash ./scripts/audit-config-behavior.sh'
require .github/workflows/ci.yml 'cargo test -p qpxd --release --test advanced_transport_perf --locked -- --nocapture --test-threads=1'
require .github/workflows/ci.yml 'continue-on-error: true'
require .github/workflows/ci.yml 'actions/upload-artifact@v7'
require .github/workflows/ci.yml '- perf_audit_qpx'
require_performance_correctness_gate
require perf/http2-performance-objectives.json '"shared_competitive": "report_only"'
require perf/origin-cache-performance-objectives.json '"shared_competitive": "report_only"'
require perf/proxy-performance-objectives.json '"shared_competitive": "report_only"'
require perf/http2-performance-objectives.json '"scheduler_queue_delay": "diagnostic_only"'
require perf/origin-cache-performance-objectives.json '"scheduler_queue_delay": "diagnostic_only"'
require perf/proxy-performance-objectives.json '"scheduler_queue_delay": "diagnostic_only"'
require docs/performance.md 'lane unmeasured — reported visibly, not failed'

check_deprecated_node_actions

# The standalone perf_smoke job was consolidated into perf_audit_qpx: the H3
# perf_smoke suite and the advanced-transport suite now run there, with
# canonical perf-smoke.jsonl / advanced-transport-perf.jsonl copies.
if grep -Eq '^[[:space:]]+perf_smoke:' .github/workflows/ci.yml; then
  echo "ci.yml must not contain a separate perf_smoke job (covered by perf_audit_qpx)" >&2
  exit 1
fi
require .github/workflows/ci.yml 'target/perf/perf-audit-criterion.jsonl'
require .github/workflows/ci.yml 'cargo bench -p qpxd --bench streaming_throughput --locked -- --sample-size 10'
require .github/workflows/ci.yml 'cargo test -p qpxd --release --test perf_smoke --locked -- --nocapture --test-threads=1'
require .github/workflows/ci.yml 'runs-on: ubuntu-latest'
require .github/workflows/ci.yml 'scripts/check-perf-runner.sh'
require .github/workflows/ci.yml 'scripts/ci-ubuntu-tools.sh apache2 apache2-utils iproute2 lighttpd nginx nghttp2-client openssl squid valgrind wrk jq'
reject_step_value .github/workflows/ci.yml 'external proxy comparison bench' 'CARGO_PROFILE_RELEASE_'
require .github/workflows/ci.yml 'python3 scripts/test-perf-policy.py'
require .github/workflows/ci.yml 'python3 scripts/test-streaming-performance.py'
require .github/workflows/ci.yml 'python3 scripts/test-streaming-confirmation.py'
require .github/workflows/ci.yml 'python3 scripts/test-streaming-gap-percentile.py'
require .github/workflows/ci.yml 'python3 scripts/test-streaming-reference-comparison.py'
python3 scripts/check_ci_artifact_paths.py .github/workflows/ci.yml
require .github/workflows/structure.yml 'python3 ./scripts/test-ci-artifact-paths.py'
require .github/workflows/ci.yml 'python3 ./scripts/ci-runner-minutes.py collect'
require .github/workflows/ci.yml 'python3 ./scripts/ci-runner-minutes.py report'
require .github/workflows/ci.yml 'actions: read'
require .github/workflows/structure.yml 'python3 ./scripts/test-ci-runner-minutes.py'
require .github/workflows/structure.yml 'python3 ./scripts/test-streaming-pair.py'
require .github/workflows/ci.yml 'python3 scripts/perf-audit-policy.py run proxy'
require .github/workflows/ci.yml 'python3 scripts/perf-audit-policy.py run http2'
require .github/workflows/ci.yml 'QPX_PROXY_POLICY_OUT: ${{ runner.temp }}/qpx-perf-policy/proxy'
require .github/workflows/ci.yml 'run proxy "$QPX_PROXY_POLICY_OUT"'
require .github/workflows/ci.yml 'QPX_HTTP2_POLICY_OUT: ${{ runner.temp }}/qpx-perf-policy/http2'
require .github/workflows/ci.yml 'run http2 "$QPX_HTTP2_POLICY_OUT"'
reject_step_value .github/workflows/ci.yml 'external proxy comparison bench' 'target/perf/proxy-policy'
reject_step_value .github/workflows/ci.yml 'external http2 comparison bench' 'target/perf/http2-policy'
require .github/workflows/ci.yml 'QPX_PREVIOUS_BIN'
require .github/workflows/ci.yml 'scripts/perf-audit-streaming-compare.sh "$QPX_STREAMING_COMPARE_JSON"'
require .github/workflows/ci.yml 'scripts/perf-audit-allocation-profile.sh'
require .github/workflows/ci.yml 'scripts/perf-audit-netem-compare.sh "$QPX_NETEM_COMPARE_JSON"'
require .github/workflows/ci.yml 'scripts/h3-interop/run.sh all'
require .github/workflows/ci.yml 'scripts/perf-audit-profile.sh'
reject_step_value .github/workflows/ci.yml 'callgrind hot path profile' 'CARGO_PROFILE_RELEASE_'
require .github/workflows/ci.yml 'id: criterion_streaming_throughput_bench'
require .github/workflows/ci.yml 'id: qpx_http3_protocol_perf_benchmarks'
require .github/workflows/ci.yml 'id: advanced_transport_perf_benchmarks'
require .github/workflows/ci.yml 'id: external_proxy_comparison_bench'
require .github/workflows/ci.yml 'check performance policy fixtures'
require .github/workflows/ci.yml 'id: external_http2_comparison_bench'
require .github/workflows/ci.yml 'QPX_PREVIOUS_SOURCE_SHA'
comparison_toolchain_check='diff -u "$RUNNER_TEMP/qpx-perf-current-candidate/rustc-vv.txt" "$RUNNER_TEMP/qpx-perf-previous-release/rustc-vv.txt"'
comparison_toolchain_check_count=$(grep -Fc -- "$comparison_toolchain_check" .github/workflows/ci.yml || true)
if [ "$comparison_toolchain_check_count" -ne 2 ]; then
  echo "ci acceptance gate expected two comparison-binary toolchain checks, found ${comparison_toolchain_check_count}" >&2
  exit 1
fi
reject .github/workflows/ci.yml 'diff -u "$RUNNER_TEMP/perf-rustc-vv.txt"'
require .github/workflows/ci.yml 'id: external_long_streaming_comparison_bench'
require .github/workflows/ci.yml 'id: enforce_streaming_performance_objectives'
require .github/workflows/ci.yml 'id: allocation_profile'
require .github/workflows/ci.yml 'scripts/check-allocation-budget.sh target/perf/perf-audit-allocation-profile.jsonl perf/allocation-budget.json'
require .github/workflows/ci.yml 'id: netem_proxy_comparison_bench'
require .github/workflows/ci.yml 'id: http3_interop_matrix'
require .github/workflows/ci.yml 'id: callgrind_hot_path_profile'
require .github/workflows/ci.yml 'fail if any perf audit evaluation failed'
require .github/workflows/ci.yml 'steps.external_proxy_comparison_bench.outcome'
require .github/workflows/ci.yml 'steps.callgrind_hot_path_profile.outcome'
require_json_number_at_least perf/proxy-performance-objectives.json defaults.min_throughput_ratio 1.25
require_json_number_at_least perf/proxy-performance-objectives.json defaults.min_cpu_efficiency_ratio 1.25
require_json_number_at_least perf/proxy-performance-objectives.json defaults.min_dominance_score 1.25
require_json_number_at_most perf/proxy-performance-objectives.json defaults.max_p99_latency_ratio 0.8
require_proxy_lane_limits() {
  local file="$1"
  python3 - "$file" <<'PY'
import json
import math
import sys

file_name = sys.argv[1]
with open(file_name, "r", encoding="utf-8") as handle:
    data = json.load(handle)
defaults = data.get("defaults")
lanes = data.get("lanes")
if not isinstance(defaults, dict) or not isinstance(lanes, list) or not lanes:
    raise SystemExit(f"{file_name}: defaults or lanes are missing")
checks = (
    ("min_throughput_ratio", 1.15, "below"),
    ("min_cpu_efficiency_ratio", 1.15, "below"),
    ("max_p99_latency_ratio", 0.95, "above"),
    ("min_dominance_score", 1.1, "below"),
    ("max_rss_peak_ratio", 1.7, "above"),
    ("max_fd_peak_ratio", 1.08, "above"),
)
for index, lane in enumerate(lanes):
    if not isinstance(lane, dict):
        raise SystemExit(f"{file_name}: lane {index} is not an object")
    limits = {**defaults, **lane}
    for key, bound, direction in checks:
        try:
            value = float(limits[key])
        except (KeyError, TypeError, ValueError):
            raise SystemExit(f"{file_name}: lane {index} has no numeric {key}")
        if not math.isfinite(value):
            raise SystemExit(f"{file_name}: lane {index} {key} is not finite")
        if direction == "below" and value < bound:
            raise SystemExit(
                f"{file_name}: lane {index} effective {key}={value} is below required {bound}"
            )
        if direction == "above" and value > bound:
            raise SystemExit(
                f"{file_name}: lane {index} effective {key}={value} exceeds allowed {bound}"
            )
PY
}
require_effective_limits() {
  local file="$1"
  local expected="$2"
  python3 - "$file" "$expected" <<'PY'
import json
import sys

sys.path.insert(0, "scripts/lib")
from perf_policy import effective_limits, effective_limits_digest

file_name, expected = sys.argv[1:3]
with open(file_name, "r", encoding="utf-8") as handle:
    data = json.load(handle)
actual = effective_limits_digest(data)
if actual != expected:
    raise SystemExit(
        f"{file_name}: effective limits changed\n"
        f"  expected digest {expected}\n"
        f"  actual digest   {actual}\n"
        f"  effective limits {json.dumps(effective_limits(data), sort_keys=True)}"
    )
PY
}
require_streaming_profile_digest() {
  local file="$1"
  local expected="$2"
  python3 - "$file" "$expected" <<'PY'
import sys

sys.path.insert(0, "scripts/lib")
from perf_policy import streaming_profile_digest

file_name, expected = sys.argv[1:3]
actual = streaming_profile_digest(file_name)
if actual != expected:
    raise SystemExit(
        f"{file_name}: streaming profile changed\n"
        f"  expected digest {expected}\n"
        f"  actual digest   {actual}\n"
    )
PY
}
require_json_number_at_most perf/proxy-performance-objectives.json defaults.max_rss_peak_ratio 1.0
require_json_number_at_most perf/proxy-performance-objectives.json defaults.max_fd_peak_ratio 1.0
require_json_number_at_most perf/proxy-performance-objectives.json defaults.max_scheduler_queue_delay_ratio 1.0
require_proxy_lane_limits perf/proxy-performance-objectives.json
require_effective_limits perf/proxy-performance-objectives.json a9fcf23b26d9d63e30a94789f78bd4051c08aebefccfd63ef2c26e060d708a07
require_json_number_at_least perf/origin-cache-performance-objectives.json defaults.min_throughput_ratio 1.25
require_json_number_at_least perf/origin-cache-performance-objectives.json defaults.min_cpu_efficiency_ratio 1.25
require_json_number_at_least perf/origin-cache-performance-objectives.json defaults.min_dominance_score 1.25
require_json_number_at_most perf/origin-cache-performance-objectives.json defaults.max_p99_latency_ratio 0.8
require perf/origin-cache-performance-objectives.json '"bench": "proxy_cache_miss_http1"'
require_json_number_at_most perf/origin-cache-performance-objectives.json defaults.max_rss_peak_ratio 1.0
require_json_number_at_most perf/origin-cache-performance-objectives.json defaults.max_fd_peak_ratio 1.0
require_json_number_at_most perf/origin-cache-performance-objectives.json defaults.max_scheduler_queue_delay_ratio 1.0
require_effective_limits perf/origin-cache-performance-objectives.json db3e3121bc208a971f70ae651a9697535ac0ac74462cadaffe02ee0e9e7029ce
require perf/http2-performance-objectives.json '"resource_measurement": "sampled_workload_peak_v1"'
require_json_number_at_least perf/http2-performance-objectives.json defaults.min_lane_dominance_score 1.25
require_json_number_at_least perf/http2-performance-objectives.json defaults.min_aggregate_dominance_score 1.5
require_json_number_at_most perf/http2-performance-objectives.json defaults.max_lane_total_rss_peak_ratio 1.0
require_json_number_at_most perf/http2-performance-objectives.json defaults.max_lane_total_fd_peak_ratio 1.0
require_json_number_at_most perf/http2-performance-objectives.json defaults.max_lane_scheduler_queue_delay_ratio 1.0
require_effective_limits perf/http2-performance-objectives.json 98f0a5fd09095a3a800c70275d711e6dd9224991245f191b60200a0addacf91d
# The lane publishes the observed range of every metric the checker judges
# by range, the CPU rate among them.
# The lane states no round of its own: the plan's round is the round the
# lane's records carry, so the lane must not write a record itself.
require_json_number_at_least perf/streaming-performance-objectives.json fast.min_throughput_ratio 1.1
require_json_number_at_least perf/streaming-performance-objectives.json fast.min_dominance_score 1.25
require_json_number_at_most perf/streaming-performance-objectives.json fast.max_total_rss_peak_ratio 1.7
require_json_number_at_most perf/streaming-performance-objectives.json fast.max_total_fd_peak_ratio 1.2
require_json_number_at_most perf/streaming-performance-objectives.json paired.max_total_time_ratio 1.25
require_json_number_at_least perf/streaming-performance-objectives.json paired.min_throughput_ratio 0.8
require_json_number_at_most perf/streaming-performance-objectives.json fast.max_p99_gap_ratio 3.2
require_json_number_at_most perf/streaming-performance-objectives.json slow.max_p99_gap_ratio 1.5
require_json_number_at_most perf/streaming-performance-objectives.json stability.max_qpx_metric_sample_spread_ratio 3.0
require_json_number_at_most perf/streaming-performance-objectives.json stability.max_tail_noise_multiplier 1.5
require_json_number_at_most perf/streaming-performance-objectives.json stability.min_measurement_noise_multiplier 1.05
require_json_number_at_least perf/streaming-performance-objectives.json stability.max_lane_noise_multiplier 1.05
require_json_number_at_least perf/streaming-performance-objectives.json stability.max_tail_noise_multiplier 1.05
require_json_number_at_most perf/streaming-performance-objectives.json stability.max_lane_noise_multiplier 1.25
# Streaming profile digest pins every graded fast/slow/stability value (fast:
# min_direct_efficiency_ratio, min_total_cpu_efficiency_ratio, max_first_byte_ratio,
# max_gap_ratio; slow: max_total_time_ratio, max_first_byte_ratio, max_gap_ratio,
# max_total_rss_peak_ratio, max_total_fd_peak_ratio;
# paired: max_total_time_ratio, min_throughput_ratio;
# stability: competitive_frontier_total_ratio, max_qpx_total_sample_spread_ratio,
# max_reference_total_sample_spread_ratio). Any weakening changes the digest.
require_streaming_profile_digest perf/streaming-performance-objectives.json 79cb9f08e5a50472474c79e18b07611002b016651b265fbae250007d1bbc110f
require .github/workflows/ci.yml 'bash ./scripts/e2e-browser-origin.sh'
require perf/baseline-proxy-compare.json '"degradation_threshold": 0.15'
require perf/baseline-proxy-compare.json '"schema_version": 4'
require perf/baseline-proxy-compare.json '"resource_measurement": "sampled_workload_peak_v1"'
require perf/baseline-proxy-compare.json '"throughput_ratio"'
require perf/baseline-proxy-compare.json '"dominance_score"'
require perf/proxy-performance-objectives.json '"min_throughput_ratio"'
require perf/proxy-performance-objectives.json '"min_cpu_efficiency_ratio"'
require perf/proxy-performance-objectives.json '"max_p99_latency_ratio"'
require perf/proxy-performance-objectives.json '"min_dominance_score"'
require perf/proxy-performance-objectives.json '"resource_measurement": "sampled_workload_peak_v1"'
require perf/proxy-performance-objectives.json '"max_throughput_sample_spread_ratio"'
require perf/proxy-performance-objectives.json '"max_cpu_sample_spread_ratio"'
require perf/proxy-performance-objectives.json '"max_p99_sample_spread_ratio"'
require docs/performance.md 'lane unmeasured — reported visibly, not failed'
require perf/baseline-proxy-compare.json '"duration_seconds": 10'
require perf/baseline-proxy-compare.json '"external_proxy_best_requests_per_sec"'
require perf/baseline-proxy-compare.json '"external_proxy_best_latency_p99_ms"'
require perf/baseline-proxy-compare.json '"source_commit"'
require perf/allocation-budget.json '"max_alloc_bytes_per_request": 1800'
require perf/allocation-budget.json '"max_alloc_count_per_request": 55'
require .github/workflows/ci.yml 'enforce allocation budget'
require .github/workflows/ci.yml 'qpx-perf-audit-jsonl'
require .github/workflows/ci.yml 'provider-neutral matrix (qid, Cerbos)'
require .github/workflows/ci.yml 'bash ./scripts/e2e-provider-matrix.sh'
require .github/workflows/ci.yml 'WebDAV litmus and CalDAV tester'
require .github/workflows/ci.yml 'bash ./scripts/e2e-webdav-compliance.sh'
require .github/workflows/ci.yml 'cargo test --workspace --all-features --locked -- --test-threads=1'
require .github/workflows/ci.yml 'compile and test Windows Wintun CONNECT-IP path'
require .github/workflows/ci.yml 'external H3 (${{ matrix.client }})'
require .github/workflows/ci.yml 'bash ./scripts/e2e-browser-origin.sh'
require .github/workflows/ci.yml 'client: [aioquic, curl, ngtcp2, quiche, chromium]'
require .github/workflows/ci.yml 'libssl-dev'
require .github/workflows/ci.yml '8d2fc13636abf82c82436771990e8e65a28c7cb4'
require about.toml '"MIT-0"'
require .github/workflows/security-qa.yml 'RUSTFLAGS: -Zsanitizer=address'
require .github/workflows/security-qa.yml 'cargo test -Zbuild-std --target x86_64-unknown-linux-gnu -p qpx-core --lib shm_ring --no-default-features --features ipc-support -- --nocapture'
require .github/workflows/security-qa.yml 'cargo test -Zbuild-std --target x86_64-unknown-linux-gnu -p qpxd ready_notifier_from_env_writes_readiness_byte -- --nocapture'
require .github/workflows/security-qa.yml 'cargo fuzz run "${target}"'
require .github/workflows/security-qa.yml 'config_canonical_loader'
require .github/workflows/security-qa.yml 'connect_frame_observer'
require .github/workflows/security-qa.yml 'datagram_capsule_parser'
require .github/workflows/security-qa.yml 'grpc_frame_observer'
require .github/workflows/security-qa.yml 'grpc_web_binary_frame_observer'
require .github/workflows/security-qa.yml 'grpc_web_text_base64_observer'
require .github/workflows/security-qa.yml 'h3_content_length_state'
require .github/workflows/security-qa.yml 'h3_trailer_sanitizer'
require .github/workflows/security-qa.yml 'reverse_target_input_deserializer'
require .github/workflows/security-qa.yml 'sse_event_observer'
require .github/workflows/security-qa.yml 'streaming_requirement_config_validator'
require .github/workflows/codeql.yml 'github/codeql-action/init@v4'
require .github/workflows/codeql.yml 'github/codeql-action/analyze@v4'
require .github/workflows/codeql.yml '"alpha"'
require .github/workflows/structure.yml 'bash ./scripts/check-ci-acceptance-gates.sh'
require .github/workflows/structure.yml 'python3 ./scripts/test-ci-branch-triggers.py'
require .github/workflows/structure.yml 'cargo xtask structure'
check_deny_skip_baseline
