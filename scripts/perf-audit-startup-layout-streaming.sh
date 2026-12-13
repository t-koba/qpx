#!/usr/bin/env bash
# Startup-layout slow-streaming diagnostic (manual only, not a gate).
#
# Compares the existing startup-local layout source-build against the plain
# release build from the same exact commit on the same Linux x86_64 glibc
# runner, using actual slow-streaming traffic. Both binaries are built here
# from this commit with the same toolchain and features; the plain build is
# the same-source reference (not the pinned previous release) and the lane
# keeps its pair-only slow mode with unchanged workload and sample defaults.
#
# The layout build runs with an isolated Cargo target directory, so the
# layout script cannot alter Cargo-owned artifacts used by the plain
# build or cache. The streaming lane still names the reference member
# "qpxd-previous"; the manifest below re-labels it as the plain
# same-source reference. The lane's generated
# streaming-compare-reference.json claims a pinned-previous comparison, so
# this script deletes it and preserves only accurately labeled raw
# evidence plus the manifest. Nothing here changes the gate, objectives,
# workload, pinned reference, or shipped builds.
#
# Usage: scripts/perf-audit-startup-layout-streaming.sh [OUT_DIR]
#   OUT_DIR defaults to target/perf/startup-layout-streaming.
# Exit 0 when the paired slow workload completes; exit 2 for a guard or
# workload-override violation; exit 1 for a build or measurement failure.
# The layout trainer may exit 3 (order unchanged); the diagnostic still
# measures that verified baseline binary and records layout_status.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TARGET="x86_64-unknown-linux-gnu"
FEATURES="http3-backend-qpx"
OUT_DIR="${1:-${QPXD_STARTUP_LAYOUT_STREAMING_OUT_DIR:-$ROOT_DIR/target/perf/startup-layout-streaming}}"
TEMP_ROOT="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
# Cargo discovers .cargo/config.toml from the working directory, so run every
# build, metadata query and lane from the repository root; a caller's own
# project configuration must not reach one paired build but not the other.
# Resolve the output paths first so a relative argument still means what the
# caller meant.
case "$OUT_DIR" in
  /*) ;;
  *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac
case "$TEMP_ROOT" in
  /*) ;;
  *) TEMP_ROOT="$PWD/$TEMP_ROOT" ;;
esac
cd "$ROOT_DIR"
fail_guard() {
  echo "startup-layout-streaming: $1" >&2
  exit 2
}

[ "$(uname -s)" = "Linux" ] || fail_guard "Linux only (uname -s is $(uname -s))"
[ "$(uname -m)" = "x86_64" ] || fail_guard "x86_64 only (uname -m is $(uname -m))"
command -v cargo >/dev/null 2>&1 || fail_guard "cargo unavailable"
command -v rustc >/dev/null 2>&1 || fail_guard "rustc unavailable"
command -v python3 >/dev/null 2>&1 || fail_guard "python3 unavailable"
command -v curl >/dev/null 2>&1 || fail_guard "curl unavailable"
command -v sha256sum >/dev/null 2>&1 || fail_guard "sha256sum unavailable"
command -v git >/dev/null 2>&1 || fail_guard "git unavailable"
command -v mktemp >/dev/null 2>&1 || fail_guard "mktemp unavailable"

# Isolate Python bytecode for every interpreter this diagnostic spawns
# (itself and the streaming lane it invokes): a fresh empty cache prefix
# plus no-write means a stale __pycache__ beside scripts/lib can be
# neither read nor written, so measurement code always compiles from the
# checked-out source. PYTHONDONTWRITEBYTECODE alone would still read a
# timestamp+size-matching stale cache instead of the source.
BYTECODE_CACHE_DIR="$(mktemp -d "$TEMP_ROOT/qpxd-layout-streaming-pycache.XXXXXX")" \
  || fail_guard "cannot create isolated Python bytecode cache directory"
case "$BYTECODE_CACHE_DIR" in
  "$TEMP_ROOT"/qpxd-layout-streaming-pycache.*) ;;
  *) fail_guard "isolated Python bytecode cache escaped the temporary directory" ;;
esac
export PYTHONPYCACHEPREFIX="$BYTECODE_CACHE_DIR"
export PYTHONDONTWRITEBYTECODE=1
# Own the cleanup state from the start: an inherited
# LAYOUT_CARGO_TARGET_DIR must never be treated as a directory this
# script created, or the EXIT trap would delete a caller-owned path
# when an early guard fails before the mktemp assignment below.
LAYOUT_CARGO_TARGET_DIR=""
cleanup_diagnostic_temps() {
  rm -rf "$BYTECODE_CACHE_DIR"
  if [ -n "${LAYOUT_CARGO_TARGET_DIR:-}" ]; then
    rm -rf "$LAYOUT_CARGO_TARGET_DIR"
  fi
}
trap cleanup_diagnostic_temps EXIT

# The diagnostic measures the lane defaults; an inherited override would run
# a different workload or sample count under the same diagnostic name.
for var in QPX_STREAMING_COMPARE_BYTES QPX_STREAMING_COMPARE_CHUNK_BYTES \
  QPX_STREAMING_COMPARE_SLOW_READ_DELAY_MS QPX_STREAMING_COMPARE_FAST_TRANSFERS \
  QPX_STREAMING_COMPARE_SAMPLE_ATTEMPTS QPX_STREAMING_COMPARE_MIN_VALID_SAMPLES \
  QPX_STREAMING_COMPARE_WARMED_SMAPS QPX_STREAMING_SCHEDSTAT_DIR; do
  if [ -n "${!var:-}" ]; then
    fail_guard "$var must be unset so the lane keeps its workload and sample defaults"
  fi
done
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  fail_guard "CARGO_TARGET_DIR must be unset at entry; the script isolates the layout target itself"
fi
if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  fail_guard "CARGO_ENCODED_RUSTFLAGS must be unset at entry"
fi

CURRENT_SHA="${GITHUB_SHA:-$(git -C "$ROOT_DIR" rev-parse HEAD)}"
case "$CURRENT_SHA" in
  *[^0-9a-f]*|'') fail_guard "current commit is not a hex SHA: $CURRENT_SHA" ;;
esac
if [ "${#CURRENT_SHA}" -ne 40 ]; then
  fail_guard "current commit is not a 40-character SHA: $CURRENT_SHA"
fi
if [ "$(git -C "$ROOT_DIR" rev-parse HEAD)" != "$CURRENT_SHA" ]; then
  fail_guard "GITHUB_SHA does not match this checkout"
fi
# Bytecode caches from earlier local test runs are generated files, not
# source changes. Ignore only untracked .pyc cache files (any other file
# inside those directories still reports); never delete
# them (they may hold neighbouring user files) and still refuse modified
# tracked files or any other untracked content. Ignoring the cache files
# is safe only because bytecode execution is isolated above.
worktree_status="$(git -C "$ROOT_DIR" status --porcelain --untracked-files=all)"
worktree_status="$(printf '%s\n' "$worktree_status" | grep -Ev '^\?\? scripts(/lib)?/__pycache__/[^ ]*\.pyc$' || true)"
if [ -n "$worktree_status" ]; then
  fail_guard "worktree must be clean for an exact-commit diagnostic"
fi

# Never retain stale measurements or a manifest from an earlier run if a
# later build or sample fails. The chosen directory owns these output paths.
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd -P)"
ROOT_DIR="$(cd "$ROOT_DIR" && pwd -P)"
[ "$OUT_DIR" != / ] || fail_guard "OUT_DIR must not be the filesystem root"
[ "$OUT_DIR" != "$ROOT_DIR" ] || fail_guard "OUT_DIR must not be the repository root"
LAYOUT_OUT_DIR="$OUT_DIR/layout-build"
STREAMING_DIR="$OUT_DIR/streaming"
MEASUREMENTS_JSON="$STREAMING_DIR/measurements.jsonl"
LOGS_DIR="$STREAMING_DIR/logs"
rm -f "$OUT_DIR/manifest.json" "$OUT_DIR/plain-build.log" "$OUT_DIR/layout-build.log"
rm -rf "$STREAMING_DIR"
mkdir -p "$STREAMING_DIR"

TEMP_ROOT="$(cd "$TEMP_ROOT" 2>/dev/null && pwd -P)" || fail_guard "temporary directory unavailable: $TEMP_ROOT"
LAYOUT_CARGO_TARGET_DIR="$(mktemp -d "$TEMP_ROOT/qpxd-layout-streaming-target.XXXXXX")" \
  || fail_guard "cannot create isolated layout Cargo target directory"
case "$LAYOUT_CARGO_TARGET_DIR" in
  "$TEMP_ROOT"/qpxd-layout-streaming-target.*) ;;
  *) fail_guard "isolated layout target escaped the temporary directory" ;;
esac

# --- Plain release build from this commit (same toolchain, same features). ---
echo "startup-layout-streaming: plain build target=$TARGET features=default,${FEATURES}" >&2
cargo build --release --locked --target "$TARGET" --manifest-path "$ROOT_DIR/Cargo.toml" -p qpxd --bin qpxd --features "$FEATURES" 2>&1 | tee "$OUT_DIR/plain-build.log"
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps --locked --manifest-path "$ROOT_DIR/Cargo.toml" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')" \
  || fail_guard "cannot resolve Cargo target directory"
PLAIN_BIN="$TARGET_DIR/$TARGET/release/qpxd"
[ -x "$PLAIN_BIN" ] || { echo "startup-layout-streaming: missing plain binary: $PLAIN_BIN" >&2; exit 1; }
PLAIN_SHA="$(sha256sum "$PLAIN_BIN" | awk '{print $1}')"

# --- Layout source-build from the same commit with an isolated target dir. ---
echo "startup-layout-streaming: layout build isolated target=$LAYOUT_CARGO_TARGET_DIR out=$LAYOUT_OUT_DIR" >&2
layout_status=0
if (cd "$ROOT_DIR" && CARGO_TARGET_DIR="$LAYOUT_CARGO_TARGET_DIR" \
  QPXD_LAYOUT_OUT_DIR="$LAYOUT_OUT_DIR" \
  QPXD_LAYOUT_TARGET="$TARGET" \
  QPXD_LAYOUT_FEATURES="$FEATURES" \
  bash "$ROOT_DIR/scripts/build-qpxd-layout.sh") 2>&1 | tee "$OUT_DIR/layout-build.log"; then
  layout_status=0
  LAYOUT_VERDICT="improved"
else
  layout_status=$?
  if [ "$layout_status" -eq 3 ]; then
    LAYOUT_VERDICT="unchanged"
  else
    echo "startup-layout-streaming: layout build failed (status $layout_status)" >&2
    exit 1
  fi
fi
LAYOUT_BIN="$LAYOUT_OUT_DIR/qpxd"
[ -x "$LAYOUT_BIN" ] || { echo "startup-layout-streaming: missing layout binary: $LAYOUT_BIN" >&2; exit 1; }
LAYOUT_SHA="$(sha256sum "$LAYOUT_BIN" | awk '{print $1}')"

RUSTC_VERSION="$(rustc -Vv 2>/dev/null)"
CARGO_VERSION="$(cargo -V 2>/dev/null)"
UNAME_INFO="$(uname -a 2>/dev/null)"
LIBC_INFO="$(ldd --version 2>&1 | head -n 1)"

# --- Paired slow workload with the plain build as the same-source reference. ---
# QPXD_BIN carries the layout binary; the lane's "qpxd-previous" member
# carries the plain same-source binary. Both SHAs below are this commit.
export QPXD_BIN="$LAYOUT_BIN"
export QPX_PREVIOUS_BIN="$PLAIN_BIN"
export QPX_PREVIOUS_SOURCE_SHA="$CURRENT_SHA"
export GITHUB_SHA="$CURRENT_SHA"
export QPX_STREAMING_COMPARE_PAIR_ONLY_MODE="slow"
export QPX_STREAMING_COMPARE_JSON="$MEASUREMENTS_JSON"
export QPX_STREAMING_COMPARE_LOG_DIR="$LOGS_DIR"
unset QPX_STREAMING_COMPARE_WARMED_SMAPS || true
unset QPX_STREAMING_SCHEDSTAT_DIR || true

echo "startup-layout-streaming: paired slow workload (lane defaults)" >&2
bash "$ROOT_DIR/scripts/perf-audit-streaming-compare.sh" "$MEASUREMENTS_JSON"

# The lane's reference report labels the plain same-source build as the
# pinned previous release. It is not gate evidence; drop it so the artifact
# cannot mislabel this same-commit comparison.
REFERENCE_JSON="$(dirname "$MEASUREMENTS_JSON")/streaming-compare-reference.json"
if [ -f "$REFERENCE_JSON" ]; then
  rm -f "$REFERENCE_JSON"
  echo "startup-layout-streaming: removed misleading $REFERENCE_JSON (same-source diagnostic, not a pinned comparison)" >&2
fi

# --- Accurately labeled raw evidence plus an explicit manifest. ---
python3 - "$MEASUREMENTS_JSON" "$OUT_DIR/manifest.json" "$CURRENT_SHA" \
  "$PLAIN_SHA" "$LAYOUT_SHA" "$LAYOUT_VERDICT" "$TARGET" "$FEATURES" \
  "$RUSTC_VERSION" "$CARGO_VERSION" "$UNAME_INFO" "$LIBC_INFO" <<'PY'
import json
import sys

(measurements_path, manifest_path, current_sha, plain_sha, layout_sha,
 layout_verdict, target, features, rustc_version, cargo_version,
 uname_info, libc_info) = sys.argv[1:13]

proxies = set()
rounds = set()
seen = set()
count = 0
with open(measurements_path, "r", encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        proxy = record.get("proxy")
        sample_round = record.get("sample_round")
        if proxy not in ("qpxd", "qpxd-previous"):
            raise SystemExit("unexpected proxy in raw paired evidence")
        if type(sample_round) is not int or sample_round not in (1, 2, 3):
            raise SystemExit("raw paired evidence must contain rounds 1 through 3")
        key = (sample_round, proxy)
        if key in seen:
            raise SystemExit(f"duplicate raw paired member for round {sample_round}: {proxy}")
        seen.add(key)
        proxies.add(proxy)
        rounds.add(sample_round)
        if record.get("read_mode") != "slow":
            raise SystemExit("raw paired evidence must be slow mode only")
        if record.get("commit") != current_sha:
            raise SystemExit("raw paired evidence must carry this commit")
        if record.get("valid") is not True:
            raise SystemExit("raw paired evidence contains an invalid sample")
        if record.get("stream_bytes") != 104857600 or record.get("chunk_bytes") != 32768:
            raise SystemExit("raw paired evidence does not match the default slow workload")
        if record.get("transfers") != 1:
            raise SystemExit("each slow paired sample must contain one complete transfer")
        if record.get("sample_attempts") != 1 or record.get("valid_samples") != 1:
            raise SystemExit("each paired round must contain one valid sample per build")
        count += 1
if count != 6 or rounds != {1, 2, 3}:
    raise SystemExit("raw paired evidence must contain exactly three complete rounds")
if proxies != {"qpxd", "qpxd-previous"}:
    raise SystemExit(f"raw paired evidence must hold both pair members: {sorted(proxies)}")
if seen != {(round_no, proxy) for round_no in (1, 2, 3) for proxy in proxies}:
    raise SystemExit("raw paired evidence must include both builds in every round")

manifest = {
    "diagnostic": "startup-layout slow-streaming (manual only, diagnostic_only)",
    "comparison": "layout versus plain same-source reference on slow-streaming traffic",
    "gate_evidence": False,
    "previous_release_comparison": False,
    "commit": current_sha,
    "builds": {
        "plain": {
            "variant": "plain release build (same commit, same toolchain)",
            "lane_proxy": "qpxd-previous (same-source reference, not the pinned release)",
            "binary_sha256": plain_sha,
            "target": target,
            "features": "default," + features,
        },
        "layout": {
            "variant": "startup-local layout source-build (same commit, same toolchain)",
            "lane_proxy": "qpxd",
            "binary_sha256": layout_sha,
            "layout_verdict": layout_verdict,
            "target": target,
            "features": "default," + features,
            "isolated_cargo_target_dir": "layout build used an isolated CARGO_TARGET_DIR; plain build kept the default target",
        },
    },
    "toolchain": {
        "rustc": rustc_version,
        "cargo": cargo_version,
        "uname": uname_info,
        "libc": libc_info,
    },
    "workload": {
        "lane": "scripts/perf-audit-streaming-compare.sh pair-only slow mode with lane defaults (unchanged)",
        "stream_bytes": 104857600,
        "chunk_bytes": 32768,
        "slow_read_delay_ms": 1,
        "fast_transfers": 8,
        "note": "slow mode measures one complete transfer per sample; fast_transfers is the unused fast-mode default",
    },
    "rounds": {
        "pair_only_mode": "slow",
        "requested_paired_rounds": 3,
        "attempts_per_member_per_round": 1,
        "valid_samples_per_member_per_round": 1,
        "paired_rounds": sorted(rounds),
        "raw_measurements": "streaming/measurements.jsonl (also streaming-compare-raw.jsonl)",
        "raw_proxy_key": "qpxd is the layout build; qpxd-previous is the plain same-source reference",
    },
    "interpretation": (
        "Same-commit, same-runner paired rounds only: compare per-round slow "
        "total_ms, requests_per_cpu_second, rss_peak_kb and fd_peak between "
        "the qpxd (layout) and qpxd-previous (plain) members. p99 chunk gap, "
        "queue delay are report-only diagnostics. This diagnostic is not gate "
        "evidence and not a previous-release comparison; do not apply gate "
        "thresholds or publish it as a regression verdict."
    ),
}
with open(manifest_path, "w", encoding="utf-8") as handle:
    handle.write(json.dumps(manifest, sort_keys=True, indent=2) + "\n")
print(f"startup-layout-streaming: {count} raw slow samples, rounds {sorted(rounds)}")
PY

echo "startup-layout-streaming: done out=$OUT_DIR layout=$LAYOUT_VERDICT" >&2
