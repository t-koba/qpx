#!/usr/bin/env bash
# Production Linux x86_64 glibc startup-local release build.
#
# Trains a startup-local text order from an unstripped release binary with
# default features plus http3-backend-qpx, relinks the same binary with LLD
# --symbol-ordering-file, and verifies the 64 KiB symbol spread shrinks.
# Training records execution from launch through the first HTTP/1 response.
#
# Outputs (default target/perf/qpxd-startup-layout):
#   qpxd-startup.order, qpxd-startup-layout.json, qpxd-startup-windows.txt
# The verified binary is also published to $OUT_DIR/qpxd, a path Cargo
# does not own, so later ordinary builds keep their own freshness result.
#
# Exit codes: 0 layout improved, 3 order unchanged (distinct from failure),
# 2 guard/unavailable (fail-closed), 1 build/profile/relink failure.
# Nothing here changes benchmark script defaults or inputs.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/temp-dir.sh"
source "$ROOT_DIR/scripts/lib/layout-toolchain.sh"

TARGET="${QPXD_LAYOUT_TARGET-x86_64-unknown-linux-gnu}"
FEATURES_EXTRA="${QPXD_LAYOUT_FEATURES-http3-backend-qpx}"
OUT_DIR="${QPXD_LAYOUT_OUT_DIR-$ROOT_DIR/target/perf/qpxd-startup-layout}"
NO_DEFAULT="${QPXD_LAYOUT_NO_DEFAULT_FEATURES-0}"

fail_guard() {
  echo "build-qpxd-layout: $1" >&2
  exit 2
}

# --- Fail-closed guard: OUT_DIR separation, before any rm -f. ---
# Runs before the invalidation rm below so a QPXD_LAYOUT_OUT_DIR pointing at
# a Cargo release directory deletes nothing even when a later guard exits 2.
# Resolves the real Cargo target directory here (read-only `cargo metadata`,
# honours CARGO_TARGET_DIR and config). Canonicalizes with python3 pathlib
# Path.resolve(strict=False): non-strict resolution follows symlink aliases
# for existing path components (catching OUT_DIR symlinks to release dirs)
# while still resolving a not-yet-created OUT_DIR via its existing parents.
# python3 is used instead of realpath because the script already requires
# python3, so this adds no new dependency and behaves the same everywhere.
# The python3/cargo checks below duplicate the toolchain guards so the
# canonicalization mechanism is available before any destructive step.
command -v python3 >/dev/null 2>&1 || fail_guard "python3 unavailable"
command -v cargo >/dev/null 2>&1 || fail_guard "cargo unavailable"
# Resolve the real Cargo target directory (honours CARGO_TARGET_DIR and
# config) and always pass --target explicitly, so CARGO_BUILD_TARGET or
# build.target cannot silently redirect the build away from $BIN.
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps --locked 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')" || fail_guard "cannot resolve Cargo target directory"
[ -n "$TARGET_DIR" ] || fail_guard "cannot resolve Cargo target directory"
BIN_DIR="$TARGET_DIR/$TARGET/release"
BIN="$BIN_DIR/qpxd"
RELEASE_DIR="$TARGET_DIR/release"
RELEASE_BIN="$RELEASE_DIR/qpxd"
# Publish outside Cargo-owned artifact paths: overwriting
# target/release/qpxd would let Cargo freshness keep this binary
# for a later ordinary build with the same features.
PUBLISH_BIN="$OUT_DIR/qpxd"

layout_canon() {
  python3 -c 'import sys; from pathlib import Path; print(Path(sys.argv[1]).resolve(strict=False))' "$1"
}
OUT_CANON="$(layout_canon "$OUT_DIR")" || fail_guard "cannot canonicalize QPXD_LAYOUT_OUT_DIR ($OUT_DIR)"
BIN_DIR_CANON="$(layout_canon "$BIN_DIR")" || fail_guard "cannot canonicalize Cargo release dir ($BIN_DIR)"
RELEASE_DIR_CANON="$(layout_canon "$RELEASE_DIR")" || fail_guard "cannot canonicalize Cargo release dir ($RELEASE_DIR)"
PUBLISH_CANON="$(layout_canon "$PUBLISH_BIN")" || fail_guard "cannot canonicalize QPXD_LAYOUT_OUT_DIR/qpxd ($PUBLISH_BIN)"
BIN_CANON="$(layout_canon "$BIN")" || fail_guard "cannot canonicalize Cargo release binary ($BIN)"
RELEASE_BIN_CANON="$(layout_canon "$RELEASE_BIN")" || fail_guard "cannot canonicalize Cargo release binary ($RELEASE_BIN)"
case "$OUT_CANON/" in
  "$BIN_DIR_CANON/"*) fail_guard "QPXD_LAYOUT_OUT_DIR must not overlap Cargo release dir ($OUT_DIR canonicalizes inside $BIN_DIR)" ;;
esac
case "$OUT_CANON/" in
  "$RELEASE_DIR_CANON/"*) fail_guard "QPXD_LAYOUT_OUT_DIR must not overlap Cargo release dir ($OUT_DIR canonicalizes inside $RELEASE_DIR)" ;;
esac
if [ "$PUBLISH_CANON" = "$BIN_CANON" ] || [ "$PUBLISH_CANON" = "$RELEASE_BIN_CANON" ]; then
  fail_guard "QPXD_LAYOUT_OUT_DIR/qpxd must not overlap Cargo release binary ($PUBLISH_BIN canonicalizes to a Cargo-owned qpxd)"
fi

# Invalidate outputs from any previous run so a failure below cannot leave
# an unverified binary paired with stale reports. Publishing happens only
# after verification at the end of a successful or unchanged run.
rm -f "$OUT_DIR/qpxd" "$OUT_DIR/qpxd-startup.order" \
  "$OUT_DIR/qpxd-startup-layout.json" "$OUT_DIR/qpxd-startup-windows.txt"

# --- Fail-closed guards: Linux x86_64 non-musl only. ---
[ "$(uname -s)" = "Linux" ] || fail_guard "Linux only (uname -s is $(uname -s))"
[ "$(uname -m)" = "x86_64" ] || fail_guard "x86_64 only (uname -m is $(uname -m))"
if ldd --version 2>&1 | grep -qi musl; then
  fail_guard "musl libc detected; production layout build is glibc only"
fi
if [ -e /lib/ld-musl-x86_64.so.1 ] && ! ldd --version 2>&1 | grep -qi "glibc\|gnu"; then
  fail_guard "musl runtime detected; production layout build is glibc only"
fi
[ "$TARGET" = "x86_64-unknown-linux-gnu" ] || fail_guard "target triple must be x86_64-unknown-linux-gnu (got $TARGET)"
case "$TARGET" in
  *musl*) fail_guard "musl target rejected; use $TARGET glibc only" ;;
esac

# --- Fail-closed guards: LLD + GNU toolchain. ---
command -v clang >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1 \
  || fail_guard "GNU toolchain unavailable (need clang or gcc/cc)"
command -v nm >/dev/null 2>&1 || fail_guard "binutils nm unavailable"
command -v valgrind >/dev/null 2>&1 || fail_guard "valgrind unavailable (callgrind training requires it)"
command -v python3 >/dev/null 2>&1 || fail_guard "python3 unavailable"
command -v curl >/dev/null 2>&1 || fail_guard "curl unavailable"
command -v cargo >/dev/null 2>&1 || fail_guard "cargo unavailable"
command -v rustc >/dev/null 2>&1 || fail_guard "rustc unavailable"

LLD_PATH="$(layout_resolve_lld)" || exit 2
# Make the LLD alias visible to the clang driver (clang -fuse-ld=lld looks
# up ld.lld on PATH). When only the Rust-shipped driver exists, install a
# temporary alias without touching the caller PATH.
LLD_ALIAS_DIR=""
if ! command -v ld.lld >/dev/null 2>&1; then
  case "$LLD_PATH" in
    *rust-lld)
      sysroot="$(rustc --print sysroot 2>/dev/null)" || fail_guard "cannot query rustc sysroot"
      if [ -x "$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld" ]; then
        LLD_ALIAS_DIR="$(make_temp_dir qpxd-layout-lld)" || exit 1
        ln -s "$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld" "$LLD_ALIAS_DIR/ld.lld" || exit 1
        export PATH="$LLD_ALIAS_DIR:$PATH"
      else
        ln_dir="$(make_temp_dir qpxd-layout-lld)" || exit 1
        ln -s "$LLD_PATH" "$ln_dir/ld.lld" || exit 1
        export PATH="$ln_dir:$PATH"
        LLD_ALIAS_DIR="$ln_dir"
      fi
      ;;
  esac
  command -v ld.lld >/dev/null 2>&1 || fail_guard "LLD unavailable before lld alias installed"
fi

# Shared LIBRARY_PATH/CGO fallback (keeps an explicit setting; honours CGO_CFLAGS/CGO_LDFLAGS).
layout_ensure_library_path || exit 2

# --- Fail-closed guards: default features + http3-backend-qpx, allocator
# features only; no third-party features. ---
[ "$NO_DEFAULT" = "0" ] || fail_guard "must keep default features (QPXD_LAYOUT_NO_DEFAULT_FEATURES must be 0)"
if [ -n "${RUSTC_LINKER:-}" ]; then
  fail_guard "RUSTC_LINKER must be unset to preserve default linking and RELR safeguards"
fi
if [ -n "${QPXD_NO_RELR:-}" ]; then
  fail_guard "QPXD_NO_RELR must be unset to preserve RELR safeguards"
fi
has_qpx_backend=0
mimalloc=0
system_alloc=0
IFS=',' read -ra _feats <<< "$FEATURES_EXTRA"
for feat in "${_feats[@]}"; do
  case "$feat" in
    http3-backend-qpx) has_qpx_backend=1 ;;
    system-allocator) system_alloc=1 ;;
    mimalloc-allocator) mimalloc=1 ;;
    "") fail_guard "empty feature in QPXD_LAYOUT_FEATURES" ;;
    *) fail_guard "third-party feature rejected: $feat (allowed: http3-backend-qpx, system-allocator, mimalloc-allocator)" ;;
  esac
done
[ "$has_qpx_backend" = 1 ] || fail_guard "features must include http3-backend-qpx (got $FEATURES_EXTRA)"
if [ "$mimalloc" = 1 ] && [ "$system_alloc" = 1 ]; then
  fail_guard "at most one allocator feature (system-allocator or mimalloc-allocator)"
fi
if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  fail_guard "CARGO_ENCODED_RUSTFLAGS must be unset at entry; script controls codegen flags"
fi

WORK="$(make_temp_dir qpxd-layout)" || exit 1
LOG_DIR="$WORK/logs"
mkdir -p "$LOG_DIR" "$OUT_DIR"
PIDS=()
BASELINE_MODE=""

cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  if [ -n "${LLD_ALIAS_DIR:-}" ]; then
    rm -rf "$LLD_ALIAS_DIR"
  fi
  if [ "${QPXD_LAYOUT_KEEP_WORK:-0}" != 1 ]; then
    rm -rf "$WORK"
  else
    echo "build-qpxd-layout: work kept at $WORK" >&2
  fi
}
trap cleanup EXIT

require_mode() {
  stat -c %a "$1" 2>/dev/null
}

publish_bin() {
  # Defense in depth (unreachable after the pre-rm validation above): skip
  # the copy when the canonical publish path equals the canonical Cargo
  # release binary. Canonical comparison catches symlink aliases that exact
  # string equality would miss. Fall back to the raw paths if canonicalization
  # fails so a transient python3 failure cannot silently publish over Cargo.
  local _bin_canon _pub_canon
  _bin_canon="$(layout_canon "$BIN")" || _bin_canon="$BIN"
  _pub_canon="$(layout_canon "$PUBLISH_BIN")" || _pub_canon="$PUBLISH_BIN"
  if [ "$_bin_canon" != "$_pub_canon" ]; then
    mkdir -p "$(dirname "$PUBLISH_BIN")"
    cp -p "$BIN" "$PUBLISH_BIN"
  fi
}

echo "build-qpxd-layout: target=$TARGET features=default,${FEATURES_EXTRA} lld=$LLD_PATH" >&2

# --- Build unstripped release with production profile overrides. ---
build_release() {
  CARGO_PROFILE_RELEASE_STRIP=none \
    CARGO_PROFILE_RELEASE_DEBUG=1 \
    cargo build --release --locked --target "$TARGET" -p qpxd --bin qpxd --features "$FEATURES_EXTRA"
}

build_release || { echo "build-qpxd-layout: release build failed" >&2; exit 1; }
[ -x "$BIN" ] || { echo "build-qpxd-layout: missing release binary: $BIN" >&2; exit 1; }
if ! nm -an "$BIN" 2>/dev/null | awk 'index($0, "qpxd") { found = 1 } END { exit(found ? 0 : 1) }'; then
  echo "build-qpxd-layout: binary lacks symbols; unstripped build required: $BIN" >&2
  exit 1
fi
BASELINE_MODE="$(require_mode "$BIN")"
cp -p "$BIN" "$WORK/baseline" || exit 1

# --- General startup config for the training run. ---
BACKEND_PORT="${QPXD_LAYOUT_BACKEND_PORT:-18580}"
QPX_PORT="${QPXD_LAYOUT_QPX_PORT:-18581}"
STATE_DIR="$WORK/state"
mkdir -p "$STATE_DIR"
cat > "$WORK/backend.py" <<PY
import socketserver
from http.server import BaseHTTPRequestHandler
import sys
port = int(sys.argv[1])
body = b"x" * 1024
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path != "/bench":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        return
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
with Server(("127.0.0.1", port), Handler) as httpd:
    httpd.serve_forever()
PY
cat > "$WORK/qpxd-general.yaml" <<YAML
state_dir: "$STATE_DIR"
telemetry:
  system_log:
    level: warn
    format: json
runtime:
  worker_threads: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false
  upstream_proxy_max_concurrent_per_endpoint: 512
  upstream_max_idle_connections_per_origin: 256
edges:
  - kind: reverse
    name: layout-general
    listen: 127.0.0.1:${QPX_PORT}
    routes:
      - name: bench
        streaming_requirement: required
        streaming:
          max_response_body_bytes: 1048576
        match: {}
        target:
          type: upstream
          upstreams: [http://127.0.0.1:${BACKEND_PORT}]
YAML

python3 "$WORK/backend.py" "$BACKEND_PORT" >"$LOG_DIR/backend.log" 2>&1 &
BACKEND_PID=$!
PIDS+=("$BACKEND_PID")

wait_http() {
  local port="$1" pid="$2" log="$3" tries=0
  while [ "$tries" -lt 300 ]; do
    if curl -fsS --http1.1 --max-time 2 "http://127.0.0.1:${port}/bench" >/dev/null 2>&1; then
      return 0
    fi
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      echo "build-qpxd-layout: qpxd exited before ready; see $log" >&2
      cat "$log" >&2 || true
      return 1
    fi
    tries=$((tries + 1))
    sleep 0.2
  done
  echo "build-qpxd-layout: timeout waiting on port $port" >&2
  cat "$log" >&2 || true
  return 1
}

# Backend readiness is best-effort; the training run still validates readiness.
sleep 0.5

# --- Callgrind training: startup general config records touched symbols. ---
valgrind --tool=callgrind --dump-instr=yes --compress-pos=no --compress-strings=no \
  --callgrind-out-file="$WORK/startup" "$BIN" run --config "$WORK/qpxd-general.yaml" \
  >"$WORK/startup.log" 2>&1 &
TRAIN_PID=$!
PIDS+=("$TRAIN_PID")
if ! wait_http "$QPX_PORT" "$TRAIN_PID" "$WORK/startup.log"; then
  echo "build-qpxd-layout: training startup failed" >&2
  exit 1
fi
if ! callgrind_control -d "$TRAIN_PID" >/dev/null 2>&1; then
  echo "build-qpxd-layout: callgrind dump failed" >&2
  exit 1
fi
if ! kill -TERM "$TRAIN_PID" >/dev/null 2>&1; then
  echo "build-qpxd-layout: training stop failed" >&2
  exit 1
fi
wait "$TRAIN_PID" 2>/dev/null || [ "$?" = 143 ] || true
# Drop the training pid from the cleanup list (already reaped).
PIDS=("$BACKEND_PID")

if [ ! -f "$WORK/startup.1" ]; then
  echo "build-qpxd-layout: missing callgrind dump $WORK/startup.1" >&2
  exit 1
fi
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd -P)/$(basename "$BIN")"
if ! nm -nS --defined-only "$BIN" | python3 "$ROOT_DIR/scripts/lib/startup_layout.py" \
  "$WORK/startup.1" "$BIN_ABS" "$WORK/startup.order" >"$WORK/layout.json"; then
  echo "build-qpxd-layout: startup order training failed" >&2
  exit 1
fi
[ -s "$WORK/startup.order" ] || { echo "build-qpxd-layout: empty startup order" >&2; exit 1; }

# --- Count aligned 64 KiB windows containing ordered symbol starts. ---
layout_windows() {
  nm --defined-only "$1" | awk '
    NR == FNR { wanted[$1] = 1; next }
    $2 ~ /^[tTW]$/ && $3 in wanted {
      found[$3] = 1; windows[substr($1, 1, length($1)-4)] = 1
    }
    END { if (!length(found) || length(found) != length(wanted)) exit 1; print length(windows) }
  ' "$WORK/startup.order" -
}
BEFORE="$(layout_windows "$BIN")" || { echo "build-qpxd-layout: baseline window count failed" >&2; exit 1; }

# --- Relink with LLD --symbol-ordering-file under otherwise same settings. ---
# Preserve RELR packing explicitly: build.rs skips its default packing once
# link args are present, so re-add it for glibc 2.36+ the same way.
RELR_ARG=()
if getconf GNU_LIBC_VERSION 2>/dev/null | grep -q "glibc 2.3[6-9]\|glibc 2.[4-9][0-9]\|glibc [3-9]"; then
  RELR_ARG=(-C "link-arg=-Wl,-z,pack-relative-relocs")
fi
if ! CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=1 \
  cargo rustc --release --locked --target "$TARGET" -p qpxd --bin qpxd --features "$FEATURES_EXTRA" -- \
  "-C" "link-arg=-Wl,--symbol-ordering-file=$WORK/startup.order" \
  "${RELR_ARG[@]}"; then
  echo "build-qpxd-layout: LLD relink failed" >&2
  # Restore baseline bytes before reporting failure to preserve artifact path.
  cp -p "$WORK/baseline" "$BIN"
  exit 1
fi
AFTER="$(layout_windows "$BIN")" || {
  echo "build-qpxd-layout: ordered window count failed" >&2
  cp -p "$WORK/baseline" "$BIN"
  exit 1
}
echo "startup order symbol starts: $BEFORE -> $AFTER aligned 64 KiB windows"
if [ "$AFTER" -ge "$BEFORE" ]; then
  echo "build-qpxd-layout: spread unchanged ($BEFORE -> $AFTER); restoring the baseline binary" >&2
  cp -p "$WORK/baseline" "$BIN"
  chmod "$BASELINE_MODE" "$BIN" || true
  UNCHANGED=1
else
  UNCHANGED=0
fi
ORDERED_MODE="$(require_mode "$BIN")"
if [ "$ORDERED_MODE" != "$BASELINE_MODE" ]; then
  chmod "$BASELINE_MODE" "$BIN" || { echo "build-qpxd-layout: permission restore failed" >&2; exit 1; }
fi

# Publish the trained order and layout summary.
cp "$WORK/startup.order" "$OUT_DIR/qpxd-startup.order"
cp "$WORK/layout.json" "$OUT_DIR/qpxd-startup-layout.json"
printf '%s -> %s aligned 64 KiB windows\n' "$BEFORE" "$AFTER" > "$OUT_DIR/qpxd-startup-windows.txt"
publish_bin

if [ "$UNCHANGED" = 1 ]; then
  exit 3
fi
