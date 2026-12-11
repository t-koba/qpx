#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${QPX_H3_INTEROP_OUT_DIR:-$ROOT_DIR/target/interop}"
OUT_FILE="${QPX_H3_INTEROP_JSON:-$OUT_DIR/qpx-h3-matrix.json}"
REQUESTED="${1:-all}"
BACKENDS="${QPX_H3_INTEROP_BACKENDS:-h3 qpx_h3}"
COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || printf unknown)"
TESTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
TMP_ROWS="$(mktemp "${TMPDIR:-/tmp}/qpx-h3-rows.XXXXXX")"
trap 'rm -f "$TMP_ROWS"' EXIT
KNOWN_LIMITATION="aggregate repository suite pass; feature-gated tests vary by backend; not protocol-specific or external-interoperability evidence"

# Opt-in qlog capture: when the caller sets a nonempty QPX_QLOG_DIR, each
# backend/scenario row gets a fresh unique mktemp -d subdirectory
# (run.XXXXXX) under the canonical base. The directory is passed as an
# environment assignment to that row's cargo invocation with the http3-qlog
# feature enabled; only *.sqlog files with a valid qlog event record are
# reported relative to the base, never absolute. Header-only files are ignored.
# Caller files are never removed or overwritten. Unset/empty means no scan.
QLOG_BASE="${QPX_QLOG_DIR:-}"
QLOG_BASE_ABS=""
QLOG_FEATURE_SUFFIX=""
if [ -n "$QLOG_BASE" ]; then
  mkdir -p "$QLOG_BASE"
  QLOG_BASE_ABS="$(cd "$QLOG_BASE" && pwd -P)"
  QLOG_FEATURE_SUFFIX=",http3-qlog"
fi

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g'
}

record_pass() {
  local backend="$1" scenario="$2" command="$3" qlog_available="$4" qlog_paths_json="$5"
  printf '{"backend":"%s","scenario":"%s","peer_client":"repository contract","pass_fail":"pass","qlog_available":"%s","qlog_paths":%s,"known_limitation":"%s","tested_commit":"%s","tested_at":"%s","command_or_test":"%s"}\n' \
    "$(json_escape "$backend")" "$(json_escape "$scenario")" \
    "$(json_escape "$qlog_available")" "$qlog_paths_json" \
    "$(json_escape "$KNOWN_LIMITATION")" \
    "$(json_escape "$COMMIT")" "$(json_escape "$TESTED_AT")" \
    "$(json_escape "$command")" >>"$TMP_ROWS"
}

collect_qlog_paths_json() {
  local run_dir="$1" base_abs="$2"
  if [ -z "$run_dir" ] || [ ! -d "$run_dir" ]; then
    printf '[]'
    return 0
  fi
  local found=0
  local json="[]"
  local first=1
  local f rel esc
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    # Quinn writes a JSON-SEQ header as soon as a server config is built,
    # before any connection events exist. Count only actual qlog event records.
    if ! jq --seq -e 'select(type == "object" and (.time | type == "number") and (.name | type == "string") and has("data"))' "$f" >/dev/null 2>&1; then
      continue
    fi
    rel="${f#$base_abs/}"
    esc="$(json_escape "$rel")"
    if [ "$first" -eq 1 ]; then
      json="[\"$esc\""
      first=0
    else
      json="$json,\"$esc\""
    fi
    found=1
  done < <(find "$run_dir" -type f -name '*.sqlog' -size +0c 2>/dev/null | LC_ALL=C sort)
  if [ "$found" -eq 1 ]; then
    json="$json]"
  fi
  printf '%s' "$json"
}

run_contract() {
  local backend="$1" scenario="$2" command="$3"
  echo "[h3-interop] $backend: $scenario"
  local run_qlog_dir=""
  if [ -n "$QLOG_BASE_ABS" ]; then
    # Fresh unique subdirectory per invocation; never removes caller files.
    run_qlog_dir="$(mktemp -d "$QLOG_BASE_ABS/run.XXXXXX")"
  fi
  if [ -n "$run_qlog_dir" ]; then
    # Pass the directory as an environment assignment, never interpolated
    # into the command string, so command_or_test stays path-free.
    (cd "$ROOT_DIR" && QPX_QLOG_DIR="$run_qlog_dir" bash -euo pipefail -c "$command")
  else
    (cd "$ROOT_DIR" && bash -euo pipefail -c "$command")
  fi
  local qlog_available="no"
  local qlog_paths_json="[]"
  if [ -n "$run_qlog_dir" ]; then
    qlog_paths_json="$(collect_qlog_paths_json "$run_qlog_dir" "$QLOG_BASE_ABS")"
    if [ "$qlog_paths_json" != "[]" ]; then
      qlog_available="yes"
    fi
  fi
  record_pass "$backend" "$scenario" "$command" "$qlog_available" "$qlog_paths_json"
}

for backend in $BACKENDS; do
  case "$backend" in
    h3) features="http3-backend-h3,tls-rustls,mitm$QLOG_FEATURE_SUFFIX" ;;
    qpx_h3) features="http3-backend-qpx,tls-rustls,mitm$QLOG_FEATURE_SUFFIX" ;;
    *) echo "unknown backend: $backend" >&2; exit 2 ;;
  esac
  case "$REQUESTED" in
    all)
      run_contract "$backend" "h3_streaming_e2e suite" \
        "cargo test -p qpxd --test h3_streaming_e2e --locked --features $features -- --test-threads=1"
      run_contract "$backend" "forward_e2e suite" \
        "cargo test -p qpxd --test forward_e2e --locked --features $features -- --test-threads=1"
      run_contract "$backend" "reverse_h3_e2e suite" \
        "cargo test -p qpxd --test reverse_h3_e2e --locked --features $features -- --test-threads=1"
      ;;
    streaming)
      run_contract "$backend" "h3_streaming_e2e suite" \
        "cargo test -p qpxd --test h3_streaming_e2e --locked --features $features -- --test-threads=1"
      ;;
    connect)
      run_contract "$backend" "forward_e2e suite" \
        "cargo test -p qpxd --test forward_e2e --locked --features $features -- --test-threads=1"
      ;;
    reverse)
      run_contract "$backend" "reverse_h3_e2e suite" \
        "cargo test -p qpxd --test reverse_h3_e2e --locked --features $features -- --test-threads=1"
      ;;
    *) echo "unknown scenario: $REQUESTED" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUT_DIR"
jq -s . "$TMP_ROWS" >"$OUT_FILE"
if ! jq -e 'length > 0 and all(.[]; .pass_fail == "pass")' "$OUT_FILE" >/dev/null; then
  echo "H3 interoperability matrix contains a non-pass result" >&2
  exit 1
fi
echo "wrote verified H3 matrix: $OUT_FILE"
