#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/temp-dir.sh"
QPXD_BIN="${QPXD_BIN:-$ROOT_DIR/target/debug/qpxd}"
CERBOS_IMAGE="ghcr.io/cerbos/cerbos@sha256:86f768368bbab30ceddd39e0e6df3d9ff8824c5f324af255a5573f0bddaae042"
ORIGIN_PORT="${QPX_PROVIDER_MATRIX_ORIGIN_PORT:-18090}"
TMP_DIR="$(make_temp_dir qpx-provider-e2e)"
PIDS=()
CONTAINERS=()

cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  for container in "${CONTAINERS[@]}"; do docker rm -f "$container" >/dev/null 2>&1 || true; done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

wait_http() {
  local url="$1"
  for _ in $(seq 1 120); do
    if curl -fsS "$url" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "endpoint did not become ready: $url" >&2
  return 1
}

wait_tcp() {
  local port="$1"
  for _ in $(seq 1 60); do
    if nc -z 127.0.0.1 "$port" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "TCP listener did not become ready: $port" >&2
  return 1
}


start_origin() {
  python3 -m http.server "$ORIGIN_PORT" --bind 127.0.0.1 --directory "$TMP_DIR" >"$TMP_DIR/origin.log" 2>&1 &
  PIDS+=("$!")
  wait_http "http://127.0.0.1:$ORIGIN_PORT/"
}

start_qpx() {
  local config="$1" log="$2"
  QPX_STATE_DIR="$TMP_DIR/state-$log" "$QPXD_BIN" run -c "$config" >"$TMP_DIR/$log.log" 2>&1 &
  PIDS+=("$!")
}


test_cerbos() {
  local name="qpx-cerbos-ci-$RANDOM"
  CONTAINERS+=("$name")
  docker run -d --name "$name" --network host \
    -v "$ROOT_DIR/integration/providers/cerbos/conf.yaml:/conf.yaml:ro" \
    -v "$ROOT_DIR/integration/providers/cerbos/policies:/policies:ro" \
    "$CERBOS_IMAGE" server --config=/conf.yaml >/dev/null
  wait_http http://127.0.0.1:18083/_cerbos/health
  start_qpx "$ROOT_DIR/integration/providers/cerbos/qpx.yaml" cerbos-qpx
  wait_tcp 18084
  curl -fsS -x http://127.0.0.1:18084 "http://127.0.0.1:$ORIGIN_PORT/" >/dev/null
  if curl -fsS -X POST -x http://127.0.0.1:18084 "http://127.0.0.1:$ORIGIN_PORT/" >/dev/null 2>&1; then
    echo "Cerbos denied action was forwarded" >&2
    return 1
  fi
}

test_qid() {
  local qid_dir="${SISTER_QID_REPO_DIR:?SISTER_QID_REPO_DIR is required}"
  qid_dir="$(cd "$qid_dir" && pwd)"
  local fixture_dir="$ROOT_DIR/integration/providers/qid"
  local runtime_dir="$TMP_DIR/qid"
  mkdir -p "$runtime_dir"
  cp "$fixture_dir/qid.yaml" "$fixture_dir/policy.json" "$runtime_dir/"

  cargo build --manifest-path "$qid_dir/Cargo.toml" --locked --bin qidd
  (
    cd "$runtime_dir"
    "$qid_dir/target/debug/qidd" -c qid.yaml
  ) >"$TMP_DIR/qidd.log" 2>&1 &
  PIDS+=("$!")
  if ! wait_http http://127.0.0.1:8443/health; then
    cat "$TMP_DIR/qidd.log" >&2
    return 1
  fi

  export QPX_DECISION_CLIENT_SECRET=qpx-provider-matrix-secret
  start_qpx "$fixture_dir/qpx.yaml" qid-decision-service-qpx
  wait_tcp 18088
  if ! curl -fsS -x http://127.0.0.1:18088 \
    "http://127.0.0.1:$ORIGIN_PORT/" >/dev/null; then
    cat "$TMP_DIR/qid-decision-service-qpx.log" >&2
    return 1
  fi
  unset QPX_DECISION_CLIENT_SECRET
}

start_origin
test_qid
test_cerbos
echo "provider-neutral integration matrix passed"
