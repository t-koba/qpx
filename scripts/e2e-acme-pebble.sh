#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QPXD_BIN="${QPXD_BIN:-$ROOT_DIR/target/debug/qpxd}"
TMP_PARENT="${QPX_ACME_PEBBLE_TMPDIR:-/private/tmp}"
if [ ! -d "$TMP_PARENT" ]; then
  TMP_PARENT="${TMPDIR:-/tmp}"
fi
TMP_DIR="$(mktemp -d "$TMP_PARENT/qpx-acme-pebble.XXXXXX")"
BIN_DIR="$TMP_DIR/bin"
LOG_DIR="$TMP_DIR/logs"
STATE_ROOT="$TMP_DIR/state"
mkdir -p "$BIN_DIR" "$LOG_DIR" "$STATE_ROOT"

DNS01_SNI="f3-dns01.example.com"
CHALL_DNS_HOST="_acme-challenge.${DNS01_SNI}."
PIDS=()

report_dns_history() {
  local history
  local body url
  local -a request
  printf -v body '{"host":"%s"}' "$CHALL_DNS_HOST"
  url="http://127.0.0.1:${CHALL_MGMT_PORT}/dns-request-history"
  request=(-fsS --max-time 2 -H 'Content-Type: application/json' --data "$body" "$url")
  if ! history="$(curl "${request[@]}" 2>/dev/null)"; then
    echo "[ACME-E2E] Pebble DNS request history unavailable" >&2
    return 0
  fi
  printf '%s\n' "$history" | python3 -c '
import json, sys
expected = sys.argv[1].lower().rstrip(".")
try:
    events = json.load(sys.stdin)
except (json.JSONDecodeError, TypeError):
    print("[ACME-E2E] Pebble DNS request history malformed")
    raise SystemExit(0)
if not isinstance(events, list):
    print("[ACME-E2E] Pebble DNS request history malformed")
    raise SystemExit(0)
# Keep diagnostics aggregate and bounded: never print names or unknown raw codes.
type_names = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
    257: "CAA",
}
class_names = {
    1: "IN",
    3: "CH",
    4: "HS",
    254: "NONE",
    255: "ANY",
}
question_count = 0
type_counts = {}
class_counts = {}
for event in events:
    if not isinstance(event, dict):
        continue
    question = event.get("Question")
    if not isinstance(question, dict):
        continue
    name = question.get("Name")
    qtype = question.get("Qtype")
    qclass = question.get("Qclass")
    if (isinstance(name, str) and name.lower().rstrip(".") == expected
            and type(qtype) is int and type(qclass) is int):
        question_count += 1
        type_name = type_names.get(qtype, "OTHER")
        class_name = class_names.get(qclass, "OTHER")
        type_counts[type_name] = type_counts.get(type_name, 0) + 1
        class_counts[class_name] = class_counts.get(class_name, 0) + 1

def summarize(counts):
    return ",".join(f"{name}={counts[name]}" for name in sorted(counts)) or "none"

print(f"[ACME-E2E] Pebble DNS questions for challenge host: {question_count}")
print(f"[ACME-E2E] Pebble DNS query types for challenge host: {summarize(type_counts)}")
print(f"[ACME-E2E] Pebble DNS query classes for challenge host: {summarize(class_counts)}")
' "$CHALL_DNS_HOST" >&2 || true
}

report_failure_diagnostics() {
  local challenge log_file
  for challenge in http-01 tls-alpn-01 dns-01; do
    log_file="$LOG_DIR/qpxd-$challenge.log"
    if [ -f "$log_file" ]; then
      python3 "$ROOT_DIR/scripts/acme_pebble_log_summary.py" "qpxd-$challenge" "$log_file" >&2 || true
    fi
  done
  for challenge in pebble pebble-challtestsrv; do
    if [ "$challenge" = pebble ]; then
      log_file="$LOG_DIR/pebble.log"
    else
      log_file="$LOG_DIR/challtestsrv.log"
    fi
    if [ -f "$log_file" ]; then
      python3 "$ROOT_DIR/scripts/acme_pebble_log_summary.py" "$challenge" "$log_file" >&2 || true
    fi
  done
}

cleanup() {
  local exit_status=$?
  local pid
  trap - EXIT
  if [ "$exit_status" -ne 0 ] && [ -n "${CHALL_MGMT_PORT:-}" ]; then
    report_dns_history
  fi
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  if [ "$exit_status" -ne 0 ]; then
    report_failure_diagnostics
  fi
  rm -rf "$TMP_DIR"
  exit "$exit_status"
}
trap cleanup EXIT

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

register_pid() {
  PIDS+=("$1")
}

pick_ports() {
  python3 - <<'PY'
import socket

sockets = []
try:
    for _ in range(8):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.bind(("::1", 0))
        sockets.append(sock)
    print(" ".join(str(sock.getsockname()[1]) for sock in sockets))
finally:
    for sock in sockets:
        sock.close()
PY
}

resolve_pebble_binary() {
  local name="$1" override_var="$2"
  local version=v2.10.3
  local output override os arch platform expected actual archive url
  if [ "${!override_var+x}" = x ]; then
    override="${!override_var}"
    if ! output="$(type -P -- "$override")" || [ ! -f "$output" ] || [ ! -x "$output" ]; then
      printf '[ACME-E2E] invalid %s override (not an executable path or command)\n' "$override_var" >&2
      return 1
    fi
    case "$output" in
      */*) ;;
      *) output="./$output" ;;
    esac
    printf '[ACME-E2E] %s: using explicit %s override\n' "$name" "$override_var" >&2
    printf '%s\n' "$output"
    return
  fi

  os="$(uname -s)" || return 1
  arch="$(uname -m)" || return 1
  case "$os/$arch" in
    Linux/x86_64) platform="linux-amd64" ;;
    Darwin/arm64) platform="darwin-arm64" ;;
    Darwin/x86_64) platform="darwin-amd64" ;;
    *)
      printf '[ACME-E2E] automatic %s download is unsupported on %s/%s; set %s\n' "$name" "$os" "$arch" "$override_var" >&2
      return 1
      ;;
  esac

  # SHA-256 digests of the complete archives from the upstream v2.10.3 release API.
  case "$name/$platform" in
    pebble/linux-amd64) expected=7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2 ;;
    pebble/darwin-arm64) expected=4d829e2bcb4541e6d4ecd0a9cf3d1350e83699d8929a51bba5cb500aef599096 ;;
    pebble/darwin-amd64) expected=bc1bbf5f923e355ee7f4f3ca88b9eb606e95ec7c326787ce09e83330bb8480b2 ;;
    pebble-challtestsrv/linux-amd64) expected=00b2c5ef525cd8ad56cda898a7cac6169a10b0fd3f2a7456fe0cec92e7b36cb6 ;;
    pebble-challtestsrv/darwin-arm64) expected=e1153fa0f723d5c55779225c5762c93c9290fcaafdab816cd4f9afdc2ce67796 ;;
    pebble-challtestsrv/darwin-amd64) expected=d241a3a59b54cf554b175c1f2f01248ddf66dbf52744bd8fcc142906de0e1b90 ;;
    *) return 1 ;;
  esac
  archive="$TMP_DIR/${name}-${platform}.tar.gz"
  url="https://github.com/letsencrypt/pebble/releases/download/$version/${archive##*/}"
  curl -fsSL -o "$archive" "$url" || return 1
  actual="$(openssl dgst -sha256 <"$archive")" || return 1
  actual="${actual##* }"
  if [ "$actual" != "$expected" ]; then
    printf '[ACME-E2E] SHA-256 mismatch for %s %s: expected %s, got %s\n' "${archive##*/}" "$version" "$expected" "$actual" >&2
    return 1
  fi

  output="$BIN_DIR/$name"
  tar xz -f "$archive" -C "$BIN_DIR" --strip-components=3 || return 1
  chmod +x "$output" || return 1
  printf '[ACME-E2E] %s: using pinned %s (%s)\n' "$name" "$version" "$platform" >&2
  printf '%s\n' "$output"
}

wait_for_url() {
  local name="$1"
  local url="$2"
  local pid="$3"
  local curl_args=("${@:4}")
  local tries=0
  while [ "$tries" -lt 150 ]; do
    if curl -fsS --max-time 2 "${curl_args[@]}" "$url" >/dev/null 2>&1; then
      return 0
    fi
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      echo "$name exited before becoming ready" >&2
      exit 1
    fi
    tries=$((tries + 1))
    sleep 0.2
  done
  echo "timeout waiting for $name" >&2
  exit 1
}

wait_for_tcp() {
  local name="$1"
  local host="$2"
  local port="$3"
  local pid="$4"
  local tries=0
  while [ "$tries" -lt 150 ]; do
    if (echo >/dev/tcp/"$host"/"$port") >/dev/null 2>&1; then
      return 0
    fi
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      echo "$name exited before opening its management listener" >&2
      exit 1
    fi
    tries=$((tries + 1))
    sleep 0.2
  done
  echo "timeout waiting for $name" >&2
  exit 1
}

wait_for_cert() {
  local sni="$1"
  local state_dir="$2"
  local qpxd_pid="$3"
  local cert="$state_dir/acme/certs/$sni/cert.pem"
  local key="$state_dir/acme/certs/$sni/key.pem"
  local tries=0
  while [ "$tries" -lt 180 ]; do
    if [ -s "$cert" ] && [ -s "$key" ]; then
      if ! openssl x509 -in "$cert" -noout -subject -issuer >/dev/null 2>&1; then
        echo "qpxd wrote an invalid ACME certificate" >&2
        exit 1
      fi
      return 0
    fi
    if ! kill -0 "$qpxd_pid" >/dev/null 2>&1; then
      echo "qpxd exited before issuing an ACME certificate" >&2
      exit 1
    fi
    tries=$((tries + 1))
    sleep 1
  done
  echo "timeout waiting for an ACME certificate" >&2
  exit 1
}

stop_pid() {
  local pid="$1"
  if kill -0 "$pid" >/dev/null 2>&1; then
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  fi
}

write_dns_hooks() {
  local management_port="$1"
  local set_hook="$TMP_DIR/dns-set.sh"
  local clear_hook="$TMP_DIR/dns-clear.sh"
  cat >"$set_hook" <<SH
#!/usr/bin/env bash
set -euo pipefail
curl -fsS -X POST -H 'Content-Type: application/json' \\
  --data "{\\"host\\":\\"_acme-challenge.\${QPX_ACME_DOMAIN}.\\",\\"value\\":\\"\${QPX_ACME_TXT_VALUE}\\"}" \\
  "http://127.0.0.1:${management_port}/set-txt" >/dev/null
SH
  cat >"$clear_hook" <<SH
#!/usr/bin/env bash
set -euo pipefail
curl -fsS -X POST -H 'Content-Type: application/json' \\
  --data "{\\"host\\":\\"_acme-challenge.\${QPX_ACME_DOMAIN}.\\"}" \\
  "http://127.0.0.1:${management_port}/clear-txt" >/dev/null
SH
  chmod +x "$set_hook" "$clear_hook"
  printf '%s %s\n' "$set_hook" "$clear_hook"
}

write_qpxd_config() {
  local config="$1"
  local state_dir="$2"
  local sni="$3"
  local challenge="$4"
  local pebble_port="$5"
  local http_port="$6"
  local tls_port="$7"
  local set_hook="${8:-}"
  local clear_hook="${9:-}"

  {
    cat <<YAML
state_dir: "$state_dir"
acme:
  enabled: true
  terms_of_service_agreed: true
  email: ops@example.invalid
  directory_url: "https://127.0.0.1:${pebble_port}/dir"
  challenge: "$challenge"
  renew_before_days: 30
YAML
    if [ "$challenge" = "http-01" ]; then
      printf '  http01_listen: "[::]:%s"\n' "$http_port"
    fi
    if [ "$challenge" = "dns-01" ]; then
      cat <<YAML
  dns_hook:
    set_command: "$set_hook"
    clear_command: "$clear_hook"
    propagation_wait_secs: 1
YAML
    fi
    cat <<YAML
edges:
- kind: reverse
  name: "acme-${challenge}"
  listen: "[::]:${tls_port}"
  tls:
    certificates:
    - sni: "$sni"
  routes:
  - match:
      host:
      - "$sni"
    target:
      type: local_response
      response:
        status: 200
        body: "ACME_OK"
YAML
  } >"$config"
}

run_case() {
  local challenge="$1"
  local sni="$2"
  local pebble_port="$3"
  local http_port="$4"
  local tls_port="$5"
  local set_hook="${6:-}"
  local clear_hook="${7:-}"
  local state_dir="$STATE_ROOT/$challenge"
  local config="$TMP_DIR/qpxd-$challenge.yaml"
  local log_file="$LOG_DIR/qpxd-$challenge.log"
  mkdir -p "$state_dir"
  write_qpxd_config "$config" "$state_dir" "$sni" "$challenge" "$pebble_port" "$http_port" "$tls_port" "$set_hook" "$clear_hook"
  QPX_ACME_ROOT_CERT="$TMP_DIR/pebble-ca.pem" QPX_STATE_DIR="$state_dir" "$QPXD_BIN" run --config "$config" >"$log_file" 2>&1 &
  local pid=$!
  register_pid "$pid"
  wait_for_cert "$sni" "$state_dir" "$pid"
  stop_pid "$pid"
  echo "[ACME-E2E] $challenge issued certificate for $sni"
}

require_cmd curl
require_cmd openssl
require_cmd python3

if [ ! -x "$QPXD_BIN" ]; then
  echo "missing qpxd binary (QPXD_BIN must refer to an executable)" >&2
  exit 1
fi

PEBBLE_BIN="$(resolve_pebble_binary pebble PEBBLE_BIN)"
CHALLTESTSRV_BIN="$(resolve_pebble_binary pebble-challtestsrv CHALLTESTSRV_BIN)"

read -r PEBBLE_PORT PEBBLE_MGMT_PORT CHALL_DNS_PORT CHALL_MGMT_PORT HTTP_PORT TLS_PORT CHALL_HTTP_PORT CHALL_TLS_PORT < <(pick_ports)

openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
  -keyout "$TMP_DIR/pebble-ca.key" \
  -out "$TMP_DIR/pebble-ca.pem" \
  -subj "/CN=qpx pebble e2e root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$TMP_DIR/pebble.key" \
  -out "$TMP_DIR/pebble.csr" \
  -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" >/dev/null 2>&1
cat >"$TMP_DIR/pebble-server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF
openssl x509 -req -days 2 \
  -in "$TMP_DIR/pebble.csr" \
  -CA "$TMP_DIR/pebble-ca.pem" \
  -CAkey "$TMP_DIR/pebble-ca.key" \
  -CAcreateserial \
  -out "$TMP_DIR/pebble.pem" \
  -extfile "$TMP_DIR/pebble-server.ext" >/dev/null 2>&1

cat >"$TMP_DIR/pebble-config.json" <<JSON
{
  "pebble": {
    "listenAddress": "127.0.0.1:${PEBBLE_PORT}",
    "managementListenAddress": "127.0.0.1:${PEBBLE_MGMT_PORT}",
    "certificate": "$TMP_DIR/pebble.pem",
    "privateKey": "$TMP_DIR/pebble.key",
    "httpPort": ${HTTP_PORT},
    "tlsPort": ${TLS_PORT},
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "domainBlocklist": [],
    "retryAfter": {
      "authz": 1,
      "order": 1
    }
  }
}
JSON

"$CHALLTESTSRV_BIN" \
  -management ":${CHALL_MGMT_PORT}" \
  -dnsserver ":${CHALL_DNS_PORT}" \
  -http01 ":${CHALL_HTTP_PORT}" \
  -tlsalpn01 ":${CHALL_TLS_PORT}" \
  -https01 "" \
  -doh "" >"$LOG_DIR/challtestsrv.log" 2>&1 &
CHALL_PID=$!
register_pid "$CHALL_PID"
wait_for_tcp "pebble-challtestsrv" "127.0.0.1" "$CHALL_MGMT_PORT" "$CHALL_PID"

# Keep randomized badNonce retry coverage without Pebble's flaky 5% default.
PEBBLE_WFE_NONCEREJECT="${PEBBLE_WFE_NONCEREJECT:-1}" PEBBLE_VA_NOSLEEP=1 "$PEBBLE_BIN" \
  -config "$TMP_DIR/pebble-config.json" \
  -dnsserver "127.0.0.1:${CHALL_DNS_PORT}" \
  -strict >"$LOG_DIR/pebble.log" 2>&1 &
PEBBLE_PID=$!
register_pid "$PEBBLE_PID"
wait_for_url "pebble" "https://127.0.0.1:${PEBBLE_PORT}/dir" "$PEBBLE_PID" --cacert "$TMP_DIR/pebble-ca.pem"

read -r DNS_SET_HOOK DNS_CLEAR_HOOK < <(write_dns_hooks "$CHALL_MGMT_PORT")

run_case "http-01" "f3-http01.example.com" "$PEBBLE_PORT" "$HTTP_PORT" "$TLS_PORT"
run_case "tls-alpn-01" "f3-tlsalpn.example.com" "$PEBBLE_PORT" "$HTTP_PORT" "$TLS_PORT"
run_case "dns-01" "$DNS01_SNI" "$PEBBLE_PORT" "$HTTP_PORT" "$TLS_PORT" "$DNS_SET_HOOK" "$DNS_CLEAR_HOOK"

echo "[ACME-E2E] all Pebble checks passed"
