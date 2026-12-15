#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/scripts/lib/temp-dir.sh"
QPXD_BIN="${QPXD_BIN:?QPXD_BIN is required}"
CLIENT="${1:?client name is required}"
TMP_DIR="$(make_temp_dir qpx-h3-external)"
ARTIFACT_DIR="${H3_INTEROP_ARTIFACT_DIR:-$ROOT_DIR/target/h3-interop/$CLIENT}"
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
QPXD_PID=""
EXPECTED="qpx-h3-external-interop"
URL="https://localhost:18443/"

cleanup() {
  local status=$?
  if [[ -n "$QPXD_PID" ]]; then kill "$QPXD_PID" 2>/dev/null || true; fi
  if (( status != 0 )); then
    for log in qpxd.log client.out client.err; do
      if [[ -f "$ARTIFACT_DIR/$log" ]]; then cat "$ARTIFACT_DIR/$log" >&2; fi
    done
  fi
  rm -rf "$TMP_DIR"
  return "$status"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
  -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1
SPKI_HASH="$(openssl x509 -in "$TMP_DIR/cert.pem" -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A)"
mkdir -p "$TMP_DIR/state"
QPX_STATE_DIR="$TMP_DIR/state" QPX_TLS_CERT="$TMP_DIR/cert.pem" QPX_TLS_KEY="$TMP_DIR/key.pem" \
  "$QPXD_BIN" run -c "$ROOT_DIR/integration/h3/qpx.yaml" >"$ARTIFACT_DIR/qpxd.log" 2>&1 &
QPXD_PID=$!
sleep 1
if ! kill -0 "$QPXD_PID" 2>/dev/null; then
  exit 1
fi

case "$CLIENT" in
  aioquic)
    : "${AIOQUIC_DIR:?AIOQUIC_DIR is required}"
    mkdir -p "$TMP_DIR/aioquic-output"
    timeout 45 python3 "$AIOQUIC_DIR/examples/http3_client.py" --ca-certs "$TMP_DIR/cert.pem" \
      --output-dir "$TMP_DIR/aioquic-output" "$URL"
    cp "$TMP_DIR/aioquic-output/index.html" "$ARTIFACT_DIR/client.out"
    ;;
  curl)
    : "${CURL_HTTP3_BIN:?CURL_HTTP3_BIN is required}"
    timeout 45 "$CURL_HTTP3_BIN" --http3-only --cacert "$TMP_DIR/cert.pem" --silent --show-error "$URL" >"$ARTIFACT_DIR/client.out"
    ;;
  ngtcp2)
    : "${NGTCP2_CLIENT_BIN:?NGTCP2_CLIENT_BIN is required}"
    mkdir -p "$TMP_DIR/ngtcp2-output"
    timeout 45 "$NGTCP2_CLIENT_BIN" --exit-on-first-stream-close \
      --download="$TMP_DIR/ngtcp2-output" localhost 18443 "$URL"
    cp "$TMP_DIR/ngtcp2-output/index.html" "$ARTIFACT_DIR/client.out"
    ;;
  quiche)
    : "${QUICHE_CLIENT_BIN:?QUICHE_CLIENT_BIN is required}"
    if ! timeout 45 "$QUICHE_CLIENT_BIN" --no-verify "$URL" >"$ARTIFACT_DIR/client.out"; then
      exit 1
    fi
    ;;
  chromium)
    : "${CHROMIUM_BIN:?CHROMIUM_BIN is required}"
    "$CHROMIUM_BIN" --version >"$ARTIFACT_DIR/client-version.txt"
    timeout 45 "$CHROMIUM_BIN" --headless --disable-gpu --no-sandbox \
      --log-net-log="$ARTIFACT_DIR/netlog.json" \
      --enable-quic --origin-to-force-quic-on=localhost:18443 \
      --ignore-certificate-errors-spki-list="$SPKI_HASH" --dump-dom "$URL" >"$ARTIFACT_DIR/client.out" 2>"$ARTIFACT_DIR/client.err"
    ;;
  *)
    echo "unknown external H3 client: $CLIENT" >&2
    exit 2
    ;;
esac

if ! grep -q "$EXPECTED" "$ARTIFACT_DIR/client.out"; then
  echo "$CLIENT did not receive the expected HTTP/3 response" >&2
  exit 1
fi
echo "$CLIENT HTTP/3 interop passed"
