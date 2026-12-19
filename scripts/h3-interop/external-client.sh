#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/scripts/lib/temp-dir.sh"
QPXD_BIN="${QPXD_BIN:?QPXD_BIN is required}"
CLIENT="${1:?client name is required}"
TMP_DIR="$(make_temp_dir qpx-h3-external)"
QPXD_PID=""
EXPECTED="qpx-h3-external-interop"
H3_PORT=18443
URL="https://localhost:${H3_PORT}/"

cleanup() {
  if [[ -n "$QPXD_PID" ]]; then kill "$QPXD_PID" 2>/dev/null || true; fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

summarize_chromium_netlog() {
  # Diagnostics must never replace the client status or payload assertion.
  python3 "$ROOT_DIR/scripts/h3-interop/chromium-netlog-summary.py" \
    "$TMP_DIR/chromium-netlog.json" >&2 || true
}

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$TMP_DIR/key.pem" -out "$TMP_DIR/cert.pem" \
  -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1
SPKI_HASH="$(openssl x509 -in "$TMP_DIR/cert.pem" -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary \
  | openssl base64 -A)"
mkdir -p "$TMP_DIR/state"
QPX_STATE_DIR="$TMP_DIR/state" QPX_TLS_CERT="$TMP_DIR/cert.pem" QPX_TLS_KEY="$TMP_DIR/key.pem" \
  "$QPXD_BIN" run -c "$ROOT_DIR/integration/h3/qpx.yaml" >"$TMP_DIR/qpxd.log" 2>&1 &
QPXD_PID=$!
sleep 1
if ! kill -0 "$QPXD_PID" 2>/dev/null; then
  cat "$TMP_DIR/qpxd.log" >&2
  exit 1
fi

case "$CLIENT" in
  aioquic)
    : "${AIOQUIC_DIR:?AIOQUIC_DIR is required}"
    mkdir -p "$TMP_DIR/aioquic-output"
    timeout 45 python3 "$AIOQUIC_DIR/examples/http3_client.py" --ca-certs "$TMP_DIR/cert.pem" \
      --output-dir "$TMP_DIR/aioquic-output" "$URL"
    cp "$TMP_DIR/aioquic-output/index.html" "$TMP_DIR/client.out"
    ;;
  curl)
    : "${CURL_HTTP3_BIN:?CURL_HTTP3_BIN is required}"
    timeout 45 "$CURL_HTTP3_BIN" --http3-only --cacert "$TMP_DIR/cert.pem" --silent --show-error "$URL" >"$TMP_DIR/client.out"
    ;;
  ngtcp2)
    : "${NGTCP2_CLIENT_BIN:?NGTCP2_CLIENT_BIN is required}"
    mkdir -p "$TMP_DIR/ngtcp2-output"
    timeout 45 "$NGTCP2_CLIENT_BIN" --exit-on-first-stream-close \
      --download="$TMP_DIR/ngtcp2-output" localhost "$H3_PORT" "$URL"
    cp "$TMP_DIR/ngtcp2-output/index.html" "$TMP_DIR/client.out"
    ;;
  quiche)
    : "${QUICHE_CLIENT_BIN:?QUICHE_CLIENT_BIN is required}"
    if ! timeout 45 "$QUICHE_CLIENT_BIN" --no-verify "$URL" >"$TMP_DIR/client.out"; then
      cat "$TMP_DIR/qpxd.log" >&2
      exit 1
    fi
    ;;
  chromium)
    : "${CHROMIUM_BIN:?CHROMIUM_BIN is required}"
    chromium_status=0
    # A browser cold start is far more variable than the CLI clients above;
    # a timeout kill here is a false red, not an H3 failure.
    timeout 90 "$CHROMIUM_BIN" --headless --disable-gpu --no-sandbox \
      --enable-quic --origin-to-force-quic-on="localhost:${H3_PORT}" \
      --log-net-log="$TMP_DIR/chromium-netlog.json" \
      --ignore-certificate-errors-spki-list="$SPKI_HASH" --dump-dom "$URL" >"$TMP_DIR/client.out" || chromium_status=$?
    if [ "$chromium_status" -ne 0 ]; then
      echo "chromium HTTP/3 client failed with status $chromium_status" >&2
      if [ -f "$TMP_DIR/client.out" ]; then
        cat "$TMP_DIR/client.out" >&2
      fi
      cat "$TMP_DIR/qpxd.log" >&2
      summarize_chromium_netlog
      exit "$chromium_status"
    fi
    ;;
  *)
    echo "unknown external H3 client: $CLIENT" >&2
    exit 2
    ;;
esac

# The success marker must not be satisfiable by a TCP fallback. Keep this
# check next to the request so the fixture cannot silently lose H3-only proof.
if timeout 2 bash -c "exec 3<>/dev/tcp/localhost/${H3_PORT}" 2>/dev/null; then
  echo "HTTP/3 test port ${H3_PORT} unexpectedly accepts TCP" >&2
  exit 1
fi

if ! grep -q "$EXPECTED" "$TMP_DIR/client.out"; then
  cat "$TMP_DIR/client.out" >&2
  cat "$TMP_DIR/qpxd.log" >&2
  if [[ "$CLIENT" == chromium ]]; then
    summarize_chromium_netlog
  fi
  echo "$CLIENT did not receive the expected HTTP/3 response" >&2
  exit 1
fi
echo "$CLIENT HTTP/3 interop passed"
