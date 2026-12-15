#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib/temp-dir.sh"
OUT_JSON="${1:-${QPX_STREAMING_COMPARE_JSON:-$ROOT_DIR/target/perf/perf-audit-streaming-compare.jsonl}}"
LOG_ARTIFACT_DIR="${QPX_STREAMING_COMPARE_LOG_DIR:-$ROOT_DIR/target/perf/streaming-compare-logs}"
QPXD_BIN="${QPXD_BIN:-$ROOT_DIR/target/release/qpxd}"
export QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS="${QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS:-0}"
case "$QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS" in
  0|1) ;;
  *) echo "streaming native diagnostics must be 0 or 1" >&2; exit 2 ;;
esac
STREAM_BYTES="${QPX_STREAMING_COMPARE_BYTES:-104857600}"
CHUNK_BYTES="${QPX_STREAMING_COMPARE_CHUNK_BYTES:-65536}"
SLOW_READ_DELAY_MS="${QPX_STREAMING_COMPARE_SLOW_READ_DELAY_MS:-1}"
FAST_TRANSFERS="${QPX_STREAMING_COMPARE_FAST_TRANSFERS:-8}"
SLOW_TRANSFERS="${QPX_STREAMING_COMPARE_SLOW_TRANSFERS:-1}"
SAMPLE_ATTEMPTS="${QPX_STREAMING_COMPARE_SAMPLE_ATTEMPTS:-3}"
BACKEND_PORT="${QPX_STREAMING_COMPARE_BACKEND_PORT:-18380}"
QPX_PORT="${QPX_STREAMING_COMPARE_QPX_PORT:-18381}"
NGINX_PORT="${QPX_STREAMING_COMPARE_NGINX_PORT:-18382}"
APACHE_PORT="${QPX_STREAMING_COMPARE_APACHE_PORT:-18383}"
LIGHTTPD_PORT="${QPX_STREAMING_COMPARE_LIGHTTPD_PORT:-18384}"
APACHE_BIN="${QPX_STREAMING_COMPARE_APACHE_BIN:-}"

TMP_DIR="$(make_temp_dir qpx-streaming-compare)"
LOG_DIR="$TMP_DIR/logs"
STATE_DIR="$TMP_DIR/state"
mkdir -p "$LOG_DIR" "$STATE_DIR" "$(dirname "$OUT_JSON")"

PIDS=()
ARTIFACTS_COLLECTED=0
BACKEND_PID=""
QPXD_PID=""
NGINX_PID=""
APACHE_PID=""
LIGHTTPD_PID=""

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

# Background server launches replace their shell so resource ownership remains exact.
run_server_process() {
  if [ -n "${QPX_STREAMING_COMPARE_SERVER_CPUS:-}" ]; then
    exec taskset -c "$QPX_STREAMING_COMPARE_SERVER_CPUS" "$@"
  fi
  exec "$@"
}

run_client_process() {
  if [ -n "${QPX_STREAMING_COMPARE_CLIENT_CPUS:-}" ]; then
    exec taskset -c "$QPX_STREAMING_COMPARE_CLIENT_CPUS" "$@"
  fi
  exec "$@"
}

register_pid() {
  PIDS+=("$1")
}

collect_artifacts() {
  if [ "$ARTIFACTS_COLLECTED" -eq 1 ]; then
    return
  fi
  ARTIFACTS_COLLECTED=1
  rm -rf "$LOG_ARTIFACT_DIR"
  mkdir -p "$LOG_ARTIFACT_DIR"
  cp -R "$LOG_DIR"/. "$LOG_ARTIFACT_DIR"/ 2>/dev/null || true
  cp "$TMP_DIR"/*.yaml "$LOG_ARTIFACT_DIR"/ 2>/dev/null || true
  find "$TMP_DIR" -name '*.conf' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \; 2>/dev/null || true
  find "$TMP_DIR" -name '*.valid-samples.jsonl' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \; 2>/dev/null || true
  find "$TMP_DIR" -name '*.samples.csv' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \;
  find "$TMP_DIR" -name '*.sampling.json' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \;
  find "$TMP_DIR" -name '*.error' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \;
  find "$TMP_DIR" -name '*scheduler-*.json' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \;
  find "$TMP_DIR" -name '*cpu-*.json' -type f -exec cp {} "$LOG_ARTIFACT_DIR"/ \;
}

cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  collect_artifacts
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

source "$ROOT_DIR/scripts/lib/perf-process-metrics.sh"
prepare_process_scheduler_accounting

start_streaming_backend() {
  cat >"$TMP_DIR/streaming_backend.py" <<'PY'
import socketserver
import sys
import json
import os
import socket
import time
from http.server import BaseHTTPRequestHandler

if os.environ.get("QPX_STREAMING_COMPARE_SCHEDULER_TRACE", "0") == "1":
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(15, ctypes.c_char_p(b"qpx-stream-src"), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Failed to name streaming source for scheduler tracing")

port = int(sys.argv[1])
stream_bytes = int(sys.argv[2])
chunk_bytes = int(sys.argv[3])
payload = b"x" * chunk_bytes
diagnostic = os.environ["QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS"] == "1"
tcp_log_fd = None
if diagnostic:
    if not hasattr(socket, "TCP_INFO"):
        raise SystemExit("backend TCP diagnostics require Linux TCP_INFO")
    tcp_log_fd = os.open(os.environ["QPX_STREAMING_COMPARE_BACKEND_TCP_LOG"],
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

def tcp_snapshot(connection):
    info = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    if len(info) < 104:
        raise RuntimeError("backend TCP_INFO is shorter than the base Linux layout")
    return {
        "monotonic_ns": time.monotonic_ns(),
        "tcp_info_hex": info.hex(),
        "send_buffer_bytes": connection.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
        "receive_buffer_bytes": connection.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
    }

def record_tcp(record):
    encoded = (json.dumps(record, sort_keys=True) + "\n").encode()
    if os.write(tcp_log_fd, encoded) != len(encoded):
        raise RuntimeError("backend TCP diagnostic record was not written completely")

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "qpx-streaming-bench"

    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return
        if self.path != "/stream":
            self.send_error(404)
            return
        if diagnostic:
            try:
                tcp_before = tcp_snapshot(self.connection)
            except Exception as error:
                record_tcp({"status": "error", "error": str(error)})
                raise
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(stream_bytes))
        self.end_headers()
        remaining = stream_bytes
        while remaining > 0:
            n = min(chunk_bytes, remaining)
            self.wfile.write(payload[:n])
            self.wfile.flush()
            remaining -= n
        if diagnostic:
            try:
                record_tcp({
                    "status": "ok", "stream_bytes": stream_bytes,
                    "local_address": self.connection.getsockname(),
                    "peer_address": self.connection.getpeername(),
                    "before": tcp_before, "after": tcp_snapshot(self.connection),
                })
            except Exception as error:
                record_tcp({"status": "error", "error": str(error)})
                raise

    def log_message(self, fmt, *args):
        return

class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

with Server(("127.0.0.1", port), Handler) as httpd:
    httpd.serve_forever()
PY
  export QPX_STREAMING_COMPARE_BACKEND_TCP_LOG="$LOG_DIR/backend-tcp.jsonl"
  run_server_process "${QPX_STREAMING_COMPARE_BACKEND_BIN:-python3}" "$TMP_DIR/streaming_backend.py" "$BACKEND_PORT" "$STREAM_BYTES" "$CHUNK_BYTES" >"$LOG_DIR/backend.log" 2>&1 &
  BACKEND_PID=$!
  register_pid "$BACKEND_PID"
  wait_http "streaming-backend" "$BACKEND_PORT" "$BACKEND_PID" "$LOG_DIR/backend.log"
}

wait_http() {
  local name="$1"
  local port="$2"
  local pid="$3"
  local log_file="$4"
  local tries=0
  while [ "$tries" -lt 100 ]; do
    if curl -fsS --max-time 2 -o /dev/null "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      snapshot_process_tree_fds "$pid" "$LOG_DIR/${name}.startup-fds.json"
      return 0
    fi
    if ! kill -0 "$pid" >/dev/null 2>&1; then
      echo "${name} exited before becoming ready" >&2
      cat "$log_file" >&2 || true
      exit 1
    fi
    tries=$((tries + 1))
    sleep 0.1
  done
  echo "timeout waiting for ${name} on port ${port}" >&2
  cat "$log_file" >&2 || true
  exit 1
}

start_qpxd() {
  local config="$TMP_DIR/qpxd-streaming.yaml"
  cat >"$config" <<YAML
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
edges:
  - kind: reverse
    name: streaming
    listen: 127.0.0.1:${QPX_PORT}
    routes:
      - name: stream
        streaming_requirement: required
        streaming:
          max_response_body_bytes: ${STREAM_BYTES}
        match: {}
        target:
          type: upstream
          upstreams: [http://127.0.0.1:${BACKEND_PORT}]
YAML
  QPX_STATE_DIR="$STATE_DIR" run_server_process "$QPXD_BIN" run --config "$config" >"$LOG_DIR/qpxd.log" 2>&1 &
  QPXD_PID=$!
  register_pid "$QPXD_PID"
  wait_http "qpxd" "$QPX_PORT" "$QPXD_PID" "$LOG_DIR/qpxd.log"
}

start_nginx() {
  local prefix="$TMP_DIR/nginx"
  local config="$prefix/nginx.conf"
  mkdir -p "$prefix/logs"
  cat >"$config" <<NGINX
pid $prefix/nginx.pid;
error_log $prefix/logs/error.log warn;
worker_processes 1;
events { worker_connections 4096; }
http {
  access_log off;
  proxy_buffering off;
  upstream qpx_benchmark_backend {
    server 127.0.0.1:${BACKEND_PORT};
    keepalive 256;
  }
  server {
    listen 127.0.0.1:${NGINX_PORT};
    location / {
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_pass http://qpx_benchmark_backend;
    }
  }
}
NGINX
  run_server_process nginx -p "$prefix" -c "$config" -g 'daemon off;' >"$LOG_DIR/nginx.log" 2>&1 &
  NGINX_PID=$!
  register_pid "$NGINX_PID"
  wait_http "nginx" "$NGINX_PORT" "$NGINX_PID" "$LOG_DIR/nginx.log"
}

apache_load_module() {
  local module="$1"
  local path
  for path in \
    "/usr/lib/apache2/modules/mod_${module}.so" \
    "$($APACHE_BIN -V 2>/dev/null | awk -F'\"' '/HTTPD_ROOT/ {print $2; exit}')/lib/httpd/modules/mod_${module}.so"; do
    if [ -f "$path" ]; then
      printf 'LoadModule %s_module %s\n' "$module" "$path"
      return
    fi
  done
  if [ "$module" = "mpm_event" ]; then
    return
  fi
}

start_apache() {
  local root="$TMP_DIR/apache"
  local config="$root/apache.conf"
  mkdir -p "$root/run" "$root/logs"
  {
    echo "ServerRoot \"$root\""
    echo "DefaultRuntimeDir \"$root/run\""
    echo "PidFile \"$root/run/apache.pid\""
    echo "ServerName 127.0.0.1"
    echo "Listen 127.0.0.1:${APACHE_PORT}"
    echo "ErrorLog \"$root/logs/error.log\""
    echo "LogLevel warn"
    echo "Mutex file:$root/run default"
    apache_load_module "mpm_event"
    apache_load_module "authn_core"
    apache_load_module "authz_core"
    apache_load_module "env"
    apache_load_module "proxy"
    apache_load_module "proxy_http"
    apache_load_module "unixd"
    echo "ProxyTimeout 60"
    echo "<VirtualHost 127.0.0.1:${APACHE_PORT}>"
    echo "  ProxyPass \"/\" \"http://127.0.0.1:${BACKEND_PORT}/\" retry=0 flushpackets=on keepalive=Off"
    echo "  ProxyPassReverse \"/\" \"http://127.0.0.1:${BACKEND_PORT}/\""
    echo "</VirtualHost>"
  } >"$config"
  run_server_process "$APACHE_BIN" -f "$config" -DFOREGROUND >"$LOG_DIR/apache.log" 2>&1 &
  APACHE_PID=$!
  register_pid "$APACHE_PID"
  wait_http "apache" "$APACHE_PORT" "$APACHE_PID" "$LOG_DIR/apache.log"
}

start_lighttpd() {
  local root="$TMP_DIR/lighttpd"
  local config="$root/lighttpd.conf"
  mkdir -p "$root/www" "$root/logs"
  cat >"$config" <<LIGHTTPD
server.modules = ( "mod_proxy" )
server.document-root = "$root/www"
server.bind = "127.0.0.1"
server.port = ${LIGHTTPD_PORT}
server.pid-file = "$root/lighttpd.pid"
server.errorlog = "$root/logs/error.log"
proxy.server = ( "" => ( ( "host" => "127.0.0.1", "port" => ${BACKEND_PORT} ) ) )
LIGHTTPD
  run_server_process lighttpd -D -f "$config" >"$LOG_DIR/lighttpd.log" 2>&1 &
  LIGHTTPD_PID=$!
  register_pid "$LIGHTTPD_PID"
  wait_http "lighttpd" "$LIGHTTPD_PORT" "$LIGHTTPD_PID" "$LOG_DIR/lighttpd.log"
}

run_client() {
  local proxy="$1"
  local port="$2"
  local read_mode="$3"
  local delay_ms="$4"
  run_client_process python3 - "$proxy" "$port" "$read_mode" "$delay_ms" "$STREAM_BYTES" "$CHUNK_BYTES" "$FAST_TRANSFERS" "$ROOT_DIR/scripts" "$SLOW_TRANSFERS" "$BACKEND_PORT" <<'PY'
import json
import os
import socket
import statistics
import subprocess
import sys
import time

sys.path.insert(0, sys.argv[8])
from lib.perf_deadline import measurement_deadline

proxy, port, read_mode, delay_ms, expected, chunk_bytes, fast_transfers = sys.argv[1:8]
diagnostic = os.environ["QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS"] == "1"
cpu_partition = bool(os.environ.get("QPX_STREAMING_COMPARE_SERVER_CPUS"))
if diagnostic and not hasattr(socket, "TCP_INFO"):
    raise SystemExit("streaming socket diagnostics require Linux TCP_INFO")
port = int(port)
delay = float(delay_ms) / 1000.0
expected = int(expected)
chunk_bytes = int(chunk_bytes)
transfers = int(sys.argv[9]) if read_mode == "slow" else int(fast_transfers)
backend_port = int(sys.argv[10])
# Allow the existing I/O timeout, one second per planned transfer and all
# intentional pacing, while rejecting indefinitely progressing measurements.
completion_seconds = 120.0 + transfers + delay * ((expected + chunk_bytes - 1) // chunk_bytes) * transfers
completed_transfers = 0
transfer_received = 0
stage = "starting"
last_progress = None
sock = None


def failure_socket_snapshot():
    # Inspect only an already failed measurement, before closing its real socket.
    if sock is None or sock.fileno() < 0:
        return {"status": "unavailable", "reason": "no open transfer socket"}
    snapshot = {"status": "captured", "monotonic_ns": time.monotonic_ns()}
    try:
        local = sock.getsockname()
        peer = sock.getpeername()
        snapshot.update(local_address=local, peer_address=peer,
                        receive_buffer_bytes=sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                        send_buffer_bytes=sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF))
        if sys.platform == "linux":
            snapshot["tcp_info_hex"] = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256).hex()
            states = subprocess.run([
                "ss", "-tinmp",
                f"( sport = :{peer[1]} and dport = :{local[1]} ) or "
                f"( sport = :{local[1]} and dport = :{peer[1]} ) or "
                f"( sport = :{backend_port} or dport = :{backend_port} )",
            ], capture_output=True, text=True, check=True, timeout=5)
            snapshot["socket_states"] = states.stdout
            snapshot["socket_states_stderr"] = states.stderr
            snapshot["socket_state_rows_available"] = len(states.stdout.splitlines()) > 1
        else:
            snapshot["kernel_state_status"] = "Linux TCP_INFO and ss are unavailable on this platform"
    except (OSError, subprocess.SubprocessError) as snapshot_error:
        snapshot.update(status="failed", reason=str(snapshot_error))
    return snapshot


try:
    with measurement_deadline(completion_seconds, "streaming client"):
        started = time.perf_counter()
        first_byte_ms = []
        gaps = []
        received = 0

        for transfer in range(transfers):
            transfer_started = time.perf_counter()
            if diagnostic:
                print(f"Streaming transfer started: proxy={proxy} mode={read_mode} transfer={transfer + 1}/{transfers}", file=sys.stderr, flush=True)
            first_byte = None
            last_observation = None
            next_observation = chunk_bytes
            transfer_received = 0
            head = b""
            stage = "connecting"
            sock = socket.create_connection(("127.0.0.1", port), timeout=10)
            sock.settimeout(120)
            sock.sendall(b"GET /stream HTTP/1.1\r\nHost: stream.local\r\nConnection: close\r\n\r\n")
            stage = "response_headers"
            while b"\r\n\r\n" not in head:
                data = sock.recv(1)
                if not data:
                    raise RuntimeError("connection closed before headers")
                if first_byte is None:
                    first_byte = time.perf_counter()
                head += data
                last_progress = time.perf_counter()
            status_line = head.split(b"\r\n", 1)[0]
            status = status_line.decode("ascii", "replace")
            if not status.startswith("HTTP/1.1 200") and not status.startswith("HTTP/1.0 200"):
                raise RuntimeError(f"unexpected status: {status}")
            stage = "response_body"
            while True:
                data = sock.recv(chunk_bytes)
                if not data:
                    break
                now = time.perf_counter()
                if first_byte is None:
                    first_byte = now
                transfer_received += len(data)
                last_progress = now
                if transfer_received == expected:
                    stage = "connection_eof"
                if transfer_received >= next_observation:
                    if last_observation is not None:
                        gap_ms = (now - last_observation) * 1000.0
                        gaps.append(gap_ms)
                        if diagnostic and read_mode == "fast" and gap_ms >= 50.0:
                            local_address = sock.getsockname()
                            observed_monotonic_ns = time.monotonic_ns()
                            observed_epoch_ns = time.time_ns()
                            tcp_info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
                            sender = subprocess.run([
                                "ss", "-tinmp",
                                f"( sport = :{port} and dport = :{local_address[1]} )",
                            ], capture_output=True, text=True, check=True, timeout=5)
                            receiver = subprocess.run([
                                "ss", "-tinmp",
                                f"( sport = :{local_address[1]} and dport = :{port} )",
                            ], capture_output=True, text=True, check=True, timeout=5)
                            print(json.dumps({
                                "event": "streaming_client_gap", "proxy": proxy,
                                "transfer": transfer + 1, "gap_ms": gap_ms,
                                "monotonic_ns": observed_monotonic_ns, "epoch_ns": observed_epoch_ns,
                                "received_bytes": transfer_received, "expected_bytes": expected,
                                "local_address": local_address, "peer_address": sock.getpeername(),
                                "tcp_info_hex": tcp_info.hex(), "sender_socket_state": sender.stdout,
                                "receiver_socket_state": receiver.stdout,
                                "sender_snapshot_available": len(sender.stdout.splitlines()) > 1,
                                "receiver_snapshot_available": len(receiver.stdout.splitlines()) > 1,
                                "inspection_duration_ns": time.monotonic_ns() - observed_monotonic_ns,
                            }), file=sys.stderr, flush=True)
                    last_observation = now
                    next_observation += chunk_bytes
                    if read_mode == "slow":
                        time.sleep(delay)
            if transfer_received != expected:
                raise RuntimeError(
                    f"incomplete streaming transfer: received {transfer_received}, expected {expected}"
                )
            sock.close()
            received += transfer_received
            completed_transfers += 1
            first_byte_ms.append((first_byte - transfer_started) * 1000.0)
            if diagnostic:
                print(f"Streaming transfer completed: proxy={proxy} mode={read_mode} transfer={transfer + 1}/{transfers} bytes={transfer_received} elapsed_ms={(time.perf_counter() - transfer_started) * 1000.0:.3f}", file=sys.stderr, flush=True)
        finished = time.perf_counter()
        gaps_sorted = sorted(gaps)
        def percentile(p):
            if not gaps_sorted:
                return 0.0
            index = min(len(gaps_sorted) - 1, max(0, int((len(gaps_sorted) * p + 99) // 100) - 1))
            return gaps_sorted[index]
        print(json.dumps({
            "proxy": proxy,
            "read_mode": read_mode,
            "transfers": transfers,
            "first_byte_ms": statistics.median(first_byte_ms),
            "p50_chunk_gap_ms": percentile(50),
            "p95_chunk_gap_ms": percentile(95),
            "p99_chunk_gap_ms": percentile(99),
            "max_chunk_gap_ms": max(gaps_sorted) if gaps_sorted else 0.0,
            "diagnostic_cpu_partition": cpu_partition,
            "total_ms": (finished - started) * 1000.0,
            "bytes": received,
            "gap_observation_bytes": chunk_bytes,
            "chunk_observations": len(gaps),
            "valid": received == expected * transfers,
        }))
except (OSError, RuntimeError) as error:
    failure_time = time.perf_counter()
    print(json.dumps({"valid": False, "proxy": proxy, "read_mode": read_mode,
                      "reason": str(error), "completion_deadline_seconds": completion_seconds,
                      "planned_transfers": transfers, "completed_transfers": completed_transfers,
                      "diagnostic_cpu_partition": cpu_partition,
                      "stage": stage, "transfer_received_bytes": transfer_received,
                      "expected_transfer_bytes": expected,
                      "failure_socket_snapshot": failure_socket_snapshot(),
                      "last_progress_age_ms": None if last_progress is None else
                          (failure_time - last_progress) * 1000.0}), file=sys.stderr, flush=True)
    raise
finally:
    if sock is not None:
        sock.close()
PY
}

run_one() {
  local proxy="$1"
  local port="$2"
  local resource_pid="$3"
  local read_mode="$4"
  local delay_ms="0"
  local cpu_ms
  local backend_cpu_ms total_cpu_ms metrics commit
  local rss_kb rss_baseline_kb rss_peak_kb rss_growth_kb rss_peak_file rss_peak_monitor_pid
  local backend_rss_baseline_kb backend_rss_peak_kb backend_rss_growth_kb backend_rss_peak_file backend_rss_peak_monitor_pid
  local total_rss_peak_kb total_rss_growth_kb
  local fd_baseline fd_peak fd_growth fd_peak_file fd_peak_monitor_pid
  local backend_fd_baseline backend_fd_peak backend_fd_growth backend_fd_peak_file backend_fd_peak_monitor_pid
  local total_fd_peak total_fd_growth
  local scheduler_before_ns scheduler_after_ns backend_scheduler_before_ns backend_scheduler_after_ns total_scheduler_run_delay_ns scheduler_queue_delay_us_per_transfer kernel_resource_metrics
  local requests_per_cpu_second requests_per_total_cpu_second
  local attempt valid samples_file valid_sample_count selected_sample
  if [ "$read_mode" = "slow" ]; then
    delay_ms="$SLOW_READ_DELAY_MS"
  fi
  local artifact="streaming.${proxy}.${read_mode}.round-${CURRENT_SAMPLE_ROUND:-0}"
  samples_file="$TMP_DIR/${artifact}.valid-samples.jsonl"
  : >"$samples_file"
  attempt=1
  valid=false
  while [ "$attempt" -le "$SAMPLE_ATTEMPTS" ]; do
    kernel_resource_metrics=false
    rss_baseline_kb=0
    rss_peak_kb=0
    rss_growth_kb=0
    backend_rss_baseline_kb=0
    backend_rss_peak_kb=0
    backend_rss_growth_kb=0
    rss_peak_monitor_pid=""
    backend_rss_peak_monitor_pid=""
    fd_baseline=0
    fd_peak=0
    fd_growth=0
    backend_fd_baseline=0
    backend_fd_peak=0
    backend_fd_growth=0
    fd_peak_monitor_pid=""
    backend_fd_peak_monitor_pid=""
    scheduler_before_ns=0
    backend_scheduler_before_ns=0
    if [ -d /proc ]; then
      kernel_resource_metrics=true
      rss_baseline_kb="$(process_tree_status_kb "$resource_pid" "VmRSS")"
      rss_peak_file="$TMP_DIR/${artifact}.attempt-${attempt}.rss-peak"
      start_process_tree_peak rss-monitor "$resource_pid" "$rss_peak_file" "$rss_baseline_kb" || return 1
      rss_peak_monitor_pid=$PERF_PROCESS_PEAK_PID
      fd_baseline="$(process_tree_fd_count "$resource_pid")"
      fd_peak_file="$TMP_DIR/${artifact}.attempt-${attempt}.fd-peak"
      start_process_tree_peak monitor "$resource_pid" "$fd_peak_file" "$fd_baseline" || return 1
      fd_peak_monitor_pid=$PERF_PROCESS_PEAK_PID
      if [ "$resource_pid" != "$BACKEND_PID" ]; then
        backend_rss_baseline_kb="$(process_tree_status_kb "$BACKEND_PID" "VmRSS")"
        backend_rss_peak_file="$TMP_DIR/${artifact}.attempt-${attempt}.backend-rss-peak"
        start_process_tree_peak rss-monitor "$BACKEND_PID" "$backend_rss_peak_file" "$backend_rss_baseline_kb" || return 1
        backend_rss_peak_monitor_pid=$PERF_PROCESS_PEAK_PID
        backend_fd_baseline="$(process_tree_fd_count "$BACKEND_PID")"
        backend_fd_peak_file="$TMP_DIR/${artifact}.attempt-${attempt}.backend-fd-peak"
        start_process_tree_peak monitor "$BACKEND_PID" "$backend_fd_peak_file" "$backend_fd_baseline" || return 1
        backend_fd_peak_monitor_pid=$PERF_PROCESS_PEAK_PID
      else
        backend_rss_baseline_kb="$rss_baseline_kb"
        backend_fd_baseline="$fd_baseline"
      fi
    fi
    process_tree_cpu_clock_ms "$resource_pid" "$TMP_DIR/${artifact}.attempt-${attempt}.cpu-before.json" >/dev/null
    if [ "$resource_pid" != "$BACKEND_PID" ]; then
      process_tree_cpu_clock_ms "$BACKEND_PID" "$TMP_DIR/${artifact}.attempt-${attempt}.backend-cpu-before.json" >/dev/null
    fi
    if [ "$kernel_resource_metrics" = true ]; then
      scheduler_before_ns="$(process_tree_scheduler_run_delay_ns "$resource_pid" "$TMP_DIR/${artifact}.attempt-${attempt}.scheduler-before.json")"
      if [ "$resource_pid" != "$BACKEND_PID" ]; then
        backend_scheduler_before_ns="$(process_tree_scheduler_run_delay_ns "$BACKEND_PID" "$TMP_DIR/${artifact}.attempt-${attempt}.backend-scheduler-before.json")"
      fi
    fi
    if [ "$QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS" = 1 ]; then
      echo "Streaming workload counters ready: ${artifact}, attempt=${attempt}" >&2
    fi
    if ! metrics="$(run_client "$proxy" "$port" "$read_mode" "$delay_ms" 2>"$LOG_DIR/${artifact}.attempt-${attempt}.client.log")"; then
      cat "$LOG_DIR/${artifact}.attempt-${attempt}.client.log" >&2
      if [ -n "$fd_peak_monitor_pid" ]; then
        kill "$fd_peak_monitor_pid" >/dev/null 2>&1 || true
        wait "$fd_peak_monitor_pid" 2>/dev/null || true
      fi
      if [ -n "$backend_fd_peak_monitor_pid" ]; then
        kill "$backend_fd_peak_monitor_pid" >/dev/null 2>&1 || true
        wait "$backend_fd_peak_monitor_pid" 2>/dev/null || true
      fi
      if [ -n "$rss_peak_monitor_pid" ]; then
        kill "$rss_peak_monitor_pid" >/dev/null 2>&1 || true
        wait "$rss_peak_monitor_pid" 2>/dev/null || true
      fi
      if [ -n "$backend_rss_peak_monitor_pid" ]; then
        kill "$backend_rss_peak_monitor_pid" >/dev/null 2>&1 || true
        wait "$backend_rss_peak_monitor_pid" 2>/dev/null || true
      fi
      echo "${proxy} streaming client failed on attempt ${attempt}/${SAMPLE_ATTEMPTS}" >&2
      attempt=$((attempt + 1))
      continue
    fi
    if [ "$QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS" = 1 ]; then
      echo "Streaming client completed: ${artifact}, attempt=${attempt}" >&2
    fi
    # Bracket workload counters before stopping samplers or processing reports.
    scheduler_after_ns="$scheduler_before_ns"
    backend_scheduler_after_ns="$backend_scheduler_before_ns"
    if [ "$kernel_resource_metrics" = true ]; then
      scheduler_after_ns="$(process_tree_scheduler_run_delay_ns "$resource_pid" "$TMP_DIR/${artifact}.attempt-${attempt}.scheduler-after.json")"
      if [ "$resource_pid" != "$BACKEND_PID" ]; then
        backend_scheduler_after_ns="$(process_tree_scheduler_run_delay_ns "$BACKEND_PID" "$TMP_DIR/${artifact}.attempt-${attempt}.backend-scheduler-after.json")"
      fi
    fi
    process_tree_cpu_clock_ms "$resource_pid" "$TMP_DIR/${artifact}.attempt-${attempt}.cpu-after.json" >/dev/null
    if [ "$resource_pid" != "$BACKEND_PID" ]; then
      process_tree_cpu_clock_ms "$BACKEND_PID" "$TMP_DIR/${artifact}.attempt-${attempt}.backend-cpu-after.json" >/dev/null
    fi
    if [ -n "$fd_peak_monitor_pid" ]; then
      kill "$fd_peak_monitor_pid" >/dev/null 2>&1 || true
      wait "$fd_peak_monitor_pid" 2>/dev/null || true
      fd_peak="$(read_process_peak_file "$fd_peak_file")"
      fd_growth="$(peak_growth "$fd_baseline" "$fd_peak")"
    fi
    if [ -n "$backend_fd_peak_monitor_pid" ]; then
      kill "$backend_fd_peak_monitor_pid" >/dev/null 2>&1 || true
      wait "$backend_fd_peak_monitor_pid" 2>/dev/null || true
      backend_fd_peak="$(read_process_peak_file "$backend_fd_peak_file")"
      backend_fd_growth="$(peak_growth "$backend_fd_baseline" "$backend_fd_peak")"
    fi
    if [ -n "$rss_peak_monitor_pid" ]; then
      kill "$rss_peak_monitor_pid" >/dev/null 2>&1 || true
      wait "$rss_peak_monitor_pid" 2>/dev/null || true
      rss_peak_kb="$(read_process_peak_file "$rss_peak_file")"
      rss_growth_kb="$(peak_growth "$rss_baseline_kb" "$rss_peak_kb")"
    fi
    if [ -n "$backend_rss_peak_monitor_pid" ]; then
      kill "$backend_rss_peak_monitor_pid" >/dev/null 2>&1 || true
      wait "$backend_rss_peak_monitor_pid" 2>/dev/null || true
      backend_rss_peak_kb="$(read_process_peak_file "$backend_rss_peak_file")"
      backend_rss_growth_kb="$(peak_growth "$backend_rss_baseline_kb" "$backend_rss_peak_kb")"
    fi
    cpu_ms="$(python3 "$ROOT_DIR/scripts/lib/perf-process-cpu.py" delta \
      "$TMP_DIR/${artifact}.attempt-${attempt}.cpu-before.json" \
      "$TMP_DIR/${artifact}.attempt-${attempt}.cpu-after.json")"
    if [ "$resource_pid" = "$BACKEND_PID" ]; then
      backend_cpu_ms="$cpu_ms"
    else
      backend_cpu_ms="$(python3 "$ROOT_DIR/scripts/lib/perf-process-cpu.py" delta \
        "$TMP_DIR/${artifact}.attempt-${attempt}.backend-cpu-before.json" \
        "$TMP_DIR/${artifact}.attempt-${attempt}.backend-cpu-after.json")"
    fi
    if [ "$resource_pid" = "$BACKEND_PID" ]; then
      total_cpu_ms="$cpu_ms"
    else
      total_cpu_ms="$(awk -v proxy="$cpu_ms" -v backend="$backend_cpu_ms" 'BEGIN { printf "%.6f", proxy + backend }')"
    fi
    rss_kb="$(process_tree_status_kb "$resource_pid" "VmRSS")"
    total_rss_peak_kb=$((rss_peak_kb + backend_rss_peak_kb))
    total_rss_growth_kb=$((rss_growth_kb + backend_rss_growth_kb))
    total_fd_peak=$((fd_peak + backend_fd_peak))
    total_fd_growth=$((fd_growth + backend_fd_growth))
    if [ "$resource_pid" = "$BACKEND_PID" ]; then
      backend_rss_peak_kb="$rss_peak_kb"
      backend_rss_growth_kb="$rss_growth_kb"
      backend_fd_peak="$fd_peak"
      backend_fd_growth="$fd_growth"
      total_rss_peak_kb="$rss_peak_kb"
      total_rss_growth_kb="$rss_growth_kb"
      total_fd_peak="$fd_peak"
      total_fd_growth="$fd_growth"
    fi
    local resource_scheduler_delta backend_scheduler_delta
    resource_scheduler_delta="$(monotonic_counter_delta "scheduler delay nanoseconds" "$scheduler_before_ns" "$scheduler_after_ns")"
    backend_scheduler_delta="$(monotonic_counter_delta "backend scheduler delay nanoseconds" "$backend_scheduler_before_ns" "$backend_scheduler_after_ns")"
    if [ "$kernel_resource_metrics" = true ]; then
      [ "$(process_tree_scheduler_delta_ns "$TMP_DIR/${artifact}.attempt-${attempt}.scheduler-before.json" "$TMP_DIR/${artifact}.attempt-${attempt}.scheduler-after.json")" = "$resource_scheduler_delta" ]
      if [ "$resource_pid" != "$BACKEND_PID" ]; then
        [ "$(process_tree_scheduler_delta_ns "$TMP_DIR/${artifact}.attempt-${attempt}.backend-scheduler-before.json" "$TMP_DIR/${artifact}.attempt-${attempt}.backend-scheduler-after.json")" = "$backend_scheduler_delta" ]
      fi
    fi
    total_scheduler_run_delay_ns=$((resource_scheduler_delta + backend_scheduler_delta))
    valid="$(python3 - "$metrics" <<'PY'
import json
import sys
print("true" if json.loads(sys.argv[1])["valid"] else "false")
PY
    )"
    if [ "$valid" = true ]; then
      requests_per_cpu_second="$(python3 - "$metrics" "$cpu_ms" <<'PY'
import json
import sys

metrics = json.loads(sys.argv[1])
cpu_ms = float(sys.argv[2])
print("null" if cpu_ms <= 0 else f"{metrics['transfers'] * 1000.0 / cpu_ms:.6f}")
PY
)"
      requests_per_total_cpu_second="$(python3 - "$metrics" "$total_cpu_ms" <<'PY'
import json
import sys

metrics = json.loads(sys.argv[1])
cpu_ms = float(sys.argv[2])
print("null" if cpu_ms <= 0 else f"{metrics['transfers'] * 1000.0 / cpu_ms:.6f}")
PY
)"
      scheduler_queue_delay_us_per_transfer="$(python3 - "$metrics" "$total_scheduler_run_delay_ns" <<'PY'
import json
import sys
metrics = json.loads(sys.argv[1])
delay_ns = float(sys.argv[2])
print(f"{delay_ns / metrics['transfers'] / 1000.0:.6f}")
PY
)"
      python3 - "$samples_file" "$metrics" "$cpu_ms" "$backend_cpu_ms" "$total_cpu_ms" \
        "$rss_kb" "$rss_baseline_kb" "$rss_peak_kb" "$rss_growth_kb" \
        "$backend_rss_baseline_kb" "$backend_rss_peak_kb" "$backend_rss_growth_kb" \
        "$total_rss_peak_kb" "$total_rss_growth_kb" \
        "$fd_baseline" "$fd_peak" "$fd_growth" \
        "$backend_fd_baseline" "$backend_fd_peak" "$backend_fd_growth" \
        "$total_fd_peak" "$total_fd_growth" "$total_scheduler_run_delay_ns" \
        "$scheduler_queue_delay_us_per_transfer" "$kernel_resource_metrics" "$requests_per_cpu_second" \
        "$requests_per_total_cpu_second" <<'PY'
import json
import sys

path, metrics, cpu_ms, backend_cpu_ms, total_cpu_ms, rss_kb, rss_baseline_kb, rss_peak_kb, rss_growth_kb, backend_rss_baseline_kb, backend_rss_peak_kb, backend_rss_growth_kb, total_rss_peak_kb, total_rss_growth_kb, fd_baseline, fd_peak, fd_growth, backend_fd_baseline, backend_fd_peak, backend_fd_growth, total_fd_peak, total_fd_growth, total_scheduler_run_delay_ns, scheduler_queue_delay_us_per_transfer, kernel_resource_metrics, rpcpu, total_rpcpu = sys.argv[1:28]
record = json.loads(metrics)
record["cpu_ms"] = float(cpu_ms)
record["backend_cpu_ms"] = float(backend_cpu_ms)
record["total_cpu_ms"] = float(total_cpu_ms)
record["rss_kb"] = int(rss_kb)
record["rss_baseline_kb"] = int(rss_baseline_kb)
record["rss_peak_kb"] = int(rss_peak_kb)
record["rss_growth_kb"] = int(rss_growth_kb)
record["backend_rss_baseline_kb"] = int(backend_rss_baseline_kb)
record["backend_rss_peak_kb"] = int(backend_rss_peak_kb)
record["backend_rss_growth_kb"] = int(backend_rss_growth_kb)
record["total_rss_peak_kb"] = int(total_rss_peak_kb)
record["total_rss_growth_kb"] = int(total_rss_growth_kb)
record["fd_baseline"] = int(fd_baseline)
record["fd_peak"] = int(fd_peak)
record["fd_growth"] = int(fd_growth)
record["backend_fd_baseline"] = int(backend_fd_baseline)
record["backend_fd_peak"] = int(backend_fd_peak)
record["backend_fd_growth"] = int(backend_fd_growth)
record["total_fd_peak"] = int(total_fd_peak)
record["total_fd_growth"] = int(total_fd_growth)
record["total_scheduler_run_delay_ns"] = int(total_scheduler_run_delay_ns)
record["scheduler_queue_delay_us_per_transfer"] = float(scheduler_queue_delay_us_per_transfer)
record["kernel_resource_metrics"] = kernel_resource_metrics == "true"
record["requests_per_cpu_second"] = None if rpcpu == "null" else float(rpcpu)
record["requests_per_total_cpu_second"] = None if total_rpcpu == "null" else float(total_rpcpu)
with open(path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
PY
      attempt=$((attempt + 1))
      continue
    fi
    python3 - "$metrics" "$proxy" "$read_mode" "$STREAM_BYTES" <<'PY_INVALID'
import json
import sys
record = json.loads(sys.argv[1])
record.update({"proxy": sys.argv[2], "read_mode": sys.argv[3], "valid": False,
               "reason": "response byte count does not match planned transfers",
               "expected_bytes": int(sys.argv[4]) * record["transfers"]})
print(json.dumps(record, sort_keys=True))
PY_INVALID
    attempt=$((attempt + 1))
  done
  valid_sample_count="$(wc -l <"$samples_file" | tr -d '[:space:]')"
  if [ "$valid_sample_count" -ne "$SAMPLE_ATTEMPTS" ]; then
    echo "${proxy} produced ${valid_sample_count}/${SAMPLE_ATTEMPTS} valid streaming samples; all required" >&2
    return
  fi
  selected_sample="$(python3 - "$samples_file" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    records = [json.loads(line) for line in handle if line.strip()]
records.sort(key=lambda record: record["total_ms"])
print(json.dumps(records[len(records) // 2], sort_keys=True, separators=(",", ":")))
PY
)"
  commit="${GITHUB_SHA:-unknown}"
  python3 - "$OUT_JSON" "$selected_sample" "$STREAM_BYTES" "$CHUNK_BYTES" "$SAMPLE_ATTEMPTS" "$valid_sample_count" "$commit" <<'PY'
import json
import sys

out, sample, stream_bytes, chunk_bytes, attempts, valid_samples, commit = sys.argv[1:8]
record = json.loads(sample)
record.update({
    "bench": "proxy_compare_http1_streaming_reverse",
    "stream_bytes": int(stream_bytes),
    "chunk_bytes": int(chunk_bytes),
    "sample_attempts": int(attempts),
    "valid_samples": int(valid_samples),
    "aggregation": "single_sample",
    "commit": commit,
})
with open(out, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
PY
}

require_cmd curl
require_cmd lighttpd
require_cmd nginx
require_cmd python3

if [ -n "${QPX_STREAMING_COMPARE_SERVER_CPUS:-}${QPX_STREAMING_COMPARE_CLIENT_CPUS:-}" ]; then
  require_cmd taskset
  if [ -z "${QPX_STREAMING_COMPARE_SERVER_CPUS:-}" ] || [ -z "${QPX_STREAMING_COMPARE_CLIENT_CPUS:-}" ]; then
    echo "streaming CPU partition requires both client and server sets" >&2
    exit 2
  fi
fi

case "$SAMPLE_ATTEMPTS" in
  ''|*[!0-9]*)
    echo "QPX_STREAMING_COMPARE_SAMPLE_ATTEMPTS must be a positive integer" >&2
    exit 1
    ;;
esac
if [ "$SAMPLE_ATTEMPTS" -eq 0 ]; then
  echo "QPX_STREAMING_COMPARE_SAMPLE_ATTEMPTS must be a positive integer" >&2
  exit 1
fi
for transfer_count in "$FAST_TRANSFERS" "$SLOW_TRANSFERS"; do
  case "$transfer_count" in
    ''|*[!0-9]*)
      echo "streaming transfer counts must be positive integers" >&2
      exit 1
      ;;
  esac
  if [ "$transfer_count" -eq 0 ]; then
    echo "streaming transfer counts must be positive integers" >&2
    exit 1
  fi
done

if [ -z "$APACHE_BIN" ]; then
  if command -v apache2 >/dev/null 2>&1; then
    APACHE_BIN="$(command -v apache2)"
  elif command -v httpd >/dev/null 2>&1; then
    APACHE_BIN="$(command -v httpd)"
  else
    echo "missing required command: apache2 or httpd" >&2
    exit 1
  fi
fi

if [ ! -x "$QPXD_BIN" ]; then
  echo "missing qpxd binary: $QPXD_BIN" >&2
  exit 1
fi

: >"$OUT_JSON"
start_streaming_backend
start_qpxd
start_nginx
start_apache
start_lighttpd

FINAL_OUT_JSON="$OUT_JSON"
RAW_OUT_JSON="$TMP_DIR/interleaved-raw.jsonl"
REQUESTED_SAMPLE_ATTEMPTS="$SAMPLE_ATTEMPTS"
OUT_JSON="$RAW_OUT_JSON"
SAMPLE_ATTEMPTS=1
: >"$OUT_JSON"

run_streaming_proxy_by_index() {
  local index="$1"
  local read_mode="$2"
  case "$index" in
    0) run_one "direct-backend" "$BACKEND_PORT" "$BACKEND_PID" "$read_mode" ;;
    1) run_one "qpxd" "$QPX_PORT" "$QPXD_PID" "$read_mode" ;;
    2) run_one "nginx" "$NGINX_PORT" "$NGINX_PID" "$read_mode" ;;
    3) run_one "apache" "$APACHE_PORT" "$APACHE_PID" "$read_mode" ;;
    4) run_one "lighttpd" "$LIGHTTPD_PORT" "$LIGHTTPD_PID" "$read_mode" ;;
    *) echo "invalid streaming benchmark index: ${index}" >&2; exit 1 ;;
  esac
}

for read_mode in fast slow; do
  round=1
  while [ "$round" -le "$REQUESTED_SAMPLE_ATTEMPTS" ]; do
    CURRENT_SAMPLE_ROUND="$round"
    start_index=$((((round - 1) * 4) % 5))
    offset=0
    while [ "$offset" -lt 5 ]; do
      if [ $((round % 2)) -eq 1 ]; then
        proxy_index=$(((start_index + offset) % 5))
      else
        proxy_index=$(((start_index - offset + 5) % 5))
      fi
      run_streaming_proxy_by_index "$proxy_index" "$read_mode"
      offset=$((offset + 1))
    done
    round=$((round + 1))
  done
done

python3 - "$RAW_OUT_JSON" "$FINAL_OUT_JSON" "$REQUESTED_SAMPLE_ATTEMPTS" <<'PY'
import json
import math
import os
import sys
from collections import defaultdict

raw_path, out_path, attempts = sys.argv[1:4]
attempts = int(attempts)
proxies = ("direct-backend", "qpxd", "nginx", "apache", "lighttpd")
expected = {(read_mode, proxy) for read_mode in ("fast", "slow") for proxy in proxies}

groups = defaultdict(list)
with open(raw_path, "r", encoding="utf-8") as handle:
    for line in handle:
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("valid") is True:
            groups[(record["read_mode"], record["proxy"])].append(record)

def values(records, field):
    return sorted(
        float(record[field])
        for record in records
        if record.get(field) is not None and math.isfinite(float(record[field]))
    )

def lower(records, field):
    ordered = values(records, field)
    return None if not ordered else ordered[(len(ordered) - 1) // 2]

def upper(records, field):
    ordered = values(records, field)
    return None if not ordered else ordered[len(ordered) // 2]

def maximum(records, field):
    ordered = values(records, field)
    return None if not ordered else ordered[-1]

def spread(records, field):
    ordered = [value for value in values(records, field) if value > 0]
    return None if not ordered else ordered[-1] / ordered[0]

aggregated = []
for key in sorted(expected):
    records = groups.get(key, [])
    if len(records) != attempts:
        raise SystemExit(
            f"{key[1]} produced {len(records)}/{attempts} valid {key[0]} streaming samples; "
            "all required"
        )
    records.sort(key=lambda record: record["total_ms"])
    record = dict(records[len(records) // 2])
    for field in (
        "total_ms",
        "first_byte_ms",
        "p50_chunk_gap_ms",
        "p95_chunk_gap_ms",
        "p99_chunk_gap_ms",
        "max_chunk_gap_ms",
        "cpu_ms",
        "backend_cpu_ms",
        "total_cpu_ms",
    ):
        record[field] = upper(records, field)
    record["requests_per_cpu_second"] = lower(records, "requests_per_cpu_second")
    record["requests_per_total_cpu_second"] = lower(
        records, "requests_per_total_cpu_second"
    )
    for field in (
        "total_scheduler_run_delay_ns",
        "scheduler_queue_delay_us_per_transfer",
    ):
        record[field] = maximum(records, field)
    # Resource triples must stay internally consistent (growth == peak -
    # baseline, totals == family sums), so copy them from the single sample
    # with the highest aggregate peak instead of maximizing each field.
    rss_sample = max(records, key=lambda item: item["total_rss_peak_kb"])
    fd_sample = max(records, key=lambda item: item["total_fd_peak"])
    for field in (
        "rss_kb",
        "rss_baseline_kb",
        "rss_peak_kb",
        "rss_growth_kb",
        "backend_rss_baseline_kb",
        "backend_rss_peak_kb",
        "backend_rss_growth_kb",
        "total_rss_peak_kb",
        "total_rss_growth_kb",
    ):
        record[field] = rss_sample[field]
    for field in (
        "fd_baseline",
        "fd_peak",
        "fd_growth",
        "backend_fd_baseline",
        "backend_fd_peak",
        "backend_fd_growth",
        "total_fd_peak",
        "total_fd_growth",
    ):
        record[field] = fd_sample[field]
    record["kernel_resource_metrics"] = all(
        item.get("kernel_resource_metrics") is True for item in records
    )
    for field in (
        "bytes",
        "transfers",
        "gap_observation_bytes",
        "chunk_observations",
        "stream_bytes",
        "chunk_bytes",
        "rss_kb",
        "rss_baseline_kb",
        "rss_peak_kb",
        "rss_growth_kb",
        "backend_rss_baseline_kb",
        "backend_rss_peak_kb",
        "backend_rss_growth_kb",
        "total_rss_peak_kb",
        "total_rss_growth_kb",
        "fd_baseline",
        "fd_peak",
        "fd_growth",
        "backend_fd_baseline",
        "backend_fd_peak",
        "backend_fd_growth",
        "total_fd_peak",
        "total_fd_growth",
        "total_scheduler_run_delay_ns",
    ):
        if record.get(field) is not None:
            record[field] = int(record[field])
    record.update({
        "aggregation": "conservative_median_per_metric",
        "benchmark_schema_version": 10,
        "scheduler_accounting": "linux_taskstats_tgid_cpu_delay_ns_v1",
        "resource_counter_window": "workload_before_sampler_shutdown_v1",
        "cpu_measurement": "linux_process_cpu_clock_ns_v1",
        "diagnostic_instrumentation": os.environ["QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS"] == "1",
        "resource_measurement": "sampled_workload_peak_v1",
        "sample_attempts": attempts,
        "sampling_order": "round_robin_interleaved",
        "sample_spread": {
            "total_ms_ratio": spread(records, "total_ms"),
            "requests_per_cpu_second_ratio": spread(records, "requests_per_cpu_second"),
            "requests_per_total_cpu_second_ratio": spread(
                records, "requests_per_total_cpu_second"
            ),
            "p99_chunk_gap_ms_ratio": spread(records, "p99_chunk_gap_ms"),
        },
        "valid_samples": len(records),
    })
    aggregated.append(record)

with open(out_path, "w", encoding="utf-8") as handle:
    for record in aggregated:
        handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
PY
