#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PERF_BIN="${QPX_NATIVE_PERF_BIN:?native perf executable is required}"
directory="$ROOT_DIR/target/perf/streaming-scheduler"
mkdir -p "$directory"
additional_name=""
case "${1:-}" in
  --probe)
    name=qpx-sched-probe
    prefix="$directory/probe"
    cat > "$prefix.py" <<'PY'
import ctypes
import json
import os
from pathlib import Path
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(15, ctypes.c_char_p(b"qpx-sched-probe"), 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "Failed to name scheduler probe")
started = time.monotonic_ns()
for _ in range(20):
    end = time.monotonic_ns() + 1_000_000
    while time.monotonic_ns() < end:
        pass
    time.sleep(0.002)
Path(sys.argv[1]).write_text(json.dumps({
    "pid": os.getpid(), "started_monotonic_ns": started,
    "finished_monotonic_ns": time.monotonic_ns(),
}) + "\n")
PY
    set -- python3 -B "$prefix.py" "$prefix.process.json"
    ;;
  --measure)
    name=qpxd
    additional_name=qpx-stream-src
    prefix="$directory/measurement"
    export QPX_PERF_SCHEDULER_THREADS=1 QPX_STREAMING_COMPARE_NATIVE_DIAGNOSTICS=1
    export QPX_STREAMING_COMPARE_SCHEDULER_TRACE=1
    set -- bash "$ROOT_DIR/scripts/perf-audit-streaming-compare.sh"
    ;;
  --cache)
    name=qpxd
    additional_name=tokio-rt-worker
    directory="$ROOT_DIR/target/perf/cache-writer-scheduler"
    mkdir -p "$directory"
    prefix="$directory/measurement"
    export QPX_PERF_SCHEDULER_THREADS=1
    set -- bash "$ROOT_DIR/scripts/perf-audit-proxy-compare.sh"
    ;;
  *) echo "usage: perf-record-scheduler.sh --probe|--measure|--cache" >&2; exit 2 ;;
esac

for event in sched_switch sched_wakeup sched_wakeup_new; do
  if [ ! -r "/sys/kernel/tracing/events/sched/$event/id" ]; then
    echo "required scheduler tracepoint is unavailable: $event" >&2
    exit 1
  fi
done

# Record all CPUs so wakeups issued by another task and switch-ins are visible.
# Comm filters bound collection; workload snapshots retain PID/start identity for replay.
status=0
switch_filter="prev_comm == \"$name\" || next_comm == \"$name\""
wake_filter="comm == \"$name\""
if [ -n "$additional_name" ]; then
  switch_filter="$switch_filter || prev_comm == \"$additional_name\" || next_comm == \"$additional_name\""
  wake_filter="$wake_filter || comm == \"$additional_name\""
fi
"$PERF_BIN" record --no-buildid --clockid CLOCK_MONOTONIC -a -m 8M \
  -e sched:sched_switch --filter "$switch_filter" \
  -e sched:sched_wakeup --filter "$wake_filter" \
  -e sched:sched_wakeup_new --filter "$wake_filter" \
  -o "$prefix.data" -- "$@" || status=$?
"$PERF_BIN" script --ns --show-lost-events -F comm,pid,tid,cpu,time,event,trace \
  -i "$prefix.data" > "$prefix.trace" 2> "$prefix.decode.log"
"$PERF_BIN" script -D -i "$prefix.data" > "$prefix.raw" 2> "$prefix.raw-decode.log"
python3 -B - "$prefix" "$status" "$name" "$additional_name" <<'PY'
import json
from pathlib import Path
import re
import sys

prefix, status, name, additional_name = sys.argv[1:]
trace = Path(prefix + ".trace").read_text()
raw = Path(prefix + ".raw").read_text()
counts = {event: trace.count("sched:" + event + ":")
          for event in ("sched_switch", "sched_wakeup", "sched_wakeup_new")}
lost = raw.count("PERF_RECORD_LOST")
probe_pid = None
if name == "qpx-sched-probe":
    identity = json.loads(Path(prefix + ".process.json").read_text())
    probe_pid = identity["pid"]
    # libtraceevent prints scheduler payloads as comm:pid, not key=value fields.
    target = re.escape(f"{name}:{probe_pid}")
    wake = re.search(r"sched:sched_wakeup: " + target + r" \[\d+\] CPU:\d+", trace)
    switch_in = re.search(r"sched:sched_switch: [^\n]+ ==> " + target + r" \[\d+\]", trace)
    if not wake or not switch_in:
        raise SystemExit("Scheduler probe did not record its real process identity")
valid = int(status) == 0 and lost == 0 and all(counts[event] > 0
                                             for event in ("sched_switch", "sched_wakeup"))
comm_filters = [name] + ([additional_name] if additional_name else [])
for target_name in comm_filters:
    target = re.escape(target_name) + r":\d+"
    valid = valid and bool(re.search(r"sched:sched_wakeup: " + target + r" \[\d+\] CPU:\d+", trace))
    valid = valid and bool(re.search(r"sched:sched_switch: [^\n]+ ==> " + target + r" \[\d+\]", trace))
Path(prefix + ".quality.json").write_text(json.dumps({
    "valid": valid, "workload_exit_status": int(status), "comm_filters": comm_filters,
    "clock": "CLOCK_MONOTONIC", "event_counts": counts,
    "probe_pid": probe_pid,
    "workload_window_ownership_checked": False,
    "lost_records": lost, "diagnostic_instrumentation": True,
    "normal_goal_pass": False,
}, indent=2) + "\n")
if not valid:
    raise SystemExit("Scheduler trace is incomplete, lost events, or workload failed")
print("Scheduler trace recorded without lost events")
PY
