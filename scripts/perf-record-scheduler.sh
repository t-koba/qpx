#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PERF_BIN="${QPX_NATIVE_PERF_BIN:?native perf executable is required}"
directory="$ROOT_DIR/target/perf/streaming-scheduler"
mkdir -p "$directory"
additional_name=""
replay=0
mode="${1:-}"
case "$mode" in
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
    set -- env QPXD_REAL_BIN="$(command -v python3)" python3 -B \
      "$ROOT_DIR/scripts/lib/perf-native-process.py" "$prefix.py" "$prefix.process.json"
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
    export QPXD_REAL_BIN="${QPXD_BIN:-$ROOT_DIR/target/release/qpxd}"
    wrapper="$directory/qpxd-syscall-events"
    cat > "$wrapper" <<WRAPPER
#!/usr/bin/env bash
set -euo pipefail
exec python3 -B "$ROOT_DIR/scripts/lib/perf-native-process.py" "\$@"
WRAPPER
    chmod 755 "$wrapper"
    export QPXD_BIN="$wrapper"
    set -- bash "$ROOT_DIR/scripts/perf-audit-proxy-compare.sh"
    ;;
  --replay-cache)
    name=qpxd
    additional_name=tokio-rt-worker
    prefix="$ROOT_DIR/target/perf/cache-writer-scheduler/measurement"
    replay=1
    ;;
  --replay-streaming)
    name=qpxd
    additional_name=qpx-stream-src
    prefix="$directory/measurement"
    replay=1
    ;;
  *) echo "usage: perf-record-scheduler.sh --probe|--measure|--cache|--replay-cache|--replay-streaming" >&2; exit 2 ;;
esac

if [ "$mode" = --probe ] || [ "$mode" = --cache ]; then
  export QPX_NATIVE_PROFILE_MODE=kernel-syscalls
  export QPX_NATIVE_PROFILE_DIR="$directory/syscalls"
  mkdir -p "$QPX_NATIVE_PROFILE_DIR"
  cc -dM -E -include asm/unistd.h - < /dev/null > "$QPX_NATIVE_PROFILE_DIR/syscall-numbers.h"
  uname -m > "$QPX_NATIVE_PROFILE_DIR/architecture.txt"
fi
if [ "$mode" = --cache ]; then
  bash "$ROOT_DIR/scripts/check-perf-native-process.sh" "$wrapper"
fi
check_raw_samples() {
  "$PERF_BIN" script -D -i "$1" 2> "$1.raw-decode.log" | \
    python3 -B -c 'import json,sys; lost=samples=0
for line in sys.stdin:
 lost += "PERF_RECORD_LOST" in line
 samples += "PERF_RECORD_SAMPLE" in line
if lost or not samples: raise SystemExit("Trace is empty or lost events")
print(json.dumps({"lost_records":lost,"raw_samples":samples}))' > "$1.raw-quality.json"
}
status=0
decode_args=()
if [ "$replay" = 1 ]; then
  cp "$prefix.quality.json" "$prefix.source-quality.json"
  status="$(python3 -B - "$prefix.source-quality.json" <<'SOURCE_STATUS'
import json
from pathlib import Path
import sys
record = json.loads(Path(sys.argv[1]).read_text())
status = record["workload_exit_status"]
if type(status) is not int or status < 0 or record["lost_records"] != 0:
    raise SystemExit("Retained scheduler workload status or lost-record evidence is invalid")
print(status)
SOURCE_STATUS
)"
else
  for event in sched_switch sched_wakeup sched_wakeup_new; do
    if [ ! -r "/sys/kernel/tracing/events/sched/$event/id" ]; then
      echo "required scheduler tracepoint is unavailable: $event" >&2
      exit 1
    fi
  done
  # All CPUs retain cross-task wakeups; snapshots establish PID/start identity.
  switch_filter="prev_comm == \"$name\" || next_comm == \"$name\""
  wake_filter="comm == \"$name\""
  if [ -n "$additional_name" ]; then
    switch_filter="$switch_filter || prev_comm == \"$additional_name\" || next_comm == \"$additional_name\""
    wake_filter="$wake_filter || comm == \"$additional_name\""
  fi
  cat /proc/kallsyms > "$prefix.kallsyms"
  "$PERF_BIN" record --no-buildid --clockid CLOCK_MONOTONIC -a -m 8M \
    --call-graph fp,32 --kernel-callchains \
    -e sched:sched_switch --filter "$switch_filter" \
    -e sched:sched_wakeup --filter "$wake_filter" \
    -e sched:sched_wakeup_new --filter "$wake_filter" \
    -o "$prefix.data" -- "$@" || status=$?
fi
check_raw_samples "$prefix.data"
if [ "$replay" = 0 ] || [ -f "$prefix.kallsyms" ]; then
  decode_args=(--kallsyms "$prefix.kallsyms")
fi
"$PERF_BIN" script "${decode_args[@]}" -s "$ROOT_DIR/scripts/lib/perf-scheduler-events.py" \
  -i "$prefix.data" > "$prefix.events.jsonl" 2> "$prefix.decode.log"
if [ "$mode" = --probe ] || [ "$mode" = --cache ]; then
  profiles=("$QPX_NATIVE_PROFILE_DIR"/*.data)
  test -f "${profiles[0]}"
  for data in "${profiles[@]}"; do
    check_raw_samples "$data"
    "$PERF_BIN" script -s "$ROOT_DIR/scripts/lib/perf-scheduler-events.py" \
      -i "$data" > "$data.events.jsonl" 2> "$data.decode.log"
    python3 -B - "$data" "$prefix" <<'SYSCALL_QUALITY'
import json
from pathlib import Path
import sys
prefix = sys.argv[1]
loss = json.loads(Path(prefix + ".raw-quality.json").read_text())
probe_path = Path(sys.argv[2] + ".process.json")
probe_pid = json.loads(probe_path.read_text())["pid"] if probe_path.exists() else None
count = owned_probe_events = 0
with Path(prefix + ".events.jsonl").open() as source:
    for line in source:
        event = json.loads(line)
        if event["event"] != "sys_exit":
            raise SystemExit("Unexpected per-process syscall event")
        count += 1
        owned_probe_events += event["context_pid"] == probe_pid
if probe_pid is not None and not owned_probe_events:
    raise SystemExit("Syscall probe did not record its real process identity")
if count != loss["raw_samples"]:
    raise SystemExit("Decoded syscall count differs from original samples")
Path(prefix + ".quality.json").write_text(json.dumps({
    **loss, "decoded_events": count, "clock": "CLOCK_MONOTONIC",
    "probe_pid": probe_pid, "owned_probe_events": owned_probe_events,
    "process_scope": "real server and inherited threads", "normal_goal_pass": False,
}, indent=2) + "\n")
SYSCALL_QUALITY
  done
fi
python3 -B - "$prefix" "$status" "$name" "$additional_name" "$replay" <<'PY'
import collections
import json
from pathlib import Path
import sys

prefix, status, name, additional_name, replay = sys.argv[1:]
original = None
if replay == "1":
    original = json.loads(Path(prefix + ".source-quality.json").read_text())
require_callchains = replay == "0" or original.get("kernel_callchains_recorded", False)
if require_callchains and not Path(prefix + ".kallsyms").is_file():
    raise SystemExit("Retained kernel symbols are missing")
callchain_switches = resolved_switches = 0
counts = collections.Counter()
states = collections.Counter()
seen_wakes, seen_switches = set(), set()
identity = json.loads(Path(prefix + ".process.json").read_text()) if name == "qpx-sched-probe" else None
probe_pid = None if identity is None else identity["pid"]
probe_wake = probe_switch = False
with Path(prefix + ".events.jsonl").open() as events:
    for line in events:
        record = json.loads(line)
        kind = record["event"]
        if kind not in ("sched_switch", "sched_wakeup", "sched_wakeup_new"):
            raise SystemExit("Unexpected scheduler event")
        counts[kind] += 1
        if kind == "sched_switch":
            if type(record["prev_state"]) is not int or record["prev_state"] < 0:
                raise SystemExit("Original scheduler state is missing")
            states[record["prev_state"]] += 1
            if record["prev_comm"] in (name, additional_name) and (record["prev_state"] == 0 or identity is not None):
                chain = record["kernel_callchain"]
                if require_callchains and not chain:
                    raise SystemExit("Selected switch-out kernel callchain is missing")
                callchain_switches += bool(chain)
                resolved_switches += any(frame["symbol"] is not None for frame in chain)
            seen_switches.add(record["next_comm"])
            probe_switch |= record["next_comm"] == name and record["next_pid"] == probe_pid
        else:
            seen_wakes.add(record["comm"])
            probe_wake |= record["comm"] == name and record["pid"] == probe_pid
raw = json.loads(Path(prefix + ".data.raw-quality.json").read_text())
lost = raw["lost_records"]
if sum(counts.values()) != raw["raw_samples"]:
    raise SystemExit("Decoded scheduler count differs from original samples")
if identity is not None and not (probe_wake and probe_switch):
    raise SystemExit("Scheduler probe did not record its real process identity")
valid = int(status) == 0 and lost == 0 and all(counts[event] > 0
                                             for event in ("sched_switch", "sched_wakeup"))
if replay == "1":
    if dict(counts) != original["event_counts"]:
        raise SystemExit("Retained scheduler event counts changed during decoding")
if require_callchains and (callchain_switches == 0 or resolved_switches == 0):
    raise SystemExit("Selected switch-out kernel callchains are unresolved")
comm_filters = [name] + ([additional_name] if additional_name else [])
for target_name in comm_filters:
    valid = valid and target_name in seen_wakes and target_name in seen_switches
Path(prefix + ".quality.json").write_text(json.dumps({
    "valid": valid, "workload_exit_status": int(status), "comm_filters": comm_filters,
    "clock": "CLOCK_MONOTONIC", "event_counts": counts,
    "original_prev_state_counts": dict(states),
    "kernel_callchains_recorded": require_callchains,
    "selected_switchout_callchains": callchain_switches,
    "resolved_selected_switchout_callchains": resolved_switches,
    "probe_pid": probe_pid,
    "workload_window_ownership_checked": False,
    "lost_records": lost, "diagnostic_instrumentation": True,
    "normal_goal_pass": False,
}, indent=2) + "\n")
if not valid:
    raise SystemExit("Scheduler trace is incomplete, lost events, or workload failed")
print("Scheduler trace recorded without lost events")
PY
