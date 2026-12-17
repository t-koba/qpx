#!/usr/bin/env bash
set -euo pipefail
workload="${1:?native workload is required}"
export QPX_NATIVE_PROFILE_DIR="${2:?native profile directory is required}"
log_directory="${3:?native workload log directory is required}"
QPX_NATIVE_PERF_BIN="${QPX_NATIVE_PERF_BIN:?native perf executable is required}"
case "$workload" in
  http1) roles=qpxd; expected_profiles=1; minimum_reports=6 ;;
  proxy) roles="qpxd-cache qpxd-feature-rich"; expected_profiles=2; minimum_reports=11 ;;
  feature-large) roles=qpxd-feature-rich; expected_profiles=1; minimum_reports=3 ;;
  webdav) roles="qpxd-webdav apache-webdav"; expected_profiles=2; minimum_reports=12 ;;
  http2) roles=qpxd-h2; expected_profiles=1; minimum_reports=12 ;;
  http2-timeline) roles=qpxd-h2; expected_profiles=1; minimum_reports=3 ;;
  streaming) roles="qpxd-streaming streaming-backend"; expected_profiles=2; minimum_reports=18 ;;
  *) echo "unsupported native report workload: $workload" >&2; exit 2 ;;
esac

# Harness shutdown also closes perf's output before report generation.
echo "Native CPU report generation started: $workload"
"$QPX_NATIVE_PERF_BIN" version --build-options >"$QPX_NATIVE_PROFILE_DIR/perf-build-options.txt"
python3 - "$QPX_NATIVE_PROFILE_DIR" "$roles" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
paths = list(Path(sys.argv[1]).glob("*.lifecycle.json"))
expected = set(sys.argv[2].split())
if {path.name.removesuffix(".lifecycle.json") for path in paths} != expected:
    raise SystemExit("native profiler lifecycle records are incomplete")
for path in paths:
    record = json.load(path.open())
    if (record.get("forced_shutdown") is not False or record.get("requested_signal") != 15
            or record.get("exit_status") not in (0, -15, 143)):
        raise SystemExit(f"native profiler shutdown was not complete: {path}")
    symbols = path.with_name(path.name.removesuffix(".lifecycle.json") + ".kallsyms")
    if not symbols.is_file() or not record.get("kernel_release"):
        raise SystemExit(f"native recording kernel symbols are missing or changed: {path}")
    with symbols.open("rb") as kernel:
        if hashlib.file_digest(kernel, "sha256").hexdigest() != record.get("kernel_symbols_sha256"):
            raise SystemExit(f"native recording kernel symbols are missing or changed: {path}")
binary = json.loads((Path(sys.argv[1]) / "binary.json").read_text())
with Path(binary["source"]).open("rb") as executable:
    if (executable.read(4) != b"\x7fELF"
            or executable.seek(0, 2) != binary["uncompressed_bytes"]):
        raise SystemExit("native profile executable format or size changed")
    executable.seek(0)
    if hashlib.file_digest(executable, "sha256").hexdigest() != binary["sha256"]:
        raise SystemExit("native profile executable differs from recording")
PY

profiles=0
for profile in "$QPX_NATIVE_PROFILE_DIR"/*.data; do
  [ -f "$profile" ] || continue
  echo "Native CPU report started: $profile"
  timeout --signal=TERM --kill-after=10s 180s "$QPX_NATIVE_PERF_BIN" report --kallsyms "${profile%.data}.kallsyms" --stdio --header --no-children --call-graph none \
    --sort symbol --percent-limit 0.5 -i "$profile" >"$profile.report.txt"
  if ! rg -q '^# Samples: [1-9]' "$profile.report.txt"; then
    echo "native CPU profile contains no samples: $profile" >&2
    exit 1
  fi
  profiles=$((profiles + 1))
done
if [ "$profiles" -ne "$expected_profiles" ]; then
  echo "native CPU profiling lacks required roles: observed $profiles; expected $expected_profiles" >&2
  exit 1
fi
reports=0
for role in $roles; do
  sample_role="$role"
  role_log_directory="$log_directory"
  if [ "$workload" = proxy ] || [ "$workload" = feature-large ]; then
    role_log_directory="$log_directory/$role"
  fi
  if [ "$workload" = http2 ] || [ "$workload" = http2-timeline ] || [ "$workload" = streaming ]; then
    sample_role=qpxd
  fi
  report_suffix=cpu-report
  callchain_suffix=callchains
  if [ "$role" = streaming-backend ]; then
    samples=("$role_log_directory"/streaming.qpxd.*.attempt-*.backend-rss-peak.samples.csv
             "$role_log_directory"/streaming.lighttpd.*.attempt-*.backend-rss-peak.samples.csv)
    report_suffix=backend-cpu-report
    callchain_suffix=backend-callchains
  else
    # Calibration selects request counts; only timed attempts need workload reports.
    samples=("$role_log_directory"/*."$sample_role".*.attempt-*.rss-peak.samples.csv)
  fi
  for sample in "${samples[@]}"; do
    [ -f "$sample" ] || continue
    window="$(python3 - "$sample" <<'PY'
import csv
import sys
rows = list(csv.DictReader(open(sys.argv[1])))
if len(rows) < 2:
    raise SystemExit("native profile window requires at least two real workload samples")
first, last = int(rows[0]["monotonic_ns"]), int(rows[-1]["monotonic_ns"])
if first >= last:
    raise SystemExit("native profile workload sample times are not increasing")
def timestamp(value):
    return f"{value // 1_000_000_000}.{value % 1_000_000_000:09d}"
print(f"{timestamp(first)},{timestamp(last)}")
PY
)"
    echo "Native CPU workload report started: $sample"
    timeout --signal=TERM --kill-after=10s 180s "$QPX_NATIVE_PERF_BIN" report --kallsyms "$QPX_NATIVE_PROFILE_DIR/$role.kallsyms" --stdio --header --no-children --call-graph none \
      --sort symbol --percent-limit 0.5 --time "$window" \
      -i "$QPX_NATIVE_PROFILE_DIR/$role.data" >"$sample.$report_suffix.txt"
    if ! rg -q '^# Samples: [1-9]' "$sample.$report_suffix.txt"; then
      echo "native workload CPU profile contains no samples: $sample" >&2
      exit 1
    fi
    if { [ "$workload" = proxy ] || [ "$workload" = feature-large ]; } && [[ "$sample" = *.round-2.* ]]; then
      echo "Native memory-copy caller report started: $sample"
      timeout --signal=TERM --kill-after=10s 180s "$QPX_NATIVE_PERF_BIN" report --kallsyms "$QPX_NATIVE_PROFILE_DIR/$role.kallsyms" --stdio --header --no-children \
        --no-inline --call-graph flat,0.5,32,caller --symbol-filter memmove --percentage absolute \
        --sort symbol --show-nr-samples --time "$window" \
        -i "$QPX_NATIVE_PROFILE_DIR/$role.data" >"$sample.memmove-callers.txt"
    fi
    if [[ "$sample" = *.round-2.* ]] || [ "$workload" = http2-timeline ]; then
      echo "Native workload callsite decoding started: $sample"
      timeout --signal=TERM --kill-after=10s 180s "$QPX_NATIVE_PERF_BIN" script --kallsyms "$QPX_NATIVE_PROFILE_DIR/$role.kallsyms" --no-inline --ns \
        --fields comm,pid,tid,time,ip,sym,symoff,dso --time "$window" \
        -i "$QPX_NATIVE_PROFILE_DIR/$role.data" >"$sample.$callchain_suffix.txt"
      if [ ! -s "$sample.$callchain_suffix.txt" ]; then
        echo "native workload callsite decoding contains no samples: $sample" >&2
        exit 1
      fi
      # Preserve sampled instruction pointers even when DWARF unwinding fails.
      timeout --signal=TERM --kill-after=10s 180s "$QPX_NATIVE_PERF_BIN" script --kallsyms "$QPX_NATIVE_PROFILE_DIR/$role.kallsyms" --hide-call-graph --no-inline --ns \
        --fields comm,pid,tid,time,ip,sym,symoff,dso --time "$window" \
        -i "$QPX_NATIVE_PROFILE_DIR/$role.data" >"$sample.$callchain_suffix.leaf.txt"
      python3 - "$sample.$callchain_suffix.txt" "$sample.$callchain_suffix.leaf.txt" <<'PY_LEAF'
import collections
from pathlib import Path
import re
import sys
header = re.compile(r"\s(\d+)/(\d+)\s+(\d+\.\d{9}):")
def records(path, require_ip):
    found = collections.Counter()
    for line in Path(path).read_text().splitlines():
        match = header.search(line)
        if not match:
            continue
        if require_ip and not re.match(r"\s+[0-9a-f]+\s+\S", line[match.end():]):
            raise SystemExit(f"native CPU sample lacks its instruction pointer: {path}")
        found[match.groups()] += 1
    if not found:
        raise SystemExit(f"native CPU decoding contains no sample identities: {path}")
    return found
if records(sys.argv[1], False) != records(sys.argv[2], True):
    raise SystemExit("native CPU leaf and callchain sample identities differ")
print("Native CPU sample instruction pointers verified independently of callchains")
PY_LEAF
      if [ "$workload" = http2-timeline ] && [[ "$sample" = *.round-1.* ]]; then
        # Diagnose one real failed user unwind without repeating the workload.
        unwind_probe="$(python3 - "$sample.$callchain_suffix.txt" "$sample.$callchain_suffix.leaf.txt" <<'PY_PROBE'
from pathlib import Path
import re
import sys
header = re.compile(r"\s(\d+)/(\d+)\s+(\d+)\.(\d{9}):")
empty = set()
for block in Path(sys.argv[1]).read_text().split("\n\n"):
    lines = [line for line in block.splitlines() if line.strip()]
    if len(lines) == 1 and (match := header.search(lines[0])):
        empty.add(match.groups())
for line in Path(sys.argv[2]).read_text().splitlines():
    match = header.search(line)
    if match and match.groups() in empty and line.rstrip().endswith("/target/callgrind/qpxd)"):
        _, tid, seconds, fraction = match.groups()
        timestamp = int(seconds) * 1_000_000_000 + int(fraction)
        end = timestamp + 1
        print(f"{tid} {seconds}.{fraction},{end // 1_000_000_000}.{end % 1_000_000_000:09d}")
        break
PY_PROBE
)"
        if [ -n "$unwind_probe" ]; then
          read -r unwind_tid unwind_window <<<"$unwind_probe"
          printf '%s\n' "$unwind_probe" >"$sample.unwind-probe-selection.txt"
          timeout --signal=TERM --kill-after=10s 180s "$QPX_NATIVE_PERF_BIN" script -vv \
            --kallsyms "$QPX_NATIVE_PROFILE_DIR/$role.kallsyms" --no-inline --ns \
            --fields comm,pid,tid,time,ip,sym,symoff,dso --tid "$unwind_tid" --time "$unwind_window" \
            -i "$QPX_NATIVE_PROFILE_DIR/$role.data" \
            >"$sample.unwind-probe.txt" 2>"$sample.unwind-debug.txt"
          python3 - "$sample.unwind-probe.txt" "$unwind_tid" "$unwind_window" <<'PY_PROBE_ID'
from pathlib import Path
import re
import sys
rows = re.findall(r"\s\d+/(\d+)\s+(\d+\.\d{9}):", Path(sys.argv[1]).read_text())
if rows != [(sys.argv[2], sys.argv[3].split(",")[0])]:
    raise SystemExit("native unwind probe differs from the selected recorded sample")
PY_PROBE_ID
          echo "Native failed-unwind diagnostics retained: $sample"
        else
          echo "Native first workload window contains no empty qpx user unwind: $sample"
        fi
      fi
    fi
    reports=$((reports + 1))
  done
done
if [ "$reports" -lt "$minimum_reports" ]; then
  echo "native CPU profiling lacks complete workload windows: observed $reports" >&2
  exit 1
fi
# Retain every report before rejecting incomplete sampling evidence.
python3 - "$QPX_NATIVE_PROFILE_DIR" <<'PY_QUALITY'
import json
from pathlib import Path
import re
import sys
root = Path(sys.argv[1])
profiles = []
for report in sorted(root.glob("*.data.report.txt")):
    counts = re.findall(r"^# Total Lost Samples:\s+(\d+)\s*$", report.read_text(), re.MULTILINE)
    if len(counts) != 1:
        raise SystemExit(f"native CPU report lacks an unambiguous lost-sample count: {report}")
    profiles.append({"report": report.name, "lost_samples": int(counts[0])})
if not profiles:
    raise SystemExit("native CPU sampling quality lacks real profile reports")
valid = all(profile["lost_samples"] == 0 for profile in profiles)
(root / "sampling-quality.json").write_text(json.dumps({
    "measurement": "native_cpu_sampling_quality_v1", "valid": valid,
    "maximum_lost_samples": 0, "profiles": profiles,
    "reason": None if valid else "native CPU recording lost samples",
}, indent=2) + "\n")
if not valid:
    print("Invalid measurement: native CPU recording lost samples", file=sys.stderr)
    raise SystemExit(1)
print("Native CPU sampling quality passed without lost samples")
PY_QUALITY
echo "Native CPU profiles: $profiles"
echo "Native workload CPU reports: $reports"

if [ "$workload" = streaming ]; then
  python3 - "$log_directory/backend-tcp.jsonl" <<'PY'
import json
from pathlib import Path
import sys
records = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
# Five real servers, three interleaved rounds, 64 fast and one slow transfer.
if len(records) < 5 * 3 * (64 + 1):
    raise SystemExit("backend TCP diagnostics lack completed transfer records")
for record in records:
    if record.get("status") != "ok" or record.get("stream_bytes", 0) <= 0:
        raise SystemExit("backend TCP diagnostics contain a failed transfer snapshot")
    before, after = record["before"], record["after"]
    if after["monotonic_ns"] <= before["monotonic_ns"]:
        raise SystemExit("backend TCP diagnostic timestamps are not ordered")
    for snapshot in (before, after):
        if (len(bytes.fromhex(snapshot["tcp_info_hex"])) < 104
                or snapshot["send_buffer_bytes"] <= 0
                or snapshot["receive_buffer_bytes"] <= 0):
            raise SystemExit("backend TCP diagnostics contain an incomplete snapshot")
print(f"Backend TCP diagnostics validated: {len(records)} transfers")
PY
fi
