#!/usr/bin/env python3
"""Summarize real writeback counters without treating collection as persistence."""

import argparse
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path
import re
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("root", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--miss-samples", type=int, default=3)
args = parser.parse_args()
if args.miss_samples <= 0:
    parser.error("--miss-samples must be positive")
root, output = args.root, args.output


def counter(path, name, required):
    matches = re.findall(rf"^{re.escape(name)}\s+([^\s]+)$", path.read_text(), re.MULTILINE)
    if not matches:
        if required:
            raise SystemExit(f"Missing initialized writeback counter {name} in {path}")
        # The recorder creates this counter on its first rejection.
        return 0, False
    if len(matches) != 1:
        raise SystemExit(f"Ambiguous writeback counter {name} in {path}")
    try:
        value = Decimal(matches[0])
    except InvalidOperation as error:
        raise SystemExit(f"Invalid writeback counter {name} in {path}") from error
    if not value.is_finite() or value < 0 or value != value.to_integral_value():
        raise SystemExit(f"Invalid writeback counter {name} in {path}")
    return int(value), True


records = []
miss_samples = 0
before_paths = sorted(root.glob("*.writeback.before.prom"))
if not before_paths:
    raise SystemExit("No real writeback counter snapshots were retained")
if len(list(root.glob("*.writeback.after.prom"))) != len(before_paths):
    raise SystemExit("Writeback counter snapshot pairs are incomplete")
for before in before_paths:
    prefix = before.name.removesuffix(".writeback.before.prom")
    after = root / f"{prefix}.writeback.after.prom"
    wrk = root / f"{prefix}.wrk"
    if not after.is_file() or not wrk.is_file():
        raise SystemExit(f"Incomplete real writeback workload evidence: {prefix}")
    match = re.search(r"^qpx_complete_requests (\d+)$", wrk.read_text(), re.MULTILINE)
    if not match or int(match[1]) == 0:
        raise SystemExit(f"Missing completed frontend requests: {wrk}")
    captures = []
    for edge in ("before", "after"):
        timestamp = root / f"{prefix}.writeback.{edge}.timestamp"
        if not timestamp.is_file() or not re.fullmatch(r"[1-9][0-9]*\n", timestamp.read_text()):
            raise SystemExit(f"Missing or invalid capture timestamp: {timestamp}")
        captures.append(int(timestamp.read_text()))
    if captures[1] <= captures[0]:
        raise SystemExit(f"Writeback capture times are not ordered: {prefix}")
    record = {"sample": prefix, "completed_frontend_requests": int(match[1]),
              "before_capture_finished_unix_ns": captures[0],
              "after_capture_finished_unix_ns": captures[1]}
    storage = []
    for edge in ("before", "after"):
        snapshot = json.loads((root / f"{prefix}.storage.{edge}.json").read_text())
        if snapshot["process_before"]["identity"] != snapshot["process_after"]["identity"]:
            raise SystemExit(f"Storage capture process identity changed: {prefix}")
        if snapshot["started_monotonic_ns"] > snapshot["finished_monotonic_ns"]:
            raise SystemExit(f"Storage capture times are not ordered: {prefix}")
        storage.append(snapshot)
    if (storage[0]["process_after"]["identity"] != storage[1]["process_before"]["identity"]
            or storage[0]["finished_monotonic_ns"] >= storage[1]["started_monotonic_ns"]
            or storage[0]["root"] != storage[1]["root"]):
        raise SystemExit(f"Storage captures do not describe one live cache process: {prefix}")
    record["storage_captures"] = dict(zip(("before", "after"), storage))
    for metric, required in (("qpx_cache_writeback_body_bytes_total", True),
                             ("qpx_cache_writeback_admission_rejections_total", False)):
        initial, initial_present = counter(before, metric, required)
        final, final_present = counter(after, metric, required)
        if final < initial:
            raise SystemExit(f"Writeback counter decreased during workload: {metric}")
        record[metric] = {"before": initial, "after": final, "delta": final - initial,
                          "initialized_before": initial_present, "initialized_after": final_present}
    records.append(record)
    miss_samples += prefix.startswith("proxy_cache_miss_http1.")
if miss_samples != args.miss_samples:
    raise SystemExit(f"Writeback diagnostic requires exactly {args.miss_samples} real miss samples, found {miss_samples}")
report = {
    "diagnostic_instrumentation": True, "replaces_required_gate": False,
    "metrics_recorder_enabled": True, "writeback_load_control": "unchanged_product_default",
    "body_counter_boundary": "body collection completed before metadata encoding and persistence",
    "counter_window": "includes scrapes and in-flight work at workload boundaries",
    "storage_window": "outside load counters; concurrent publication and expiry are not atomic",
    "resident_memory_scope": "process mappings, not live allocator bytes or cache index capacity",
    "samples": records,
}
output.write_text(json.dumps(report, indent=2) + "\n")
for record in records:
    print(f"{record['sample']}: frontend={record['completed_frontend_requests']}, "
          f"collected_bytes={record['qpx_cache_writeback_body_bytes_total']['delta']}, "
          f"admission_rejections={record['qpx_cache_writeback_admission_rejections_total']['delta']}")
