#!/usr/bin/env python3
"""Replay the real scheduler event whose formatter discarded its preemption bit."""

import importlib.util
from pathlib import Path
import struct

path = Path(__file__).parent / "lib/perf-scheduler-events.py"
spec = importlib.util.spec_from_file_location("scheduler_events", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

# Run 49783981561, artifact 16993636995, raw event at 425913011199 ns.
# The embedded tracepoint format places prev_state at raw offset 32, size 8.
record = bytes.fromhex(
    "09000000010080003700000000000000f461be94ffffffffc32b0000c92b0000"
    "ffcb642a63000000030000000000000001000000000000004400000036010103"
    "c92b0000746f6b696f2d72742d776f726b657200c92b00007800000000010000"
    "00000000746f6b696f2d72742d776f726b657200c82b00007800000000000000"
)
assert len(record) == 128 and struct.unpack_from("<I", record, 56)[0] == 68
payload = record[60:128]
fields = {"common_cpu": struct.unpack_from("<I", record, 40)[0],
          "common_pid": struct.unpack_from("<I", record, 28)[0],
          "common_comm": "tokio-rt-worker", "common_callchain": []}
seconds, nanos = divmod(struct.unpack_from("<Q", record, 32)[0], 1_000_000_000)
fields.update(common_s=seconds, common_ns=nanos)
for key, offset in (("prev_comm", 8), ("next_comm", 40)):
    fields[key] = payload[offset:offset + 16].split(b"\0", 1)[0].decode("ascii")
for key, offset in (("prev_pid", 24), ("prev_prio", 28), ("next_pid", 56), ("next_prio", 60)):
    fields[key] = struct.unpack_from("<i", payload, offset)[0]
fields["prev_state"] = struct.unpack_from("<q", payload, 32)[0]
result = module.scheduler_event("sched__sched_switch", fields)
assert result["prev_state"] == 256
assert module.runnable_switch_state(result["prev_state"])
assert (result["prev_pid"], result["next_pid"]) == (11209, 11208)
assert result["timestamp_ns"] == struct.unpack_from("<Q", record, 32)[0]
print("Real scheduler preemption state preserved")
