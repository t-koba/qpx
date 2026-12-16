#!/usr/bin/env python3
"""Capture real cache storage and resident memory outside a load window."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time


def process(pid):
    if sys.platform == "linux":
        root = Path(f"/proc/{pid}")
        fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        identity = {"pid": pid, "start_ticks": int(fields[19])}
        memory = {}
        for line in (root / "smaps_rollup").read_text().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2] == "kB":
                memory[parts[0].removesuffix(":")] = int(parts[1])
        if not {"Rss", "Anonymous", "Private_Dirty"} <= memory.keys():
            raise ValueError("Process memory accounting is incomplete")
    elif sys.platform == "darwin":
        output = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "rss=", "-o", "lstart="], text=True
        ).strip().split(maxsplit=1)
        identity = {"pid": pid, "started": output[1]}
        memory = {"Rss": int(output[0])}
    else:
        raise ValueError("Unsupported process memory accounting platform")
    return {"identity": identity, "memory_kib": memory}


root, pid, output = sys.argv[1:]
root, pid, output = Path(root), int(pid), Path(output)
if pid <= 0 or root.is_symlink() or not root.is_dir():
    raise ValueError("A live process and a real cache directory are required")
started = time.time_ns()
started_monotonic = time.monotonic_ns()
before = process(pid)
storage = {"committed_files": 0, "committed_bytes": 0,
           "temporary_files": 0, "temporary_bytes": 0, "vanished_entries": 0}
pending = [root]
while pending:
    with os.scandir(pending.pop()) as entries:
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                # Concurrent expiry and publication remain visible in the result.
                storage["vanished_entries"] += 1
                continue
            if stat.S_ISDIR(info.st_mode):
                pending.append(Path(entry.path))
            elif stat.S_ISREG(info.st_mode):
                kind = "committed" if entry.name.endswith(".qpxc") else "temporary"
                storage[f"{kind}_files"] += 1
                storage[f"{kind}_bytes"] += info.st_size
            else:
                raise ValueError(f"Unexpected cache storage entry: {entry.path}")
after = process(pid)
if before["identity"] != after["identity"]:
    raise ValueError("Process identity changed during storage capture")
output.write_text(json.dumps({
    "started_unix_ns": started, "finished_unix_ns": time.time_ns(),
    "started_monotonic_ns": started_monotonic, "finished_monotonic_ns": time.monotonic_ns(),
    "root": str(root), "process_before": before, "process_after": after,
    "storage": storage, "atomic_snapshot": False,
    "memory_scope": "process resident mappings; not live allocator bytes",
}, indent=2) + "\n")
