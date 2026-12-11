"""Sanitized per-mapping smaps summary for the warmed-baseline diagnostic.

Reads one process's /proc/<pid>/smaps and emits only aggregate RSS-family
totals per sanitized category, never raw mappings or absolute paths. The
qpxd executable category is identified robustly via /proc/<pid>/exe.
"""

from __future__ import annotations

import json
import os
import re
import sys

SCHEMA = "streaming-warmed-smaps-v1"

CATEGORIES = ("qpxd_executable", "other_file_backed", "anonymous_special")

FIELDS = (
    ("Rss", "rss_kb"),
    ("Private_Clean", "private_clean_kb"),
    ("Private_Dirty", "private_dirty_kb"),
    ("Shared_Clean", "shared_clean_kb"),
    ("Shared_Dirty", "shared_dirty_kb"),
    ("Anonymous", "anonymous_kb"),
)

WANTED = dict(FIELDS)


def _strip_deleted_suffix(value):
    text = (value or "").strip()
    if text.endswith(" (deleted)"):
        text = text[: -len(" (deleted)")]
    return text


def categorize(pathname, exe_target):
    """Sanitized category of one smaps mapping (no paths leave this module)."""
    name = (pathname or "").strip()
    if not name or name.startswith("["):
        return "anonymous_special"
    base = _strip_deleted_suffix(name)
    exe_base = _strip_deleted_suffix(exe_target)
    if exe_base and base == exe_base:
        return "qpxd_executable"
    if base.startswith("/") or base.startswith("memfd:"):
        return "other_file_backed"
    return "anonymous_special"


def empty_totals():
    totals = {"mappings": 0}
    for _, key in FIELDS:
        totals[key] = 0
    return totals


def summarize_smaps(text, exe_target):
    """Aggregate sanitized category totals from smaps text."""
    categories = {name: empty_totals() for name in CATEGORIES}
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if re.match(r"^[0-9a-fA-F]+-[0-9a-fA-F]+\s", line):
            parts = line.split(None, 5)
            pathname = parts[5] if len(parts) > 5 else ""
            current = categorize(pathname, exe_target)
            categories[current]["mappings"] += 1
            continue
        if current is None:
            continue
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        key = key.strip()
        if key not in WANTED:
            continue
        value = rest.strip().split()
        try:
            categories[current][WANTED[key]] += int(value[0])
        except (IndexError, ValueError):
            raise ValueError(f"malformed smaps field: {line!r}")
    totals = empty_totals()
    for name in CATEGORIES:
        totals["mappings"] += categories[name]["mappings"]
        for _, key in FIELDS:
            totals[key] += categories[name][key]
    return {"categories": categories, "totals": totals}


def load_exe_target(pid):
    try:
        return os.readlink(f"/proc/{int(pid)}/exe")
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot resolve /proc/{pid}/exe: {error}")


def write_summary(pid, out_path, smaps_file=None, exe_target=None):
    if exe_target is None:
        exe_target = load_exe_target(pid)
    source = smaps_file or f"/proc/{int(pid)}/smaps"
    try:
        with open(source, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as error:
        raise ValueError(f"cannot read {source}: {error}")
    summary = summarize_smaps(text, exe_target)
    record = {"schema": SCHEMA, **summary}
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    return record


def main(argv):
    args = argv[1:]
    smaps_file = None
    exe_target = None
    positional = []
    index = 0
    while index < len(args):
        if args[index] == "--smaps-file" and index + 1 < len(args):
            smaps_file = args[index + 1]
            index += 2
        elif args[index] == "--exe-target" and index + 1 < len(args):
            exe_target = args[index + 1]
            index += 2
        else:
            positional.append(args[index])
            index += 1
    if len(positional) != 2:
        print("usage: streaming_smaps.py <pid> <output> [--smaps-file <path> --exe-target <path>]", file=sys.stderr)
        return 2
    try:
        write_summary(positional[0], positional[1], smaps_file, exe_target)
    except ValueError as error:
        print(f"streaming_smaps.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
