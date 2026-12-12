"""Sanitized mapping and descriptor aggregates for the warmed diagnostic."""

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
    rss = dict.fromkeys(("code", "writable", "read_only"), 0)
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if re.match(r"^[0-9a-fA-F]+-[0-9a-fA-F]+\s", line):
            parts = line.split(None, 5)
            pathname = parts[5] if len(parts) > 5 else ""
            current = categorize(pathname, exe_target)
            categories[current]["mappings"] += 1
            if current == "qpxd_executable":
                perms = parts[1]
                group = "code" if "x" in perms else "writable" if "w" in perms else "read_only"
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
            kb = int(value[0])
        except (IndexError, ValueError):
            raise ValueError("malformed smaps field") from None
        categories[current][WANTED[key]] += kb
        if current == "qpxd_executable" and key == "Rss":
            rss[group] += kb
    totals = empty_totals()
    for name in CATEGORIES:
        totals["mappings"] += categories[name]["mappings"]
        for _, key in FIELDS:
            totals[key] += categories[name][key]
    return {"categories": categories, "totals": totals, "qpxd_executable_rss_kb": rss}


def descriptor_summary(directory):
    matches = 0
    counts = dict.fromkeys(("stdio", "socket", "pipe", "eventpoll", "eventfd", "inotify", "other"), 0)
    anon = {"anon_inode:[eventpoll]": "eventpoll", "anon_inode:[eventfd]": "eventfd",
            "anon_inode:inotify": "inotify", "anon_inode:[inotify]": "inotify"}
    for fd in os.listdir(directory):
        try:
            target = os.readlink(os.path.join(directory, fd))
        except FileNotFoundError:
            os.stat(directory)  # Skip a closed descriptor, not a vanished process.
            continue
        if fd in ("0", "1", "2"):
            kind = "stdio"
        elif target.startswith("socket:["):
            kind = "socket"
        elif target.startswith("pipe:["):
            kind = "pipe"
            try:
                observer = os.readlink(f"/proc/self/fd/{fd}")
            except FileNotFoundError:
                observer = None
            if observer == target:
                matches += 1
        else:
            kind = anon.get(target, "other")
        counts[kind] += 1
    return {"fd_counts": counts, "observer_pipe_matches": matches}


def write_summary(pid, out_path, smaps_file=None, exe_target=None):
    if exe_target is None:
        exe_target = os.readlink(f"/proc/{int(pid)}/exe")
    source = smaps_file if smaps_file is not None else f"/proc/{int(pid)}/smaps"
    with open(source, encoding="utf-8", errors="replace") as handle:
        record = {"schema": SCHEMA, **summarize_smaps(handle.read(), exe_target)}
    if smaps_file is None:
        record.update(descriptor_summary(f"/proc/{int(pid)}/fd"))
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
    except (ValueError, OSError):
        print("streaming_smaps.py: cannot capture warmed diagnostic", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
