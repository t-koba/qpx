#!/usr/bin/env python3
"""Fetch retained HTTP/2 CPU evidence without expanding unrelated TCP recordings."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


def extract_cpu_evidence(archive_path, destination):
    destination = destination.resolve()
    with zipfile.ZipFile(archive_path) as archive:
        entries = []
        for entry in archive.infolist():
            name = entry.filename
            native = name.startswith("profiles/native.") and len(Path(name).parts) == 3
            window = name.startswith("http2-compare-logs/") and name.endswith(
                (".json", ".jsonl", ".h2load", ".samples.csv"))
            if entry.is_dir() or not (native or window or name in (
                    "comparison-revision.json", "perf-audit-http2-compare.jsonl",
                    "perf-audit-http2-compare.jsonl.environment.json")):
                continue
            target = (destination / name).resolve()
            if not target.is_relative_to(destination):
                raise SystemExit("native artifact entry escapes its destination")
            entries.append((entry, target))
        total = sum(entry.file_size for entry, _ in entries)
        if not entries or total > 1024**3:
            raise SystemExit("native CPU evidence is empty or exceeds its extraction budget")
        if shutil.disk_usage(destination).free < total + 64 * 1024**2:
            raise SystemExit("insufficient disk space for retained native CPU evidence")
        for entry, target in entries:
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(entry) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=1024**2)
            if target.stat().st_size != entry.file_size:
                raise SystemExit(f"native CPU evidence size mismatch: {entry.filename}")
        return {"selected_entries_CRC_verified": len(entries), "selected_bytes": total,
                "entries": [{"name": entry.filename, "bytes": entry.file_size,
                             "CRC": entry.CRC} for entry, _ in entries]}


def main():
    run, destination = sys.argv[1], Path(sys.argv[2])
    if not run.isdecimal():
        raise SystemExit("retained native source requires a numeric run ID")
    repository = os.environ["GITHUB_REPOSITORY"]
    destination.mkdir(parents=True, exist_ok=True)

    def api(path):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repository}/{path}"]))

    source = api(f"actions/runs/{run}")
    if source["status"] != "completed":
        raise SystemExit("retained native source is not complete")
    artifacts = api(f"actions/runs/{run}/artifacts")["artifacts"]
    matches = [a for a in artifacts if a["name"] == "performance-diagnostics-http2-timeline-native"]
    if len(matches) != 1 or matches[0]["expired"]:
        raise SystemExit("retained native source artifact is missing, expired or ambiguous")
    artifact = matches[0]
    if shutil.disk_usage(destination).free < artifact["size_in_bytes"] + 1024**3:
        raise SystemExit("insufficient disk space for retained native archive")
    with tempfile.TemporaryDirectory(prefix="qpx-native-source-", dir=destination.parent) as temporary:
        archive = Path(temporary) / "source.zip"
        with archive.open("wb") as output:
            subprocess.run(["gh", "api", "--allow-escape-sequences",
                            f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"],
                           stdout=output, check=True)
        if archive.stat().st_size != artifact["size_in_bytes"]:
            raise SystemExit("retained native archive size mismatch")
        with archive.open("rb") as stream:
            checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        report = extract_cpu_evidence(archive, destination)
    revision = json.loads((destination / "comparison-revision.json").read_text())
    if (revision["category"] != "http2-timeline-native"
            or revision["comparison_sha"] != source["head_sha"]):
        raise SystemExit("retained native artifact revision is inconsistent")
    report.update({"source_run": int(run), "source_commit": source["head_sha"],
                   "artifact": artifact["id"], "archive_SHA256": checksum,
                   "unselected_entry_CRC_verified": False, "replaces_required_gate": False})
    (destination / "native-artifact-selection.json").write_text(json.dumps(report, indent=2) + "\n")
    print("Retained native CPU evidence extracted with selected-entry CRC verification")


if __name__ == "__main__":
    main()
