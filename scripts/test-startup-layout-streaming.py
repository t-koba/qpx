#!/usr/bin/env python3
"""Fixtures for the startup-layout slow-streaming diagnostic; no builds, no network."""
import json
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "perf-audit-startup-layout-streaming.sh"
WORKFLOW = ROOT / ".github/workflows" / "startup-layout-streaming-diagnostic.yml"


class DiagnosticScriptTest(unittest.TestCase):
    def test_executable_and_syntax(self):
        self.assertTrue(SCRIPT.is_file(), "missing diagnostic script")
        self.assertTrue(SCRIPT.stat().st_mode & stat.S_IXUSR, "script must be executable")
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", text)
        proc = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_same_commit_builds_and_isolated_target(self):
        text = SCRIPT.read_text(encoding="utf-8")
        for needle in (
            "cargo build --release --locked --target",
            "-p qpxd --bin qpxd --features",
            'CARGO_TARGET_DIR="$LAYOUT_CARGO_TARGET_DIR"',
            "QPXD_LAYOUT_OUT_DIR",
            "build-qpxd-layout.sh",
            "mktemp -d",
            "cleanup_layout_target",
            '--manifest-path "$ROOT_DIR/Cargo.toml"',
            '(cd "$ROOT_DIR" && CARGO_TARGET_DIR="$LAYOUT_CARGO_TARGET_DIR"',
            'OUT_DIR="$PWD/$OUT_DIR"',
            'TEMP_ROOT="$PWD/$TEMP_ROOT"',
            'cd "$ROOT_DIR"',
        ):
            self.assertIn(needle, text)
        # The layout target never reuses the default Cargo target.
        self.assertNotIn('CARGO_TARGET_DIR="$TARGET_DIR', text)
        self.assertIn("CARGO_TARGET_DIR must be unset at entry", text)
        self.assertIn("worktree must be clean for an exact-commit diagnostic", text)
        self.assertIn('rm -f "$OUT_DIR/manifest.json"', text)
        self.assertIn('rm -rf "$STREAMING_DIR"', text)

    def test_pair_only_slow_defaults_and_same_source_reference(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('QPX_STREAMING_COMPARE_PAIR_ONLY_MODE="slow"', text)
        self.assertIn('QPX_PREVIOUS_SOURCE_SHA="$CURRENT_SHA"', text)
        self.assertIn('GITHUB_SHA="$CURRENT_SHA"', text)
        self.assertIn("perf-audit-streaming-compare.sh", text)
        # Workload and sample defaults stay with the lane; overrides fail closed.
        for var in (
            "QPX_STREAMING_COMPARE_BYTES",
            "QPX_STREAMING_COMPARE_CHUNK_BYTES",
            "QPX_STREAMING_COMPARE_SLOW_READ_DELAY_MS",
            "QPX_STREAMING_COMPARE_FAST_TRANSFERS",
            "QPX_STREAMING_COMPARE_SAMPLE_ATTEMPTS",
            "QPX_STREAMING_COMPARE_MIN_VALID_SAMPLES",
            "QPX_STREAMING_COMPARE_WARMED_SMAPS",
        ):
            self.assertIn(var, text)
        self.assertIn("keeps its workload and sample defaults", text)
        # Layout exit 3 (order unchanged) still measures the verified binary.
        self.assertIn("layout_status", text)
        self.assertIn("-eq 3", text)

    def test_no_mislabelled_reference_report(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("streaming-compare-reference.json", text)
        self.assertIn("rm -f", text)
        self.assertIn("not a pinned comparison", text)
        self.assertIn("not the pinned previous release", text)
        self.assertIn('"gate_evidence": False', text)
        self.assertIn('"previous_release_comparison": False', text)
        self.assertIn("diagnostic_only", text)
        self.assertIn('record.get("sample_attempts") != 1', text)
        self.assertIn('rounds != {1, 2, 3}', text)
        self.assertIn("exactly three complete rounds", text)
        self.assertIn("requested_paired_rounds", text)

    def test_manifest_accepts_only_complete_valid_pairs(self):
        text = SCRIPT.read_text(encoding="utf-8")
        marker = 'python3 - "$MEASUREMENTS_JSON" "$OUT_DIR/manifest.json"'
        start = text.index("<<'PY'\n", text.index(marker)) + len("<<'PY'\n")
        end = text.index("\nPY\n", start)
        code = text[start:end]
        commit = "a" * 40
        records = []
        for round_no in (1, 2, 3):
            for proxy in ("qpxd", "qpxd-previous"):
                records.append({
                    "proxy": proxy,
                    "sample_round": round_no,
                    "read_mode": "slow",
                    "commit": commit,
                    "valid": True,
                    "stream_bytes": 104857600,
                    "chunk_bytes": 32768,
                    "transfers": 1,
                    "sample_attempts": 1,
                    "valid_samples": 1,
                })

        with tempfile.TemporaryDirectory() as directory:
            measurements = Path(directory) / "measurements.jsonl"
            manifest = Path(directory) / "manifest.json"
            measurements.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
            args = [sys.executable, "-c", code, str(measurements), str(manifest),
                    commit, "b" * 64, "c" * 64, "improved", "x86_64-unknown-linux-gnu",
                    "http3-backend-qpx", "rustc test", "cargo test", "Linux test", "glibc test"]
            proc = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            output = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(output["rounds"]["paired_rounds"], [1, 2, 3])
            self.assertEqual(output["rounds"]["attempts_per_member_per_round"], 1)
            self.assertFalse(output["gate_evidence"])
            self.assertEqual(output["builds"]["plain"]["binary_sha256"], "b" * 64)
            self.assertEqual(output["builds"]["layout"]["binary_sha256"], "c" * 64)

            measurements.write_text("".join(json.dumps(row) + "\n" for row in records[:-1]), encoding="utf-8")
            proc = subprocess.run(args, capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("exactly three complete rounds", proc.stderr)


class DiagnosticWorkflowTest(unittest.TestCase):
    def test_manual_only_never_in_ci_or_release(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        on_block = re.search(r"(?ms)^on:\n(.*?)^permissions:", text)[1].strip()
        # The push trigger is registration-only (job skipped); the diagnostic
        # itself runs solely on manual dispatch.
        self.assertIn("workflow_dispatch:", on_block)
        push_block = re.search(r"(?ms)^  push:\n(.*?)(?:^\n|\Z)", on_block)
        self.assertIsNotNone(push_block)
        self.assertIn(".github/workflows/startup-layout-streaming-diagnostic.yml", push_block[1])
        self.assertIn("if: github.event_name == 'workflow_dispatch'", text)
        # Fixture tests import scripts/lib; bytecode caches must not dirty
        # the tree the diagnostic's exact-commit guard then rejects.
        self.assertIn('PYTHONDONTWRITEBYTECODE: "1"', text)
        script = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn('rm -rf "$ROOT_DIR/scripts/__pycache__"', script)
        self.assertNotIn('rm -rf "$ROOT_DIR/scripts/lib/__pycache__"', script)
        self.assertIn("scripts(/lib)?/__pycache__/", script)
        for forbidden in ("pull_request", "release:", "workflow_call", "matrix:", "schedule:"):
            self.assertNotIn(forbidden, text)
        for workflow in ("ci.yml", "release.yml", "release-preflight.yml", "structure.yml"):
            source = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
            self.assertNotIn("startup-layout-streaming", source)
            self.assertNotIn("startup-layout-slow-streaming", source)

    def test_same_runner_builds_and_diagnostic_artifact(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-24.04", text)
        self.assertIn("scripts/perf-audit-startup-layout-streaming.sh", text)
        self.assertIn("target/perf/startup-layout-streaming", text)
        self.assertIn("manifest.json", text)
        self.assertIn("measurements.jsonl", text)
        self.assertIn("streaming-compare-raw.jsonl", text)
        self.assertNotIn("streaming-compare-reference.json", text)
        self.assertNotIn("check-streaming-performance.sh", text)
        self.assertNotIn("perf-audit-policy.py", text)
        self.assertNotIn("pinned previous release", text)
        self.assertIn("diagnostic_only", text)
        self.assertIn("upload-artifact@v7", text)
        self.assertIn("if: always()", text)
        for block in re.findall(r"(?m)^        run: \|((?:^          .*$\n?)+)", text):
            script = "\n".join(line[10:] for line in block.splitlines())
            proc = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
