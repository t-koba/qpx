#!/usr/bin/env python3
"""Fixtures for the startup-layout slow-streaming diagnostic; no builds, no network."""
import json
import os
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
            "-p qpxd --bin qpxd",
            'CARGO_TARGET_DIR="$LAYOUT_CARGO_TARGET_DIR"',
            "QPXD_LAYOUT_OUT_DIR",
            "build-qpxd-layout.sh",
            "mktemp -d",
            "cleanup_diagnostic_temps",
            '--manifest-path "$ROOT_DIR/Cargo.toml"',
            '(cd "$ROOT_DIR" && CARGO_TARGET_DIR="$LAYOUT_CARGO_TARGET_DIR"',
            'OUT_DIR="$PWD/$OUT_DIR"',
            'TEMP_ROOT="$PWD/$TEMP_ROOT"',
            'cd "$ROOT_DIR"',
        ):
            self.assertIn(needle, text)
        # Both builds use the default features; the diagnostic selects none.
        self.assertNotIn("--features", text)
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
                    "default", "rustc test", "cargo test", "Linux test", "glibc test"]
            proc = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            output = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(output["rounds"]["paired_rounds"], [1, 2, 3])
            self.assertEqual(output["rounds"]["attempts_per_member_per_round"], 1)
            self.assertFalse(output["gate_evidence"])
            self.assertEqual(output["builds"]["plain"]["binary_sha256"], "b" * 64)
            self.assertEqual(output["builds"]["layout"]["binary_sha256"], "c" * 64)
            self.assertEqual(output["builds"]["plain"]["features"], "default")
            self.assertEqual(output["builds"]["layout"]["features"], "default")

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
        # Bytecode must be isolated, not merely not written: stale caches
        # beside scripts/lib are read by the lane's imports otherwise.
        self.assertIn('export PYTHONPYCACHEPREFIX="$BYTECODE_CACHE_DIR"', script)
        self.assertIn("export PYTHONDONTWRITEBYTECODE=1", script)
        self.assertIn("qpxd-layout-streaming-pycache.XXXXXX", script)

    def test_cleanliness_filter_exempts_only_pyc_files(self):
        # Exercise the script's exact porcelain filter: .pyc caches are
        # exempt, but a neighboring non-bytecode file in the same cache
        # directory, a modified tracked file, and ordinary untracked
        # content must all survive and fail the guard.
        script = SCRIPT.read_text(encoding="utf-8")
        match = re.search(r"grep -Ev '([^']+)'", script)
        self.assertIsNotNone(match)
        sample = "\n".join([
            "?? scripts/lib/__pycache__/streaming_pair.cpython-311.pyc",
            "?? scripts/lib/__pycache__/notes.txt",
            "?? scripts/__pycache__/helper.cpython-311.pyc",
            " M scripts/lib/streaming_pair.py",
            "?? scripts/other.txt",
        ]) + "\n"
        result = subprocess.run(
            ["grep", "-Ev", match[1]],
            input=sample, capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.stdout.splitlines(), [
            "?? scripts/lib/__pycache__/notes.txt",
            " M scripts/lib/streaming_pair.py",
            "?? scripts/other.txt",
        ])

    def test_stale_bytecode_not_executed_under_isolation(self):
        # Behavioral guard: import VALUE=2 so a cache is written, restore
        # VALUE=1 with the original timestamp, and show a plain import
        # executes the stale cache while the diagnostic's isolation env
        # (fresh PYTHONPYCACHEPREFIX + no-write) compiles the source.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lib = root / "lib"
            lib.mkdir()
            src = lib / "probe_mod.py"
            src.write_text("VALUE = 2\n", encoding="utf-8")
            probe = (
                "import sys; sys.path.insert(0, %r); "
                "import probe_mod; print(probe_mod.VALUE)"
            ) % str(lib)
            plain_env = {
                k: v for k, v in os.environ.items()
                if k not in ("PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE")
            }
            first = subprocess.run(
                [sys.executable, "-c", probe],
                capture_output=True, text=True, env=plain_env, check=True,
            )
            self.assertEqual(first.stdout.strip(), "2")
            self.assertTrue(list((lib / "__pycache__").glob("probe_mod*.pyc")))
            original = src.stat()
            src.write_text("VALUE = 1\n", encoding="utf-8")
            os.utime(src, ns=(original.st_atime_ns, original.st_mtime_ns))
            stale = subprocess.run(
                [sys.executable, "-c", probe],
                capture_output=True, text=True, env=plain_env, check=True,
            )
            self.assertEqual(stale.stdout.strip(), "2")
            iso_env = dict(plain_env)
            iso_env["PYTHONDONTWRITEBYTECODE"] = "1"
            iso_env["PYTHONPYCACHEPREFIX"] = str(root / "fresh-cache")
            isolated = subprocess.run(
                [sys.executable, "-c", probe],
                capture_output=True, text=True, env=iso_env, check=True,
            )
            self.assertEqual(isolated.stdout.strip(), "1")
    def test_inherited_layout_target_dir_survives_guard_failure(self):
        # Behavioral guard: with LAYOUT_CARGO_TARGET_DIR inherited from the
        # caller and CARGO_TARGET_DIR set (an early guard that exits 2
        # before the script's own mktemp), the EXIT trap must not delete
        # the caller-owned directory.
        script = ROOT / "scripts" / "perf-audit-startup-layout-streaming.sh"
        with tempfile.TemporaryDirectory() as td:
            sentinel_dir = Path(td) / "caller-owned"
            sentinel_dir.mkdir()
            sentinel = sentinel_dir / "keep.txt"
            sentinel.write_text("do not delete\n", encoding="utf-8")
            env = dict(os.environ)
            env["LAYOUT_CARGO_TARGET_DIR"] = str(sentinel_dir)
            env["CARGO_TARGET_DIR"] = str(Path(td) / "somewhere")
            env.pop("QPXD_STARTUP_LAYOUT_STREAMING_OUT_DIR", None)
            proc = subprocess.run(
                ["bash", str(script), str(Path(td) / "out")],
                capture_output=True, text=True, env=env, cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertTrue(sentinel.is_file(), "caller-owned directory was deleted")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "do not delete\n")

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
