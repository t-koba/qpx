#!/usr/bin/env python3
"""Offline fixture for scripts/h3-interop/run.sh; stubs cargo, needs jq."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RUN = HERE / "run.sh"
EXPECTED_SCENARIOS = {
    "h3_streaming_e2e suite",
    "forward_e2e suite",
    "reverse_h3_e2e suite",
}
SUITE_TO_TEST = {
    "h3_streaming_e2e suite": "--test h3_streaming_e2e",
    "forward_e2e suite": "--test forward_e2e",
    "reverse_h3_e2e suite": "--test reverse_h3_e2e",
}
FORBIDDEN_SCENARIOS = ("CONNECT and WebTransport", "H3 streaming", "reverse H3")


class RunMatrixTests(unittest.TestCase):
    def run_reporter(self, backends="h3 qpx_h3", arg="all"):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        bindir = root / "bin"
        bindir.mkdir()
        trace = root / "cargo-trace.txt"
        trace.write_text("", encoding="utf-8")
        stub = bindir / "cargo"
        stub.write_text(
            '#!/bin/sh\n'
            'printf \'%s\\n\' "$*" >>"$CARGO_TRACE"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
        out_json = root / "matrix.json"
        env = dict(os.environ)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env["CARGO_TRACE"] = str(trace)
        env["QPX_H3_INTEROP_BACKENDS"] = backends
        env["QPX_H3_INTEROP_JSON"] = str(out_json)
        env["QPX_H3_INTEROP_OUT_DIR"] = str(root / "out")
        proc = subprocess.run(
            ["bash", str(RUN), arg],
            cwd=str(HERE),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(
            proc.returncode, 0, f"run.sh failed: {proc.stdout}\n{proc.stderr}"
        )
        rows = json.loads(out_json.read_text(encoding="utf-8"))
        calls = trace.read_text(encoding="utf-8").splitlines()
        return rows, calls

    def test_all_rows_use_only_suite_labels(self):
        rows, _ = self.run_reporter()
        self.assertEqual(len(rows), 6)
        scenarios = [r["scenario"] for r in rows]
        self.assertEqual(set(scenarios), EXPECTED_SCENARIOS)
        for scenario in scenarios:
            for forbidden in FORBIDDEN_SCENARIOS:
                self.assertNotIn(forbidden, scenario)
        # Each suite appears once per backend.
        for backend in ("h3", "qpx_h3"):
            got = sorted(r["scenario"] for r in rows if r["backend"] == backend)
            self.assertEqual(got, sorted(EXPECTED_SCENARIOS))

    def test_all_rows_report_aggregate_limitation(self):
        rows, _ = self.run_reporter()
        for row in rows:
            limitation = row.get("known_limitation", "")
            self.assertTrue(limitation, f"empty limitation in {row}")
            lowered = limitation.lower()
            self.assertIn("aggregate", lowered)
            self.assertIn("repository suite pass", lowered)
            self.assertIn("feature-gated", lowered)
            self.assertIn("vary by backend", lowered)
            self.assertIn("not protocol-specific", lowered)
            self.assertIn("external-interop", lowered)
            self.assertEqual(row.get("pass_fail"), "pass")

    def test_backends_keep_feature_sets_separated(self):
        rows, calls = self.run_reporter()
        self.assertEqual(len(calls), 6)
        for row in rows:
            command = row.get("command_or_test", "")
            expected_test = SUITE_TO_TEST[row["scenario"]]
            self.assertIn(expected_test, command)
            if row["backend"] == "h3":
                self.assertIn("http3-backend-h3,tls-rustls,mitm", command)
                self.assertNotIn("http3-backend-qpx", command)
            elif row["backend"] == "qpx_h3":
                self.assertIn("http3-backend-qpx,tls-rustls,mitm", command)
                self.assertNotIn("http3-backend-h3", command)
            else:
                self.fail(f"unexpected backend {row['backend']}")
        h3_calls = [c for c in calls if "http3-backend-h3" in c]
        qpx_calls = [c for c in calls if "http3-backend-qpx" in c]
        self.assertEqual(len(h3_calls), 3)
        self.assertEqual(len(qpx_calls), 3)


if __name__ == "__main__":
    unittest.main()
