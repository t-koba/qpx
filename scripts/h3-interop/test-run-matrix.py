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
    def run_reporter(self, backends="h3 qpx_h3", arg="all", qlog_dir=None,
                     stub_qlog_mode=None, stub_fail_on=None, stub_fail_status=23,
                     qlog_all=False, seed_old_matrix=False, expected_returncode=0):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        bindir = root / "bin"
        bindir.mkdir()
        trace = root / "cargo-trace.txt"
        trace.write_text("", encoding="utf-8")
        if stub_qlog_mode not in (None, "event", "header"):
            raise ValueError(f"unknown qlog stub mode: {stub_qlog_mode}")
        if stub_qlog_mode is not None:
            records = r'\036{"qlog_version":"0.3","qlog_format":"JSON-SEQ","trace":{}}\n'
            if stub_qlog_mode == "event":
                records += r'\036{"time":1.25,"name":"transport:parameters_set","data":{}}\n'
            qlog_writer = (
                f"printf '%b' '{records}' "
                '>"$QPX_QLOG_DIR/only-this-row.sqlog"\n'
            )
            stub_text = (
                '#!/bin/sh\n'
                "printf '%s QPX_QLOG_DIR=%s\\n' \"$*\" \"$QPX_QLOG_DIR\" >>\"$CARGO_TRACE\"\n"
                'if [ "$STUB_QLOG_ALL" = "1" ] && [ -n "$QPX_QLOG_DIR" ]; then\n'
                f'  {qlog_writer}'
                '  : >"$QPX_QLOG_DIR/empty.sqlog"\n'
                'fi\n'
                'case "$*" in\n'
                '  *h3_streaming_e2e*)\n'
                '    case "$*" in *http3-backend-h3*)\n'
                '      if [ -n "$QPX_QLOG_DIR" ] && [ "$STUB_QLOG_ALL" != "1" ]; then\n'
                f'        {qlog_writer}'
                '        : >"$QPX_QLOG_DIR/empty.sqlog"\n'
                '      fi;;\n'
                '    esac;;\n'
                'esac\n'
                'if [ -n "$STUB_FAIL_ON" ]; then\n'
                '  case "$*" in *"$STUB_FAIL_ON"*) exit "$STUB_FAIL_STATUS";; esac\n'
                'fi\n'
                "exit 0\n"
            )
        else:
            stub_text = (
                '#!/bin/sh\n'
                "printf '%s QPX_QLOG_DIR=%s\\n' \"$*\" \"$QPX_QLOG_DIR\" >>\"$CARGO_TRACE\"\n"
                'if [ -n "$STUB_FAIL_ON" ]; then\n'
                '  case "$*" in *"$STUB_FAIL_ON"*) exit "$STUB_FAIL_STATUS";; esac\n'
                'fi\n'
                "exit 0\n"
            )
        stub = bindir / "cargo"
        stub.write_text(stub_text, encoding="utf-8")
        stub.chmod(0o755)
        out_json = root / "matrix.json"
        env = dict(os.environ)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env["CARGO_TRACE"] = str(trace)
        env["QPX_H3_INTEROP_BACKENDS"] = backends
        env["QPX_H3_INTEROP_JSON"] = str(out_json)
        env["QPX_H3_INTEROP_OUT_DIR"] = str(root / "out")
        env["STUB_FAIL_ON"] = stub_fail_on or ""
        env["STUB_FAIL_STATUS"] = str(stub_fail_status)
        env["STUB_QLOG_ALL"] = "1" if qlog_all else ""
        env.pop("QPX_QLOG_DIR", None)
        if qlog_dir is not None:
            env["QPX_QLOG_DIR"] = str(qlog_dir)
        if seed_old_matrix:
            out_json.write_text('[{"scenario":"stale prior run"}]', encoding="utf-8")
        proc = subprocess.run(
            ["bash", str(RUN), arg],
            cwd=str(HERE),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            expected_returncode,
            f"unexpected run.sh status: {proc.stdout}\n{proc.stderr}",
        )
        rows = json.loads(out_json.read_text(encoding="utf-8"))
        calls = trace.read_text(encoding="utf-8").splitlines()
        return rows, calls

    @staticmethod
    def _qlog_env(call):
        marker = " QPX_QLOG_DIR="
        return call.split(marker, 1)[1] if marker in call else ""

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

    def test_qlog_opt_out_reports_nothing_and_no_feature(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        other_base = Path(temp.name) / "other-base"
        other_base.mkdir()
        (other_base / "stale.sqlog").write_text("stale", encoding="utf-8")
        rows, calls = self.run_reporter()
        self.assertEqual(len(rows), 6)
        for row in rows:
            self.assertEqual(row.get("qlog_available"), "no", row)
            self.assertEqual(row.get("qlog_paths"), [], row)
        for call in calls:
            self.assertNotIn("http3-qlog", call)
            self.assertEqual(self._qlog_env(call), "")
        # Seeded caller files are untouched and never reported.
        self.assertTrue((other_base / "stale.sqlog").is_file())
        self.assertEqual(
            (other_base / "stale.sqlog").read_text(encoding="utf-8"), "stale"
        )
        # No absolute local paths leak into rows or commands.
        blob = json.dumps(rows)
        self.assertNotIn(str(other_base), blob)
        self.assertNotIn("QPX_QLOG_DIR", blob)
        for row in rows:
            command = row.get("command_or_test", "")
            self.assertNotIn("QPX_QLOG_DIR", command)
            self.assertNotIn(str(other_base), command)
            self.assertNotIn(temp.name, command)

    def test_header_only_no_connection_qlog_is_not_reported(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name) / "qlog-base"
        base.mkdir()
        rows, calls = self.run_reporter(
            qlog_dir=base, stub_qlog_mode="header"
        )
        self.assertEqual(len(rows), 6)
        for row in rows:
            self.assertEqual(row.get("qlog_available"), "no", row)
            self.assertEqual(row.get("qlog_paths"), [], row)
        # A config can start the stream and write its header without opening a
        # connection; that file is not an event trace and must not be reported.
        header_only = Path(self._qlog_env(calls[0])) / "only-this-row.sqlog"
        records = [
            json.loads(record)
            for record in header_only.read_text(encoding="utf-8").split("\x1e")
            if record.strip()
        ]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].get("qlog_format"), "JSON-SEQ")

    def test_failed_suite_writes_partial_matrix_and_preserves_exit_status(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name) / "qlog-base"
        base.mkdir()

        rows, calls = self.run_reporter(
            backends="h3",
            arg="all",
            qlog_dir=base,
            stub_qlog_mode="event",
            stub_fail_on="forward_e2e",
            stub_fail_status=23,
            qlog_all=True,
            seed_old_matrix=True,
            expected_returncode=23,
        )

        self.assertEqual(len(rows), 2)
        self.assertEqual(
            [row["scenario"] for row in rows],
            ["h3_streaming_e2e suite", "forward_e2e suite"],
        )
        self.assertEqual([row["pass_fail"] for row in rows], ["pass", "fail"])
        self.assertEqual([row["exit_status"] for row in rows], [0, 23])
        self.assertEqual(len(calls), 2, "fail-fast must not run the third suite")
        for row in rows:
            self.assertEqual(row["qlog_available"], "yes", row)
            paths = row["qlog_paths"]
            self.assertEqual(len(paths), 1, row)
            rel = paths[0]
            self.assertFalse(rel.startswith("/"), rel)
            self.assertNotIn("..", rel)
            trace = base / rel
            self.assertTrue(trace.is_file(), rel)
            self.assertTrue(trace.parent.name.startswith("run."), rel)
        self.assertFalse(
            any("stale prior run" in row.get("scenario", "") for row in rows), rows
        )

    def test_qlog_opt_in_reports_only_run_local_trace(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name) / "qlog-base"
        base.mkdir()
        (base / "stale.sqlog").write_text("stale-top-level", encoding="utf-8")
        (base / "keep.sqlog").write_text("keep-top-level", encoding="utf-8")
        # Legacy deterministic location that must never be removed or reused.
        legacy = base / "h3_h3_streaming_e2e_suite"
        legacy.mkdir()
        (legacy / "victim.sqlog").write_text("victim", encoding="utf-8")
        rows, calls = self.run_reporter(qlog_dir=base, stub_qlog_mode="event")
        self.assertEqual(len(rows), 6)
        # qlog feature is enabled only in opt-in mode.
        for call in calls:
            self.assertIn("http3-qlog", call)
        # Each cargo invocation gets its own fresh unique subdirectory.
        run_dirs = [self._qlog_env(c) for c in calls]
        self.assertTrue(all(d for d in run_dirs), run_dirs)
        self.assertEqual(len(set(run_dirs)), 6)
        for d in run_dirs:
            self.assertTrue(
                d == str(base) or d.startswith(str(base) + "/"),
                f"run-local dir escapes base: {d}",
            )
            self.assertNotEqual(d, str(base))
            # mktemp -d run.XXXXXX directly under the canonical base.
            self.assertEqual(str(Path(d).parent), str(base), d)
            self.assertTrue(Path(d).name.startswith("run."), d)
        # Seeded caller files are neither deleted nor reported.
        for seeded in (
            base / "stale.sqlog",
            base / "keep.sqlog",
            legacy / "victim.sqlog",
        ):
            self.assertTrue(seeded.is_file(), str(seeded))
        self.assertEqual(
            (base / "stale.sqlog").read_text(encoding="utf-8"), "stale-top-level"
        )
        self.assertEqual(
            (base / "keep.sqlog").read_text(encoding="utf-8"), "keep-top-level"
        )
        self.assertEqual(
            (legacy / "victim.sqlog").read_text(encoding="utf-8"), "victim"
        )
        yes_rows = [r for r in rows if r.get("qlog_available") == "yes"]
        self.assertEqual(len(yes_rows), 1, rows)
        row = yes_rows[0]
        self.assertEqual(row["backend"], "h3")
        self.assertEqual(row["scenario"], "h3_streaming_e2e suite")
        paths = row.get("qlog_paths")
        self.assertIsInstance(paths, list)
        self.assertEqual(len(paths), 1)
        rel = paths[0]
        self.assertTrue(rel.endswith("only-this-row.sqlog"), rel)
        self.assertNotIn("stale", rel)
        self.assertNotIn("keep", rel)
        self.assertNotIn("victim", rel)
        self.assertNotIn("empty", rel)
        self.assertIn("/", rel)
        self.assertFalse(rel.startswith("/"))
        self.assertNotIn("..", rel)
        self.assertNotIn(str(base), rel)
        traced = base / rel
        self.assertTrue(traced.is_file(), rel)
        self.assertGreater(traced.stat().st_size, 0)
        # The empty stub file in the same run dir is correctly ignored.
        self.assertTrue((traced.parent / "empty.sqlog").is_file())
        # The stub trace is attributed only to its run.
        for other in (r for r in rows if r is not row):
            self.assertEqual(other.get("qlog_available"), "no", other)
            self.assertEqual(other.get("qlog_paths"), [], other)
            for p in other.get("qlog_paths", []):
                self.assertNotIn("stale", p)
        # Rows and commands contain no absolute temp paths.
        blob = json.dumps(rows)
        self.assertNotIn(str(base), blob)
        self.assertNotIn(temp.name, blob)
        for r in rows:
            command = r.get("command_or_test", "")
            self.assertNotIn(str(base), command, r)
            self.assertNotIn(temp.name, command, r)
            self.assertNotIn("QPX_QLOG_DIR", command, r)
            for p in r.get("qlog_paths", []):
                self.assertNotIn(str(base), p)
                self.assertFalse(p.startswith("/"))


if __name__ == "__main__":
    unittest.main()
