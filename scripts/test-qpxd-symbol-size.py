#!/usr/bin/env python3
"""Compact fixtures for the qpxd symbol diagnostic; no builds or network."""
import importlib.util as u
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
ROOT = Path(__file__).resolve().parents[1]
spec = u.spec_from_file_location("m", ROOT / "scripts" / "qpxd-symbol-size.py")
m = u.module_from_spec(spec)
spec.loader.exec_module(m)
SRC, SYM, BIN = "a" * 40, "b" * 64, "c" * 64
NM = "1 8322 t a::one\n2 15643 t big::sym\n3 0 T zero::s\n4 2082 d data::s\n U undef\nnm: warn\nbad row\n5 3106 t spaced name::foo\n"
def _bin(d, data=b"stripped"):
    b = Path(d) / "qpxd"
    b.write_bytes(data)
    return str(b)
class Parser(unittest.TestCase):
    def test_filter_sort(self):
        recs = m.build_report(NM, source_sha=SRC, features=m.FEATURES, symbol_binary_sha=SYM, runtime_binary_sha=BIN)
        names = [r["name"] for r in recs]
        self.assertNotIn("data::s", names)
        self.assertNotIn("zero::s", names)
        self.assertEqual(recs[0]["size_bytes"], 15643)
        self.assertEqual([r["size_bytes"] for r in recs], sorted([r["size_bytes"] for r in recs], reverse=True))
    def test_top128_meta_nopaths(self):
        txt = "".join(f"{i} {i+1} T s{i:04d}\n" for i in range(300))
        recs = m.build_report(txt, source_sha=SRC, features=m.FEATURES, symbol_binary_sha=SYM, runtime_binary_sha=BIN)
        self.assertEqual(len(recs), 128)
        self.assertEqual(recs[0]["size_bytes"], 300)
        blob = json.dumps(recs)
        for r in recs:
            self.assertEqual((r["schema"], r["status"]), ("qpxd-text-symbol-size-v1", "ok"))
            self.assertEqual((r["source_sha"], r["features"]), (SRC, m.FEATURES))
        self.assertNotIn("target", blob)
class Diagnose(unittest.TestCase):
    def test_relink_restores(self):
        with tempfile.TemporaryDirectory() as d:
            b, o = _bin(d), str(Path(d) / "o.jsonl")
            orig = Path(b).read_bytes()
            def run(cmd, **k):
                if cmd[0] == "cargo":
                    Path(b).write_bytes(b"unstripped")
                    return SimpleNamespace(stdout="")
                return SimpleNamespace(stdout=NM)
            self.assertEqual(m.diagnose(binary=b, out=o, source_sha=SRC, run=run), 0)
            self.assertEqual(Path(b).read_bytes(), orig)
            txt = Path(o).read_text()
            self.assertEqual(json.loads(txt.splitlines()[0])["status"], "ok")
            self.assertNotIn("target", txt)
    def test_failure_nongating_restores(self):
        for fail in ("cargo", "nm", "parse"):
            with tempfile.TemporaryDirectory() as d:
                b, o = _bin(d), str(Path(d) / "o.jsonl")
                orig = Path(b).read_bytes()
                ff = fail
                def run(cmd, **k):
                    if ff == "cargo" and cmd[0] == "cargo":
                        raise subprocess.CalledProcessError(1, cmd)
                    if ff == "nm" and cmd[0] == "nm":
                        raise subprocess.CalledProcessError(1, cmd)
                    if cmd[0] == "cargo":
                        Path(b).write_bytes(b"x")
                        return SimpleNamespace(stdout="")
                    return SimpleNamespace(stdout=" U only-undefined\n")
                self.assertEqual(m.diagnose(binary=b, out=o, source_sha=SRC, run=run), 0)
                self.assertEqual(Path(b).read_bytes(), orig)
                txt = Path(o).read_text()
                self.assertEqual(json.loads(txt.strip())["status"], "unavailable")
                self.assertNotIn(b, txt)
    def test_restore_failure_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            b, o = _bin(d), str(Path(d) / "o.jsonl")
            real = shutil.copy2
            def run(cmd, **k):
                if cmd[0] == "cargo":
                    Path(b).write_bytes(b"x")
                    return SimpleNamespace(stdout="")
                return SimpleNamespace(stdout=NM)
            n = []
            def fake(s, t, **k):
                n.append(1)
                return real(s, t) if len(n) == 1 else None
            m.shutil.copy2 = fake
            try:
                self.assertNotEqual(m.diagnose(binary=b, out=o, source_sha=SRC, run=run), 0)
            finally:
                m.shutil.copy2 = real
            self.assertEqual(json.loads(Path(o).read_text().strip())["status"], "unavailable")
    def test_signal_restores(self):
        with tempfile.TemporaryDirectory() as d:
            b, o = _bin(d), str(Path(d) / "o.jsonl")
            orig = Path(b).read_bytes()
            def run(cmd, **k):
                if cmd[0] == "cargo":
                    Path(b).write_bytes(b"unstripped")
                raise KeyboardInterrupt(15)
            with self.assertRaises(KeyboardInterrupt):
                m.diagnose(binary=b, out=o, source_sha=SRC, run=run)
            self.assertEqual(Path(b).read_bytes(), orig)

    def test_output_directory_failure_is_nongating(self):
        with tempfile.TemporaryDirectory() as d:
            b = _bin(d)
            blocked = Path(d) / "not-a-directory"
            blocked.write_text("file")
            self.assertEqual(m.diagnose(binary=b, out=str(blocked / "report.jsonl"), source_sha=SRC), 0)
            self.assertEqual(Path(b).read_bytes(), b"stripped")
if __name__ == "__main__":
    unittest.main()
