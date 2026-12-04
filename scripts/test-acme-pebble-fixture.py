#!/usr/bin/env python3
"""Exercise ACME fixture selection and archive verification without network access."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("e2e-acme-pebble.sh").resolve()
SUMMARY = Path(__file__).with_name("acme_pebble_log_summary.py").resolve()
sys.path.insert(0, str(SCRIPT.parent))
import acme_pebble_log_summary  # noqa: E402
RELEASE = "https://github.com/letsencrypt/pebble/releases/download/v2.10.3"

MOCKS = r'''
uname() {
  case "$1" in
    -s) echo "$TEST_OS" ;;
    -m) echo "$TEST_ARCH" ;;
    *) return 99 ;;
  esac
}
curl() {
  case " $* " in
    *" --data "*)
      local payload=""
      while [ "$#" -gt 0 ]; do
        if [ "$1" = --data ]; then
          payload="$2"
          shift 2
        else
          shift
        fi
      done
      python3 - "$payload" "$TEST_EXPECTED_HOST_FILE" <<'PY'
import json
import sys

host = json.loads(sys.argv[1])["host"]
with open(sys.argv[2], "w", encoding="utf-8") as host_file:
    host_file.write(host)
questions = [
    {"Question": {"Name": host, "Qtype": 16, "Qclass": 1}},
    {"Question": {"Name": host, "Qtype": 28, "Qclass": 1}},
    {"Question": {"Name": host, "Qtype": 65000, "Qclass": 65000}},
    {"Question": {"Name": "unrelated.invalid", "Qtype": 1, "Qclass": 1}},
]
print(json.dumps(questions))
PY
      return 0
      ;;
  esac
  [ "$#" -eq 4 ] && [ "$2" = -o ] || return 99
  printf '%s\n' "$4" >>"$TEST_CALLS"
  cp "$TEST_ARCHIVE" "$3"
}
tar() {
  echo 'unexpected extraction' >>"$TEST_CALLS"
  return 99
}
'''


class PebbleFixtureTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        mocks = self.root / "mocks.sh"
        mocks.write_text(MOCKS)
        # PATH fixtures must not be selected unless explicitly requested.
        for name in ("pebble", "pebble-challtestsrv"):
            path = self.root / name
            path.write_text("#!/bin/sh\nexit 99\n")
            path.chmod(0o755)
        self.calls = self.root / "calls"
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            payload = b"synthetic fixture"
            member = tarfile.TarInfo("fixture/os/arch/pebble")
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))
        archive = self.root / "fixture.tar.gz"
        data = gzip.compress(raw.getvalue(), mtime=0)
        archive.write_bytes(data)
        self.digest = hashlib.sha256(data).hexdigest()
        self.env = os.environ.copy()
        for name in ("PEBBLE_BIN", "CHALLTESTSRV_BIN"):
            self.env.pop(name, None)
        self.env.update(
            BASH_ENV=str(mocks),
            PATH=f"{self.root}:{os.environ['PATH']}",
            QPXD_BIN=str(self.root / "pebble"),
            QPX_ACME_PEBBLE_TMPDIR=str(self.root),
            TEST_ARCHIVE=str(archive),
            TEST_CALLS=str(self.calls),
        )

    def run_fixture(self, os_name="Linux", arch="x86_64", **overrides):
        self.calls.write_text("")
        return subprocess.run(
            ["bash", str(SCRIPT)], cwd=self.root, text=True, capture_output=True,
            env=self.env | dict(TEST_OS=os_name, TEST_ARCH=arch, **overrides), timeout=10,
        )

    def test_pinned_archives_are_checked_before_extraction(self):
        for os_name, arch, platform in (
            ("Linux", "x86_64", "linux-amd64"),
            ("Darwin", "arm64", "darwin-arm64"),
            ("Darwin", "x86_64", "darwin-amd64"),
        ):
            for name, overrides in (
                ("pebble", {}),
                ("pebble-challtestsrv", {"PEBBLE_BIN": "pebble"}),
            ):
                with self.subTest(platform=platform, asset=name):
                    result = self.run_fixture(os_name, arch, **overrides)
                    asset = f"{name}-{platform}.tar.gz"
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(self.calls.read_text().splitlines(), [f"{RELEASE}/{asset}"])
                    self.assertIn(f"SHA-256 mismatch for {asset} v2.10.3:", result.stderr)
                    self.assertIn(f"got {self.digest}", result.stderr)
                    if overrides:
                        self.assertIn("using explicit PEBBLE_BIN override", result.stderr)

    def test_explicit_overrides_do_not_fall_back_to_downloads(self):
        result = self.run_fixture(PEBBLE_BIN="./pebble", CHALLTESTSRV_BIN="./missing")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("using explicit PEBBLE_BIN override", result.stderr)
        self.assertIn("invalid CHALLTESTSRV_BIN override", result.stderr)
        self.assertNotIn("./pebble", result.stderr)
        self.assertNotIn("./missing", result.stderr)
        self.assertEqual(self.calls.read_text(), "")


    def test_missing_qpxd_path_is_not_emitted(self):
        private_path = str(self.root / "private-qpxd-location")
        result = self.run_fixture(
            PEBBLE_BIN=str(self.root / "pebble"),
            CHALLTESTSRV_BIN=str(self.root / "pebble-challtestsrv"),
            QPXD_BIN=private_path,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("missing qpxd binary", result.stderr)
        self.assertNotIn(private_path, result.stderr)
        self.assertEqual(self.calls.read_text(), "")

    def test_dns_history_failure_output_contains_aggregate_categories_not_names(self):
        host_file = self.root / "dns-history-host"
        result = self.run_fixture(
            PEBBLE_BIN="./missing",
            CHALL_MGMT_PORT="12345",
            TEST_EXPECTED_HOST_FILE=str(host_file),
        )
        self.assertEqual(result.returncode, 1, "fixture should fail before starting Pebble")
        expected_host = host_file.read_text()
        self.assertTrue(expected_host)
        self.assertIn("Pebble DNS questions for challenge host: 3", result.stderr)
        self.assertIn(
            "Pebble DNS query types for challenge host: AAAA=1,OTHER=1,TXT=1",
            result.stderr,
        )
        self.assertIn(
            "Pebble DNS query classes for challenge host: IN=2,OTHER=1",
            result.stderr,
        )
        self.assertNotIn(
            expected_host, result.stderr, "diagnostics must not expose the challenge hostname"
        )
        self.assertNotIn(
            "unrelated.invalid", result.stderr, "diagnostics must not expose other query names"
        )
        self.assertNotIn("65000", result.stderr, "unknown raw type/class codes must be bucketed")
        self.assertNotIn("[ACME-E2E] DNS question:", result.stderr)

    def test_failure_output_withholds_service_log_values(self):
        challenger = self.root / "challtestsrv-with-sensitive-output"
        challenger.write_text(
            "#!/bin/sh\nprintf '%s\n' 'badNonce nonce=must-not-be-printed challenge=must-not-be-printed'\n"
        )
        challenger.chmod(0o755)
        result = self.run_fixture(
            PEBBLE_BIN=str(self.root / "pebble"),
            CHALLTESTSRV_BIN=str(challenger),
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('"component":"pebble-challtestsrv"', result.stderr)
        self.assertIn('"line_count":1', result.stderr)
        self.assertNotIn("must-not-be-printed", result.stderr)
        self.assertNotIn("nonce=", result.stderr)

class PebbleDiagnosticTests(unittest.TestCase):
    def test_startup_failures_have_distinct_sanitized_categories(self):
        address_in_use = acme_pebble_log_summary.summarize(
            "pebble",
            ["listen tcp 127.0.0.1:14000: bind: address already in use /private/path"],
        )
        malformed_ca = acme_pebble_log_summary.summarize(
            "pebble",
            ["failed to parse CA certificate /private/ca.pem: x509: malformed certificate token=secret"],
        )

        self.assertEqual(address_in_use["signal_counts"], {"address_in_use": 1})
        self.assertEqual(malformed_ca["signal_counts"], {"ca_certificate_invalid": 1})
        for result in (address_in_use, malformed_ca):
            rendered = repr(result)
            self.assertNotIn("127.0.0.1", rendered)
            self.assertNotIn("/private", rendered)
            self.assertNotIn("secret", rendered)

    def test_summary_emits_only_allowlisted_categories(self):
        sensitive = "nonce=private-nonce challenge=private-token key=private-key"
        content = (
            f"ACME finalize failed: badNonce {sensitive}\n"
            "acme dns-01 cleanup hook failed: HTTP 400 Bad Request\n"
            f"ACME finalize failed: badNonce {sensitive}\n"
        )
        summary = acme_pebble_log_summary.summarize("qpxd-dns-01", content.splitlines())
        rendered = repr(summary)
        self.assertEqual(
            summary["signal_counts"],
            {
                "acme_bad_nonce": 2,
                "acme_finalize_failed": 2,
                "dns_cleanup_hook_failed": 1,
                "http_400": 1,
            },
        )
        self.assertEqual(summary["line_count"], 3)
        for value in ("private-nonce", "private-token", "private-key", sensitive):
            self.assertNotIn(value, rendered)

    def test_cli_does_not_emit_log_values_or_path(self):
        secret = "nonce=private-nonce challenge=private-token"
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "sensitive.log"
            log.write_text(f"acme finalize failed: badNonce {secret}\n")
            result = subprocess.run(
                [sys.executable, str(SUMMARY), "qpxd-dns-01", str(log)],
                text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("acme_bad_nonce", result.stdout)
        self.assertIn("acme_finalize_failed", result.stdout)
        self.assertNotIn(secret, result.stdout)
        self.assertNotIn("private-nonce", result.stdout)
        self.assertNotIn(str(log), result.stdout)

    def test_failure_script_summarizes_instead_of_dumping_logs(self):
        script = SCRIPT.read_text()
        self.assertIn("report_failure_diagnostics", script)
        self.assertNotIn('cat "$log_file"', script)
        self.assertNotIn("missing qpxd binary: $QPXD_BIN", script)

    def test_unknown_component_fails_without_echoing_arguments(self):
        self.assertRaises(ValueError, acme_pebble_log_summary.summarize, "other", "private text")


if __name__ == "__main__":
    unittest.main()
