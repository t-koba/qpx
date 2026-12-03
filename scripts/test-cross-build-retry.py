#!/usr/bin/env python3
"""Fixture tests for the release-preflight cross image retry wrapper."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/cross-build-with-retries.sh"
FAKE_CROSS = r'''#!/usr/bin/env bash
set -euo pipefail
count=$(cat "$CROSS_CALLS")
count=$((count + 1))
printf '%s\n' "$count" > "$CROSS_CALLS"
error='docker: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr.io/v2/cross-rs/x86_64-unknown-linux-musl/blobs/sha256:abc": EOF'
case "$CROSS_MODE" in
  retry-once)
    if (( count == 1 )); then
      echo "$error" >&2
      exit 125
    fi
    ;;
  exhaust)
    echo "$error" >&2
    exit 125
    ;;
  split-lines)
    echo 'docker: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://ghcr.io/v2/cross-rs/x86_64-unknown-linux-musl/blobs/sha256:abc": 403 Forbidden' >&2
    echo 'Get "https://example.invalid/blobs/sha256:def": EOF' >&2
    exit 125
    ;;
  other-url-eof)
    echo 'docker: failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://example.invalid/blobs/sha256:abc": EOF' >&2
    exit 125
    ;;
  compiler-failure)
    echo 'compiler failed' >&2
    exit 101
    ;;
  matching-error-other-status)
    echo "$error" >&2
    exit 101
    ;;
esac
'''


class CrossBuildRetryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.binary = self.root / "bin/cross"
        self.binary.parent.mkdir()
        self.binary.write_text(FAKE_CROSS)
        self.binary.chmod(0o755)
        self.calls = self.root / "calls"

    def tearDown(self):
        self.temp.cleanup()

    def run_helper(self, mode, attempts="3"):
        self.calls.write_text("0\n")
        env = os.environ | {
            "PATH": f"{self.binary.parent}:{os.environ['PATH']}",
            "CROSS_CALLS": str(self.calls),
            "CROSS_MODE": mode,
            "CROSS_IMAGE_PULL_ATTEMPTS": attempts,
            "CROSS_IMAGE_PULL_RETRY_DELAY_SECONDS": "0",
        }
        result = subprocess.run(
            ["bash", str(HELPER), "--workspace"],
            cwd=ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        return result, int(self.calls.read_text())

    def test_matching_transient_eof_retries_then_succeeds(self):
        result, calls = self.run_helper("retry-once")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, 2)
        self.assertIn("Transient GHCR image blob EOF", result.stderr)

    def test_matching_eof_stops_after_configured_attempts(self):
        result, calls = self.run_helper("exhaust")
        self.assertEqual(result.returncode, 125)
        self.assertEqual(calls, 3)
        self.assertIn("failed after 3 attempts", result.stderr)

    def test_signature_parts_on_separate_lines_are_not_combined(self):
        result, calls = self.run_helper("split-lines")
        self.assertEqual(result.returncode, 125)
        self.assertEqual(calls, 1)

    def test_unrelated_and_nonmatching_failures_are_not_retried(self):
        for mode, expected in (
            ("other-url-eof", 125),
            ("compiler-failure", 101),
            ("matching-error-other-status", 101),
        ):
            with self.subTest(mode=mode):
                result, calls = self.run_helper(mode)
                self.assertEqual(result.returncode, expected)
                self.assertEqual(calls, 1)

    def test_invalid_retry_count_fails_before_invoking_cross(self):
        for attempts in ("0", "9223372036854775808", "9" * 64):
            with self.subTest(attempts=attempts):
                result, calls = self.run_helper("retry-once", attempts=attempts)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(calls, 0)

    def test_largest_signed_retry_count_is_accepted(self):
        result, calls = self.run_helper("success", attempts="9223372036854775807")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, 1)


if __name__ == "__main__":
    unittest.main()
