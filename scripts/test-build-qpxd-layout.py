#!/usr/bin/env python3
"""Fixtures for the production startup-local layout build (no builds required)."""
import os
import stat
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "build-qpxd-layout.sh"
TOOLCHAIN = ROOT / "scripts" / "lib" / "layout-toolchain.sh"


def run_guard(env_overrides):
    env = dict(os.environ)
    env.update(env_overrides)
    proc = subprocess.run(
        ["bash", str(SCRIPT)], capture_output=True, text=True, env=env, cwd=ROOT
    )
    return proc


def check_executable_and_guards():
    assert SCRIPT.is_file(), "missing scripts/build-qpxd-layout.sh"
    assert SCRIPT.stat().st_mode & stat.S_IXUSR, "layout script must be executable"
    text = SCRIPT.read_text(encoding="utf-8")
    for needle in [
        "set -euo pipefail",
        "layout-toolchain.sh",
        "LIBRARY_PATH",
        "CGO_CFLAGS",
        "lld alias installed",
        "x86_64-unknown-linux-gnu",
        "musl",
        "http3-backend-qpx",
        "system-allocator",
        "mimalloc-allocator",
        "third-party feature rejected",
        "--symbol-ordering-file",
        "--target",
        "cargo metadata",
        'PUBLISH_BIN="$OUT_DIR/qpxd"',
        "startup_layout.py",
        "qpxd-startup.order",
        "target/perf/qpxd-startup-layout",
        "exit 3",
        "RELR",
    ]:
        assert needle in text, f"layout script missing {needle!r}"
    assert TOOLCHAIN.is_file(), "missing shared layout toolchain helper"


def check_fail_closed_guards():
    cases = [
        ({"QPXD_LAYOUT_TARGET": "x86_64-unknown-linux-musl"}, 2),
        ({"QPXD_LAYOUT_TARGET": "aarch64-unknown-linux-gnu"}, 2),
        ({"QPXD_LAYOUT_FEATURES": "http3-qlog"}, 2),
        ({"QPXD_LAYOUT_FEATURES": "tls-native"}, 2),
        ({"QPXD_LAYOUT_FEATURES": ""}, 2),
        ({"QPXD_LAYOUT_FEATURES": "http3-backend-qpx,http3-qlog"}, 2),
        ({"QPXD_LAYOUT_FEATURES": "http3-backend-qpx,mimalloc-allocator,system-allocator"}, 2),
        ({"QPXD_LAYOUT_NO_DEFAULT_FEATURES": "1"}, 2),
        ({"QPXD_NO_RELR": "1"}, 2),
        ({"RUSTC_LINKER": "clang"}, 2),
    ]
    for overrides, expected in cases:
        proc = run_guard(overrides)
        assert proc.returncode == expected, (
            f"guard {overrides} exited {proc.returncode}, expected {expected}: {proc.stderr}"
        )


def check_toolchain_helper():
    text = TOOLCHAIN.read_text(encoding="utf-8")
    for needle in ["layout_resolve_lld", "layout_ensure_library_path", "LIBRARY_PATH", "CGO_CFLAGS", "ld.lld", "rust-lld"]:
        assert needle in text, f"toolchain helper missing {needle!r}"
    proc = subprocess.run(
        ["bash", "-n", str(TOOLCHAIN)], capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stderr


def check_publish_path_not_cargo_owned():
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'PUBLISH_BIN="$ROOT_DIR/target/release/qpxd"' not in text
    # Prior outputs are invalidated up front; the binary is published once,
    # after verification, never on baseline/failure paths.
    assert 'rm -f "$OUT_DIR/qpxd"' in text
    assert text.count("\npublish_bin\n") == 1
    assert "  publish_bin" not in text


def check_out_dir_override():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "custom"
        proc = run_guard(
            {
                "QPXD_LAYOUT_TARGET": "x86_64-unknown-linux-musl",
                "QPXD_LAYOUT_OUT_DIR": str(out),
            }
        )
        assert proc.returncode == 2, proc.stderr
        # Guards fail before creating output.
        assert not out.exists(), "guard failure must not create output"


check_executable_and_guards()
check_toolchain_helper()
check_fail_closed_guards()
check_publish_path_not_cargo_owned()
check_out_dir_override()
print("build-qpxd-layout fixtures ok")
