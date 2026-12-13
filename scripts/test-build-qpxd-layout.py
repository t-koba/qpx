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


def check_out_dir_release_rejected():
    # QPXD_LAYOUT_OUT_DIR pointing at the Cargo release dir must fail closed
    # (exit 2) before the invalidation rm, leaving the sentinel untouched.
    # CARGO_TARGET_DIR isolates the test from the real target directory.
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "target"
        out = target / "release"
        out.mkdir(parents=True)
        sentinel = out / "qpxd"
        sentinel.write_bytes(b"sentinel-qpxd-bytes")
        proc = run_guard(
            {
                "CARGO_TARGET_DIR": str(target),
                "QPXD_LAYOUT_OUT_DIR": str(out),
            }
        )
        assert proc.returncode == 2, proc.stderr
        assert "QPXD_LAYOUT_OUT_DIR" in proc.stderr, proc.stderr
        assert sentinel.read_bytes() == b"sentinel-qpxd-bytes", (
            "validation must run before rm: sentinel was removed or altered"
        )


def check_out_dir_symlink_rejected():
    # Same as above but OUT_DIR is a symlink alias for the release dir;
    # canonicalization must still catch it and delete nothing.
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "target"
        real = target / "release"
        real.mkdir(parents=True)
        sentinel = real / "qpxd"
        sentinel.write_bytes(b"sentinel-qpxd-bytes")
        link = Path(tmp) / "link-out"
        link.symlink_to(real, target_is_directory=True)
        proc = run_guard(
            {
                "CARGO_TARGET_DIR": str(target),
                "QPXD_LAYOUT_OUT_DIR": str(link),
            }
        )
        assert proc.returncode == 2, proc.stderr
        assert "QPXD_LAYOUT_OUT_DIR" in proc.stderr, proc.stderr
        assert sentinel.read_bytes() == b"sentinel-qpxd-bytes", (
            "symlinked OUT_DIR must not delete the release binary"
        )


def check_default_out_dir_accepted():
    # The default OUT_DIR (target/perf/...) lives under TARGET_DIR but not
    # under a Cargo artifact dir, so the new validation must accept it: with
    # a musl target the script must reach the later musl guard, not the
    # OUT_DIR guard.
    proc = run_guard({"QPXD_LAYOUT_TARGET": "x86_64-unknown-linux-musl"})
    assert proc.returncode == 2, proc.stderr
    assert "musl" in proc.stderr.lower(), proc.stderr
    assert "must not overlap" not in proc.stderr, proc.stderr


check_executable_and_guards()
check_toolchain_helper()
check_fail_closed_guards()
check_publish_path_not_cargo_owned()
check_out_dir_override()
check_out_dir_release_rejected()
check_out_dir_symlink_rejected()
check_default_out_dir_accepted()
print("build-qpxd-layout fixtures ok")
