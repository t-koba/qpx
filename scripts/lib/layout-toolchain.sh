#!/usr/bin/env bash
# Shared C/LLD toolchain resolution for the startup-local layout build.
#
# Provides one LIBRARY_PATH/CGO fallback chain used only by
# scripts/build-qpxd-layout.sh. Nothing here changes benchmark defaults or
# inputs; it only resolves paths and fails closed when the production
# layout toolchain is unavailable.

# Resolve the production LLD driver.
# Order: $LLD_BIN, ld.lld on PATH (installed alias), lld on PATH, then the
# Rust-shipped rust-lld fallback under `rustc --print sysroot`.
# Prints the resolved path on stdout. Returns nonzero when LLD is
# unavailable before its alias is installed.
layout_resolve_lld() {
  if [ -n "${LLD_BIN:-}" ]; then
    if [ -x "$LLD_BIN" ]; then
      printf '%s\n' "$LLD_BIN"
      return 0
    fi
    echo "layout toolchain: LLD_BIN is set but not executable: $LLD_BIN" >&2
    return 1
  fi
  if command -v ld.lld >/dev/null 2>&1; then
    command -v ld.lld
    return 0
  fi
  if command -v lld >/dev/null 2>&1; then
    command -v lld
    return 0
  fi
  local sysroot rust_lld gcc_ld
  if sysroot="$(rustc --print sysroot 2>/dev/null)"; then
    rust_lld="$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    if [ -x "$rust_lld" ]; then
      printf '%s\n' "$rust_lld"
      return 0
    fi
    gcc_ld="$sysroot/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld"
    if [ -x "$gcc_ld" ]; then
      printf '%s\n' "$gcc_ld"
      return 0
    fi
  fi
  echo "layout toolchain: LLD unavailable before lld alias installed (expected ld.lld on PATH or rust-lld under rustc sysroot)" >&2
  return 1
}

# Ensure LIBRARY_PATH covers the C runtime used by the shared fallback.
# Keeps an explicit LIBRARY_PATH, else derives one from clang/gcc print
# directories, else honours -L entries in CGO_CFLAGS/LDFLAGS as a fallback.
# Never overrides an explicit setting.
layout_ensure_library_path() {
  if [ -n "${LIBRARY_PATH:-}" ]; then
    return 0
  fi
  local dirs=""
  if command -v clang >/dev/null 2>&1; then
    dirs="$(clang -print-search-dirs 2>/dev/null | sed -n 's/^libraries: =//p')"
  fi
  if [ -z "$dirs" ] && command -v gcc >/dev/null 2>&1; then
    dirs="$(gcc -print-search-dirs 2>/dev/null | sed -n 's/^libraries: =//p')"
  fi
  if [ -n "$dirs" ]; then
    LIBRARY_PATH="$dirs"
    export LIBRARY_PATH
    return 0
  fi
  local flags="${CGO_CFLAGS:-} ${CGO_LDFLAGS:-} ${LDFLAGS:-}"
  local libs
  libs="$(printf '%s' "$flags" | tr ' ' '\n' | sed -n 's/^-L//p' | paste -sd: -)"
  if [ -n "$libs" ]; then
    LIBRARY_PATH="$libs"
    export LIBRARY_PATH
    return 0
  fi
  echo "layout toolchain: cannot derive LIBRARY_PATH/CGO fallback (no clang/gcc search dirs and no -L in CGO_CFLAGS/CGO_LDFLAGS/LDFLAGS)" >&2
  return 1
}
