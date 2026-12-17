#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
destination="${1:?decoder build directory is required}"
evidence="${2:?decoder evidence directory is required}"
revision=028ef9c96e96197026887c0f092424679298aae8
mkdir -p "$destination" "$evidence"
git clone --filter=blob:none --depth=1 --branch v7.0 --no-checkout \
  https://github.com/torvalds/linux.git "$destination/source"
source_dir="$destination/source"
test "$(git -C "$source_dir" rev-parse HEAD)" = "$revision"
git -C "$source_dir" sparse-checkout init --cone
git -C "$source_dir" sparse-checkout set tools/perf tools/bpf tools/build tools/include tools/lib tools/arch tools/scripts include scripts arch/x86 arch/arm64
git -C "$source_dir" checkout --detach "$revision"
make -C "$source_dir/tools/perf" -j2 >"$evidence/baseline-build.log" 2>&1
cp "$source_dir/tools/perf/perf" "$destination/baseline-perf"
"$destination/baseline-perf" version --build-options >"$evidence/baseline-build-options.txt"
grep -Eq 'libdw-dwarf-unwind: \[ on  \]' "$evidence/baseline-build-options.txt"
git -C "$source_dir" apply --check "$ROOT_DIR/scripts/lib/perf-libdw-recorded-context.patch"
git -C "$source_dir" apply "$ROOT_DIR/scripts/lib/perf-libdw-recorded-context.patch"
git -C "$source_dir" diff >"$evidence/source.patch"
make -C "$source_dir/tools/perf" -j2 >"$evidence/fixed-build.log" 2>&1
cp "$source_dir/tools/perf/perf" "$destination/fixed-perf"
"$destination/fixed-perf" version --build-options >"$evidence/fixed-build-options.txt"
cmp <(tail -n +2 "$evidence/baseline-build-options.txt") <(tail -n +2 "$evidence/fixed-build-options.txt")
python3 - "$revision" "$destination" "$evidence" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
revision, directory, output = sys.argv[1:]
result = {"upstream_revision": revision, "new_requests": 0}
for name in ("baseline-perf", "fixed-perf"):
    with (Path(directory) / name).open("rb") as stream:
        result[name] = hashlib.file_digest(stream, "sha256").hexdigest()
result["patch_sha256"] = hashlib.sha256((Path(output) / "source.patch").read_bytes()).hexdigest()
(Path(output) / "tool-source.json").write_text(json.dumps(result, indent=2) + "\n")
PY
printf 'QPX_NATIVE_BASELINE_PERF_BIN=%s/baseline-perf\nQPX_NATIVE_FIXED_PERF_BIN=%s/fixed-perf\n' \
  "$destination" "$destination" >>"${GITHUB_ENV:?workflow environment file is required}"
