#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:?diagnostic client output directory is required}"
mkdir -p "$output/lib"
output="$(cd "$output" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/qpx-h2load-build.XXXXXX")"
trap 'rm -rf "$work"' EXIT
url=https://github.com/nghttp2/nghttp2/releases/download/v1.71.0/nghttp2-1.71.0.tar.gz
source_sha=0cdd35ecec77919b4b7b245f87fe8d2216e3d62da854eb0838c594ff058042fc
if [ -n "${QPX_NGHTTP2_SOURCE_ARCHIVE:-}" ]; then
  cp "$QPX_NGHTTP2_SOURCE_ARCHIVE" "$work/source.tar.gz"
else
  curl --fail --location --retry 3 "$url" --output "$work/source.tar.gz"
fi
python3 - "$work/source.tar.gz" "$source_sha" <<'PY'
import hashlib
import pathlib
import sys
if hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2]:
    raise SystemExit("nghttp2 source checksum mismatch")
PY
mkdir "$work/source"
tar -xzf "$work/source.tar.gz" --strip-components=1 -C "$work/source"
patch_file="$ROOT_DIR/scripts/lib/h2load-duration-drain.patch"
(cd "$work/source" && patch -p1 -F0 < "$patch_file")
cmake -S "$work/source" -B "$work/build" -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_APP=ON -DENABLE_HTTP3=OFF -DENABLE_EXAMPLES=OFF \
  -DENABLE_HPACK_TOOLS=OFF -DENABLE_ASIO_LIB=OFF \
  -DCMAKE_DISABLE_FIND_PACKAGE_Libbrotlienc=ON -DCMAKE_DISABLE_FIND_PACKAGE_Libbrotlidec=ON \
  -DCMAKE_DISABLE_FIND_PACKAGE_Jemalloc=ON -DCMAKE_DISABLE_FIND_PACKAGE_LibXml2=ON \
  -DCMAKE_DISABLE_FIND_PACKAGE_Libngtcp2=ON -DCMAKE_DISABLE_FIND_PACKAGE_Libngtcp2_crypto_quictls=ON \
  -DCMAKE_DISABLE_FIND_PACKAGE_Libnghttp3=ON -DCMAKE_DISABLE_FIND_PACKAGE_Libcares=ON \
  -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON -DCMAKE_INSTALL_RPATH="$output/lib" \
  > "$output/configure.log" 2>&1
cmake --build "$work/build" --target h2load --parallel 4 > "$output/build.log" 2>&1
cp "$work/build/src/h2load" "$output/h2load"
find "$work/build/lib" -maxdepth 1 \( -name 'libnghttp2*.so*' -o -name 'libnghttp2*.dylib' \) \
  -exec cp -a {} "$output/lib/" \;
cp "$work/source/COPYING" "$output/UPSTREAM-LICENSE"
cp "$work/build/CMakeCache.txt" "$output/CMakeCache.txt"
python3 - "$output" "$patch_file" "$source_sha" "$url" <<'PY'
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
root, patch = Path(sys.argv[1]), Path(sys.argv[2])
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
version = subprocess.check_output([str(root / "h2load"), "--version"], text=True).strip()
if version != "h2load nghttp2/1.71.0":
    raise SystemExit("nghttp2 client headers differ from the verified source version")
record = {"measurement": "diagnostic_h2load_duration_drain_v1",
          "replaces_required_gate": False, "source_sha256": sys.argv[3],
          "source_url": sys.argv[4], "patch_sha256": digest(patch),
          "build_type": "Release", "platform": platform.platform(),
          "cmake": subprocess.check_output(["cmake", "--version"], text=True).splitlines()[0],
          "binary_sha256": digest(root / "h2load"),
          "version": version,
          "libraries": {p.name: digest(p) for p in (root / "lib").iterdir() if p.is_file()}}
(root / "provenance.json").write_text(json.dumps(record, indent=2) + "\n")
PY
