#!/usr/bin/env bash
# Structural guard: every outbound TCP connect goes through the RFC 8305
# staggered dialer in qpx-core/src/dial.rs. A direct TcpStream::connect in
# production code would silently bypass family staggering (a blackholed
# first family stalls the caller even though another family works), so it
# fails this check. Test code is exempt (`#[cfg(test)]` blocks and test
# modules/files), as are comment lines. Resolving addresses for validation
# or discovery is not dialing and is not restricted here.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "$ROOT_DIR" <<'PYEOF'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
crates = ["qpxd", "qpxd-cache", "qpxf", "qpx-core", "qpx-http", "qpx-h3", "qpx-acme"]
allowed = {("qpx-core", "dial.rs")}

def strip_test_blocks(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        m = re.compile(r"#\[cfg\([^\]]*\btest\b[^\]]*\)\]|\bmod\s+tests?\s*").match(text, i)
        if m:
            brace = text.find("{", m.end())
            if brace == -1:
                break
            depth = 0
            j = brace
            in_str = False
            esc = False
            while j < n:
                c = text[j]
                if in_str:
                    if esc:
                        esc = False
                    elif c == "\\":
                        esc = True
                    elif c == '"':
                        in_str = False
                else:
                    if c == '"':
                        in_str = True
                    elif c == "{":
                        depth += 1
                    elif c == "}":
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            out.append("\n" * text[i:j].count("\n"))
            i = j + 1
            continue
        out.append(text[i])
        i += 1
    return "".join(out)

violations = []
for crate in crates:
    src = root / crate / "src"
    if not src.is_dir():
        continue
    for f in sorted(src.rglob("*.rs")):
        rel = f.relative_to(src)
        if (crate, str(rel)) in allowed:
            continue
        parts = rel.parts
        if any("test" in part for part in parts):
            continue
        text = strip_test_blocks(f.read_text())
        for lineno, line in enumerate(text.splitlines(), 1):
            if "TcpStream::connect" not in line or line.strip().startswith("//"):
                continue
            # Synchronous std connects to a single literal rendezvous address
            # (Windows broker/readiness sockets) cannot use the async dialer
            # and have no family list to stagger over.
            if "std::net::TcpStream::connect" in line or "StdTcpStream::connect" in line:
                continue
            if True:
                violations.append(f"{crate}/src/{rel}:{lineno}: {line.strip()}")

if violations:
    print("Direct TcpStream::connect outside qpx_core::dial (production code):")
    print("\n".join(violations))
    sys.exit(1)
print("dial-site guard: no direct TcpStream::connect in production code")
PYEOF
