#!/usr/bin/env bash
# Structural guard: every outbound async TCP connect goes through the
# RFC 8305 staggered dialer in qpx-core/src/dial.rs. A direct
# TcpStream::connect in production code would silently bypass family
# staggering (a blackholed first family stalls the caller even though
# another family works), so it fails this check.
#
# Precision rules:
# - Only genuinely test-only code is exempt: items under an exact
#   #[cfg(test)] attribute, `mod tests`/`mod test` blocks, and files in
#   test paths. Production cfgs that merely mention test
#   (e.g. #[cfg(any(target_os = "linux", test))]) are scanned.
# - String literals and // comments are stripped before matching.
# - Every workspace crate (any top-level dir with Cargo.toml + src/) is
#   scanned.
# Explicit exceptions:
# - qpx-core/src/dial.rs: the dialer itself.
# - qpxc/src/main.rs: synchronous std client to one operator-configured
#   endpoint; no async context and no resolved address list to stagger.
# - std::net::TcpStream::connect / StdTcpStream::connect lines:
#   synchronous single-literal-address rendezvous sockets (Windows QUIC
#   broker retry loop, upgrade readiness notifier). Resolving addresses
#   for validation/discovery is not dialing and is not restricted here.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "$ROOT_DIR" <<'PYEOF'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
allowed_files = {("qpx-core", "dial.rs"), ("qpxc", "main.rs")}
crates = sorted(
    p.name for p in root.iterdir()
    if p.is_dir() and (p / "Cargo.toml").exists() and (p / "src").is_dir()
)

CFG_TEST = re.compile(r"#\[cfg\s*\(\s*test\s*\)\]")
MOD_TEST = re.compile(r"\bmod\s+tests?\s*")

def scan_stripped(text):
    """Yield text with test-only items blanked (newlines preserved)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        m = CFG_TEST.match(text, i) or MOD_TEST.match(text, i)
        if not m:
            out.append(text[i])
            i += 1
            continue
        # Find item extent: first ';' or '{' outside strings.
        j = m.end()
        in_str = esc = False
        kind = None
        while j < n:
            c = text[j]
            if in_str:
                if esc: esc = False
                elif c == "\\": esc = True
                elif c == '"': in_str = False
            elif c == '"': in_str = True
            elif c == ";": kind = ";"; break
            elif c == "{": kind = "{"; break
            j += 1
        if kind is None: break
        if kind == ";":
            end = j + 1
        else:
            depth, in_str, esc = 0, False, False
            while j < n:
                c = text[j]
                if in_str:
                    if esc: esc = False
                    elif c == "\\": esc = True
                    elif c == '"': in_str = False
                elif c == '"': in_str = True
                elif c == "{": depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0: break
                j += 1
            end = j + 1
        out.append("\n" * text[i:end].count("\n"))
        i = end
    return "".join(out)

STRING = re.compile(r'"(?:\\.|[^"\\])*"')
violations = []
for crate in crates:
    src = root / crate / "src"
    for f in sorted(src.rglob("*.rs")):
        rel = f.relative_to(src)
        if (crate, str(rel)) in allowed_files:
            continue
        if any("test" in part for part in rel.parts):
            continue
        text = scan_stripped(f.read_text(errors="ignore"))
        for lineno, line in enumerate(text.splitlines(), 1):
            code = STRING.sub('""', line).split("//", 1)[0]
            if "TcpStream::connect" not in code:
                continue
            if "std::net::TcpStream::connect" in code or "StdTcpStream::connect" in code:
                continue
            violations.append(f"{crate}/src/{rel}:{lineno}: {line.strip()}")

if violations:
    print("Direct TcpStream::connect outside qpx_core::dial (production code):")
    print("\n".join(violations))
    sys.exit(1)
print("dial-site guard: no direct TcpStream::connect in production code")
PYEOF
