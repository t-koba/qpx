#!/usr/bin/env python3
"""Compact qpxd text-symbol size diagnostic (stdlib only).

Save -> cargo rustc --release --locked -p qpxd --features http3-backend-qpx
--bin qpxd -- -C strip=none.
RUSTFLAGS carries -D warnings only.
-> nm -S --size-sort --radix=d -C report -> restore in finally, verifying SHA.
SIGINT/SIGTERM handlers raise so finally restores. Cargo/nm/parse/output
errors write a sanitized unavailable row and return 0 after restore; only
restore failure returns nonzero and blocks measurement. Names only, no paths.
"""
import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

SCHEMA = "qpxd-text-symbol-size-v1"
FEATURES = "default,http3-backend-qpx"
LIMIT = 128
TEXT = frozenset("TtWw")


def sha256_file(p):
    digest = hashlib.sha256()
    try:
        with Path(p).open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


def parse_line(line):
    s = line.strip()
    if not s or s.startswith("nm:"):
        return None
    p = s.split(None, 3)
    if len(p) != 4:
        return None
    addr, size, typ, name = p
    if len(typ) != 1 or not typ.isalpha() or not addr.isdigit() or not size.isdigit():
        return None
    name = name.strip()
    return (name, typ, int(size)) if name else None


def build_report(
    text, *, source_sha, features, symbol_binary_sha, runtime_binary_sha, limit=LIMIT
):
    hx = set("0123456789abcdef")
    if len(source_sha) not in (40, 64) or any(c not in hx for c in source_sha):
        raise ValueError("invalid metadata")
    if len(symbol_binary_sha) != 64 or len(runtime_binary_sha) != 64:
        raise ValueError("invalid metadata")
    if any(c not in hx for c in symbol_binary_sha + runtime_binary_sha):
        raise ValueError("invalid metadata")
    if not features or "," not in features or len(features) > 256:
        raise ValueError("invalid metadata")
    entries = []
    for line in text.splitlines():
        entry = parse_line(line)
        if entry and entry[1] in TEXT and entry[2] > 0:
            entries.append(entry)
    entries.sort(key=lambda entry: (-entry[2], entry[0]))
    selected = entries[:limit] if limit > 0 else []
    if not selected:
        raise ValueError("no text symbols")
    return [
        {
            "runtime_binary_sha256": runtime_binary_sha,
            "features": features,
            "name": name,
            "rank": rank,
            "schema": SCHEMA,
            "size_bytes": size,
            "source_sha": source_sha,
            "status": "ok",
            "symbol_binary_sha256": symbol_binary_sha,
            "type": typ,
        }
        for rank, (name, typ, size) in enumerate(selected, 1)
    ]


def unavailable(out, reason):
    allowed = ("stripped binary unavailable", "stripped binary restore failed")
    reason = reason if reason in allowed else "symbol report failed"
    record = {"schema": SCHEMA, "status": "unavailable", "reason": reason}
    try:
        Path(out).write_text(
            json.dumps(record, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass

# CI command: cargo rustc --release --locked -p qpxd --features http3-backend-qpx --bin qpxd -- -C strip=none
# CI env: RUSTFLAGS=-D warnings
def diagnose(
    binary="target/release/qpxd",
    out="target/perf/qpxd-text-symbols.jsonl",
    features=FEATURES,
    source_sha="",
    run=subprocess.run,
):
    def _raise(signum, _frame):
        raise KeyboardInterrupt(signum)

    old = None
    try:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return 0
    stripped = sha256_file(binary)
    if not stripped:
        unavailable(out, "stripped binary unavailable")
        return 0
    tmp = ""
    try:
        with tempfile.NamedTemporaryFile(delete=False) as backup:
            tmp = backup.name
        shutil.copy2(binary, tmp)
        if sha256_file(tmp) != stripped:
            raise OSError("backup hash mismatch")
    except OSError:
        if tmp:
            try:
                Path(tmp).unlink(missing_ok=True)
            except OSError:
                pass
        unavailable(out, "stripped binary unavailable")
        return 0
    try:
        old = (signal.signal(signal.SIGINT, _raise), signal.signal(signal.SIGTERM, _raise))
    except Exception:
        old = None
    rc = 0
    try:
        src = source_sha or subprocess.run(
            ["git", "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
        env = dict(os.environ)
        env["RUSTFLAGS"] = "-D warnings"
        run(
            [
                "cargo", "rustc", "--release", "--locked", "-p", "qpxd",
                "--features", "http3-backend-qpx", "--bin", "qpxd", "--",
                "-C", "strip=none",
            ],
            env=env,
            check=True,
        )
        symbol_sha = sha256_file(binary)
        if not symbol_sha:
            raise RuntimeError("relink")
        nm = run(
            ["nm", "-S", "--size-sort", "--radix=d", "-C", str(binary)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        records = build_report(
            nm,
            source_sha=src,
            features=features,
            symbol_binary_sha=symbol_sha,
            runtime_binary_sha=stripped,
        )
        try:
            Path(out).write_text(
                "".join(
                    json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
                    for record in records
                ),
                encoding="utf-8",
            )
        except OSError:
            raise RuntimeError("output")
    except KeyboardInterrupt:
        rc = "signal"
    except Exception:
        unavailable(out, "symbol report failed")
        rc = 0
    finally:
        ok = False
        try:
            shutil.copy2(tmp, binary)
            ok = sha256_file(binary) == stripped
        except OSError:
            ok = False
        try:
            Path(tmp).unlink(missing_ok=True)
        except OSError:
            pass
        if old:
            try:
                signal.signal(signal.SIGINT, old[0])
                signal.signal(signal.SIGTERM, old[1])
            except Exception:
                pass
        if not ok:
            unavailable(out, "stripped binary restore failed")
            return 1
        if rc == "signal":
            raise KeyboardInterrupt(signal.SIGTERM)
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="qpxd text-symbol diagnostic with safe relink/restore"
    )
    ap.add_argument("--binary", default="target/release/qpxd")
    ap.add_argument("--output", default="target/perf/qpxd-text-symbols.jsonl")
    ap.add_argument("--features", default=FEATURES)
    ap.add_argument("--source-sha", default="")
    a = ap.parse_args(argv)
    try:
        return diagnose(
            binary=a.binary,
            out=a.output,
            features=a.features,
            source_sha=a.source_sha,
        )
    except KeyboardInterrupt:
        return 130

if __name__ == "__main__":
    raise SystemExit(main())
