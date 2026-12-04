#!/usr/bin/env python3
"""Emit value-free ACME E2E log categories without reproducing log content."""
import json
from pathlib import Path
import re
import sys

COMPONENTS = frozenset({
    "qpxd-http-01",
    "qpxd-tls-alpn-01",
    "qpxd-dns-01",
    "pebble",
    "pebble-challtestsrv",
})
SIGNALS = (
    ("address_in_use", re.compile(r"\baddress already in use\b", re.IGNORECASE)),
    (
        "ca_certificate_invalid",
        re.compile(
            r"\b(?:malformed|invalid)\b[^\r\n]{0,80}\b(?:ca|cert(?:ificate)?)\b"
            r"|\b(?:ca|cert(?:ificate)?)\b[^\r\n]{0,80}\b(?:malformed|invalid)\b"
            r"|\b(?:failed|unable) to (?:parse|load|decode)\b[^\r\n]{0,80}\b(?:ca|cert(?:ificate)?)\b",
            re.IGNORECASE,
        ),
    ),
    ("acme_bad_nonce", re.compile(r"\bbadnonce\b", re.IGNORECASE)),
    ("acme_account_init_failed", re.compile(r"acme account init failed", re.IGNORECASE)),
    ("acme_finalize_failed", re.compile(r"acme finalize failed", re.IGNORECASE)),
    ("acme_order_poll_failed", re.compile(r"acme order poll_ready failed", re.IGNORECASE)),
    ("acme_certificate_poll_failed", re.compile(r"acme poll_certificate failed", re.IGNORECASE)),
    ("dns_cleanup_hook_failed", re.compile(r"acme dns-01 cleanup hook failed", re.IGNORECASE)),
    ("http_400", re.compile(r"\b(?:HTTP(?:/\d(?:\.\d)?)?\s+|status(?:\s*[:=]\s*|\s+))400\b", re.IGNORECASE)),
)


def summarize(component, lines):
    """Count matching lines by fixed signal label without printing log values."""
    if component not in COMPONENTS:
        raise ValueError("unknown diagnostic component")
    line_count = 0
    signal_counts = {}
    for line in lines:
        line_count += 1
        for name, pattern in SIGNALS:
            if pattern.search(line):
                signal_counts[name] = signal_counts.get(name, 0) + 1
    return {
        "component": component,
        "line_count": line_count,
        "signal_counts": {
            name: signal_counts[name] for name, _ in SIGNALS if name in signal_counts
        },
    }


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] not in COMPONENTS:
        return 2
    component, path = args
    try:
        with Path(path).open(encoding="utf-8", errors="replace") as log:
            result = summarize(component, log)
    except OSError:
        result = {"component": component, "status": "unavailable"}
    print("[ACME-E2E] " + json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
