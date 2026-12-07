#!/usr/bin/env python3
"""Protect request-driven CI triggers on the integration branch.

The `!mizu` exclusion keeps the harness publication branch from running push CI:
its checks are dispatched by exact SHA through `workflow_dispatch`, so a push
would duplicate them. Check push filters and event names independently so
workflow_dispatch inputs do not accidentally become part of this contract.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "ci.yml": {
        "push": '''  push:
    branches:
      - "**"
      - "!mizu"
    tags:
      - "v*"''',
        "events": (
            "  pull_request:",
            "  workflow_dispatch:",
            "  release:\n    types: [published]",
        ),
    },
    "structure.yml": {
        "push": '''  push:
    branches:
      - "**"
      - "!mizu"
    tags:
      - "**"''',
        "events": ("  pull_request:", "  workflow_dispatch:"),
    },
    "security-qa.yml": {
        "push": '''  push:
    branches:
      - "**"
      - "!mizu"
    tags:
      - "**"''',
        "events": ("  pull_request:", "  workflow_dispatch:"),
    },
}

for workflow, contract in EXPECTED.items():
    source = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
    trigger_block = source.partition("\non:\n")[2].partition("\npermissions:\n")[0]
    if not trigger_block or contract["push"] not in trigger_block:
        raise SystemExit(f"{workflow}: push branch/tag contract changed")
    for event in contract["events"]:
        if event not in trigger_block:
            raise SystemExit(f"{workflow}: required trigger {event.splitlines()[0]!r} missing")
