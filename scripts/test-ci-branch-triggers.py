#!/usr/bin/env python3
"""Protect candidate CI scope and the lightweight structure gate.

The full CI and security-QA workflows exclude the harness publication branch
from push runs because their checks are dispatched by exact SHA. The lightweight
structure workflow intentionally runs on mizu pushes so the production ratchet
is checked before integration. Parse trigger-block YAML by indentation so
workflow_dispatch inputs do not alter this contract, while extra push/PR filters
remain detectable.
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
        "pull_request": "  pull_request:",
        "workflow_dispatch": None,
        "release": "  release:\n    types: [published]",
    },
    "structure.yml": {
        "push": '''  push:
    branches:
      - "**"
    tags:
      - "**"''',
        "pull_request": "  pull_request:",
        "workflow_dispatch": None,
    },
    "security-qa.yml": {
        "push": '''  push:
    branches:
      - "**"
      - "!mizu"
    tags:
      - "**"''',
        "pull_request": "  pull_request:",
        "workflow_dispatch": None,
    },
}


def trigger_blocks(source):
    _, on_marker, source = source.partition("\non:\n")
    if not on_marker:
        return None
    trigger_text, permissions_marker, _ = source.partition("\npermissions:\n")
    if not permissions_marker:
        return None

    events = {}
    current_event = None
    for line in trigger_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 2 and stripped.endswith(":"):
            current_event = stripped[:-1]
            if not current_event or current_event in events:
                return None
            events[current_event] = [line.rstrip()]
        elif indent > 2 and current_event is not None:
            events[current_event].append(line.rstrip())
        else:
            return None
    return {event: "\n".join(lines) for event, lines in events.items()}


def contract_violations(source, expected):
    events = trigger_blocks(source)
    if events is None:
        return ["invalid or unsupported trigger-block layout"]

    violations = []
    if set(events) != set(expected):
        violations.append(
            f"event keys changed (expected {sorted(expected)!r}, found {sorted(events)!r})"
        )
    for event, expected_block in expected.items():
        if expected_block is not None and events.get(event) != expected_block:
            violations.append(f"{event} trigger contract changed")
    return violations


sources = {}
for workflow, contract in EXPECTED.items():
    source = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
    sources[workflow] = source
    violations = contract_violations(source, contract)
    if violations:
        raise SystemExit(f"{workflow}: {'; '.join(violations)}")

# Keep this check sensitive to filters that can silently skip normal CI runs.
structure = sources["structure.yml"]
mutations = (
    (
        "paths-ignore under push",
        structure.replace(
            '    tags:\n      - "**"',
            '    paths-ignore:\n      - "**"\n    tags:\n      - "**"',
            1,
        ),
    ),
    (
        "paths under pull_request",
        structure.replace(
            "  pull_request:\n  workflow_dispatch:",
            '  pull_request:\n    paths:\n      - "src/**"\n  workflow_dispatch:',
            1,
        ),
    ),
)
for description, mutated in mutations:
    if mutated == structure or not contract_violations(mutated, EXPECTED["structure.yml"]):
        raise SystemExit(f"trigger contract check failed to reject {description}")
