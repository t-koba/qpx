"""Export original scheduler fields through perf's Python tracepoint interface."""

import json
import sys


def runnable_switch_state(state):
    # sched_switch encodes preemption as TASK_REPORT_MAX (256), printed as R+.
    # It is still runnable; the low eight bits encode blocked/exited states.
    return state in (0, 256)


def scheduler_event(event_name, fields):
    kinds = {
        "sched__sched_switch": ("prev_comm", "prev_pid", "prev_prio", "prev_state",
                                "next_comm", "next_pid", "next_prio"),
        "sched__sched_wakeup": ("comm", "pid", "prio", "target_cpu"),
        "sched__sched_wakeup_new": ("comm", "pid", "prio", "target_cpu"),
    }
    if event_name not in kinds:
        raise ValueError(f"unexpected scheduler event: {event_name}")
    numeric = ("common_cpu", "common_s", "common_ns", "common_pid")
    for key in numeric + tuple(key for key in kinds[event_name] if not key.endswith("comm")):
        if type(fields[key]) is not int or fields[key] < 0:
            raise ValueError(f"invalid scheduler numeric field: {key}")
    if fields["common_ns"] >= 1_000_000_000:
        raise ValueError("invalid scheduler nanosecond timestamp")
    for key in ("common_comm",) + tuple(key for key in kinds[event_name] if key.endswith("comm")):
        if not isinstance(fields[key], str) or not fields[key]:
            raise ValueError(f"invalid scheduler command field: {key}")
    record = {
        "event": event_name.removeprefix("sched__"),
        "timestamp_ns": fields["common_s"] * 1_000_000_000 + fields["common_ns"],
        "cpu": fields["common_cpu"],
        "context_pid": fields["common_pid"],
        "context_comm": fields["common_comm"],
        **{key: fields[key] for key in kinds[event_name]},
    }
    if event_name == "sched__sched_switch":
        chain = fields["common_callchain"] if (
            runnable_switch_state(fields["prev_state"]) or fields["prev_comm"] == "qpx-sched-probe"
        ) else []
        record["kernel_callchain"] = []
        for frame in chain:
            if type(frame["ip"]) is not int or frame["ip"] <= 0:
                raise ValueError("invalid scheduler callchain address")
            symbol = frame.get("sym")
            if symbol is not None and (not isinstance(symbol["name"], str) or not symbol["name"]):
                raise ValueError("invalid scheduler callchain symbol")
            record["kernel_callchain"].append({
                "ip": frame["ip"], "symbol": None if symbol is None else symbol["name"],
            })
    return record


def trace_unhandled(event_name, context, event_fields_dict):
    record = scheduler_event(event_name, event_fields_dict)
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
