#!/usr/bin/env python3
"""Own the native profiler and real server in one isolated process group."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def main():
    arguments = sys.argv[1:]
    server = os.environ["QPXD_REAL_BIN"]
    mode = os.environ.get("QPX_NATIVE_PROFILE_MODE", "cpu")
    socket_writes = os.environ.get("QPX_NATIVE_SOCKET_WRITES", "0")
    if socket_writes not in ("0", "1") or (socket_writes == "1" and mode != "syscalls"):
        raise SystemExit("socket write tracing requires syscall mode and a boolean setting")
    reference_role = os.environ.get("QPX_NATIVE_REFERENCE_ROLE")
    if reference_role is not None and (reference_role not in ("apache-webdav", "streaming-backend") or mode != "cpu"):
        raise SystemExit("unsupported native reference profile role")
    if mode not in ("cpu", "client-cpu", "syscalls"):
        raise SystemExit("unsupported native profiler mode")
    if not arguments or (mode == "cpu" and reference_role is None and arguments[0] != "run") or arguments in (["-v"], ["-V"], ["--version"]):
        os.execv(server, [server, *arguments])
    if mode == "client-cpu" and not any(argument.startswith("--log-file=") for argument in arguments):
        # Short warmups validate real connections but cannot provide a CPU
        # sample window. Profile every logged calibration and measurement.
        os.execv(server, [server, *arguments])
    if reference_role is not None:
        if reference_role == "apache-webdav":
            if "-f" not in arguments or "-DFOREGROUND" not in arguments:
                raise SystemExit("native Apache reference profiling requires a foreground server config")
            config = Path(arguments[arguments.index("-f") + 1])
            if not config.is_file():
                raise SystemExit("native Apache reference server config is missing")
        else:
            if (len(arguments) != 4 or Path(arguments[0]).name != "streaming_backend.py"
                    or not Path(arguments[0]).is_file()
                    or not all(value.isdecimal() and int(value) > 0 for value in arguments[1:])):
                raise SystemExit("native streaming backend profiling requires the real server script and parameters")
        role = reference_role
    elif "--config" in arguments:
        role = Path(arguments[arguments.index("--config") + 1]).stem
    elif mode == "syscalls" and Path(server).name == "nginx" and "-c" in arguments:
        config = Path(arguments[arguments.index("-c") + 1])
        role = f"{config.parent.name}-{config.stem}"
    elif mode in ("syscalls", "client-cpu"):
        role = f"{Path(server).name}-{os.getpid()}"
    else:
        raise SystemExit("native CPU profiler requires a server config")
    directory = Path(os.environ["QPX_NATIVE_PROFILE_DIR"])
    directory.mkdir(parents=True, exist_ok=True)
    lifecycle_path = directory / f"{role}.lifecycle.json"
    lifecycle = {"role": role, "mode": mode, "executable": server,
                 "started_monotonic_ns": time.monotonic_ns(), "started_unix_ns": time.time_ns()}
    if mode == "client-cpu":
        lifecycle["arguments"] = arguments
    requested_signal = None

    def save_lifecycle():
        temporary = lifecycle_path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(lifecycle) + "\n")
        temporary.replace(lifecycle_path)

    def request_shutdown(signum, _frame):
        nonlocal requested_signal
        requested_signal = signum

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    observer = os.environ["QPX_NATIVE_PERF_BIN"]
    if mode in ("cpu", "client-cpu"):
        lifecycle["ring_buffer_bytes"] = 8 * 1024 * 1024
        # Resolve recorded stacks only after shutdown, against the preserved ELF.
        command = [observer, "record", "--no-buildid", "-m", "8M", "-e", "cpu-clock", "-F", "199",
                   "--clockid", "CLOCK_MONOTONIC"]
        if mode == "cpu":
            # Kernel addresses belong to the recording host, including its KASLR slide.
            symbols = Path("/proc/kallsyms").read_bytes()
            if not any(int(fields[0], 16) for line in symbols.splitlines()
                       if len(fields := line.split()) >= 3 and fields[1] in (b"t", b"T")):
                raise SystemExit("native CPU recording requires visible kernel symbol addresses")
            (directory / f"{role}.kallsyms").write_bytes(symbols)
            lifecycle["kernel_symbols_sha256"] = hashlib.sha256(symbols).hexdigest()
            lifecycle["kernel_release"] = os.uname().release
            # Recorded HTTP/2 caller frames require stack words up to 42 KiB from SP.
            lifecycle["user_stack_bytes"] = 48 * 1024
            command.extend(["--call-graph", f"dwarf,{lifecycle['user_stack_bytes']}"])
        command.extend(["-o", str(directory / f"{role}.data"), "--", server, *arguments])
    else:
        # Observe waits and socket ownership without recording payload buffers.
        syscalls = "epoll_wait,epoll_pwait,epoll_pwait2,epoll_ctl,poll,ppoll,select,pselect6,futex,connect,setsockopt,getsockopt,shutdown,close"
        formatting = []
        if socket_writes == "1":
            writes = "write,writev,sendto,sendmsg"
            syscalls += "," + writes + ",accept,accept4"
            # Raw argument formatting records pointers and lengths, never payload buffers.
            formatting = ["-e", f"raw={writes}"]
            lifecycle["raw_write_syscalls"] = writes.split(",")
        command = [observer, "--seccomp-bpf", "-ff", "-qq", "-ttt", "-T", "-yy", "-v", "-s", "0",
                   *formatting, "-e", f"trace={syscalls}", "-o", str(directory / f"{role}.syscalls"),
                   "--", server, *arguments]
        lifecycle["syscalls"] = syscalls.split(",")
        lifecycle["seccomp_filter_observed"] = False
    process = subprocess.Popen(command, start_new_session=True)
    lifecycle.update({"profiler_pid": process.pid, "process_group": process.pid})
    forced = False
    status = None
    try:
        save_lifecycle()
        print(f"Native profiler process started: mode={mode} role={role} group={process.pid}", flush=True)
        while requested_signal is None:
            if mode == "syscalls" and not lifecycle["seccomp_filter_observed"]:
                children = Path(f"/proc/{process.pid}/task/{process.pid}/children")
                try:
                    child_ids = children.read_text().split()
                except FileNotFoundError:
                    child_ids = []
                for child_id in child_ids:
                    child_root = Path(f"/proc/{child_id}")
                    try:
                        fields = dict(line.split(":", 1) for line in child_root.joinpath("status").read_text().splitlines() if ":" in line)
                    except FileNotFoundError:
                        continue
                    if fields.get("Name", "").strip() == Path(server).name[:15] and fields.get("Seccomp", "").strip() == "2":
                        lifecycle["seccomp_filter_observed"] = True
                        lifecycle["tracee_pid"] = int(child_id)
                        save_lifecycle()
            try:
                status = process.wait(timeout=0.01 if mode == "syscalls" and not lifecycle["seccomp_filter_observed"] else 0.5)
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        lifecycle["shutdown_monotonic_ns"] = time.monotonic_ns()
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            status = process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            forced = True
            print(f"Native profiler process shutdown timed out: role={role}", file=sys.stderr)
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            status = process.wait()
        lifecycle.update({
            "finished_monotonic_ns": time.monotonic_ns(),
            "requested_signal": requested_signal, "exit_status": status,
            "forced_shutdown": forced,
        })
        save_lifecycle()
        print(f"Native profiler process stopped: role={role} status={status} forced={forced}", flush=True)
    if forced:
        return 1
    if requested_signal is not None:
        return 128 + requested_signal
    return status if status >= 0 else 128 - status


if __name__ == "__main__":
    raise SystemExit(main())
