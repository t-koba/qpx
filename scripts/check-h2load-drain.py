#!/usr/bin/env python3
"""Exercise the diagnostic client against real TLS servers and real files."""
import collections
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
output = Path(sys.argv[2]).resolve()
output.mkdir(parents=True, exist_ok=True)
root = Path(tempfile.mkdtemp(prefix="qpx-drain-contract-"))
processes, paused, results = [], [], []
(root / "www").mkdir()
for size in (1024, 1048576):
    (root / "www" / f"bench-{size}").write_bytes(b"x" * size)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=localhost", "-days", "1", "-keyout", str(root / "key"),
                "-out", str(root / "certificate")], check=True, capture_output=True)


def port():
    with socket.socket() as connection:
        connection.bind(("127.0.0.1", 0))
        return connection.getsockname()[1]


def start(name, configuration, listening, modules=""):
    directory = root / name
    directory.mkdir()
    config = directory / "nginx.conf"
    config.write_text(f"{modules}pid {directory}/pid;error_log {directory}/error.log warn;"
                      f"worker_processes 2;events {{worker_connections 4096;}}{configuration}")
    with (directory / "startup.log").open("wb") as log:
        process = subprocess.Popen(["nginx", "-p", str(directory) + "/", "-c",
                                    str(config), "-g", "daemon off;"], stderr=log)
    processes.append(process)
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"nginx exited during startup: {name}")
        try:
            with socket.create_connection(("127.0.0.1", listening), timeout=.1):
                return process
        except OSError:
            time.sleep(.02)
    raise RuntimeError(f"nginx did not become ready: {name}")


def tls(name):
    listening = port()
    process = start(name, f"""http {{
      log_format completion '$arg_case $status $body_bytes_sent';
      access_log {root}/{name}/access.log completion;
      server {{listen 127.0.0.1:{listening} ssl http2;
        keepalive_requests 10000000;ssl_certificate {root}/certificate;
        ssl_certificate_key {root}/key;
        location = /failure {{return 503;}}
        location = /stall {{limit_rate 1k;alias {root}/www/bench-1048576;}}
        location / {{root {root}/www;}}
      }}
    }}""", listening)
    return process, listening


def run(name, listening, size=1048576, clients=4, threads=2, streams=100,
        duration=1, route=None, interrupt=None):
    case = len(results)
    latency = output / f"case-{case}.latency.tsv"
    command = [binary, "-D", str(duration), "-T", "2", "-N", "2", "-c", str(clients),
               "-t", str(threads), "-m", str(streams), "--log-file=" + str(latency),
               f"https://127.0.0.1:{listening}/{route or f'bench-{size}'}?case={case}"]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    started = time.monotonic()
    try:
        if interrupt:
            interrupt(process, latency)
        text, _ = process.communicate(timeout=duration + 6)
    except BaseException:
        process.kill()
        text, _ = process.communicate(timeout=5)
        (output / f"case-{case}.log").write_text(text)
        raise
    (output / f"case-{case}.log").write_text(text)
    counters = re.search(r"requests: (\d+) total, (\d+) started, (\d+) done, (\d+) succeeded, "
                         r"(\d+) failed, (\d+) errored, (\d+) timeout", text)
    participation = re.search(r"clients: (\d+) total, (\d+) active", text)
    timing = re.search(r"finished in ([0-9.]+)s, ([0-9.]+) req/s", text)
    if not counters or not participation or not timing:
        raise RuntimeError(f"incomplete client report: {name}")
    row = dict(case=case, name=name, body=size, clients=clients, exit_code=process.returncode,
               counters=list(map(int, counters.groups())), active=list(map(int, participation.groups())),
               seconds=float(timing[1]), rps=float(timing[2]), wall_seconds=time.monotonic() - started)
    results.append(row)
    return row


failure = None
try:
    server, listening = tls("main")
    for size, clients, threads, streams in [(1024, 64, 4, 1), (1024, 1, 1, 100),
                                           (1048576, 64, 4, 1), (1048576, 1, 1, 100)]:
        run("complete", listening, size, clients, threads, streams, 10)
    run("http503", listening, route="failure")
    run("timeout", listening, route="stall")

    def disconnect(client, latency):
        for _ in range(100):
            if latency.exists() and latency.stat().st_size:
                server.terminate()
                server.wait(timeout=10)
                return
            if client.poll() is not None:
                break
            time.sleep(.01)
        raise RuntimeError("disconnect did not interrupt an active request")

    run("disconnect", listening, interrupt=disconnect)
    _, first = tls("first")
    delayed, second = tls("delayed")
    build = subprocess.run(["nginx", "-V"], capture_output=True, text=True, check=True).stderr
    modules = ""
    if "--with-stream=dynamic" in build:
        match = re.search(r"--modules-path=(\S+)", build)
        if not match:
            raise RuntimeError("nginx module path is missing")
        module = Path(match[1]) / "ngx_stream_module.so"
        if not module.is_file():
            raise RuntimeError("nginx stream module is missing")
        modules = f"load_module {module};"
    elif "--with-stream" not in build:
        raise RuntimeError("nginx stream support is missing")
    proxy = port()
    start("proxy", f"stream {{upstream real_tls {{server 127.0.0.1:{first};"
          f"server 127.0.0.1:{second};}}server {{listen 127.0.0.1:{proxy};proxy_pass real_tls;}}}}",
          proxy, modules)
    paused.extend(map(int, subprocess.check_output(["pgrep", "-P", str(delayed.pid)], text=True).split()))
    if not paused:
        raise RuntimeError("delayed server has no workers")
    for pid in paused:
        os.kill(pid, signal.SIGSTOP)

    def resume(client, latency):
        time.sleep(1.5)
        for pid in paused:
            os.kill(pid, signal.SIGCONT)
        paused.clear()

    run("late_tls", proxy, clients=64, threads=4, streams=1, interrupt=resume)
except BaseException as error:
    failure = f"{type(error).__name__}: {error}"
finally:
    for pid in paused:
        os.kill(pid, signal.SIGCONT)
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                failure = "nginx did not stop cleanly"
    totals, bad = collections.Counter(), collections.Counter()
    for log in root.glob("*/access.log"):
        shutil.copy2(log, output / (log.parent.name + ".access.log"))
        with log.open() as lines:
            for line in lines:
                case, status, size = map(int, line.split())
                totals[case] += 1
                if case < 4 and (case >= len(results) or status != 200 or size != results[case]["body"]):
                    bad[case] += 1
    for log in root.glob("*/*.log"):
        if log.name != "access.log":
            shutil.copy2(log, output / (log.parent.name + "." + log.name))
    shutil.rmtree(root)

for row in results:
    n, started, done, succeeded, failed, errors, timedout = row["counters"]
    if row["name"] == "complete":
        latency_rows, latency_valid = 0, True
        with (output / f"case-{row['case']}.latency.tsv").open() as lines:
            for line in lines:
                timestamp, status, elapsed = map(int, line.split())
                latency_rows += 1
                latency_valid &= timestamp > 0 and status == 200 and elapsed >= 0
        bound = succeeded * .005 / (row["seconds"] * (row["seconds"] - .005)) + .01
        row["passed"] = (row["exit_code"] == 0 and n > 0 and n == started == done == succeeded
                         and failed == errors == timedout == bad[row["case"]] == 0
                         and row["active"] == [row["clients"]] * 2
                         and n == totals[row["case"]] == latency_rows and latency_valid
                         and 8 <= row["seconds"] <= 12.5
                         and abs(row["rps"] - succeeded / row["seconds"]) <= bound)
    else:
        row["passed"] = row["exit_code"] != 0 and {
            "http503": failed > 0, "timeout": timedout > 0,
            "disconnect": started > done and failed > 0,
            "late_tls": row["active"][1] < row["clients"],
        }[row["name"]]
report = dict(measurement="diagnostic_h2load_drain_contract_v1", replaces_required_gate=False,
              failure=failure, cases=results, passed=failure is None and len(results) == 8
              and all(row["passed"] for row in results))
(output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report))
raise SystemExit(0 if report["passed"] else 1)
