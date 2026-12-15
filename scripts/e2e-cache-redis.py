"""Verify real Redis cache storage, Vary transitions and persistent daemon restarts."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

root = Path(tempfile.mkdtemp(prefix="qpx-cache-real-redis-")).resolve()
binary = os.environ.get("QPXD_BIN", str(Path(__file__).resolve().parents[1] / "target/debug/qpxd"))
redis_server = os.environ.get("REDIS_SERVER_BIN") or shutil.which("redis-server")
if not redis_server:
    raise RuntimeError("Real redis-server executable is required")
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
data = root / "data"
data.mkdir()
redis_args = [redis_server, "--bind", "127.0.0.1", "--port", str(port),
              "--appendonly", "yes", "--appendfsync", "always", "--save", "", "--dir", str(data)]


@contextlib.contextmanager
def running_server(args, listen_port, log_path):
    with log_path.open("ab") as log:
        process = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while True:
                if process.poll() is not None:
                    raise RuntimeError("Real server exited: " + log_path.read_text())
                try:
                    with socket.create_connection(("127.0.0.1", listen_port), timeout=.2):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Real server did not start")
                    time.sleep(.03)
            yield
        finally:
            if process.poll() is None:
                process.terminate()
            status = process.wait(timeout=10)
            if status not in (0, -15):
                raise RuntimeError(f"Real server failed with status {status}: {log_path}")


results = []
try:
    with running_server(redis_args, port, root / "redis.log"):
        for scenario in ("small", "large", "head", "range", "no-store", "conditional",
                         "foreign-validator", "vary-no-store", "vary-transitions"):
            env = {**os.environ, "QPXD_BIN": binary, "QPX_E2E_CACHE_KIND": "redis",
                   "QPX_E2E_CACHE_ENDPOINT": f"redis://127.0.0.1:{port}/0",
                   "PYTHONDONTWRITEBYTECODE": "1"}
            log_path = root / f"{scenario}.log"
            with log_path.open("wb") as log:
                completed = subprocess.run(
                    [sys.executable, "-B", str(Path(__file__).with_name("e2e-cache-revalidation.py")), scenario],
                    env=env, stdout=log, stderr=subprocess.STDOUT)
            if completed.returncode:
                raise RuntimeError(log_path.read_text())
            results.append(json.loads(log_path.read_text()))
            print(f"Real Redis {scenario} passed", flush=True)
    # Restart the actual Redis process from AOF, then start a fresh qpx process.
    # The origin from the last scenario is stopped, so the exact body must come from Redis.
    last_root = Path(results[-1]["root"])
    config = last_root / "qpx.yaml"
    qpx_port = int(config.read_text().split("listen: 127.0.0.1:", 1)[1].splitlines()[0])
    with running_server(redis_args, port, root / "redis.log"):
        with running_server([binary, "run", "--config", str(config)], qpx_port, root / "restarted-qpx.log"):
            connection = http.client.HTTPConnection("127.0.0.1", qpx_port, timeout=10)
            try:
                connection.request("GET", "/document", headers={"Host": "cache.test"})
                response = connection.getresponse()
                body = response.read()
                assert response.status == 200 and body == (last_root / "origin.bin").read_bytes()
            finally:
                connection.close()
    report = {"cases": results, "Redis_AOF_restart_verified": True, "root": str(root)}
    print("Real Redis AOF restart passed", flush=True)
except BaseException as error:
    report = {"cases": results, "error": str(error), "root": str(root)}
    raise
finally:
    (root / "results.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report), flush=True)
