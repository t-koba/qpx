"""Exercise a real conditional origin, disk cache and daemon restart."""
import hashlib
import http.client
import http.server
import json
import pathlib
import os
import sys
import socket
import subprocess
import tempfile
import threading
import time

root = pathlib.Path(tempfile.mkdtemp(prefix='qpx-revalidation-real-')).resolve()
case = sys.argv[1] if len(sys.argv) > 1 else 'small'
assert case in ('small', 'large', 'head', 'range', 'no-store', 'conditional', 'foreign-validator')
payload = root / 'origin.bin'
payload.write_bytes((b'real persistent response body\n' * 40000)[:1048593] if case in ('large', 'no-store') else b'real persistent response body\n' * 32)
etag = '"' + hashlib.sha256(payload.read_bytes()).hexdigest() + '"'
class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        self.server.requests.append(dict(path=self.path, conditional=self.headers.get('If-None-Match')))
        not_modified = self.headers.get('If-None-Match') == etag
        self.send_response(304 if not_modified else 200)
        self.send_header('ETag', etag)
        self.send_header('Cache-Control', self.server.cache_control)
        if not not_modified:
            self.send_header('Content-Length', str(payload.stat().st_size))
        self.end_headers()
        if not not_modified and self.command != 'HEAD':
            with payload.open('rb') as source:
                self.wfile.write(source.read())
    def do_HEAD(self):
        self.do_GET()
    def log_message(self, *_):
        pass
origin = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
origin.daemon_threads = True
origin.requests = []
origin.cache_control = 'max-age=1, stale-if-error=120'
threading.Thread(target=origin.serve_forever, daemon=True).start()
with socket.socket() as port_probe:
    port_probe.bind(('127.0.0.1', 0))
    port = port_probe.getsockname()[1]
config = root / 'qpx.yaml'
config.write_text(f'''state_dir: "{root}/state"
caches:
- name: disk
  kind: disk
  path: "{root}/cache"
  max_bytes: 10485760
  timeout_ms: 1500
  max_object_bytes: 2097152
runtime:
  worker_threads: 1
  acceptor_tasks_per_listener: 1
  reuse_port: false
edges:
- kind: reverse
  name: revalidation
  listen: 127.0.0.1:{port}
  routes:
  - match:
      host: [cache.test]
    cache:
      enabled: true
      backend: disk
      namespace: revalidation
      default_ttl_secs: 120
      max_object_bytes: 2097152
    target:
      type: upstream
      upstreams: [http://127.0.0.1:{origin.server_port}]
''')
binary = os.environ.get('QPXD_BIN', str(pathlib.Path(__file__).resolve().parents[1] / 'target/debug/qpxd'))
process = None
logs = []
def start():
    global process
    log = (root / f'qpx-{len(logs)}.log').open('wb')
    logs.append(log)
    process = subprocess.Popen([binary, 'run', '--config', str(config)], stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('Real qpx server exited: ' + (root / f'qpx-{len(logs)-1}.log').read_text())
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.2):
                return
        except OSError:
            time.sleep(.02)
    raise TimeoutError('Real qpx listener did not start')
def stop():
    global process
    if process is not None:
        process.terminate()
        process.wait(timeout=10)
        process = None
    if logs:
        logs[-1].close()
def fetch(label, method='GET', extra_headers=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    connection.request(method, '/document', headers={'Host': 'cache.test', **(extra_headers or {})})
    response = connection.getresponse()
    body = response.read()
    expected = payload.read_bytes()
    expected_status = 304 if extra_headers and 'If-None-Match' in extra_headers else 200
    if expected_status == 304:
        expected = b''
    if method == 'HEAD':
        expected = b''
        assert int(response.getheader('Content-Length')) == payload.stat().st_size
    elif extra_headers and 'Range' in extra_headers:
        expected = expected[10:43]
        expected_status = 206
        assert response.getheader('Content-Range') == f'bytes 10-42/{payload.stat().st_size}'
    assert response.status == expected_status, (label, response.status)
    record = dict(label=label, origin_requests=len(origin.requests), headers=dict(response.getheaders()), body_bytes=len(body), body_matches=body == expected)
    connection.close()
    return record

def await_published_body():
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
        connection.request('GET', '/document', headers={
            'Host': 'cache.test', 'Cache-Control': 'only-if-cached',
        })
        response = connection.getresponse()
        body = response.read()
        connection.close()
        if response.status == 200:
            assert body == payload.read_bytes()
            return
        assert response.status == 504, response.status
        time.sleep(.02)
    raise TimeoutError('Real cache publication did not finish')

results = []
try:
    start()
    results.append(fetch('initial'))
    time.sleep(2.5)
    origin.cache_control = 'no-store' if case == 'no-store' else 'max-age=120, stale-if-error=120'
    if case == 'foreign-validator':
        payload.write_bytes(b'changed origin response body\n' * 32)
        etag = '"' + hashlib.sha256(payload.read_bytes()).hexdigest() + '"'
    conditions = {'If-None-Match': etag} if case in ('conditional', 'foreign-validator') else None
    if case == 'range':
        conditions = {'Range': 'bytes=10-42'}
    results.append(fetch('revalidated', 'HEAD' if case == 'head' else 'GET', conditions))
    assert len(origin.requests) == 2 and origin.requests[-1]['conditional'] == etag, origin.requests
    assert results[-1]['headers']['cache-control'] == origin.cache_control, results[-1]
    results.append(fetch('warm_after_revalidation'))
    if case != 'no-store':
        await_published_body()
    stop()
    start()
    results.append(fetch('cold_after_restart'))
finally:
    if process is not None:
        stop()
    origin.shutdown()
    origin.server_close()
    report = dict(root=str(root), binary=binary, case=case, results=results, origin_requests=origin.requests)
    if sys.exc_info()[1] is not None:
        report['error'] = str(sys.exc_info()[1])
    (root / 'result.json').write_text(json.dumps(report, indent=2)+'\n')
print(json.dumps(report))
expected_counts = [1, 2, 2, 2]
if case == 'no-store':
    expected_counts = [1, 2, 3, 4]
elif case == 'foreign-validator':
    expected_counts = [1, 2, 3, 3]
assert all(row['body_matches'] for row in results), report
assert [row['origin_requests'] for row in results] == expected_counts, report
