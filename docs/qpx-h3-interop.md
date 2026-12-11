# qpx-h3 Interop

This matrix separates external HTTP/3 client smoke results from repository
contract tests. A successful GET marker is not evidence of WebTransport or
full RFC interoperability; record only the scenario that actually ran.

Known backend distinction:

- `http3-backend-h3` uses the upstream `h3` crate stack.
- `http3-backend-qpx` uses the QPX-owned HTTP/3 implementation; these GET
  checks do not establish current-draft WebTransport support or interoperability.

When investigating failures, capture qlog/packet traces where available and
record which backend was active.

## External HTTP/3 GET smoke

The default CI workflow's `external_h3_interop` matrix builds one backend per
job across `h3` and `qpx`, with five clients (2 x 5 checks total).
`scripts/h3-interop/external-client.sh` requires each client to receive the
expected marker from one `GET /`. The historical Chromium checks on SHA
`47b1157` forced QUIC but did not assert the negotiated protocol: that fixture
also served TCP on the same port,
so those marker passes alone do not establish HTTP/3. The updated fixture
separates TCP (`18444`) from HTTP/3 UDP (`18443`) and the smoke asserts that
TCP to the test port is unavailable; a passing run of that updated check
therefore establishes an H3 GET. No external check exercises extended CONNECT,
uploads, or WebTransport. Certificate verification is client-specific:
quiche disables it, while Chromium uses a test-certificate SPKI exception;
these checks do not establish uniform TLS-authentication behavior. The
non-Chromium checks below passed on published SHA
`47b115708209e15713a1a6c1103cc02b40e36dae` on 2026-11-30; the two updated
Chromium checks passed on published SHA
`491e368e53306e465aa9d0f073b485efd2e1bd6a` on 2026-12-01. The command column
names each exact CI check.

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | HTTP/3 GET | aioquic | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, aioquic)` |
| h3 | HTTP/3 GET | curl | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, curl)` |
| h3 | HTTP/3 GET | ngtcp2 | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, ngtcp2)` |
| h3 | HTTP/3 GET | quiche | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, quiche)` |
| h3 | HTTP/3 GET | Chromium | pass | no | one GET only; no extended CONNECT or WebTransport | 491e368 | 2026-12-01 | `ci / external H3 (h3, chromium)` |
| qpx_h3 | HTTP/3 GET | aioquic | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, aioquic)` |
| qpx_h3 | HTTP/3 GET | curl | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, curl)` |
| qpx_h3 | HTTP/3 GET | ngtcp2 | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, ngtcp2)` |
| qpx_h3 | HTTP/3 GET | quiche | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, quiche)` |
| qpx_h3 | HTTP/3 GET | Chromium | pass | no | one GET only; no extended CONNECT or WebTransport | 491e368 | 2026-12-01 | `ci / external H3 (qpx, chromium)` |

The updated Chromium rows record only a single H3 GET; they do not exercise
a browser WebTransport scenario, so no browser WebTransport interoperability
is claimed:

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | Chromium WebTransport | Chromium | pending | no | no external WebTransport scenario is configured | pending | pending | none |
| qpx_h3 | Chromium WebTransport | Chromium | pending | no | no external WebTransport scenario is configured | pending | pending | none |

## Repository test-suite and targeted protocol coverage

`scripts/h3-interop/run.sh all` runs one repository integration suite per row
(`h3_streaming_e2e suite`, `forward_e2e suite`, `reverse_h3_e2e suite`) for each
selected backend and writes the matrix JSON with the tested commit and time.
The qpx-only CI perf audit (`perf audit (qpx-only)`) runs this matrix and
publishes `target/perf/qpx-h3-interop-matrix.json` in artifact
`qpx-perf-audit-jsonl-qpx`. Each row is a suite-level result, not a protocol
claim: the scenario names the Cargo integration suite that passed as a whole,
with feature-gated tests varying by backend. Suite rows are distinct from the
external-client smoke rows above and from the targeted protocol rows below; a
suite pass does not identify any single protocol path and is not
external-interoperability evidence. The qpx non-WebSocket rows below record
separate targeted local E2E runs, not external interoperability. The existing
qpx smoke and advanced-transport performance test use `:protocol=websocket`
and WebSocket metadata on a direct route; they do not evidence a generic token
or the chained sample route. The table uses `pass/fail`; the generated JSON
field is `pass_fail`.

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | gRPC over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-h3,tls-rustls grpc` |
| h3 | SSE over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-h3,tls-rustls sse` |
| h3 | CONNECT-UDP | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls connect_udp` |
| h3 | MASQUE | repository e2e | pending | no | URI-template coverage shares CONNECT-UDP path | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls masque` |
| h3 | generic extended CONNECT | none | pending | no | `h3` 0.0.8 rejects unrecognized `:protocol` tokens before generic relay; no standard-backend generic H3 E2E is available | pending | pending | none until upstream token support |
| h3 | trailers over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test reverse_h3_e2e --features http3-backend-h3,tls-rustls trailers` |
| qpx_h3 | gRPC over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-qpx,tls-rustls grpc` |
| qpx_h3 | SSE over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-qpx,tls-rustls sse` |
| qpx_h3 | CONNECT-UDP | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-qpx,tls-rustls connect_udp` |
| qpx_h3 | MASQUE | repository e2e | pending | no | URI-template coverage shares CONNECT-UDP path | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-qpx,tls-rustls masque` |
| qpx_h3 | WebSocket extended CONNECT (direct route) | repository e2e and perf smoke | pending | no | `:protocol=websocket` with WebSocket metadata; direct route only; no generic-token or chained-route evidence; suite-level matrix artifact is aggregate and does not identify this path individually | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-qpx,mitm forward_h3_qpx_extended_connect_websocket_smoke`; `cargo test -p qpxd --release --test advanced_transport_perf --locked --features http3-backend-qpx,mitm -- --nocapture --test-threads=1` |
| qpx_h3 | non-WebSocket extended CONNECT (direct route) | repository e2e | pass | no | local loopback qpx-h3 upstream verifies token, authority, path and echoed bytes; no external interoperability; suite-level matrix artifact is aggregate and does not identify this path individually | 3d1cca19 | 2026-12-11 | `cargo test -p qpxd --test forward_e2e --locked --offline --features http3-backend-qpx,mitm,auth-basic forward_h3_qpx_non_websocket_extended_connect -- --nocapture --test-threads=1` |
| qpx_h3 | non-WebSocket extended CONNECT (chained route) | repository e2e | pass | no | local qpx-h3 upstream substitutes for the sample's external gateway; host, Capsule-Protocol and local-auth routing are exercised; no external interoperability; suite-level matrix artifact is aggregate and does not identify this path individually | 3d1cca19 | 2026-12-11 | `cargo test -p qpxd --test forward_e2e --locked --offline --features http3-backend-qpx,mitm,auth-basic forward_h3_qpx_non_websocket_extended_connect -- --nocapture --test-threads=1` |
| qpx_h3 | trailers over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test reverse_h3_e2e --features http3-backend-qpx,tls-rustls trailers` |

Use `scripts/h3-interop/run.sh` to write `target/interop/qpx-h3-matrix.json`
locally (`QPX_H3_INTEROP_JSON` overrides the output path). The qpx-only perf
audit sets `QPX_H3_INTEROP_JSON` to `target/perf/qpx-h3-interop-matrix.json`
and publishes it in artifact `qpx-perf-audit-jsonl-qpx`.
Set `QPX_H3_INTEROP_BACKENDS` to `h3`, `qpx_h3`, or both to select backend
rows. If `QPX_QLOG_DIR` is set, qlog paths are recorded when the underlying run
produces them.
