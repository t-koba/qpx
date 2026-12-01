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
also served TCP on the same port, so those marker passes alone do not establish
HTTP/3. The updated fixture separates TCP (`18444`) from HTTP/3 UDP (`18443`)
and the smoke asserts that TCP to the test port is unavailable; a passing run
of that updated check therefore establishes an H3 GET. No external check exercises
extended CONNECT, uploads, or WebTransport. Certificate verification is
client-specific: quiche disables it, while Chromium uses a test-certificate
SPKI exception; these checks do not establish uniform TLS-authentication
behavior. The exact checks below passed on published SHA
`47b115708209e15713a1a6c1103cc02b40e36dae` on 2026-11-30; the command column
names each exact CI check.

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | HTTP/3 GET | aioquic | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, aioquic)` |
| h3 | HTTP/3 GET | curl | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, curl)` |
| h3 | HTTP/3 GET | ngtcp2 | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, ngtcp2)` |
| h3 | HTTP/3 GET | quiche | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (h3, quiche)` |
| h3 | GET marker (QUIC requested; transport unasserted) | Chromium | pass | no | historical marker-only result; H3 not established; no WebTransport | 47b1157 | 2026-11-30 | `ci / external H3 (h3, chromium)` |
| qpx_h3 | HTTP/3 GET | aioquic | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, aioquic)` |
| qpx_h3 | HTTP/3 GET | curl | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, curl)` |
| qpx_h3 | HTTP/3 GET | ngtcp2 | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, ngtcp2)` |
| qpx_h3 | HTTP/3 GET | quiche | pass | no | one GET response marker only | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, quiche)` |
| qpx_h3 | GET marker (QUIC requested; transport unasserted) | Chromium | pass | no | historical marker-only result; H3 not established; no WebTransport | 47b1157 | 2026-11-30 | `ci / external H3 (qpx, chromium)` |

The updated Chromium jobs exercise only a single H3 GET; the historical rows
above remain marker-only. They do not run a browser WebTransport scenario, so no
browser WebTransport interoperability is claimed:

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | Chromium WebTransport | Chromium | pending | no | no external WebTransport scenario is configured | pending | pending | none |
| qpx_h3 | Chromium WebTransport | Chromium | pending | no | no external WebTransport scenario is configured | pending | pending | none |

## Repository contract coverage

`scripts/h3-interop/run.sh` runs repository-level suites for each selected
backend and writes `target/interop/qpx-h3-matrix.json` with the tested commit and
time. This opt-in matrix runner is distinct from the default external-client CI
job. The broad `ci / HTTP RFC workspace all-features` check passed on the
revision above, but its aggregate result is not a per-backend matrix record;
these rows remain pending until the runner records that evidence. The table
uses `pass/fail`; the generated JSON field is `pass_fail`.

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | gRPC over H3 | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-h3,tls-rustls grpc` |
| h3 | SSE over H3 | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-h3,tls-rustls sse` |
| h3 | CONNECT-UDP | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls connect_udp` |
| h3 | MASQUE | repository e2e | pending | no | URI-template coverage shares CONNECT-UDP path | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls masque` |
| h3 | generic extended CONNECT | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls extended` |
| h3 | trailers over H3 | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test reverse_h3_e2e --features http3-backend-h3,tls-rustls trailers` |
| qpx_h3 | gRPC over H3 | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-qpx,tls-rustls grpc` |
| qpx_h3 | SSE over H3 | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-qpx,tls-rustls sse` |
| qpx_h3 | CONNECT-UDP | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-qpx,tls-rustls connect_udp` |
| qpx_h3 | MASQUE | repository e2e | pending | no | URI-template coverage shares CONNECT-UDP path | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-qpx,tls-rustls masque` |
| qpx_h3 | generic extended CONNECT | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-qpx,tls-rustls extended` |
| qpx_h3 | trailers over H3 | repository e2e | pending | no | no per-backend matrix record | pending | pending | `cargo test -p qpxd --test reverse_h3_e2e --features http3-backend-qpx,tls-rustls trailers` |

Use `scripts/h3-interop/run.sh` to write `target/interop/qpx-h3-matrix.json`.
Set `QPX_H3_INTEROP_BACKENDS` to `h3`, `qpx_h3`, or both to select backend
rows. If `QPX_QLOG_DIR` is set, qlog paths are recorded when the underlying run
produces them.
