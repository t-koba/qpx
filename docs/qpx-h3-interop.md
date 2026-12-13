# qpx-h3 Interop

This guide separates external HTTP/3 GET-smoke coverage from repository
test suites and targeted protocol tests. A successful GET marker proves only
that smoke scenario; it does not demonstrate WebTransport or full RFC
interoperability.

Known backend distinction:

- `http3-backend-h3` uses the upstream `h3` crate stack.
- `http3-backend-qpx` uses the QPX-owned HTTP/3 implementation; these GET
  checks do not establish current-draft WebTransport support or interoperability.

Priority scheduling: both backends use initial RFC 9218 Priority urgency
(`u`, default 3) to select among already-accepted requests waiting for a free
processing slot. `http3-backend-h3` prefers non-incremental requests among equal
urgencies but has no starvation bound; `http3-backend-qpx` ignores `i`, keeps
FIFO within each urgency, and serves a continuously waiting urgency within 15
admissions: eight bypasses make it eligible, with at most seven competing
urgency buckets served first. The qpx backend classifies HTTP/3 stream types
before waiting for request-decode admission and routes associated WebTransport
bidi streams directly to their session; these are not ordinary request
admissions. Neither backend schedules on `PRIORITY_UPDATE` or prioritizes
HTTP/2. Active HTTP/3 responses share service equally by default; only the
qpx backend offers [strict initial urgency](../config/README.md#http3-response-priority).
Admission bounds do not guarantee response progress in strict mode.

When investigating failures, capture qlog/packet traces where available and
record which backend was active.

## External HTTP/3 GET smoke

The [`ci` workflow](../.github/workflows/ci.yml) defines the
`external_h3_interop` matrix with one job per backend/client pair: `h3` and
`qpx`, each with `aioquic`, `curl`, `ngtcp2`, `quiche`, and Chromium. The
check names use the form `ci / external H3 (h3, aioquic)`, substituting the
selected backend and client. For outcomes, inspect the run for the tested
commit in the [CI workflow runs](https://github.com/t-koba/qpx/actions/workflows/ci.yml);
this guide records coverage rather than dated pass/fail results.

Each job builds one backend and runs `scripts/h3-interop/external-client.sh`
with one H3-capable client. It requests `GET /` and requires the expected
response marker. The fixture keeps TCP on port `18444` and HTTP/3/QUIC on
UDP port `18443`, then the smoke fails if the HTTP/3 port accepts TCP, so a marker
cannot be explained by a TCP fallback. This is one GET only: no uploads or
extended CONNECT are exercised. No external WebTransport scenario is
configured, and these checks do not claim browser WebTransport or general
external interoperability.

TLS setup is client-specific: aioquic and curl are passed the generated test
certificate; Chromium uses an SPKI exception; quiche runs with `--no-verify`;
and the ngtcp2 invocation supplies no explicit fixture-CA argument. These
different paths do not demonstrate uniform certificate-validation behavior.
When investigating failures, capture qlog/packet traces where available and
record which backend was active.

## Repository test-suite and targeted protocol coverage

`scripts/h3-interop/run.sh all` runs one repository integration suite per row
(`h3_streaming_e2e suite`, `forward_e2e suite`, `reverse_h3_e2e suite`) for each
selected backend and writes the matrix JSON with the tested commit and time.
The `ci / perf audit (qpx-only)` job runs this matrix and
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

On success, the matrix contains all selected completed suite rows. On the first
suite failure, `run.sh` writes the completed rows plus a failure row with its
numeric `exit_status` and any event-bearing qlog paths from that invocation,
then exits with the suite's status without running later suites. The output
file is removed at run start, so a failed run cannot leave an older matrix
looking current; suites not run are omitted.

| backend | scenario | peer/client | pass/fail | qlog_available | known_limitation | tested_commit | tested_at | command_or_test |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| h3 | gRPC over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-h3,tls-rustls grpc` |
| h3 | SSE over H3 | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test h3_streaming_e2e --features http3-backend-h3,tls-rustls sse` |
| h3 | CONNECT-UDP | repository e2e | pending | no | pending targeted result; suite artifact is aggregate | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls connect_udp` |
| h3 | MASQUE | repository e2e | pending | no | URI-template coverage shares CONNECT-UDP path | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls masque` |
| h3 | generic extended CONNECT | repository e2e | pending | no | upstream `h3` 0.0.9 recognizes registered tokens such as RFC 9220 `websocket`; qpx relays them through its generic extended-CONNECT handler without qpx-specific token validation, while unrecognized tokens remain rejected by the h3 parser. The repository smoke test does not establish external WebSocket interoperability. Packaged `x86_64-unknown-linux-gnu` binaries use `http3-backend-qpx` instead. | pending | pending | `cargo test -p qpxd --test forward_e2e --features http3-backend-h3,tls-rustls,mitm forward_h3_standard_extended_connect_websocket_smoke` |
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
audit sets `QPX_H3_INTEROP_JSON` to `target/perf/qpx-h3-interop-matrix.json`,
sets `QPX_QLOG_DIR` to `target/perf/qlog`, and publishes the matrix JSON plus
the `target/perf/qlog/**` subtree in artifact `qpx-perf-audit-jsonl-qpx`.
Performance benchmark steps (`perf_smoke`, `advanced_transport_perf`,
criterion) never enable qlog.
Set `QPX_H3_INTEROP_BACKENDS` to `h3`, `qpx_h3`, or both to select backend
rows.

### Repository-suite qlog capture (opt-in)

Without `QPX_QLOG_DIR`, the generated matrix reports `qlog_available` as
`"no"` and `qlog_paths` as `[]`; no preexisting files are reported. The
qpx-only CI matrix opts in for its repository-suite run, while local runs
remain opt-in. Proxy-side QUIC qlog is recorded only when both opt-ins are
present:

- the `qpxd` build enables the `http3-qlog` cargo feature (which enables
  `quinn/qlog` and implies the HTTP/3 dependency, and is never in `default`),
  and
- the caller sets a nonempty `QPX_QLOG_DIR` base directory.

`run.sh` implements this by creating a fresh unique `mktemp -d` subdirectory
(`run.XXXXXX`) under the canonical base for every backend/scenario
invocation, never removing or overwriting caller files. That new directory is
passed as an environment assignment (`QPX_QLOG_DIR=...`) to that row's cargo
invocation (with `,http3-qlog` appended to the feature list), never
interpolated into `command_or_test`; only `*.sqlog` files containing a valid
JSON-SEQ event record (numeric `time`, string `name`, and `data`) are reported.
`qlog_paths` holds those paths relative to the configured base (never absolute,
e.g. `run.XXXXXX/qpx-h3-*.sqlog`), and `qlog_available` is `"yes"` iff at
least one such event record exists. Quinn writes a JSON-SEQ header when a
server configuration is built, before any connection; header-only files are
therefore deliberately ignored. Files seeded at the base top level (or from
other rows) are never attributed to a row, and empty files are ignored. The
qpx-only artifact retains the raw qlog subtree, so it may contain header-only
files that are intentionally absent from matrix paths.

What the harness captures is proxy-side only: each `qpxd` server QUIC
transport attaches one uniquely named (`create_new`) `.sqlog` file through
Quinn's `QlogConfig` when the feature and directory are present. If Quinn
stream initialization fails after creating the file, `qpxd` removes that
empty/partial file best-effort so it is not reported. Qlog open or write
failures only warn with path-free messages; proxy traffic behavior is
unchanged.
It does not capture client-side qlogs from repository test clients or the
external clients (aioquic, curl, ngtcp2, quiche, Chromium), raw packet
captures (for example pcap), or Chromium netlogs. Those require separate
manual tooling (such as client qlog flags, `tcpdump`, or Chromium netlog);
their files are never reflected in generated `qlog_paths`. Investigate
failures with manual traces as needed, but do not confuse manual artifacts
with matrix reporting.
