# qpx-h3 Interop

This guide separates external HTTP/3 GET-smoke coverage from repository
test suites and targeted protocol tests. A successful GET marker proves only
that smoke scenario; it does not demonstrate full RFC interoperability.

HTTP/3 is served by the QPX-owned `qpx-h3` implementation; these GET checks
do not establish full RFC interoperability.

Priority scheduling uses initial RFC 9218 Priority urgency (`u`, default 3)
to select among already-accepted requests waiting for a free processing slot.
It ignores `i`, keeps FIFO within each urgency, and serves a continuously
waiting urgency within 15 admissions: eight bypasses make it eligible, with at
most seven competing urgency buckets served first. It does not schedule on
`PRIORITY_UPDATE` and does not prioritize HTTP/2. Active HTTP/3 responses share
service equally by default; [strict initial urgency](../config/README.md#http3-response-priority)
is opt-in. Admission bounds do not guarantee response progress in strict mode.

When investigating failures, capture qlog/packet traces where available.

## External HTTP/3 GET smoke

The [`ci` workflow](../.github/workflows/ci.yml) defines the
`external_h3_interop` matrix with one job per H3-capable client: `aioquic`,
`curl`, `ngtcp2`, `quiche`, and Chromium. The check names use the form
`ci / external H3 (aioquic)`, substituting the client. For outcomes, inspect
the run for the tested commit in the [CI workflow runs](https://github.com/t-koba/qpx/actions/workflows/ci.yml);
this guide records coverage rather than dated pass/fail results.

Each job builds qpxd and runs `scripts/h3-interop/external-client.sh` with one
H3-capable client. It requests `GET /` and requires the expected
response marker. The fixture keeps TCP on port `18444` and HTTP/3/QUIC on
UDP port `18443`, then the smoke fails if the HTTP/3 port accepts TCP, so a marker
cannot be explained by a TCP fallback. This is one GET only: no uploads or
extended CONNECT are exercised. These checks do not claim general external
interoperability.

TLS setup is client-specific: aioquic and curl are passed the generated test
certificate; Chromium uses an SPKI exception; quiche runs with `--no-verify`;
and the ngtcp2 invocation supplies no explicit fixture-CA argument. These
different paths do not demonstrate uniform certificate-validation behavior.
When investigating failures, capture qlog/packet traces where available.

## Repository test-suite and targeted protocol coverage

`scripts/h3-interop/run.sh all` runs one repository integration suite per
matrix row: `h3_streaming_e2e`, `forward_e2e`, and `reverse_h3_e2e`. The
`ci / perf audit (qpx-only)` job runs this matrix and publishes
`target/perf/qpx-h3-interop-matrix.json` in artifact
`qpx-perf-audit-jsonl-qpx`. Its rows are suite-level results, not individual
protocol claims. The external-client GET smoke above, the repository suites,
and focused tests are separate evidence; none implies general HTTP/3
interoperability.

Focused local commands available in these suites include:

| coverage | command | boundary |
| --- | --- | --- |
| gRPC over HTTP/3 | `cargo test -p qpxd --test h3_streaming_e2e --features http3 grpc` | local repository tests only |
| CONNECT-UDP and its MASQUE URI-template path | `cargo test -p qpxd --test forward_e2e --features http3 connect_udp` | local repository tests only |
| WebSocket extended CONNECT | `cargo test -p qpxd --test forward_e2e --features http3,mitm forward_h3_qpx_extended_connect_websocket_smoke` | direct route; WebSocket token and metadata only |
| Non-WebSocket extended CONNECT | `cargo test -p qpxd --test forward_e2e --features http3,mitm,auth-basic forward_h3_qpx_non_websocket_extended_connect` | direct and chained routes with a local qpx-h3 upstream; not external interoperability |

Test outcomes and tested revisions belong to the corresponding workflow run
and artifacts; this guide records coverage, not dated pass/fail results. A
suite-level matrix row does not identify which individual protocol cases
passed. On success, the matrix contains all selected completed suite rows. On
the first suite failure, `run.sh` writes completed rows plus a failure row
with its numeric `exit_status` and any event-bearing qlog paths from that
invocation, then exits with the suite's status without running later suites.
The output file is removed at run start, so a failed run cannot leave an older
matrix looking current; suites not run are omitted. The generated JSON field
is `pass_fail`.

The existing WebSocket smoke and advanced-transport performance test use
`:protocol=websocket` and WebSocket metadata on a direct route; they do not
evidence a generic token or the chained sample route.

Use `scripts/h3-interop/run.sh` to write `target/interop/qpx-h3-matrix.json`
locally (`QPX_H3_INTEROP_JSON` overrides the output path). The qpx-only perf
audit sets `QPX_H3_INTEROP_JSON` to `target/perf/qpx-h3-interop-matrix.json`,
sets `QPX_QLOG_DIR` to `target/perf/qlog`, and publishes the matrix JSON plus
the `target/perf/qlog/**` subtree in artifact `qpx-perf-audit-jsonl-qpx`.
Performance benchmark steps (`perf_smoke`, `advanced_transport_perf`,
criterion) never enable qlog.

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
(`run.XXXXXX`) under the canonical base for every scenario invocation, never
removing or overwriting caller files. That new directory is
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
