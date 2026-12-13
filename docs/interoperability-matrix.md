# Interoperability Matrix

This file is the protocol and performance baseline for the current non-compatible config redesign.

Acceptance is based on:

- standards-driven interoperability
- use-case preservation
- CI performance regression checks

Not on internal behavioral equivalence with earlier config shapes.

## Protocol lanes

HTTP substrate:

- HTTP/1.1 proxy semantics, including `CONNECT`
- HTTP/2 downstream proxying, including RFC 8441 extended CONNECT on the supported forward path. Both classic and extended CONNECT requests must omit `Content-Length`; qpx rejects a declared length before tunnel handoff because the H2 transport counts subsequent tunnel DATA against it. This tunnel-specific restriction is separate from ordinary H2 request/response body-length validation, which remains enforced as before.
- HTTP/3 per RFC 9114
- QPACK per RFC 9204
- HTTP Datagrams / Capsules per RFC 9297
- CONNECT-UDP per RFC 9298

QPX product lanes:

- reverse HTTP/3 terminate
- reverse HTTP/3 passthrough
- generic HTTP/3 extended CONNECT (both backends)
- CONNECT-UDP / MASQUE relay
- forward / reverse / transparent / MITM HTTP response-stage policy

Generic non-WebTransport extended-CONNECT relay is provided by both
backends. The default `http3-backend-h3` uses upstream `h3` 0.0.9, whose
parser recognizes registered tokens such as RFC 9220 `websocket` (relayed
generically, without qpx-specific token validation) and still rejects
unrecognized `:protocol` tokens before the generic relay; which tokens a
backend recognizes is a property of its parser version, not of the
configuration. Packaged `x86_64-unknown-linux-gnu` release binaries are
built with `http3-backend-qpx` instead.

RPC lanes:

- gRPC unary
- gRPC streaming
- Connect unary/streaming
- gRPC-Web unary/streaming

## CONNECT-TCP (draft-18)

The opt-in CONNECT-TCP relay is an implementation of the capsule-based path
described by `draft-ietf-httpbis-connect-tcp-18`. One root `connect_tcp`
setting holds the shared policy for HTTP/2 extended CONNECT and, on
`http3-backend-qpx` builds, HTTP/3 extended CONNECT. The optional
`http3.connect_tcp_enabled` flag selects only the HTTP/3 transport: absent
(default) is automatic — HTTP/2 CONNECT-TCP plus ordinary HTTP/3 on either
backend, with HTTP/3 CONNECT-TCP served on the qpx backend; `false` disables
only HTTP/3 CONNECT-TCP; `true` explicitly requests it and requires
`http3.enabled`, root `connect_tcp.enabled`, and the qpx backend. The
implementation uses `DATA` (`0x08`) and `FINAL_DATA` (`0x09`) capsules and is
disabled by default under `connect_tcp.enabled`; built-in local
authentication uses `Authorization` with `401` and `WWW-Authenticate`, not
proxy-auth headers or `407` (draft-18, Section 3.4.2). See the README for the
config example and URI target forms.

Repository end-to-end tests verify a TCP echo over HTTP/2 (request
DATA/FINAL_DATA, response capsules, both TCP half-closes, malformed-capsule
`CONNECT_ERROR` resets) and over the HTTP/3 qpx backend (request
DATA/FINAL_DATA, response capsules, both TCP half-closes).

## Legacy WebTransport

The retained `qpx-h3` relay is legacy draft-05 only. It sends and parses the
legacy `ENABLE_WEBTRANSPORT` (`0x2b603742`) and `WEBTRANSPORT_MAX_SESSIONS`
(`0x2b603743`) SETTINGS identifiers. Current-draft negotiation, `RESET_STREAM_AT` final-size handling, and the
required flow-control capsules are not implemented.
Repository end-to-end tests cover the legacy path only and do not establish
browser interoperability. See [external client coverage](qpx-h3-interop.md).

## CI performance audit lanes

The current throughput / p95 lanes include:

- forward CONNECT
- reverse upstream HTTP/1
- reverse local response
- reverse HTTP/3 terminate
- reverse HTTP/3 passthrough
- CONNECT-UDP
- generic HTTP/3 extended CONNECT (qpx backend only)
- legacy draft-05 WebTransport relay (internal performance regression only)
- gRPC unary
- gRPC streaming

These lanes are implemented in:

- `qpxd/tests/perf_smoke.rs`
- `qpxd/tests/advanced_transport_perf.rs`

The `ci` workflow runs the audits in its three `perf audit (...)` jobs on
`ubuntu-latest`. The jobs check runner capacity with
`scripts/check-perf-runner.sh` and fail when benchmark evaluations fail. These
are CI regression checks, not a release-time benchmark gate; the workflows do
not configure a self-hosted reference host.

## Other CI smoke coverage

The CI workspace, performance-audit, and end-to-end jobs run the existing
RPC/trailer and local-response checks. The repo also keeps these smoke lanes
in CI or local validation:

- `qpxd/tests/perf_smoke.rs`
- `scripts/e2e-control-plane.sh`
- `scripts/e2e-control-plane.ps1`
- `scripts/e2e-control-plane-soak.sh`
- `scripts/check-config-samples.sh`
- `scripts/e2e-config-samples.sh`

The release workflow does not rerun these suites on a separate host.

## Release workflow

`.github/workflows/release-preflight.yml` is the reusable-only five-target
archive and first-run smoke matrix used by CI. A non-tag `workflow_dispatch` of
the existing `.github/workflows/release.yml` calls that matrix with Rust 1.97,
stages all five archive/checksum pairs, and runs four target-native smokes plus a
native ARM64 smoke of the exact staged AArch64 archive. This path establishes
archive health only; it does not run the HTTP RFC release gate, publish, attest,
or make a build eligible for release.

For tag-triggered releases, `.github/workflows/release.yml` waits for the
`HTTP RFC compliance release gate` check on the exact tag commit to succeed
before building and packaging artifacts for the target matrix.
`.github/workflows/ci.yml` produces that gate by requiring its configured
test, performance-audit, and release-preflight jobs. The release workflow
does not run the performance lanes or a `benchmark_gate` job. After packaging,
it downloads each exact staged tag artifact and runs the first-run proxy smoke on
its native runner (including the separate Linux ARM64 runner). The tag-only
publisher waits for all five smokes, verifies the complete staged asset set,
then attests and publishes it once.
