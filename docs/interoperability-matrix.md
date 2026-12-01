# Interoperability Matrix

This file is the protocol and performance baseline for the current non-compatible config redesign.

Acceptance is based on:

- standards-driven interoperability
- use-case preservation
- release benchmark non-regression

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
- generic HTTP/3 extended CONNECT
- CONNECT-UDP / MASQUE relay
- forward / reverse / transparent / MITM HTTP response-stage policy

RPC lanes:

- gRPC unary
- gRPC streaming
- Connect unary/streaming
- gRPC-Web unary/streaming

## Legacy WebTransport

The retained `qpx-h3` relay is legacy draft-05 only. It sends and parses the
legacy `ENABLE_WEBTRANSPORT` (`0x2b603742`) and `WEBTRANSPORT_MAX_SESSIONS`
(`0x2b603743`) SETTINGS identifiers. Current-draft negotiation, `RESET_STREAM_AT` final-size handling, and the
required flow-control capsules are not implemented.
Repository end-to-end tests cover the legacy path only and do not establish
browser interoperability. See [external client coverage](qpx-h3-interop.md).

## Release benchmark lanes

The release benchmark gate should continue to measure, at minimum:

- forward CONNECT
- reverse upstream HTTP/1
- reverse local response
- reverse HTTP/3 terminate
- reverse HTTP/3 passthrough
- CONNECT-UDP
- generic HTTP/3 extended CONNECT
- legacy draft-05 WebTransport relay (internal performance regression only)
- gRPC unary
- gRPC streaming

These are the current throughput / p95 lanes implemented in:

- `qpxd/tests/perf_smoke.rs`
- `qpxd/tests/advanced_transport_perf.rs`

and enforced on the self-hosted reference host in the `release` workflow.

## Release-mode RPC smoke lanes

The release workflow also reruns these higher-value protocol-correctness checks on the same reference host:

- RPC-aware trailer/local-response correctness (`gRPC`, `gRPC-Web`)

## Current always-on smoke coverage

The repo already keeps these lower-cost regression lanes live in CI/local validation:

- `qpxd/tests/perf_smoke.rs`
- `scripts/e2e-control-plane.sh`
- `scripts/e2e-control-plane.ps1`
- `scripts/e2e-control-plane-soak.sh`
- `scripts/check-config-samples.sh`
- `scripts/e2e-config-samples.sh`

These smoke lanes are early warning only in regular CI. Release acceptance is enforced separately on the self-hosted reference host through the `release` workflow's `benchmark_gate` job, which reruns the release-mode benchmark lanes before packaging artifacts.
