# Crate Boundaries

qpx is a Rust workspace. Crate boundaries make ownership and dependency
direction explicit; they are not targets for source-line counts or cosmetic
code movement.

## Current Decision

`qpx-http` and `qpxd-cache` are existing workspace crates. `qpx-http` owns
reusable HTTP runtime primitives, including body channels and spooling,
protocol helpers, sharding, and TLS glue. `qpxd-cache` owns the RFC 9111 cache
implementation and storage backends. `qpxd` consumes both: it owns request-path
cache orchestration and policy integration, runtime assembly, listeners,
ingress-specific forwarding and reverse state machines, transparent proxying,
the HTTP/3 broker, and upstream clients.

Other workspace ownership is split by concern: `qpx-core` owns shared
configuration, validation, policy/matcher types, and low-level protocol
utilities, plus `dial.rs`, the shared RFC 8305 staggered TCP dialer
(feature `dial`) — the one network-I/O utility qpx-core owns, because
qpxd, qpxf and qpxd-cache all open outbound TCP connections and must
share a single implementation; `qpx-h3` owns qpx's HTTP/3 transport implementation; `qpx-auth`,
`qpx-acme`, `qpx-observability`, `qpx-webdav`, `qpx-wasm`, `qpxf`, `qpxr`, and
`qpxc` own auth, certificate, telemetry, WebDAV, WASM, execution,
capture-reader, and capture-client concerns. `xtask` owns repository structure
gates and advisory size reporting.

The root `Cargo.toml` defines workspace membership. Each crate manifest is the
source of truth for dependency direction; `cargo xtask structure` checks the
configured structural rules.

## Split Criteria

Any additional extraction must satisfy all of the following:

- no feature loss;
- no default hot-path performance regression;
- Cargo-enforced dependency direction stronger than the existing module gate;
- extract only acyclic boundaries;
- keep qpxd as wiring for CLI, runtime assembly, and process lifecycle, while
  retaining mode-specific request state machines in the daemon;
- targeted tests and structural gates preserve the affected protocol and
  ownership invariants.

A boundary must carry a real invariant or enable reuse without facade or
compatibility layers. Keep mode-specific orchestration in `qpxd`, and simplify
the code a split touches rather than retaining parallel implementations.

## Non Goals

Do not create a crate solely to reduce a file or crate's size, satisfy an
arbitrary LOC target, or hide duplicated logic. In particular, do not split qpxd solely to move LOC. File and workspace size reports are advisory, not pass/fail gates.
