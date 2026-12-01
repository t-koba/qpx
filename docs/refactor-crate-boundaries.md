# Crate Boundaries

qpx is a Rust workspace. Crate boundaries make ownership and dependency
direction explicit; they are not targets for source-line counts or cosmetic
code movement.

## Current Ownership

- `qpx-core` owns shared configuration, validation, policy/matcher types, and
  low-level protocol utilities.
- `qpx-http` owns reusable HTTP runtime primitives such as body channels and
  spooling, protocol helpers, sharding, and TLS glue. It is independent of the
  daemon.
- `qpxd-cache` owns the RFC 9111 cache implementation and storage backends.
  `qpxd` owns request-path cache orchestration and policy integration.
- `qpx-h3` owns qpx's HTTP/3 transport implementation.
- `qpxd` owns runtime assembly, listeners, ingress-specific forwarding and
  reverse state machines, transparent proxying, the HTTP/3 broker, and upstream
  clients.
- `qpx-auth`, `qpx-acme`, `qpx-observability`, `qpx-webdav`, `qpx-wasm`,
  `qpxf`, `qpxr`, and `qpxc` own their respective auth, certificate,
  telemetry, WebDAV, WASM, execution, capture-reader, and capture-client
  concerns.
- `xtask` owns repository structure gates and advisory size reporting.

The root `Cargo.toml` defines workspace membership. Each crate manifest is the
source of truth for dependency direction; `cargo xtask structure` checks the
configured structural rules.

## Future Changes

Extract additional code only when a stable, acyclic boundary carries a real
invariant or enables reuse without adding facade or compatibility layers. Keep
mode-specific request state machines and runtime wiring in `qpxd`. A split must
preserve behavior and default hot-path performance, with targeted tests covering
the affected protocol and ownership boundary.

Do not create a crate solely to reduce a file or crate's size, to satisfy an
arbitrary LOC target, or to hide duplicated logic. When a boundary is justified,
simplify the code it touches and remove the old duplicate rather than retaining
parallel implementations.
