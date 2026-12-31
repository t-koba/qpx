# Operations

This page collects operational details that are useful after the first local
run: reload behavior, binary upgrade, runtime tuning, capture safety, and
security QA coverage.

## Hot Reload

`qpxd` watches every configured `--config` file, all resolved `include` targets,
and any `named_sets[].file` inputs. Compatible changes rebuild the in-memory
runtime state in place. Listener/reverse bind-shape or acceptor startup changes
trigger an in-process restart of the listener/reverse server set rather than a
full daemon restart.

For all three inputs, `qpxd` follows atomic swaps of file and directory symlinks.
If the new target is missing, restoring it triggers another reload. If an
intermediate link cannot be watched, `qpxd` logs a warning and still watches
the configured entry and resolved target.

Whenever a reload discovers new config paths, `qpxd` refreshes watches and
reads again before accepting or rejecting the configuration.
A rejected reload leaves the last good configuration active. Alongside its
sources, `qpxd` watches config paths reached by the latest failed attempt.
For example, if `current/root.yaml` includes `edge.yaml` and `current` switches
to a new directory, creating or fixing `edge.yaml` there retries the reload.
A successful reload replaces both watch lists with the new active sources.

To publish related YAML files together, put them in an immutable directory
and use one `--config current/root.yaml` with `include: [edge.yaml]`.
Atomically switch the `current` symlink and keep the old directory intact
until the reload completes. Relative includes resolve from the real parent
of the including file, so ordinary siblings stay in the same generation.
Multiple `--config` paths resolve independently and can mix generations
if `current` changes between reads. Absolute includes and independently
rotated symlinks likewise do not share a snapshot.

Reload is file-watch based. `qpxd` does not use `SIGHUP` as a reload signal.
`SIGUSR2` is reserved for binary upgrade and has nginx/HAProxy-like handoff
semantics for sockets, not configuration reload semantics.

Restart is required for:

- `state_dir`
- `system_log`, `access_log`, `audit_log`
- `acme`, `otel`, `metrics`
- `identity.metrics_prefix`
- `runtime.worker_threads`
- `runtime.max_blocking_threads`

In-process listener/server-set restart is used for:

- `runtime.acceptor_tasks_per_listener`
- `runtime.reuse_port`
- `runtime.tcp_backlog`
- listener names, listen addresses, mode, XDP, and HTTP/3 startup settings
- reverse names, listen addresses, TLS, and HTTP/3 startup settings

Existing accepted TCP connections continue draining on the old runtime
generation while replacement listeners start with the new config.
Long-lived application streams such as SSE, gRPC, gRPC-Web, and WebSocket are
not forcibly drained by in-place reload. They continue on their accepted
connection and observe the runtime state attached to that generation.

## Normal termination

On Unix, send `SIGTERM` to stop qpxd normally. It closes TCP and HTTP/3
acceptors, stops administrative tasks, and waits for active connection
permits—including in-flight requests and tunnels—to drain. This path does not
start a replacement process or transfer listeners. The default deadline is 30
seconds; set `runtime.shutdown_drain_deadline_secs` to another positive number
of seconds. When it expires, qpxd exits and any connections it still owns are
closed.

## Binary Upgrade

`qpxd` supports zero-downtime binary replacement for the listener socket layer.

- Unix: send `SIGUSR2` to the parent process.
- Windows: run `qpxd upgrade --pid <parent-pid>`.

The parent process hands active TCP listening sockets, UDP listening sockets,
metrics and ACME listeners, and QUIC broker control sockets to the child. New
TCP accepts move to the child after readiness; existing TCP sessions continue on
the old generation until drained.

Existing transparent UDP sessions and reverse HTTP/3 passthrough sessions are
exported to the child with their connected upstream UDP sockets. Forward HTTP/3
sessions and reverse HTTP/3 terminate sessions remain on the parent generation
behind a parent-child QUIC broker while the child accepts new handshakes.

By default the parent exits only after every connection it still owns has
finished: the connection-permit pool (TCP, TLS, and terminating/forward
HTTP/3 connections) must return to full capacity. With no deadline configured
the parent never force-closes connections, so in-flight requests always
complete on the old generation, while a long-lived idle connection (an open
WebSocket or tunnel, or keep-alive held by a client) keeps the old process
alive until it closes.

Set `runtime.upgrade_drain_deadline_secs` to bound that wait. The deadline
starts after the handoff has succeeded and the listener sockets have moved to
the child; it never delays or alters the handoff itself. If the deadline
expires before the permit pool refills, the parent exits immediately and any
connections it still holds are dropped. The draining parent holds no listening
sockets and accepts nothing new in either mode; terminate its pid explicitly
if a hard cutover is required before the deadline.

This is a binary handoff path, not a config reload path. Use normal file-watch
reload for compatible config edits.

## Reverse load balancing

With the default `round_robin`, `lifecycle.slow_start_ms` increases a recovering
upstream’s weight linearly from zero to one after warmup. Each ready peer has
weight one. With one ready peer, the recovering upstream gets about 20% of
requests a quarter of the way through the ramp, 33% halfway through and 50%
afterward, even for identical requests. Warming peers wait unless all eligible
peers are warming. If all ramps are at zero and no peer is ready, round robin
rotates among the ramping peers.

Set `lb: power_of_two` under a reverse route’s `target` with `type: upstream`
to balance load without sending every tie to the first configured server.
Each selection samples two distinct candidates at random after applying the
usual health, ramp-up and concurrency rules. The upstream with fewer in-flight
requests wins; equal loads favor the first draw. A sole candidate wins without
a draw. If no candidates remain or a sampled rank disappears during selection,
the route follows its normal no-upstream path.

Unlike `least_conn`, this can miss the least busy server in a larger pool.
Use a sticky strategy instead if repeated requests must favor the same server.

## Runtime Notes

<details>
<summary>Transparent mode</summary>

- Linux uses `SO_ORIGINAL_DST`; macOS/Windows fall back to protocol metadata
  routing through TLS SNI, HTTP `Host`, or PROXY metadata.
- The transparent path applies L7 rules for HTTP and supports opt-in TLS MITM
  for HTTPS flows.
- `xdp.metadata_mode: proxy-v2` allows transparent destination recovery from
  PROXY metadata, useful with XDP/L4 frontends.

</details>

<details>
<summary>RFC alignment hardening</summary>

- Host/authority validation rejects duplicate, missing, and mismatched values.
- No-body response rules are enforced for `HEAD`, `1xx`, `204`, `304`, and
  successful `CONNECT`.
- `Via` is version-aware per proxied hop.
- Reverse TLS enforces SNI vs Host/authority matching by default through
  `enforce_sni_host_match: true`.
- Proxy authentication headers are stripped from forwarded hops.
- QUIC 0-RTT is disabled by default in HTTP/3 listeners.

</details>

<details>
<summary>XDP metadata integration</summary>

- Forward, reverse, and transparent listeners can consume PROXY v2 metadata via
  `xdp.enabled: true` and `metadata_mode: proxy-v2`.
- PROXY-derived source address is used for `src_ip` rule evaluation, connection
  filters, access logs, module `remote_ip` and generated `Forwarded for=`.
- Inbound `Forwarded`/XFF chain trust (`forwarded.trusted_peers`) is evaluated
  against the direct physical TCP peer, never against the source asserted by a
  trusted L4 sender. Identity headers are trusted only through explicit
  `security.identity_sources` mappings whose CIDRs also match the direct peer;
  this is separate from forwarded client-address trust.
- `forwarded.trusted_peers` preserves the inbound `Forwarded`/XFF chain. It is
  safe only when every trusted proxy strips or rewrites client-supplied
  `Forwarded`/XFF headers before forwarding; block direct access to `qpxd`
  from anything other than those trusted proxies.
- When `xdp.enabled: true`, `trusted_peers` is required and metadata is accepted
  only from trusted peer CIDRs.

</details>

<details>
<summary>Runtime multicore scaling</summary>

- `runtime.worker_threads` and `runtime.max_blocking_threads` tune Tokio
  parallelism.
- `runtime.acceptor_tasks_per_listener` plus `runtime.reuse_port` enable
  multi-socket accept fan-out.
- `runtime.tcp_backlog` controls listen queue depth.
- `runtime.max_h3_streams_per_connection` caps active HTTP/3 request-processing
  slots per QUIC connection. To let requests reach the bounded admission queue
  while handlers are busy, the server advertises QUIC bidirectional stream
  credit for those slots plus the existing 4x pending-request budget (5x the
  configured value total). Pending decode and queue capacity remains bounded by
  that budget. This does not bound unidirectional streams. Values above the QUIC API's u32 stream-count
  ceiling are clamped. Changes restart listeners during configuration reload,
  because the credit is advertised by the QUIC transport.
- `runtime.upstream_http_timeout_ms` is the default dial/request timeout for
  upstream HTTP, including HTTP-module absolute-request subrequests, and reverse
  route proxying. Ordinary HTTP/1 requests through an upstream proxy, including
  background cache refreshes, use one request budget from admission through
  connection setup, any pre-dispatch retry and final response headers.
  `runtime.upstream_proxy_max_concurrent_per_endpoint` (default 8) limits these
  exchanges per proxy endpoint and TLS identity through final headers. Time spent
  waiting for admission does not count against the proxy's health. Discovery
  and reloads retain shared admission for overlapping endpoints; idle proxy
  senders retire with the last endpoint or request using that slot.
  For proxy chaining, including HTTP/2 and HTTP/3 extended CONNECT, qpx
  replaces client proxy credentials with the configured next hop's Basic
  authorization, if any. URL userinfo is decoded once and excluded from
  the CONNECT-UDP request authority, including for URI templates.
  Encode a literal percent sign as `%25`; `+` remains a plus. A colon is valid in
  the password only, and neither field may contain ASCII controls. Use an HTTPS
  proxy to protect the credentials in transit.
  The HTTP timeout also bounds each idle read of forward HTTP/1 response bodies
  from a direct origin, upstream proxy, or module subrequest (not their total
  lifetime), and the total lifetime of non-gRPC HTTP/3 qpx request-body relays
  when no route-specific timeout is known before body inspection; a selected
  reverse route uses its own timeout.
- `runtime.max_connection_duration_ms` is an opt-in cap on total downstream
  connection age, unset by default (unlimited). Once a connection outlives the
  cap, it finishes its in-flight request and then closes instead of serving
  another request on HTTP/1 keep-alive connections, drains with a graceful
  GOAWAY on terminating HTTP/2 connections, and stops accepting new HTTP/3
  streams before closing once in-flight streams finish.
  It applies on forward, transparent and reverse listeners (TCP and HTTP/3),
  including the decrypted inner chain of forward MITM inspections, never
  interrupts opaque CONNECT tunnels, upgrades or in-flight requests, and is
  distinct from idle timeouts (which close quiet connections) and per-stream
  or per-route duration caps. On terminating HTTP/3 listeners the cap stops new streams at the boundary and closes the session
  once in-flight streams finish; opaque UDP passthrough sessions are not
  affected. Upstream origin rotation is controlled separately (next bullet),
  so client-session lifetime and origin-connection lifetime can be capped
  independently.
- `runtime.max_upstream_connection_duration_ms` is an opt-in cap on pooled
  upstream origin connection age, unset by default (pooled connections are
  eligible for reuse regardless of age). Reload updates the shared limit for
  existing pools. A connection at or beyond the cap is dropped at
  checkout (plain/TLS HTTP/1, shared HTTP/2/HTTP/3, including HTTP/3 extended
  CONNECT sessions). In-flight streams run to completion. Saturated HTTP/3
  checkouts retry within the original deadline when a connection frees capacity,
  reaches its age limit, receives GOAWAY or closes. This is the knob
  for periodically refreshing origin connections (e.g. after DNS changes
  move the origin); use `runtime.max_connection_duration_ms` when the goal is
  instead to redistribute downstream clients.
- `runtime.http1_max_header_bytes` (positive, default `131072` bytes) caps each
  HTTP/1 request or response head parsed by qpxd, including the start line and
  terminating blank line, and bounds every Hyper-based HTTP/1 client qpxd opens
  (the shared client is floored at Hyper's 8 KiB minimum buffer). Each trailer
  block has the same independent limit. Bodies and subsequent messages do not
  count. HTTP/2 and HTTP/3 limits are separate.
- `runtime.upstream_max_idle_connections_per_origin` caps reusable direct
  HTTP/1 origin connections per origin. Raise it for high-concurrency reverse
  routes that concentrate traffic on a small upstream set.
- `runtime.h2_initial_stream_window_size_bytes` and
  `runtime.h2_initial_connection_window_size_bytes` tune HTTP/2 flow-control
  windows for downstream H2 listeners and direct HTTPS/H2 origin connections.
  Defaults favor high-throughput proxying without requiring per-route tuning.
- `runtime.h2_server_max_header_list_size_bytes` (default 131072 / 128 KiB) and
  `runtime.h2_server_max_concurrent_streams` (default 256) set the HTTP/2 SETTINGS
  advertised by downstream forward, transparent and reverse listeners. Both accept
  `1..=4294967295`; zero is rejected. The independent decoded-field ceiling still
  applies. The header budget bounds decoded header-list size, including per-field
  overhead, so raising it admits larger request heads at higher per-stream memory
  cost. Raising concurrent streams admits more per-connection work and buffering;
  the accept backlog follows the same value. These settings do not change upstream
  H2 client limits, flow-control windows, frame/send sizes, reset-flood limits or
  HTTP/3. New connections pick up changes on reload; existing H2 connections keep
  their negotiated settings.
- Downstream HTTP/3 QUIC flow-control windows are configured in bytes with
  `runtime.h3_stream_receive_window_bytes` (default 1048576 / 1 MiB),
  `runtime.h3_connection_receive_window_bytes` (default 4194304 / 4 MiB), and
  `runtime.h3_send_window_bytes` (default 4194304 / 4 MiB). These apply to forward
  and reverse terminating H3 listeners, not upstream/client transports or QUIC
  passthrough. Receive windows must be in `1..=2^62-1`
  (QUIC's variable-length integer range); the local send window accepts
  `1..=2^64-1`. Larger windows can allow more data in flight on high-bandwidth,
  high-latency links but increase potential per-connection buffering; smaller
  windows constrain buffering but may limit throughput. Tune with workload and
  memory measurements. Changes restart listeners during configuration reload.
- Downstream HTTP/3 unidirectional streams are capped by
  `runtime.h3_max_uni_streams` (default 1024) on every forward and reverse
  terminating H3 listener. It also sizes the accepted-unidirectional-stream
  semaphore, so raising it above `runtime.max_h3_streams_per_connection` takes
  effect. Lower it, never below 3, to bound
  per-connection stream memory.
  Values below 3 are rejected because HTTP/3 requires the control, QPACK
  encoder and QPACK decoder unidirectional streams. It does not apply to
  upstream/client transports or QUIC passthrough. Changes restart listeners
  during configuration reload because the cap is advertised by the QUIC
  transport.
- Downstream HTTP/3 client address migration is refused by default;
  `runtime.h3_allow_connection_migration: true` accepts QUIC path changes (keeps
  connections alive across NAT rebinding or network changes but lets the peer
  address change mid-connection); applies to forward and reverse terminating H3
  listeners, not upstream/client transports or QUIC passthrough; changes
  restart listeners during configuration reload because the
  QUIC transport is built once per listener.
- FTP gateway concurrency is bounded by the listener/reverse worker topology and
  by FTP request/download limits. Tune `runtime.worker_threads`,
  `runtime.max_blocking_threads`, `runtime.acceptor_tasks_per_listener`,
  `ftp.max_request_body_bytes`, `ftp.max_download_bytes`, and `ftp.timeout_ms`
  together for deployments that proxy many simultaneous directory listings,
  uploads, or downloads. Forward FTP requests support URI username/password
  credentials (`ftp://user:password@host/path`); omitted credentials use the
  anonymous defaults (`anonymous` / `anonymous@`). Userinfo is percent-decoded
  once at forward ingress (malformed percent escapes, control characters and invalid UTF-8 are rejected),
  then removed from the URI before validation, routing, policy, caching and
  upstream metadata. HTTP/HTTPS userinfo remains invalid. Capture/export URI
  fields, access logs and tracing remove authority userinfo from hierarchical
  (`scheme://`) and network-path (`//`) URI references for every scheme, even on
  rejected requests and when configurable redaction lists are empty. Sanitizers
  also handle quoted and malformed URI-shaped values; ambiguous or incomplete
  URI-bearing capture headers/authority previews may be redacted in full before
  export size caps and chunking. Recognized URI-bearing headers include Host,
  Referer, Location, Content-Location, Content-Base, Destination, URI, Origin,
  Access-Control-Allow-Origin, Refresh and Link. Host values and CONNECT
  authority-form targets use authority-specific redaction; path-only extended
  CONNECT targets preserve `@` path data while still applying query-key policy.
  Opaque URI payloads (such as `mailto:alice@example.com` and
  `urn:example:person@domain`) and
  relative paths are preserved by generic URI userinfo redaction. Non-UTF-8
  plaintext samples fail closed as `<redacted>`, including binary body samples
  when all configurable redaction lists are empty. FTP error
  diagnostics retain status codes, not upstream reply text that could echo
  credentials. This is URI-field redaction, not a content/DLP filter for arbitrary
  bodies or opaque encrypted traffic.
- `runtime.max_observed_request_body_bytes` and
  `runtime.max_observed_response_body_bytes` are hard caps for policy, guard,
  RPC, and response-rule body observation.
- `runtime.trace_enabled` controls local `TRACE` loop-back availability.
- `runtime.trace_reflect_all_headers` controls whether `TRACE` reflects every
  request header or strips sensitive/hop-by-hop fields.

</details>

<details>
<summary>Metrics, identity, and messages</summary>

- `metrics.listen` and `metrics.path` configure the Prometheus endpoint.
  Non-loopback binding requires an explicit `metrics.allow` CIDR allowlist.
- `identity.proxy_name` controls Via hop entries.
- `identity.auth_realm` controls auth challenges.
- `identity.metrics_prefix` controls metric names.
- `identity.generated_user_agent` controls proxy-originated request
  `User-Agent`; keep it low-information.
- `messages.*` controls fixed response bodies for policy/error paths.

</details>

<details>
<summary>Cache backend failures</summary>

- A cache lookup error never fails the request: qpxd logs a warning and serves
  it as a cache miss from the origin.
- `only-if-cached` requests still receive the cache-miss response instead of
  reaching the origin.
- Cache writeback failures are logged and never affect the delivered response.

</details>

## Security QA

qpx treats parser, TLS sniffing, shared-memory capture, and policy matching code
as security-sensitive. CI gates formatting, typos, sensitive artifact checks,
documentation warnings, unused dependency checks, sample config validation,
end-to-end tests, multi-platform builds, feature-matrix clippy, RustSec audit,
CodeQL, AddressSanitizer smoke tests, and fuzz smoke tests.

Security-focused CI includes:

- CodeQL analysis for GitHub Actions and Rust sources.
- AddressSanitizer smoke tests for shared-memory ring and upgrade readiness
  code paths.
- Short `cargo-fuzz` jobs for shared-memory ring operations, PROXY v2 parsing,
  HTTP/1 request-head parsing, QPACK decoding, and TLS ClientHello sniffing.

### Dependency cooldown

`.cargo/config.toml` sets `[registry] global-min-publish-age = "3 days"`, so
Cargo 1.100+ skips registry versions published more recently than three days
when resolving dependencies. This pre-resolution control complements the
`cargo audit`/`cargo deny` gate. The workspace root and standalone
`fuzz/Cargo.toml` have separate lockfiles; refresh the lock for each manifest
whose dependency graph changes. A `--locked` command uses its manifest's lock
without re-resolving when that lock already satisfies the manifest. Cargo older
than 1.100 warns and ignores the key.

For an urgent patch to a version still inside the window, override the check
for that one lockfile update. The exact version remains pinned in that lock
until a later `cargo update` changes it:

```sh
CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p <crate> --precise <version>
```

For the standalone fuzz lock, pass `--manifest-path fuzz/Cargo.toml` to the
same command.

## Helper Scripts

- `scripts/check-config-samples.sh`: validates sample configs.
- `scripts/e2e-control-plane.sh`: exercises Linux reload and upgrade handoff.
- `scripts/e2e-control-plane.ps1`: exercises Windows reload and upgrade
  handoff.
- `scripts/e2e-control-plane-soak.sh`: keeps loopback traffic flowing across
  reload, restart-required reload, and binary upgrade.
- `scripts/irq-affinity-plan.sh`: Linux IRQ/CPU affinity planner for NIC queue
  distribution. See [`docs/multicore-xdp-scaling.md`](multicore-xdp-scaling.md).
