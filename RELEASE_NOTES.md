## Process lifecycle

- On Unix, `SIGTERM` now stops new TCP and HTTP/3 work and drains active connections for up to 30 seconds by default. Configure `runtime.shutdown_drain_deadline_secs` to change the finite bound.

## HTTP proxying and protocol handling

- HTTP/1 rejects HTTP/1.1 requests without a valid Host field and closes requests with duplicate or malformed Host fields before routing; HTTP/1.0 may omit Host. Rejected CONNECT responses are flushed before close, and pipelined follow-up requests are not dispatched.
- Concurrent HTTP/3 and broker channel draining uses Tokio’s dedicated-parker fix to avoid lost wakeups that could stall runtime progress.
- HTTP/3 now uses the qpx-owned stack for both listeners and upstreams, including DNS HTTPS/SVCB discovery, cross-host Alt-Svc, and `h3://` health checks. It supports CONNECT-UDP/MASQUE, CONNECT-IP, and extended CONNECT; optional CONNECT-TCP follows draft-18. Its field-section cap defaults to 128 KiB like the HTTP/1.1 and HTTP/2 edge header limits; `runtime.h3_max_field_section_size_bytes` controls listener requests and upstream HTTP/3 responses. Address-pinned subrequests and HTTPS endpoints from configured DNS resolvers remain bound to their selected addresses; guarded subrequests reject non-global targets, NAT64 translation prefixes, deprecated 6to4, and IPv6 documentation ranges, while allowing registered globally reachable exceptions in 192.0.0.0/24 and 2001::/23 and adjacent public IPv4 space.
- The HTTP/3 conformance notes distinguish RFC 9001 §4.1.3 handshake-space validation from the tested transport integration; the current pinned adapter's rejection of unconsumed CRYPTO data across encryption levels remains unverified, with no exploit established.
- Established HTTP/3 CONNECT tunnels carry tunnel traffic without the ordinary request-body limit, so long-lived uploads are not cut off when they pass it.
- Direct HTTP/3 CONNECT-UDP setup retries another permitted DNS address when creating or connecting its UDP socket fails, within one upstream timeout.
- HTTP/3 requests avoid an extra scheduled cleanup task when removing per-stream DATAGRAM routing state.
- HTTP/3 datagrams for requests without datagram semantics reset only that request stream; datagrams after its receive side closes are dropped without disrupting the connection.
- HTTP/1 request bodies that end before Content-Length is satisfied now fail instead of appearing complete; HTTP/1.1, HTTP/2, and HTTP/3 streaming and tunnels handle framing, trailers, cancellation, early responses, and stream-local resets more reliably. Configurable body drains, idle deadlines, and connection limits keep relays bounded while allowing uploads and responses to progress independently.
- HTTP/3 passthrough and transparent UDP handle reloads, upgrades, peer changes, and shutdown more safely. During a transparent UDP upgrade, pending packet work is canceled before established sessions are exported; the pending datagram is discarded rather than replayed. Transparent UDP processes independent client/destination flows concurrently within bounded queues, and queue-full drops are reported as `overloaded` separately from policy blocks. Proxy chaining and discovery support split DNS, extended CONNECT, and configured upstream credentials without forwarding client credentials.

## Caching, routing, and TLS

- The cache supports reusable partial responses, origin-declared `No-Vary-Search`, and opt-in Cache Groups. Revalidation, range and conditional requests, stale fallbacks, and list-valued `Age` fields follow HTTP freshness semantics more consistently. Request fields an origin varies on are matched by digest only, so cached metadata never stores their literal values.
- Reverse routing adds configurable load balancing, gradual slow start, bounded retries, and optional peer-relative ejection. HTTP readiness checks can probe HTTP/3 origins; connection lifetimes, DNS staleness, and pool capacity are configurable. HTTPS origin pooling reserves HTTP/2 stream capacity at checkout and waits across pooled connections instead of queueing requests on a saturated session.
- TLS 1.3 clients offer hybrid X25519 and ML-KEM-768 key exchange alongside classical compatibility. ACME follows renewal information from the CA, certificate compression and bounded DNS hooks are available, and `qpxf` supports nonpersistent FastCGI.

## Identity and operations

- Configuration guidance explains that edge credentials require TLS or a trusted local/tunnel transport; the local Basic-auth example remains loopback-bound.

- At the edge, qpx can map explicitly trusted headers, verified client certificates, JWTs, introspected Bearer tokens, DPoP proofs, or signed assertions into context for an external decision service. qid remains responsible for identity issuance, sessions, tokens, and user-level policy.
- Configuration validation reflects the runtime schema and bounds. HTTP/1 header limits and idle, handshake, DNS, metrics-I/O, and upgrade-drain timeouts are configurable; reloads follow symlink replacement, and upgrades drain accepted connections before closing listeners.
- HTTP/3 metrics attribute server-side stream datagrams to their listener and distinguish stream payloads from broker packet handling; origin-pool latency and saturation stay aggregated without per-origin labels. WebDAV ACLs inherit collection policies and filter search results.
- Rust API documentation covers qpxd daemon/runtime and in-process HTTP modules, plus qpxf FastCGI configuration, execution, routing, and server APIs.

## Upgrade actions

- When ACME is enabled, set `acme.directory_url` to the intended CA directory; the `staging` setting is no longer supported.
- For a shared disk cache, stop all writers and restart against a fresh cache root; legacy decimal stripe pins are rejected.
- Cache entries written by earlier versions are ignored after upgrade and refill normally; no cache migration is needed.

See `config/README.md` and the topic guides in `docs/` for configuration details and protocol behavior.
