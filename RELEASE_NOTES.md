## Proxying and protocols

- HTTP/1 validates authority and framing before routing: HTTP/1.1 requires a valid `Host`, HTTP/1.0 may omit it, and malformed or incomplete requests are rejected. Refused CONNECT responses are flushed before close, without dispatching pipelined follow-ups.
- HTTP/1, HTTP/2, and HTTP/3 streaming and tunnels handle trailers, cancellation, early responses, and incomplete bodies more reliably. Configurable body drains, idle deadlines, and connection limits keep relays bounded.
- HTTP/3 uses qpx's stack for both listeners and upstreams, with DNS HTTPS/SVCB discovery, age-correct Alt-Svc lifetimes, and HTTP/3 health checks. Ordinary HTTP/3 requests can start before peer SETTINGS arrives, using the protocol's initial values; extended CONNECT waits for SETTINGS before negotiation and datagram routing without interrupting unrelated requests on shared sessions. It supports CONNECT-UDP/MASQUE, CONNECT-IP, extended CONNECT, and optional draft-18 CONNECT-TCP. QPACK encoder instructions remain correctly framed when split across transport reads. The 128 KiB field-section limit is configurable; pinned and guarded requests remain bound to validated addresses.
- Transparent UDP and HTTP/3 datagrams isolate flow errors. UDP upgrades cancel pending packet work rather than replaying it, and queue-full drops are reported separately from policy blocks.
- Set-Cookie hardening follows RFC 10025 Domain normalization: it accepts one legacy leading dot but rejects malformed labels rather than broadening cookie scope. Browser cookie storage and session authority remain outside qpx.

## Caching, routing, and TLS

- The cache supports reusable partial responses, `No-Vary-Search`, and opt-in Cache Groups. Successful collapsed fills and revalidations serve matching followers as first-hand, avoiding redundant origin requests when a response is stale on arrival; failed fills and ordinary lookups keep normal freshness checks. Concurrent cache 304 revalidation preserves stored responses, and ranges, client conditions, stale fallbacks, and `Age` follow HTTP freshness rules. Fields used for `Vary` matching are stored only as digests.
- Disk-cache updates reduce bookkeeping overhead while concurrent reads retain consistent recent entries.
- Reverse routing adds configurable load balancing, slow start, bounded retries, and peer-relative ejection. HTTP/3 readiness checks and configurable connection lifetimes, DNS staleness, and pool capacity are available; HTTP/2 origin pools reserve stream capacity before dispatch.
- TLS 1.3 clients offer hybrid X25519 and ML-KEM-768 with classical compatibility. ACME renewal information, certificate compression, bounded DNS hooks, and nonpersistent FastCGI are supported.

## Identity and operations

- qpx can map explicitly trusted headers, verified client certificates, JWTs, introspected Bearer tokens, DPoP proofs, or signed assertions into context for an external decision service. qid remains responsible for identity issuance, sessions, tokens, and user-level policy.
- On Unix, SIGTERM stops new TCP and HTTP/3 work and drains active connections for up to 30 seconds by default; `runtime.shutdown_drain_deadline_secs` sets another finite bound. Runtime limits and timeouts are configurable, reloads follow symlink replacement, and upgrades drain accepted connections before closing listeners.
- Edge credentials require TLS or a trusted local/tunnel transport; the Basic-auth example remains loopback-bound. WebDAV ACLs inherit collection policies and filter search results; Rust API documentation covers qpxd and qpxf interfaces.

## Upgrade actions

- When ACME is enabled, set `acme.directory_url` to the intended CA; the `staging` setting is no longer supported.
- For a shared disk cache, stop all writers and restart against a fresh cache root; legacy decimal stripe pins are rejected. Older cache entries are ignored and refill normally, with no migration required.

See `config/README.md` and the topic guides in `docs/` for configuration details and protocol behavior.
