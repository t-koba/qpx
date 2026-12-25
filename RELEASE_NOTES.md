## HTTP and proxying

- `runtime.http1_max_header_bytes` configures the qpxd HTTP/1 request, origin
  response and trailer limits, and bounds every HTTP/1 client qpxd opens:
  upstream-proxy and origin senders, WebSocket and MITM origin connections,
  TLS health probes, the cache HTTP backend, the decision service and Bearer
  JWKS fetches (default unchanged at 128 KiB per block).
- HTTP/3 now has a single implementation, the clean-room `qpx-h3` stack behind the `http3`
  feature (on by default). The opt-in upstream `h3` backend and the `http3-backend-h3` /
  `http3-backend-qpx` selection features are removed; upstream HTTP/3 origins (`h3://` URLs,
  Alt-Svc upgrades and HTTPS/SVCB DNS discovery) run on the same stack; HTTPS/SVCB discovery
  adds h3 endpoints only where HTTP/3 can serve them (active health probes, which speak TCP,
  leave those QUIC-only endpoints to the HTTP/3 pool) and keeps the address-record refresh
  interval when no h3 records are published, and a pooled
  HTTP/3 connection whose origin sent GOAWAY is replaced instead of being reused. CONNECT-UDP, CONNECT-IP, generic extended CONNECT
  (including WebSocket, RFC 9220) and opt-in CONNECT-TCP run on the single stack. CONNECT-TCP
  uses the shared root `connect_tcp` policy and local Authorization authentication (`401`
  challenge); `http3.connect_tcp_enabled` selects only its HTTP/3 transport (automatic by
  default).
- `runtime.h3_request_body_drain` is applied on the HTTP/3 served path: when a response finishes before the request body is fully read, `abort` stops the stream sending at once, `bounded` (the default) drains the remainder under `max_concurrent` and `timeout_ms`, and `best_effort` drains under the timeout without the concurrency bound. Request-side read errors and drain timeouts no longer reset the completed response; an actual earlier request or gRPC deadline still applies. Drains emit the `qpx_h3_request_body_drain*` metrics. The HTTP/3 origin pool exposes aggregate request-stream open latency and saturation-rejection counters, separate from connection-dial errors, without per-origin metric labels.
- Tunnel metrics use the documented `protocol` label without a redundant `transport` label.
- HTTP/3 forward requests, CONNECT requests, and reverse-termination requests
  share the same 128-field header limit; excess fields are rejected.
- CONNECT-TCP requests must use the draft `/.well-known/masque/tcp/{target_host}/{target_port}/`
  template or a configured `uri_template`; the legacy `?target_host=...&target_port=...` query
  target form is no longer accepted.
- Forward CONNECT rate-limit rejections now carry the same audit record and
  access-log context on every transport (HTTP/1, HTTP/2 and HTTP/3), with
  outcome `rate_limited`.
- Forward edges can restrict direct CONNECT-UDP destinations with
  `http3.connect_udp.allowed_destination_cidrs`; HTTP/2 and HTTP/3 resource limits and QUIC
  migration are configurable. qpx-H3 adds bounded admission by initial RFC 9218 urgency and opt-in
  strict response priority via `http3.response_priority_enabled` (higher urgency can starve lower
  levels); `PRIORITY_UPDATE` is observed but does not reschedule requests. Rust literals for affected
  H3 settings must set `response_priority_enabled` (`false` preserves equal service). HTTP/2 extended
  CONNECT EOF and malformed HTTP/1 framing now follow protocol rules. Large HTTP/2 responses
  pace their flow-controlled sends in window-backed slices, improving tail latency for single-stream transfers.
- HTTP/3 responses to a successful CONNECT no longer forward `Content-Length` or `Trailer`:
  the stream carries tunnel data, so a declared length neither bounds it nor reaches the
  client, matching HTTP/1 and HTTP/2.
- HTTP/3 streams reset with `H3_MESSAGE_ERROR` on `Content-Length` overrun or underflow,
  including mismatches found at trailers or FIN and while writing responses.
- A clean FIN inside a `HEADERS`, `DATA`, or discarded HTTP/3 frame payload closes the connection with `H3_FRAME_ERROR`.
- Concurrent HTTP/3 request and SETTINGS processing no longer causes spurious stream resets.
- HTTP/3 QPACK requests no longer miss encoder updates while a HEADERS payload is arriving; blocked field sections are buffered incrementally.
- qpx-H3 reliably forwards ordinary HTTP/3 requests while preserving configured trailer idle timeouts.
- The legacy draft-05 WebTransport relay is removed: the `:protocol webtransport` extended-CONNECT
  tunnel, the `runtime.webtransport_datagram_channel_capacity` and
  `runtime.webtransport_stream_channel_capacity` settings, and the WebTransport rate-limit classes.
  CONNECT-UDP / MASQUE, CONNECT-IP and generic extended CONNECT relay are unchanged.
- Cache-enabled requests derive the cache lookup key from the live request instead of copying the request head, removing a discarded per-request header clone on forward and reverse edges.
- Direct HTTP/1 origins can return final responses during request uploads; qpx delivers early rejections without waiting for upload EOF and discards
  incomplete connections.
- WebDAV ACLs inherit from the nearest collection with a stored policy and filter search
  results to readable members; ACL metadata is written only by the `ACL` method, so
  `PROPPATCH`, extended `MKCOL`/`MKCALENDAR` and `COPY`/`MOVE` cannot set or transplant a
  policy (a copy or move carrying one needs `WriteAcl` at the destination, and a move
  without one keeps the destination's policy), and version capture and restore leave
  ACL metadata untouched.
- HTTP/1 chunked transfers no longer carry a 1GiB cumulative framing cap; totals above 1GiB stream with bounded buffers and remain subject only to deployment body policy.
- Forward raw HTTP/1 response bodies from direct origins and upstream proxies use
  the configured `runtime.upstream_http_timeout_ms` idle timeout instead of a
  separate fixed limit.
- Reverse upstream HTTP/1 and HTTP/2 response bodies now honor the route's configured `streaming.body_read_timeout_ms` idle timeout.
- Reverse routing adds `target.lb: power_of_two`, gradual round-robin slow-start, retry budgets, and
  optional peer-relative success-rate ejection. Bounded retry-body replay completes recording if the
  first upstream disconnects during upload, preserving request bodies and trailers for retries and mirrors;
  early upstream responses reach clients without waiting for buffered-mirror recording to finish.
  Named DNS upstreams, forward and reverse, can bound stale-answer
  retention and refresh attempts. Optional `runtime.max_connection_duration_ms` and
  `runtime.max_upstream_connection_duration_ms` independently limit downstream session age and
  pooled origin lifetime; active requests and streams finish before closure or rotation.

- Experimental `RateLimit` fields use the draft-12 parameter names (`a` available quota,
  `w` effective window) instead of the draft-11 `r`/`t`.

## Caching, TLS, and integrations

- Shared disk caches reject legacy decimal stripe pins. Stop all writers and restart with a
  fresh cache root; entries rebuild on demand.
- Cache supports exact partial-response reuse, origin-declared `No-Vary-Search`, opt-in RFC 9875
  Cache Groups, configurable writeback concurrency, and improved revalidation and range metadata.
  Older cache entry formats are no longer read; existing entries are rebuilt on demand.
- A failing cache backend no longer fails requests: a lookup error is logged as a
  warning and served as a cache miss, and an `only-if-cached` request still gets the
  cache-miss response instead of reaching the origin.
- Default rustls/AWS-LC TLS 1.3 clients offer hybrid X25519+ML-KEM-768 key exchange alongside
  classical compatibility. TLS certificate compression supports Brotli, ACME DNS hooks have bounded
  time and output, and `qpxf` supports nonpersistent FastCGI.
- ACME renewals follow the CA's Renewal Information (ARI, RFC 9773) when the directory offers it:
  a started window renews immediately, a future one at a stable point inside it, and polling honors
  the CA's `Retry-After` (clamped to 1 minute-1 day) with backoff on errors. Without ARI,
  `renew_before_days` keeps deciding.
- Selected integer settings accept integral decimal forms such as `200.0`; fractional and
  out-of-range values remain invalid.

## Configuration and operations

- qpx-core's staggered-dial APIs report empty address sets, deadline expiry, and resolver or connection failures with typed errors; standard error sources retain the underlying failure.
- Validated qpx-core HTTP header names now implement `FromStr`; the existing `TryFrom<&str>` API remains available.
- `qpxd schema` now prints the schema generated from the configuration types themselves: the same draft 2020-12 document with shared types under `$defs`, carrying each type's own bounds and descriptions.
- The generated schema now publishes the loader's numeric bounds for cache sizes and
  TTLs, response status ranges and endpoint lifecycle timings, so schema validation
  agrees with what qpxd accepts.
- `runtime.rate_limit_entry_ttl_secs` sets the idle TTL for request and byte rate-limit buckets (default `600` seconds).
- `runtime.nameserver_cache_ttl_secs` sets the system nameserver list cache lifetime (default `60` seconds).
- `runtime.dns_query_timeout_ms` bounds each DNS query stage during discovery (default `2000` ms),
  and `runtime.dns_ttl_fallback_secs` sets the refresh delay when answers carry no usable TTL
  (default `30` seconds).
- `runtime.idle_timeout_ms` bounds stalled HTTP/1 upstream request writes and response writes,
  proxied HTTP/1 response-head reads after uploads, non-tunnel HTTP/2 request-body
  reads and abandoned non-tunnel request-body drains, HTTP/2 extended CONNECT
  error-body reads, and idle waits between body frames while validating request
  trailers or sanitizing response trailers (default `30000` ms). The write timer
  resets on progress; active HTTP/1 uploads do not consume the response-head idle
  timeout. HTTP/2 tunnel idle limits remain governed by
  `runtime.tunnel_idle_timeout_ms`.
- `runtime.connect_handshake_timeout_ms` sets the per-stage upstream proxy CONNECT timeout (default `10000` ms).
- `telemetry.metrics.io_timeout_ms` bounds metrics endpoint read and write I/O (default `5000` ms, minimum `1`).
- qpx keeps optional local Basic authentication and provider-neutral external decision services.
  Configured `trusted_headers` sources map identity fields only from CIDR-trusted direct peers;
  `mtls_subject` sources map verified client-certificate subjects on reverse edges configured with
  `tls.client_ca`. A `bearer` source validates incoming `Authorization: Bearer` credentials through
  a configured JWKS endpoint (`mode: jwt`, asymmetric algorithms only, issuer/audience/`exp`/`nbf`
  validation, bounded unknown-key refresh, shared-cache directive handling, ambiguous-key rejection,
  concurrent authority misses coalesced in flight, cached keys usable during refresh) or OAuth
  introspection (`mode: introspection`, boolean `active`, OAuth client credentials, bounded LRU
  digest cache with configurable entry capacity), then maps configured claims into the existing
  identity context. Optional `bearer.dpop` enables RFC 9449 resource-server proof verification for
  either mode with an explicit asymmetric algorithm allow-list, configured nonce/age/skew policy,
  required `ath`/`cnf.jkt` binding, and bounded expiring per-source replay state; DPoP-bound tokens
  cannot downgrade to Bearer. Malformed, duplicate, or invalid Bearer credentials fail closed as
  `401` with `WWW-Authenticate: Bearer error="invalid_token"`; DPoP failures return generic `401`
  `DPoP` challenges (`invalid_dpop_proof`, `invalid_token`, or `use_dpop_nonce` plus `DPoP-Nonce`)
  without exposing token or proof material; JWKS or introspection authority failures fail closed as
  `502`. Verified `Authorization` headers are not stripped before forwarding. A
  `signed_assertion` source verifies compact JWT assertions from an explicitly configured header
  (with optional case-sensitive prefix) using static HMAC secret or public-key material read from
  configured environment variables (HMAC secret; PEM PUBLIC KEY, PEM CERTIFICATE, or base64
  raw/SPKI public key). It enforces the configured algorithm allow-list (HS256/384/512 and
  RS256/384/512, ES256/384, EdDSA; defaults derive from configured keys), optional
  issuer/audience, required `exp`, optional `nbf`, and nonnegative clock skew (default 60 seconds),
  then maps configured claims into the existing identity context. The first eligible header
  occurrence is selected in order; an invalid present assertion fails closed as generic `401`
  ProblemDetails without exposing token or claim details, and the configured assertion header is
  not stripped by trusted-header sanitization. These values can feed configured external decision
  context, not local user-identity rules. Bearer sources use JWKS/introspection and the standard
  `Authorization` header, so static-key Bearer tokens and custom Bearer token headers remain
  outside qpx; token/session issuance, local identity allow/deny rules, directory authentication,
  and identity audit remain outside qpx. qid remains responsible for identity issuance, sessions,
  tokens, and user-level decisions.
- `match --tls` now alone selects TLS passthrough modeling in `qpxd match`; passing `--sni` without `--tls` models a plain (non-TLS) connection.
- By default, mapped identity headers are stripped when no configured source trusts the direct
  peer; shared headers remain available to a source that trusts the peer, while identity mapping
  still checks the selected source. `strip_from_untrusted: false` preserves headers as ordinary
  request data. qpxd's reverse WebDAV route still does not authenticate users or apply per-user ACLs;
  use an identity-aware WebDAV backend or gateway for those policies.
- The ACME `staging` flag is removed: set `directory_url` explicitly for a staging
  directory.
- ACME now requires `acme.directory_url` when `acme.enabled` is true; the compiled-in
  Let's Encrypt directory default is removed.
- ACME failure backoff is configurable via `acme.failure_backoff_initial_secs`
  (default `3600`) and `acme.failure_backoff_max_secs` (default `86400`); both
  must be at least `1` and the effective max must be at least the effective initial.

- Configuration reload now follows file and directory symlink replacement and repair, preserves
  spaces in paths, and recovers after missing directories return. For consistent directory swaps,
  use one root config with relative includes; separate `--config` paths may span generations.
- Binary upgrades drain active and held connections without resetting requests already accepted;
  `runtime.upgrade_drain_deadline_secs` bounds the whole drain, including stopping the listeners. `start_metrics` reports listener setup errors immediately. Linux `qpxd run` closes
  inherited descriptors above stderr except upgrade channels; `check`, `explain`, and `match`
  preserve caller descriptors.
- Release builds use size optimization and LTO, increasing link time and memory. The
  `x86_64-unknown-linux-gnu` qpxd binary uses a startup-oriented layout to reduce early resident
  code pages; other targets use the standard layout. Native Linux builds use build-host glibc and
  RELR on glibc 2.36 or newer; for older deployment loaders, build with `QPXD_NO_RELR=1` and a
  compatible glibc.

## Security

- ACME material directories and the MITM CA state directory now use qpx's one private-directory policy: existing components must be owned by root or the current user and not writable by others, trusted symlink components are resolved and validated, and Windows targets receive an owner-only ACL.
- Updated Wasmtime to 50.0.5 and `serde_json` to patched releases. Decision-service signing secrets and PKCS#8 private-key buffers are zeroized when their compiled signer is dropped.
