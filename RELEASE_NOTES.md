## HTTP proxying and traffic handling

- HTTP/3 passthrough now relays to the configured named upstream URL, including after reload.
  Sessions stay bound to the client address and port, and client traffic keeps
  them active even when the backend is silent. A backend UDP error no longer stops
  the listener. Failed session attempts count toward the new-session rate limit.
  Use a dedicated edge with static upstreams; mixed routes and dynamic discovery are rejected.
- Transparent UDP sessions now match the original destination as well as the client.
  Clients can reuse the same QUIC connection IDs without interfering with each
  other when the kernel supplies no destination. Idle sessions expire based on
  activity in either direction, even while the relay waits for bandwidth.
  Linux also discards packets with truncated payloads or metadata.
- Transparent UDP and HTTP/3 passthrough reject upstream connections back to
  their own listener, including on wildcard binds.
- Windows upgrades can now transfer active transparent UDP and HTTP/3 passthrough
  sockets to the new process. On all platforms, stop and upgrade can interrupt
  pending packet handling instead of waiting for policy, pacing or upstream I/O.
- HTTP/3 uses the qpx-H3 stack for listeners and upstreams, including dual-stack HTTPS/SVCB discovery and
  cross-host Alt-Svc with origin TLS identity, CONNECT-UDP/MASQUE, CONNECT-IP and extended CONNECT.
  DNS HTTPS and Alt-Svc discovery select only the `h3` protocol qpx negotiates. HTTPS records
  validate `no-default-alpn` and its required `alpn` list.
  Successful HTTP/3 CONNECT tunnels omit `Content-Length` and ignore it from
  upstreams, so a stray zero length no longer cuts off tunnel data.
  Failed CONNECT responses still enforce it. Invalid HTTP/3 frame sequences,
  including trailers on established tunnels, now close the connection. HTTP/2
  classic CONNECT tunnels also reject trailing HEADERS with a stream reset.
  HTTP/3 detects a clean stream end partway through a frame header, rejects 101 responses, and reports request streams that end before initial headers as incomplete.
  HTTP/3 preserves the representation length on 304 responses without sending a body.
  HTTP/3 avoids extra header copies when receiving and streaming responses.
  Since qpx does not send server pushes, it now rejects every CANCEL_PUSH for
  an unpromised push ID with the required HTTP/3 connection error.
  HTTP/2 and HTTP/3 preserve empty leading fields when joining split `Cookie` values.
  HTTP/3 joins them once per response instead of rebuilding the value for each field.
  Connection reuse skips checks on unrelated origins, including for extended
  CONNECT. Low request limits no longer block HTTP/3 control or QPACK streams.
  Concurrent extended CONNECT requests respect the per-connection stream
  limit and can use another address if the first peer stalls before
  SETTINGS. If a peer disconnects during setup, qpx stops waiting immediately. Requests
  waiting for capacity can switch connections on GOAWAY or disconnect without
  waiting for active streams to finish.
  HTTP/2 reuse avoids allocating a sender list for each request. Reloads apply
  the upstream connection age limit to HTTP/1, HTTP/2 and HTTP/3 together.
  Automatic HTTP/3 requests identify the alternative with `Alt-Used`. On a 421
  response, qpx forgets that alternative and retries over HTTPS. It ignores
  Alt-Svc advertisements in 421 responses.
  Address-pinned subrequests ignore Alt-Svc and reuse connections only for matching address lists.
  Explicit and Alt-Svc HTTP/3 origins honor the response body idle timeout both within
  and between frames. Cancelling an attempt or dropping its response resets any unfinished upload
  so the origin cannot mistake a partial body for a complete request.
  Like HTTP/2, HTTP/3 now reports upload failures without waiting for response headers.
  HTTP/3 origins can stop an upload without losing their early response.
  Responses with trailers finish independently of upload draining, which now preserves
  partially read HTTP/3 frames when a handler stops consuming the body.
  Tunnel relays preserve fragmented HTTP/3 frames while reverse traffic or datagrams flow.
  Linux TUN and macOS utun tunnels wait for device readiness instead of failing on an idle read.
  The tunnel idle deadline now covers capsule and device writes, CONNECT-UDP
  bandwidth waits and UDP socket writes.
  CONNECT-IP checks assignments and routes against the receiving peer’s policy. Local
  tunnels decline unavailable addresses individually. Unknown datagram contexts and
  invalid or denied IP packets no longer close the tunnel.
  Direct CONNECT-TCP and CONNECT-UDP check IPv4-mapped targets against IPv4 rules.
  CONNECT-UDP avoids fragmentation and keeps the tunnel open even when path MTU
  errors arrive late. Earlier responses can no longer truncate later ones.
  Chained tunnels drop datagrams too large for the next QUIC path instead of
  closing the tunnel or retrying them on the reliable stream.
  Windows Wintun waits no longer leave packet readers running after a tunnel closes.
  Optional CONNECT-TCP uses a URI-template path; its legacy query target form is removed.
  The separate HTTP/3 backend selection and draft-05 WebTransport relay are removed.
- Set `discovery.nameservers` per upstream for split DNS or discovery on Windows.
  Until those resolvers return endpoints, the upstream is unavailable rather than
  falling back to system DNS. Named HTTP(S) proxy chains now use discovery for
  extended CONNECT, including CONNECT-UDP. HTTP/3 certificate verification
  exceptions match the proxy host, not the target inside a chained tunnel.
  HTTP/2 and HTTP/3 extended CONNECT now use the configured proxy's Basic
  credentials, never the client's. Proxy chaining decodes percent escapes once.
  Encode literal percent signs as `%25`. Configuration rejects control characters
  and colons in user IDs, and control characters in passwords.
  Ordinary HTTP/1 proxy requests and background refreshes now share the configured
  upstream proxy concurrency limit. Queueing, dialing and any pre-dispatch retry
  count toward the same response header deadline. Retired proxy endpoints release
  their idle connections once outstanding requests finish.
  HTTP/2 and HTTP/3 extended CONNECT share one setup timeout across connection
  waits, retries and response headers. HTTP/2 tunnels preserve buffered early hints.
  IPv6 literals in upstream URLs now work as dial and TLS addresses, including
  for FTP and extended CONNECT. CONNECT-UDP accepts `h3://` proxies without a trailing slash.
  Discovery follows CNAME and service aliases and
  looks up HTTPS records for the origin port. `runtime.dns_query_timeout_ms`
  covers the whole query, including TCP retries. A stalled retry no longer
  blocks replies from other nameservers.
- FTP enforces one timeout across queueing, DNS and transfer. Slow readers can no
  longer hold an FTP slot indefinitely, and disconnecting cancels a pending download.
- Streaming and framing are more reliable across HTTP/1, HTTP/2 and HTTP/3: direct HTTP/1
  origins can answer during uploads, HTTP/3 has configurable unread-body draining, HTTP/2 paces
  flow-controlled sends in both directions, so an origin that stops reading an
  upload no longer lets it buffer unboundedly in memory, and large HTTP/1 chunked
  bodies stream without the old 1 GiB framing cap. Buffered informational responses now share a header limit instead of growing
  without bound. HTTP/2 and HTTP/3 trailers survive HTTP/1.1 response conversion, including responses with
  Content-Length. Such streams can use chunked framing, now also supported by the HTTP/1.1
  profiling client. HTTP/1.1 origins can receive announced HTTP/2 and HTTP/3 upload trailers even
  with a declared length. HTTP/1 requests and responses omit trailers named by `Connection`.
  HTTP/3 preserves never-index markings on ordinary headers and trailers.
  HTTP/3 rejects truncated frames, content-length mismatches and `Proxy-Authentication-Info`
  in incoming trailers, and strips that field from outgoing trailers.
- Reverse routing adds power-of-two balancing, gradual slow start, bounded retries with body
  replay, and optional peer-relative success-rate ejection. Named DNS upstreams can retain stale
  answers. HTTP readiness checks now cover `h3://` endpoints over QUIC. Downstream and pooled-origin connection
  lifetimes can be bounded, including pooled HTTP/3 extended CONNECT sessions.
  Busy HTTP/3 pools now wake waiting requests when any matching connection frees capacity.
  HTTP/1 connections opened on retry get their full lifetime.
  Before reusing an idle HTTP/1 origin connection, qpx checks for closure or unexpected data.
  Concurrent HTTPS requests share the first TLS negotiation and can reuse an HTTP/1
  connection returned while they wait. Plain HTTP origin lookups no longer scan
  neighboring entries or reuse evicted slots through thread-local hints.
- The QUIC socket broker preserves destination addresses and congestion marks
  across upgrades, separates coalesced datagrams before routing and drops oversized
  packets instead of truncating them. It queues packet-sized buffers and waits for
  space instead of spinning when the handoff queue fills. UDP resets no longer
  stop a listener, and fatal receive errors reach the endpoint. Retiring a
  listener releases its broker tasks and UDP port. Transparent UDP and reverse QUIC
  relays stop on eviction or shutdown even during startup or bandwidth waits.
- HTTP/3 resource limits, CONNECT-UDP destination allow-lists and QUIC migration are configurable,
  with optional strict response prioritization. Rate-limited CONNECT requests now carry consistent
  audit context across transports. WebDAV ACLs inherit stored collection policies and filter
  search results; qpx does not add user authentication or per-user authorization.

## Caching, TLS, and integrations

- Caching adds reusable partial responses, origin-declared `No-Vary-Search`, opt-in Cache Groups,
  configurable writeback concurrency, and improved revalidation. Requests with
  `min-fresh` no longer receive stale responses during refresh or on upstream errors.
  The cache leaves `If-Match` and `If-Unmodified-Since` to the origin instead
  of returning a hit or a 412 based on a stored copy. `If-Modified-Since` uses
  the cached response date when `Last-Modified` is absent and is ignored
  when repeated. Cached `HEAD` responses no longer report an unknown length
  as zero, and a 304 for a cached range reports the full representation length.
  A newer default response without `Vary` no longer hides a matching cached
  variant, such as a page in the requested language. On upstream errors,
  `No-Vary-Search` now keeps the preferred stale fallback instead of
  replacing it with an older match.
  Legacy `Pragma: no-cache` is recognized as a directive, not as text inside
  another value. Reverse proxies avoid extra header copies on cache misses and refreshes.
  Background refreshes keep the selected route and cache across reloads and
  no longer buffer entire responses just to discard them. Stored and revalidated response
  fields keep non-ASCII bytes and never-index markings. Conditional requests and range lookups
  compare opaque ETags byte for byte. Cache-owned fetches reject unsolicited or conflicting
  304 responses with 502. A conditional 304 without validators permits one replay but
  does not extend freshness. Weak matches can still
  serve a request without assigning a new strong tag to old bytes. Legacy formats rebuild on demand;
  shared disk caches reject decimal stripe pins, so stop writers and restart with a fresh cache
  root. Lookup failures fall back to a cache miss.
- HTTPS proxy connections are kept separate by verified server name even when
  discovery returns the same address. Pool eviction warnings no longer include
  trust policies or client certificate paths.
- TLS 1.3 clients offer hybrid X25519+ML-KEM-768 key exchange alongside classical compatibility.
  ACME follows the CA's Renewal Information when available, requires an explicit `directory_url`
  when enabled, and no longer has a `staging` flag. Certificate compression and bounded DNS hooks
  are available, and `qpxf` supports nonpersistent FastCGI.

## Identity, security, and operations

- Optional local Basic authentication, trusted-header and client-certificate mapping, Bearer
  JWT/JWKS or introspection, DPoP proofs, signed assertions, and external decisions are available
  at the edge. `user_from_sub` preserves the exact nonempty subject string. Signed-assertion
  HMAC keys require 32/48/64 bytes for HS256/HS384/HS512; use random high-entropy keys, not
  passwords. By default, mapped identity headers are stripped when no configured source trusts the direct peer
  (`strip_from_untrusted: true`); setting it to `false` preserves them as ordinary application
  data. qid remains responsible for identity issuance, sessions, tokens and user-level policy.
- The configuration schema reflects loader types and bounds. HTTP/1 header limits apply to every
  HTTP/1 client qpx opens (128 KiB by default); idle, handshake, DNS, metrics-I/O, and
  upgrade-drain timeouts are configurable. Experimental rate-limit fields use draft-12 names,
  not the former draft-11 names. Configuration reload follows symlink replacement and repair,
  and upgrades drain accepted connections before closing listeners.
- HTTP/3 observability distinguishes stream-DATAGRAM payload counts, bytes, drops and sampled
  channel utilization from broker packet-copy and packet-pool events; origin-pool open latency and
  saturation rejections are aggregated without per-origin labels.

- HTTP/3 interop guidance separates external GET smoke, local suite and focused protocol coverage;
  workflow artifacts carry per-run results and tested revisions.

See `config/README.md` and the topic guides in `docs/` for configuration details and protocol
behavior.
