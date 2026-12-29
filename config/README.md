# qpx config samples

`qpxd` configuration samples organized by **use case**.

## How to use this folder

- Start from `config/usecases/01-getting-started/`.
- Move to a use-case directory that matches your operation goal.
- Copy one sample and adjust listen addresses, hostnames, credentials, and cert paths.
- Shared include fragments are in `config/fragments/`.
- `qpxd run` / `qpxd check` can layer multiple files with repeated `--config`; later files override earlier ones.

The YAML schema is canonical and edge-oriented. Use `telemetry` for logs/metrics/OTel/exporter settings, `security` for built-in Basic auth, TLS trust, configured identity sources, and external decision services, `http` for reusable HTTP policy, `traffic` for reusable rate-limit profiles, `caches` for cache backends, and `edges[]` for forward / reverse / transparent entry points.

Reverse route targets are:

- `target.type: upstream` with literal `http://` / `https://` / `ws://` / `wss://` upstream URLs or names declared in top-level `upstreams`.
- `target.type: weighted` with weighted backend sets.
- `target.type: ipc` for QPX-IPC forwarding to `qpxf`.
- `target.type: local_response` for route-local responses without upstream forwarding.
- `target.type: tls_passthrough` for SNI passthrough routing.

## TLS backend notes

Most samples assume the default `qpxd` build (`tls-rustls`).

- HTTP/3 (`http3:` sections) and TLS inspection (`tls_inspection:` sections) require a `tls-rustls` build.
- For `tls-native` builds, reverse TLS termination uses PKCS#12 (`edges[kind=reverse].tls.certificates[].pkcs12`) instead of PEM `cert`/`key`.

Example for `tls-native` reverse termination:

```yaml
edges:
  - kind: reverse
    name: edge
    listen: "0.0.0.0:443"
    tls:
      certificates:
        - sni: "app.example.com"
          pkcs12: "/etc/qpx/tls/app.example.com.p12"
          pkcs12_password_env: QPX_TLS_PKCS12_PASSWORD
```

## HTTP/3

HTTP/3 is a build-time `qpxd` feature (`http3`, on by default) served by the clean-room `qpx-h3` stack: CONNECT-UDP / MASQUE, CONNECT-IP, generic extended-CONNECT relay, reverse termination, and HTTP/3 CONNECT-TCP capsule framing. Reverse HTTP/3 passthrough relays raw QUIC packets. Use a dedicated reverse edge
without routes or TLS passthrough routes. `http3.passthrough_upstreams` accepts
`host:port`, HTTPS or H3 URLs, and static named upstreams (no `discovery`).
The relay resolves targets at startup and restarts on a target URL change.
`passthrough_max_new_sessions_per_sec` counts setup attempts, including failed
backend sends; a failed attempt does not evict an established session.
Passthrough binds each upstream socket to one client address and port. A QUIC
connection ID cannot move it to another address. `passthrough_idle_timeout_secs`
counts inactivity in both directions.

### HTTP/3 response priority

On a forward or terminating reverse edge with `http3.enabled: true`, set
`http3.response_priority_enabled: true` to schedule active responses by the
initial request `Priority` header. Transparent edges and QUIC passthrough
reject the opt-in. The default (`false`) keeps equal, fair QUIC service for
ordinary responses.
Neither mode changes request admission.

Strict mode maps urgency `u=0` (most urgent) through `u=7` to Quinn levels
−1 through −8 (default `u=3`). Quinn shares service fairly within a level,
but sustained higher urgency can starve lower levels on the same connection.
CONNECT and control streams retain level 0. The incremental
flag `i` and `PRIORITY_UPDATE` do not affect response scheduling. Settings
apply to new connections.

## Identity context for external decisions

`security.identity_sources` can map headers from configured `trusted_peers`,
subjects from verified reverse-edge client certificates, claims from verified
external Bearer credentials, or claims from verified signed JWT assertions.
Select sources with
`policy_context.identity_sources` on an edge or reverse route. When a
`decision_service` is selected, qpx passes the mapped context to it; qpx does
not make local user-identity decisions. Mapped trusted headers are stripped when
no source trusts the direct peer for that header; each selected source still
maps identity only when its own CIDRs match.

A `bearer` source validates either a JWT access token against a configured
HTTPS/loopback-HTTP JWKS endpoint (`mode: jwt`; asymmetric RS256/384/512,
ES256/384 or EdDSA only, with issuer, audience, required `exp`, optional `nbf`
and configured skew) or an opaque token through OAuth introspection
(`mode: introspection`; configured client credentials via `client_secret_env`,
`active: true` required; `cache_max_entries` defaults to `1024`). JWT unknown-key
refreshes against a reusable fresh key set are limited per source by the
positive `jwks_refresh_cooldown_seconds` (default `30`, with no arbitrary upper
bound). `no-store`, `no-cache`, `private`, and zero-age JWKS
responses are not retained; without reusable keys, each request fetches the
configured authority. The standard `Authorization: Bearer` header is used; when
an optional `bearer.dpop` policy is configured, `Authorization: DPoP` also
selects the source and its `DPoP` proof is verified strictly (typ `dpop+jwt`,
allowed asymmetric algorithm and embedded public JWK signature, actual method
and request URI, `iat`/`jti`, required access-token `ath` and `cnf.jkt`
binding, configured nonce, bounded per-source expiring replay cache). DPoP
defaults are `required: true`, `max_age_seconds: 300` (positive),
`clock_skew_seconds: 5` (nonnegative), and `replay_cache_capacity: 8192` (positive;
the configured value bounds retained entries),
optional `nonce` (1..512 ASCII non-control characters), and the six asymmetric
algorithms. A DPoP-bound token presented as Bearer is rejected even in optional
mode. Malformed/duplicate/invalid credentials return `401` with
`WWW-Authenticate: Bearer error="invalid_token"` (or `DPoP` error
`invalid_dpop_proof`/`invalid_token`, with `use_dpop_nonce` and `DPoP-Nonce` for
a nonce failure); required authority failures return `502`. Other authorization
schemes are ignored by this source and missing credentials produce no identity.
A valid request's `Authorization` header is not stripped
before forwarding. JWKS/introspection caches hold token/key state in memory
with bounded TTLs (introspection caches are bounded LRU keyed only by token
digest and configured maximum entries).

A `signed_assertion` source verifies a compact JWT assertion from the configured
`assertion.header` (with optional case-sensitive `prefix`) using static key
material read from environment variables: `secret_env` for HMAC HS256/384/512
and/or `public_key_env` for RS256/384/512, ES256/384, or EdDSA (PEM PUBLIC KEY,
PEM CERTIFICATE, or base64 raw/SPKI public key). `assertion.algorithms` is
optional; defaults derive from configured keys (HMAC secret to `HS256`, public
key to `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`, both to their
union), and every configured algorithm requires its key. It validates optional
`issuer`/`audience`, required `exp`, optional `nbf`, and nonnegative
`clock_skew_seconds` (default `60`, with no arbitrary upper bound), then maps
only configured `claims` into identity context. Header occurrences are inspected
in order, skipping non-textual, empty, and non-matching-prefix values; the first
eligible value is selected, and an invalid selected assertion fails closed as
generic `401` ProblemDetails without exposing token or claim details. An absent
header yields no identity, and the configured assertion header is not stripped
by trusted-header sanitization. Bearer sources use JWKS/introspection and the
standard `Authorization` header, so static-key Bearer tokens and custom Bearer
token headers remain outside qpx; token/session issuance, local user/session
authority, directory authentication, and identity audit remain outside qpx. See
[`docs/enterprise-edge-scope.md`](../docs/enterprise-edge-scope.md#identity-context-at-the-edge)
and the `forward-decision-service.yaml` and `reverse-mtls-client-auth.yaml`
examples.

## Security defaults (important)

- Forward-proxy samples default to `default_action: block` and only allow traffic via explicit allow rules (typically `src_ip` allowlists and/or `auth`). This prevents accidental open-proxy deployments.
- Transparent UDP identifies sessions by client and original destination address and
  port. When the kernel supplies no original destination, qpx uses QUIC SNI for
  new sessions and connection IDs for subsequent packets from the same client.
- Transparent-mode samples also default to `default_action: block` and require explicit allow rules (typically `src_ip` allowlists) because a transparent listener can be abused as a generic proxy if exposed.
- When changing a sample from loopback-only (`127.0.0.1`) to `0.0.0.0`, review the allow rules first and add an explicit client allowlist or authentication.
- Metrics endpoint defaults to loopback-only; to bind `metrics.listen` to non-loopback, configure `metrics.allow` (CIDR allowlist).
- `telemetry.metrics.io_timeout_ms` bounds metrics endpoint read and write I/O (default `5000` ms, minimum `1`).
- `forward-local-dev-direct.yaml` and `forward-http3-connect-udp-local-dev-direct.yaml` are exceptions: they intentionally use `default_action: direct` for local development and are bound to loopback.
- `99-test-fixtures/` samples are for automated tests only and may use `default_action: direct` on loopback listeners.

Over HTTP/3, `http3.connect_udp.allowed_destination_cidrs` on a
forward edge optionally restricts direct RFC 9298 single-target CONNECT-UDP
egress. The list accepts IPv4 and IPv6 CIDRs and defaults to `[]` (no CIDR
restriction). With a nonempty list, qpx connects to the first resolved address
whose IP matches a CIDR, without resolving the target again. If no resolved
address matches, qpx returns `403 Forbidden` before opening the tunnel. This
does not replace the edge's routing and access policy. It does not apply to
chained CONNECT-UDP (the upstream proxy resolves the destination), CONNECT-IP,
or classic TCP CONNECT. The separate `connect_tcp.allowed_destination_cidrs`
list applies the same first-matching-address rule to direct CONNECT-TCP egress
over HTTP/2 extended CONNECT and HTTP/3. The optional
`http3.connect_tcp_enabled` flag selects only the HTTP/3 transport: absent
(default) is automatic, `false` disables only HTTP/3 CONNECT-TCP, and `true`
explicitly requests it (requiring `http3.enabled` and root
`connect_tcp.enabled`).

## Use-case index

### 01-getting-started (`config/usecases/01-getting-started`)
- `forward-minimal.yaml`: smallest forward proxy (safe default deny).
- `forward-local-dev-direct.yaml`: development-only allow-by-default forward proxy (loopback only).
- `reverse-basic-http.yaml`: smallest reverse proxy.
- `transparent-linux-original-dst.yaml`: Linux transparent interception baseline (`SO_ORIGINAL_DST`).

### 02-secure-egress (`config/usecases/02-secure-egress`)
- `forward-upstream-chain.yaml`: forward proxy chained to upstream proxy.
- `forward-local-auth-basic.yaml`: optional local Basic authentication for small standalone deployments; requires the `qpxd` `auth-basic` feature.
- `forward-decision-service.yaml`: provider-neutral external policy callout with trusted-header and external Bearer identity mapping examples.
- `forward-tls-inspection-selective.yaml`: selective TLS inspection/tunnel/block.
- `forward-adblock-privacy.yaml`: ad/tracker blocking profile.
- `forward-firewall-style-policy.yaml`: firewall-style multi-condition rules.
- `forward-authenticated-upstream.yaml`: authenticated users + upstream egress chaining.
- `forward-rate-limit-profiles.yaml`: transport-aware inline throttling plus reusable `rate_limit_profiles` (`requests` / `traffic` / `sessions`) for decision_service-driven enforcement.
- `forward-destination-intelligence-and-trust.yaml`: named destination sets, file-backed feeds, destination-resolution precedence/confidence policy, upstream discovery, and trust profiles.

### 03-service-publishing (`config/usecases/03-service-publishing`)
- `reverse-cors-origin.yaml`: route-owned CORS for browser-facing upstream, IPC, local-response, and WebDAV origins.
- `reverse-browser-security.yaml`: Fetch Metadata, browser response fields, secure cookies, Client Hints, and Reporting API collection.
- `reverse-load-balance-retry.yaml`: load balancing, route `resilience`, and health-check policy.
- `reverse-path-rewrite.yaml`: reverse route path rewrite (strip/add prefix).
- `reverse-advanced-routing.yaml`: reverse route header rewrite + canary + mirroring + regex rewrite.
- `reverse-affinity-response-policy.yaml`: stickiness, response-aware local fallback, mirroring, and cache bypass policy.
- `reverse-cert-and-size-aware-policy.yaml`: advanced reverse matchers for downstream `client_cert`, `request_size`, and response-side `response_size` / `upstream_cert`.
- `reverse-discovery-srv.yaml`: SRV-backed upstream discovery with active/passive health and lifecycle controls.
- `reverse-mtls-client-auth.yaml`: require downstream client certificates and map verified subjects into qpx request identity context.
- `reverse-sni-host-exceptions.yaml`: shared-edge publish profile that intentionally allows Host/SNI mismatch within an explicit wildcard allowlist.
- `reverse-tls-termination.yaml`: HTTPS terminate and route to HTTP upstreams.
- `reverse-tls-termination-native-pkcs12.yaml`: `tls-native`-only reverse TLS termination sample using PKCS#12 and `pkcs12_password_env`.
- `reverse-tls-acme-letsencrypt.yaml`: reverse TLS termination with ACME / Let's Encrypt (HTTP-01), including `directory_url` override for staging/private ACME endpoints.
- `reverse-tls-passthrough-sni.yaml`: SNI-based TLS passthrough split.
- `reverse-http2-tls.yaml`: reverse TLS with HTTP/2 downstream.
- `reverse-http3-terminate.yaml`: reverse HTTP/3 terminate mode.
- `reverse-http3-passthrough.yaml`: reverse HTTP/3 UDP passthrough mode.
- `reverse-websocket-upstream.yaml`: reverse publish profile for `ws://` and `wss://` upstream backends, including health checks.
- `reverse-http-guard-lite.yaml`: lightweight reverse-edge request hardening via reusable `http.guard_profiles`.
- `reverse-rpc-aware-policy.yaml`: response-stage RPC-aware policy for `gRPC`, `Connect`, and `gRPC-Web`, including protocol-correct local responses.

### 04-http3-and-masque (`config/usecases/04-http3-and-masque`)
- `forward-http3-connect-udp.yaml`: forward HTTP/3 + CONNECT-UDP (MASQUE) sample (safe default deny).
- `forward-http3-connect-udp-local-dev-direct.yaml`: development-only allow-by-default HTTP/3 + CONNECT-UDP (loopback only).
- `forward-http3-connect-udp-uri-template.yaml`: CONNECT-UDP URI template enforcement sample.
- `forward-http3-extended-connect.yaml`: generic HTTP/3 extended-CONNECT sample with direct and chained routes. The generic relay forwards any `:protocol` token, including `websocket`.

### 05-caching (`config/usecases/05-caching`)
- `forward-redis.yaml`: forward cache with Redis (`redis://`).
- `forward-redis-unix.yaml`: forward cache with Redis UNIX socket (`redis+unix://`).
- `forward-redis-public-cookie.yaml`: shared-cache profile that explicitly allows public cookie-bearing objects.
- `reverse-disk-backend.yaml`: reverse cache with a local private disk backend; optional shared writes require Unix filesystem OS locks (see [writer modes](../docs/config-schema.md)).
- `reverse-http-backend.yaml`: reverse cache with HTTP object gateway backend. The gateway must implement the writer-lease endpoints or writes fail closed; see [writer leases](../docs/config-schema.md).
- `reverse-rediss-remote.yaml`: reverse cache with remote Redis TLS (`rediss://`).

### 06-local-response (`config/usecases/06-local-response`)
- `all-modes-policy.yaml`: local response examples for forward/transparent/reverse.
- `forward-debug.yaml`: forward local health/policy responses.
- `reverse-maintenance.yaml`: reverse maintenance/status local responses.
- `transparent-captive-portal.yaml`: captive-portal style transparent responses.

### 07-observability-debug (`config/usecases/07-observability-debug`)
- `observability-high-detail.yaml`: detailed logging + metrics + capture exporter (writes to shared-memory ring for `qpxr`).
- `observability-otel-rich-audit.yaml`: non-loopback metrics allowlist + OTLP + richer audit field coverage.
- `forward-trace-debug.yaml`: loopback-only TRACE/OPTIONS diagnostic profile with `trace_enabled` and the safer default `trace_reflect_all_headers: false`.
- `http-modules-advanced.yaml`: canonical built-in HTTP module sample with `id` / `order`, cache purge response tuning, subrequest header capture, and compression tuning.
- `forward-header-rewrite.yaml`: request/response header rewrite testing.
- `forward-websocket-debug.yaml`: WebSocket-oriented routing/debug profile.
- `forward-ftp-over-http.yaml`: FTP-over-HTTP debug profile. `ftp.timeout_ms` covers
  waiting for `runtime.max_ftp_concurrency` capacity, DNS, setup and the full transfer,
  including blocked response writes. Queue expiry returns 503; later timeouts return
  504 before response headers or abort the response body after headers.

### 08-performance-and-xdp (`config/usecases/08-performance-and-xdp`)
- `runtime-multicore-scaling.yaml`: runtime thread/backlog/reuse-port tuning, HTTP/3 stream caps, and default upstream HTTP timeout tuning.
- `connection-filter-early-drop.yaml`: early-drop `connection_filter` examples for listener accept and reverse TLS ClientHello stages.
- `xdp-forward-reverse-proxy-metadata.yaml`: PROXY v2 metadata integration (trusted peers).
- `xdp-transparent-proxy-metadata.yaml`: transparent listener consuming PROXY v2 metadata.

### 09-composition (`config/usecases/09-composition`)
- `multi-mode-office-gateway.yaml`: forward + transparent + reverse in one config.
- `include-forward.yaml`: include-composed forward profile.
- `include-transparent-reverse.yaml`: include-composed transparent + reverse profile.

### 10-operator-customization (`config/usecases/10-operator-customization`)
- `operator-tuning.yaml`: identity/messages customization and low-information generated `User-Agent` tuning.

### 11-transparent-intercept (`config/usecases/11-transparent-intercept`)
- `transparent-macos-windows-fallback.yaml`: transparent mode fallback path for non-Linux hosts.
- `transparent-mitm-selective.yaml`: transparent mode with selective TLS MITM.

### 12-ipc-gateway (`config/usecases/12-ipc-gateway`)
- `qpx.yaml`: `qpxd` reverse proxy sample routing to a `qpxf` function executor via QPX-IPC (`target.type: ipc`). `listen` is overridable with `QPX_IPC_GATEWAY_LISTEN`.
- `qpxf.yaml`: `qpxf` executor sample (CGI/WASM handlers) backed by repo-local fixture handlers so `qpxf check` and sample e2e work out of the box; override `QPXF_SAMPLE_CGI_ROOT` / `QPXF_SAMPLE_WASM_MODULE` for your own handlers.
- `qpx-tcp.yaml`: `qpxd` reverse proxy sample using `target.mode: tcp` on an IPC target. `listen` is overridable with `QPX_IPC_GATEWAY_TCP_LISTEN`.
- `qpxf-tcp.yaml`: `qpxf` TCP listener sample (`allow_insecure_tcp: true`) aligned with `qpx-tcp.yaml` for loopback smoke tests; tighten `host:` / `path_regex:` after validation if needed.
- `qpxf-fastcgi.yaml`: `qpxf` backend sample for pooled FastCGI responders and concurrency-limited SCGI responders. `qpxf check` validates routing and backend settings without connecting to the external responder.

### 99-test-fixtures (`config/usecases/99-test-fixtures`)
- `e2e-forward.yaml`
- `e2e-reverse.yaml`
- `e2e-transparent.yaml`

## Shared fragments (`config/fragments`)

- `base-observability.yaml`
- `forward-listener.yaml`
- `transparent-reverse.yaml`

Use these only through `include` composition samples.

## Validation

`qpxd` and `qpxf` use different config schemas. The default sample check validates all `tls-rustls` samples plus the repo-local `qpxf` examples. On Linux CI it also builds a `tls-native` `qpxd` and validates the `*-native-*` PKCS#12 sample with a generated test identity. On Darwin, that runtime PKCS#12 check is skipped because `native-tls` uses the platform identity importer.

```bash
cargo build -p qpxd -p qpxf --locked
./scripts/check-config-samples.sh
./scripts/audit-config-usecases.sh
./scripts/audit-config-behavior.sh
```

Manual check for the `tls-native` PKCS#12 sample on platforms where the generated identity format is not accepted by the native importer:

```bash
export QPX_TLS_PKCS12=/path/to/server.p12
export QPX_TLS_PKCS12_PASSWORD='change-me'
cargo run -p qpxd --no-default-features --features tls-native -- \
  check --config config/usecases/03-service-publishing/reverse-tls-termination-native-pkcs12.yaml
```

`qpxf` now supports `check`:

```bash
cargo run -p qpxf -- check --config config/usecases/12-ipc-gateway/qpxf.yaml
cargo run -p qpxf -- check --config config/usecases/12-ipc-gateway/qpxf-tcp.yaml
```

The sample `qpxf` configs default to repo-local fixture handlers and still allow `${VAR}` / `${VAR:-default}` overrides. Any TCP `listen` value requires `allow_insecure_tcp: true`.

## End-to-end checks

```bash
cargo build -p qpxd -p qpxf
./scripts/e2e-config-samples.sh
./scripts/e2e-http2.sh
./scripts/e2e-local-response.sh
```

## Notes

- `edges[kind=forward|transparent].default_action.type: respond` and `edges[].rules[].action.type: respond` both require `local_response`.
- Reverse routes use exactly one typed `target`: `upstream`, `weighted`, `ipc`, `local_response`, or `tls_passthrough`.
- `target.type: upstream` and weighted backend `upstreams` accept either literal `http://` / `https://` / `ws://` / `wss://` URLs or names from top-level `upstreams`.
- `connection_filter` is a separate early-drop DSL on `edges[]`. It requires `match:` plus `action.type: block`, is limited to transport/TLS metadata such as `src_ip`, `dst_port`, `sni`, `alpn`, `tls_version`, and `tls_fingerprint`, and emits `connection_filter_drop` audit entries when it blocks a connection.
- `security.destination.defaults` is the shared destination-intelligence arbitration policy. Override it on `edges[]` and `edges[kind=reverse].routes[]` when a scope needs different evidence precedence, conflict handling, or minimum confidence thresholds.
- `http.guard_profiles` is the reusable lightweight HTTP guard surface. Attach a profile with `edges[].http_guard_profile` or `edges[kind=reverse].routes[].http_guard_profile` to enable smuggling/framing checks and bounded path/query/header/body parsing.
- Reverse-route CORS lives at `edges[kind=reverse].routes[].http.cors`. qpx answers matching preflights before the target and makes the configured policy authoritative over target response fields. See `reverse-cors-origin.yaml` and [`docs/cors.md`](../docs/cors.md).
- Browser-origin request and response enforcement lives under `routes[].http.fetch_metadata`, `browser_security`, `cookies`, `reporting_collector`, and `client_certificate`. See [`docs/browser-origin-security.md`](../docs/browser-origin-security.md).
- `runtime.http1_max_header_bytes` (positive, default `131072` bytes) caps each
  qpxd-parsed HTTP/1 request/response head and trailer block and bounds every
  Hyper-based HTTP/1 client qpxd opens: upstream-proxy and origin senders,
  WebSocket/MITM origin connections, health probes, the cache HTTP backend, the
  decision service and Bearer JWKS fetches (the shared client is floored at
  Hyper's 8 KiB minimum buffer). Bodies and read-ahead bytes after a complete
  block do not count; HTTP/2 and HTTP/3 limits are separate.
- `runtime.h3_max_field_section_size_bytes` (in `1..=2^62-1`, default `131072` bytes)
  caps each decoded HTTP/3 field section on listeners and upstream client
  connections, including response heads. It also bounds the combined buffered
  upstream 1xx heads. New upstream sessions use the current value; pooled sessions
  with an earlier value are retired on their next checkout after reload. Raising
  the HTTP/1 or HTTP/2 header limits does not change it.
- Buffered upstream informational responses (1xx) together may use one additional
  response head's allowance: `runtime.http1_max_header_bytes` on the HTTP/1 wire,
  128 KiB of decoded fields on HTTP/2 or the HTTP/3 field-section limit above.
  Exceeding it fails the exchange. This does not count hints forwarded as they
  arrive or reduce the final response's allowance.
- `runtime.h3_request_body_drain` (`mode`: `bounded` (default), `abort`, or `best_effort`; `max_concurrent` default `1024`; `timeout_ms` default `30000`) decides what happens to an unread HTTP/3 request body when the response is finished: `abort` stops the stream sending at once, `bounded` discards the remainder under the concurrency bound and timeout, and `best_effort` discards it under the timeout only. See `docs/http3-streaming.md`.
- Downstream HTTP/2 servers (forward, transparent, and reverse plaintext/TLS) use
  `runtime.h2_server_max_header_list_size_bytes` (default `131072`, 128 KiB) and
  `runtime.h2_server_max_concurrent_streams` (default `256`). Both accept integers
  from `1` through `4294967295`; the `u32` upper bound is intrinsic to HTTP/2
  SETTINGS, while zero is rejected by qpx policy. The header-list budget bounds
  decoded header-list size (including HTTP/2 per-field overhead), not just wire
  bytes. The independent 128 decoded-field ceiling still applies. Increasing the
  header budget admits larger request heads at a higher per-stream memory cost;
  increasing concurrent streams allows more per-connection work and buffering.
  Lower limits reduce those resource budgets but can reject requests or restrict
  multiplexing. The accept backlog is bounded by the same effective stream limit
  (default `256`), with no separate knob. These server settings do not change
  upstream H2 client header limits, flow-control windows, frame/send sizes,
  reset-flood limits, or HTTP/3 policy.
- `runtime.rate_limit_entry_ttl_secs` (minimum `1`, default `600` seconds) sets
  how long idle request and byte rate-limit buckets are retained before they
  become eligible for pruning when new keys arrive. TTL pruning removes only
  fully refilled buckets with no outstanding byte pacing debt. At capacity only
  expired-idle or unshared-full buckets are replaced; unseen keys are denied
  with a 429 `retry_after` hint instead of evicting indebted buckets, and byte
  pacing charges a detached bucket without inserting. This setting does not
  govern separate quota or concurrency limits.
- `runtime.nameserver_cache_ttl_secs` (minimum `1`, default `60` seconds) controls how long
  forward and reverse DNS discovery reuse the system nameserver list, not DNS answers.
- `runtime.dns_query_timeout_ms` (minimum `1`, default `2000` ms) bounds each DNS
  query during forward and reverse discovery. Socket setup, UDP exchange and any
  TCP retry share one deadline. Separate queries (such as following an alias) get
  their own deadlines.
- `runtime.dns_ttl_fallback_secs` (minimum `1`, default `30` seconds) is the refresh
  delay forward and reverse DNS discovery use when an answer carries no usable TTL.
- `runtime.idle_timeout_ms` (minimum `1`, default `30000` ms) bounds each HTTP/1
  response write or flush, each stalled HTTP/1 upstream request write or
  flush (reset after successful write progress), each HTTP/1 response head read
  through an upstream proxy, idle waits for non-tunnel HTTP/2 request-body data
  and trailers, abandoned non-tunnel HTTP/2 request-body drains, and waits for
  response body data or trailers on unsuccessful forward HTTP/2 extended CONNECT
  requests. It also bounds idle waits between body frames while validating request
  trailers or sanitizing response trailers, including for HTTP/1 responses. Other
  deadlines still apply. Forward raw HTTP/1 response-body reads,
  through direct origins or an upstream proxy, instead use
  `runtime.upstream_http_timeout_ms`. Forward HTTP/2 and HTTP/3 extended CONNECT uses the
  upstream HTTP timeout once across pool waits, connection setup, retries and
  response headers.
  HTTP/2 tunnel idle limits use `runtime.tunnel_idle_timeout_ms`.
- `runtime.connect_handshake_timeout_ms` (minimum `1`, default `10000` ms) applies
  separately to the upstream proxy TCP dial, optional TLS handshake, CONNECT
  request write and each response header read. The overall tunnel setup timeout
  still applies. Direct connections are unaffected.
- Transparent UDP processing uses independent FIFO lanes, keyed by client and
  original destination when known, and by client endpoint when it is not. The
  latter keeps QUIC connection-ID ownership serialized while allowing unrelated
  endpoints to progress. `runtime.transparent_udp_max_active_lanes` (default `64`)
  caps concurrent lane work; `runtime.transparent_udp_max_pending_datagrams`
  (default `256`) bounds queued datagrams per listener, and
  `runtime.transparent_udp_max_pending_per_lane` (default `16`) prevents one
  lane from consuming that queue. Datagrams rejected at either queue bound are
  dropped and recorded with result `overloaded` on the transparent request
  counter, separately from policy or rate-limit `blocked` results; raising
  these limits increases burst memory and concurrent policy or upstream work.
- `runtime.cache_writeback_concurrency` limits concurrent cache writebacks per
  runtime (default `16`). On saturation, cacheable misses are forwarded without
  waiting or storing. See [the schema guide](../docs/config-schema.md#cache-writeback-concurrency)
  for the allowed range.
- Runtime knobs worth calling out explicitly: `runtime.max_h3_streams_per_connection`, `runtime.upstream_http_timeout_ms`, `runtime.upstream_max_idle_connections_per_origin`, `runtime.h2_initial_stream_window_size_bytes`, `runtime.h2_initial_connection_window_size_bytes`, `runtime.max_observed_request_body_bytes`, `runtime.max_observed_response_body_bytes`, `runtime.trace_enabled`, and `runtime.trace_reflect_all_headers`. See `runtime-multicore-scaling.yaml` and `config/qpx.example.yaml`.
- `forward-trace-debug.yaml` is the dedicated loopback-only sample for TRACE diagnostics. Keep `trace_reflect_all_headers: false` unless you explicitly need full header echo for local troubleshooting.
- Optional built-in authentication is local Basic only and is disabled unless qpxd is built
  with `auth-basic`. See `forward-local-auth-basic.yaml`. qpx can also map trusted headers,
  verified reverse-edge mTLS subjects, and configured external Bearer credentials into external
  decision context; those mappings do not perform directory authentication or local user-identity
  decisions.
- Configured `bearer` sources validate JWT access tokens through JWKS (with bounded unknown-key
  refresh and shared-cache directive handling) or opaque tokens through OAuth introspection (with a configurable
  LRU entry limit), optionally enforce RFC 9449 DPoP proofs with bounded expiring per-source replay
  state, and map only configured claims into identity context. Configured `signed_assertion` sources
  verify JWT assertions from configured headers using static HMAC/public-key environment material,
  enforce configured algorithms/issuer/audience/`exp`/`nbf`/clock skew, and map only configured claims
  into identity context; failures are generic `401` without token details. Bearer static-key
  alternatives and custom Bearer token headers, token/session issuance, and local user-identity
  decisions are not supported. The generic
  decision service excludes incoming `Authorization`, `Proxy-Authorization`, and `Cookie` values;
  selected headers remain caller-supplied facts unless they are mapped by a configured
  trusted-header source.
- Configured identity headers are stripped from untrusted peers by default. Other identity-shaped
  headers follow the ordinary request-header policy; remove or overwrite them before an origin
  treats them as identity.
- Advanced rule matchers include `http_version`, `tls_version`, `tls_fingerprint`, `request_size`, `response_size`, destination `destination.<dimension>.source` / `destination.<dimension>.confidence`, `upstream_cert`, and reverse-TLS `client_cert`. See `forward-destination-intelligence-and-trust.yaml` and `config/qpx.example.yaml`.
- `match.rpc.*` is the shared RPC-aware matcher family on HTTP rules and response rules. Use `protocol`, `service`, `method`, `status`, `message_size`, `message`, and `trailers` to write `gRPC` / `Connect` / `gRPC-Web` policy without a separate gateway DSL. See `reverse-rpc-aware-policy.yaml`.
- `action.local_response.rpc` emits protocol-correct local responses for `grpc`, `connect`, and `grpc_web` on request rules. Response-stage policy uses the same payload shape under `http.response_rules[].effects.local_response.rpc`.
- HTTP modules use a fixed envelope: `type`, optional `id`, optional `order`, and module-specific `settings`. Built-ins keep their knobs under `settings`, such as compression `max_body_bytes` / `content_types`, subrequest `allowed_schemes` / `allowed_hosts` / `max_response_bytes` / header capture, and cache purge `methods` / `response_*`. See `http-modules-advanced.yaml`.
- Encrypted capture can be enabled globally in `telemetry.exporter.capture`; plaintext capture is targeted on an edge/route with `capture.plaintext`. Plaintext body capture requires `capture.plaintext.max_body_bytes`; redaction supports `headers`, `query_keys`, and simple JSON paths such as `$.password`.
- On `target.type: ipc` routes, `mode: shm` (default) uses a shared-memory ring for body transfer and requires `qpxd` and `qpxf` on the same Unix host with owner-only SHM file permissions. Use `mode: tcp` for cross-host, Windows, or other non-Unix deployments.
- An observed request or response body larger than 64 KiB is spooled to an owner-only temporary file, which the secure temp file helper creates on Unix with the file mode and on Windows with an access control list. See [`docs/streaming-config.md`](../docs/streaming-config.md).
- `named_sets` can be backed by inline `values` or `file`. For destination intelligence, use `type: domain|cidr|string|regex` and prefix the set name with `category:`, `reputation:`, or `application:`. `qpxd` also watches `named_sets[].file` targets during hot reload.
- `tls_trust` / `upstream_trust` are available on named upstreams, reverse routes, and TLS inspection. They enforce upstream pinning, issuer/SAN constraints, and optional per-upstream mTLS client cert selection via `client_cert` / `client_key`.
- Traffic-rule `match.host` / `match.sni` (and the other case-insensitive text fields) accept `re:` / `regex:` regexes with a case-insensitive prefix (so `RE:` works). The expression after the prefix keeps its original case and is compiled case-insensitively, so `\D`, `\S`, `\B`, and Unicode property spellings keep their meaning while matching the original input; exact / glob / `*.` suffix entries are still lowercased. `match.path` / `match.query` regexes stay case-sensitive (`re:` prefix case-sensitive) and match the original input.
- Upstream trust `issuer` / `san_dns` / `san_uri` entries accept `re:` / `regex:` regexes (prefix itself is case-insensitive, so `RE:` works). The expression after the prefix is compiled case-insensitively with its syntax preserved, so `\D`, `\S`, `\B`, and Unicode property spellings keep their meaning; exact / glob / `*.` suffix entries are still lowercased (SAN DNS also strips a trailing dot) before matching.
- `edges[kind=reverse].sni_host_exceptions` is the explicit allowlist for host/SNI mismatch exceptions when `enforce_sni_host_match: true` is enabled.
- SNI/ALPN policy enforces on the plaintext outer ClientHello (`sni`, `alpn`): this build has no encrypted-inner decryption, so under Encrypted Client Hello the inner name stays invisible and the outer value is the decision value (fail-closed default).
- `resilience.outlier_detection.consecutive_failures.resets` counts transport resets alongside 5xx/timeouts for ejection decisions on named upstreams.
- Set `upstreams[].discovery.nameservers` to a nonempty list of trusted DNS resolver
  addresses, e.g. `["192.0.2.53:53", "[2001:db8::53]:53"]`. Each resolver receives
  the queries for this upstream in parallel (plain DNS over UDP with TCP fallback).
  This applies to `dns` and `srv` discovery, including target and HTTPS record lookups.
  Omit the list to read `/etc/resolv.conf`; specify it on Windows or where that file
  is unavailable. Explicit resolvers never fall back to the system list. Until they
  return endpoints, the upstream is unavailable rather than using a direct seed.
  These endpoints ignore Alt-Svc. Named HTTP(S) proxies for extended CONNECT (including
  CONNECT-UDP) use the selected proxy address and concurrency limit, preserving
  the configured URL for TLS and URI templates. This setting does not configure client destination DNS.
- Named upstream `discovery` accepts `stale_hold_ms` (default 30000): the hold arms only after a failed or empty refresh, measured from the last valid nonempty answer; waiting for the next scheduled refresh or a refresh still in flight does not by itself withdraw endpoints. Once armed, dynamic forward-proxy endpoints are withdrawn when the deadline passes, and `0` withdraws them at the next failed or empty refresh after a valid answer. The same per-entry stale-hold retention applies to reverse named-upstream discovery: one entry's expiry withdraws only that entry's origin endpoints while static endpoints and healthy entries' endpoints are retained. With system resolvers, each entry's seed endpoint is retained until that entry's first valid answer. `discovery` also accepts `refresh_timeout_ms` (default 10000): the overall per-attempt budget for one refresh covering all lookups; an armed stale deadline also bounds the attempt. Either timeout counts as a failed refresh. `refresh_timeout_ms` is independent of `stale_hold_ms` (retention after failures) and `interval_ms` (refresh cadence).
- `acme.directory_url` must be set when `acme.enabled` is true; point it at a staging, production, or private ACME directory.
- `acme.failure_backoff_initial_secs` (default `3600`) and `acme.failure_backoff_max_secs` (default `86400`) bound the per-SNI failure backoff after a failed certificate ensure: the manager skips new orders for that SNI for the initial interval measured from the failed attempt's completion, doubling after each consecutive failure up to the max. Both must be at least `1`, and the effective max must be at least the effective initial; omitted fields keep the historical defaults exactly.
- Transport-aware shaping uses one canonical surface: `rate_limit` / `rate_limit_profiles` with `apply_to`, `requests`, `traffic`, and `sessions`.
- On named upstreams and reverse routes, `resilience.half_open` controls recovery after ejection cooldown. `max_probes` limits concurrent traffic probes per endpoint and window (default 1); `successes_to_close` requires consecutive successes before normal admission resumes (default 1). Failure or re-ejection resets the streak. Optional `probe_timeout_ms` sets an inclusive admission window measured from cooldown expiry (default unlimited). The next admission after expiry starts a fresh bounded window and resets the streak. Only probes admitted in the current window count; they may finish after expiry until a new window opens. Requests admitted while healthy never count toward recovery. All three values must be at least 1 when set.
- Reverse-route retry/ejection/concurrency policy is expressed with `resilience`; named upstreams use the same `resilience` surface. `resilience.outlier_detection.success_rate` opts into peer-relative ejection over the current epoch-aligned `interval_ms` (default 10000). The first data-plane outcome after an interval closes compares the just-completed peer cohort once; no further failure from the candidate is required. Each eligible host's rate is compared against the mean minus `stdev_factor_milli / 1000` standard deviations over hosts with at least `min_requests` (default 8) requests, and outliers eject through the existing backoff path. The comparison is skipped unless at least `min_hosts` (default 5, minimum 2) hosts qualify, so small or quiet pools keep the per-endpoint rules; the always-on fixed 50%-over-8-requests rule is independent. Only data-plane outcomes feed the interval (two bounded buckets per host, no per-request storage); idle hosts expire after a full interval and stop qualifying until fresh traffic arrives. Upstream 5xx and local-origin transport failures (`timeouts`, `connect_errors`, `resets`) are tracked separately: `include_local_failures` (default true) counts local failures as failures, while `false` ignores them for success-rate volume and rate. This does not change the existing consecutive or fixed 50%-over-8-requests ejection rules, which still count local failures. Active health-check probe successes never feed the interval; by default (`allow_probe_uneject: false`) they also do not clear a `success_rate` ejection and the host recovers on data-plane success, while `allow_probe_uneject: true` lets probes uneject. `resilience.outlier_detection.latency.p95_ms` ejects when the trailing-100-request p95 reaches the threshold, so one slow request cannot eject while the p95 stays fast; `latency.min_requests` (default 100) is the minimum observed requests before the p95 can eject.
- On reverse routes, `resilience.retry.budget` is optional; named upstream `resilience` rejects it because retry routing belongs to reverse routes. When omitted, retry credit is unchanged: a compiled route starts with `max(1, attempts - 1)` tokens, the balance caps at eight times that seed, every retry spends one token and every qualifying non-5xx upstream response credits one token. When set, it requires `retry_percent` in `1..=100` and `burst_tokens` in `1..=42949672` (`u32::MAX / 100`); the balance starts at zero, a retry spends 100 units, a qualifying response credits `retry_percent` units, and the balance caps at `100 * burst_tokens` units. Qualifying responses are accepted primary HTTP/IPC upstream responses on the first route attempt, judged by the original final 2xx/3xx head (including 304) before module and response-rule rewrites; 4xx/5xx, retries, errors, local/synthetic/cache/stale responses, health probes and mirror responses do not credit. This bounds granted retries by `floor(retry_percent * qualifying_successes / 100)` over every request prefix. The balance is per process and per compiled route: all requests routed through the same compiled route share it, and a config reload that recompiles the route starts a fresh balance. There are no timestamps, random refill or background tasks.
- Response-stage rules live under `edges[].http.response_rules` and `edges[kind=reverse].routes[].http.response_rules`; matching and ordinary response effects are shared across forward, MITM, transparent HTTP, and reverse paths. `effects.retry.suppress` is narrower: it only suppresses a configured reverse-route retry after a matching 5xx response when another attempt is available. It does not add retries to forward/MITM/transparent paths or suppress retries after upstream transport errors/timeouts; it has no effect on local-response rules or routes with one attempt.
- Multi-file config merge has fixed semantics. Named collections append across files and are then validated for duplicate names: `edges`, `upstreams`, `caches`, `http.guard_profiles`, `http.module_chains`, `traffic.rate_limit_profiles`, `security.named_sets`, `security.upstream_trust_profiles`, `security.decisions.services`, and `security.auth.users`. Scalar settings and ordinary objects are overlaid by later files.

## Related docs

- [`docs/config-schema.md`](../docs/config-schema.md) — canonical schema and validation workflow.
- [`docs/streaming-config.md`](../docs/streaming-config.md) — streaming requirements, buffering boundaries, and metrics.
- [`docs/function-executor.md`](../docs/function-executor.md) — `qpxf` and QPX-IPC.
- [`docs/capture-pipeline.md`](../docs/capture-pipeline.md) — capture exporter, `qpxr`, and `qpxc`.
- [`docs/http-modules.md`](../docs/http-modules.md) — built-in and custom HTTP modules.
- [`docs/cors.md`](../docs/cors.md) — reverse-route CORS policy and preflight behavior.
- [`docs/operations.md`](../docs/operations.md) — reload, upgrade, runtime tuning, and security QA.
