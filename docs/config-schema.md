# Config Schema

qpx uses a single current canonical configuration format. It does not carry a
schema-version compatibility branch; invalid or obsolete config shapes should be
rewritten to the current format instead of being interpreted through fallback
version logic.

Unknown keys are rejected so typos do not silently fall back to defaults. Use
`qpxd schema` to inspect the current machine-readable schema and `qpxd check` to
validate a concrete config file.

## Canonical Shape

The top-level keys are the ones `qpxd schema` reports:

- `acme`: optional ACME certificate provisioning.
- `caches`: cache backend definitions.
- `edges[]`: forward, reverse, and transparent entry points.
- `http`: reusable HTTP policy, guard profiles, and module chains.
- `identity`: proxy name, auth realm, metrics prefix, and generated
  `User-Agent`.
- `messages`: client-facing error and status texts (`blocked`, `forbidden`,
  `trace_disabled`, `proxy_error`, `proxy_auth_required`, `reverse_error`).
- `origins`: shared origin settings such as `origins.webdav`.
- `runtime`: process/runtime protocol limits.
- `security`: optional local Basic auth, named sets, destination intelligence,
  upstream trust profiles, identity sources, and external decision-service
  contracts.
- `state_dir`: directory for persistent runtime state (MITM CA material,
  upgrade handoff); defaults to `.qpx`.
- `telemetry`: logging, metrics, OpenTelemetry, and capture exporter.
- `traffic`: reusable `rate_limit_profiles`.
- `upstreams`: upstream definitions shared by edges and routes.

Reverse routes use exactly one typed `target`: `upstream`, `weighted`, `ipc`,
`local_response`, `webdav`, or `tls_passthrough`. A `tls_passthrough` target is
loaded as an entry of `edges[kind=reverse].tls_passthrough_routes`, which can
also be written directly.

Reverse-route `path_rewrite` (`strip_prefix`, `add_prefix`, `regex`) is a
mechanical transformation of the raw request path, not an authorization or
upstream scope boundary. qpx matches routes and rewrites the same opaque path
representation; it does not decode percent escapes or resolve dot segments.
Enforce path-based access with `match` rules over supported traffic facts, which see that same
raw path, and rely on the upstream to interpret the path it receives.

Browser-facing reverse routes can own CORS under
`edges[kind=reverse].routes[].http.cors`. The same policy surface covers every
HTTP reverse target. See [`docs/cors.md`](cors.md).

The same `http` object also accepts `response_rules`, `forwarded`,
`api_metadata`, `hsts`, `cors`, `cookies`, `fetch_metadata`, `browser_security`,
`reporting_collector`, RFC 9440 `client_certificate`, `require_precondition`,
and `capport` policies. `cors`, `client_certificate`, `cookies`,
`fetch_metadata`, `browser_security`, and `reporting_collector` are
reverse-route-only and are validated before the runtime plan is built. See
[`browser-origin-security.md`](browser-origin-security.md).

### Optional local Basic authentication

`security.auth.users` configures local username/password accounts. A rule with
`auth.require: [local]` requests Basic credentials. This capability is disabled
by default and requires the qpxd `auth-basic` build feature. qpx provides no
Digest or LDAP authentication provider.

### Protecting credentials in transit

RFC 10095 explains that an HTTP-to-HTTPS redirect cannot protect credentials
already sent on the initial cleartext request, and recommends a uniform 403 for
credential-bearing requests received over an insecure channel. qpx can receive
`Proxy-Authorization` for local Basic authentication and `Authorization`,
`Cookie`, or configured token/assertion headers on edge routes. On a cleartext
HTTP hop, those values can be observed before any response is returned. Use TLS
for remotely reachable credential-bearing reverse routes; keep forward-proxy
authentication on loopback or a trusted encrypted tunnel. The local Basic
example below is intentionally bound to `127.0.0.1`. This is deployment
guidance: qpx does not currently provide a general setting that rejects every
credential-bearing request solely because the inbound transport is cleartext.

### Identity mapping for external decisions

`security.identity_sources` defines explicit identity mappings; select them with
`policy_context.identity_sources` on an edge or reverse route. When a
`decision_service` is selected, qpx passes the result to it and does not make
local user-identity allow/deny decisions.

- `trusted_headers` requires `from.trusted_peers` CIDRs and a `headers` mapping.
  Only the immediate peer address is used for trust. Credential and framing
  headers cannot be mapped. `strip_from_untrusted` defaults to `true`. For a
  header mapped by multiple sources, qpx preserves it when any source trusts the
  direct peer for that header; identity resolution still checks each selected
  source against its own CIDRs. Set `strip_from_untrusted: false` only when a
  mapped header must remain ordinary application data even for untrusted peers.
- `mtls_subject` maps the suffix after a configured URI SAN prefix to `user`,
  with optional subject-CN fallback and static `auth_strength`/`idp` labels.
  It is valid only
  when the reverse edge configures `tls.client_ca`, which verifies client
  certificates before their subjects are used.
- `bearer` validates an incoming `Authorization: Bearer` credential and maps
  configured claims into identity fields. `user_from_sub` preserves a nonempty
  string `sub` exactly, without trimming or canonicalization.
  `bearer.source.mode: jwt` requires `issuer`, `audience`, and a `jwks_url` using
  HTTPS (or loopback HTTP), with
  optional permitted asymmetric `algorithms` from `RS256`, `RS384`, `RS512`,
  `ES256`, `ES384`, `EdDSA` (default `RS256`, `ES256`) and
  `clock_skew_seconds` (default `60`, any nonnegative value). JWT validation
  checks the signature, issuer, audience, required `exp`, and optional `nbf`;
  unknown-key refreshes against a reusable fresh set are limited per source by
  the positive `jwks_refresh_cooldown_seconds` (default `30`, with no arbitrary
  upper bound); ambiguous key matches are rejected. JWKS `no-store`, `no-cache`,
  `private`, and zero-age
  responses are not retained; without a reusable key set, each request fetches
  the authority rather than being suppressed by the unknown-key cooldown.
  `mode: introspection` requires an HTTPS/loopback-HTTP `endpoint`, `client_id`,
  `client_secret_env`, positive/negative cache TTLs, and accepts only a boolean
  `active`; client credentials are sent with OAuth `client_secret_basic`.
  `cache_max_entries` bounds the in-memory introspection LRU (default `1024`).
  Both modes require `authority_timeout_ms` (default `5000`) and at least one
  `claims` mapping (`user_from_sub`, `user`, `groups`, `roles`, `entitlements`,
  `device_id`, `posture`, `tenant`, `auth_strength`, `idp`,
  `groups_separator`). Optional `bearer.dpop` enables RFC 9449 resource-server
  proof validation for either mode: `required` (default `true`),
  `max_age_seconds` (default `300`, positive), `clock_skew_seconds` (default
  `5`, nonnegative), optional `nonce` (`1..512` ASCII non-control characters),
  `replay_cache_capacity` (default `8192`, positive; it bounds the per-source
  expiring replay state), and asymmetric `algorithms` (default all
  six). `DPoP` proofs verify `typ`, algorithm allow-list, embedded public JWK
  signature, actual method/request URI, `iat`/`jti`, required `ath` and access
  token `cnf.jkt` binding, and configured nonce. A DPoP-bound token presented
  as Bearer is rejected even when `required: false`. No credential means no
  identity from this source, and a different `Authorization` scheme is not
  claimed. Malformed, duplicate, or invalid Bearer credentials return `401`
  with `WWW-Authenticate: Bearer error="invalid_token"`; DPoP failures return
  `401` with `DPoP` `invalid_dpop_proof`, `invalid_token`, or `use_dpop_nonce`
  plus `DPoP-Nonce` where configured. JWKS/introspection authority failures
  fail closed as `502`. Verified request `Authorization` headers are not
  stripped when forwarded. Authority response bodies and total request time are
  bounded; introspection caches are bounded LRU keyed only by token digest.
  Cache locks only guard state transitions and are never held across network
  awaits; concurrent JWKS fetches and concurrent introspection misses for the
  same token are coalesced in flight, and cached JWKS keys remain usable while a
  refresh is in flight.
- `signed_assertion` verifies a compact JWT assertion from an explicit
  `assertion.header` (with optional case-sensitive `prefix`) using static key
  material from `secret_env` (HMAC HS256/384/512) and/or `public_key_env`
  (RS256/384/512, ES256/384, EdDSA; PEM PUBLIC KEY, PEM CERTIFICATE, or base64
  raw/SPKI public key). `assertion.algorithms` is optional; defaults derive from
  configured keys (secret to `HS256`, public key to `RS256`, `RS384`, `RS512`,
  `ES256`, `ES384`, `EdDSA`, both to their union), and every configured algorithm
  must have its required key. HMAC secrets must be at least 32/48/64 bytes for
  `HS256`/`HS384`/`HS512` respectively (the largest minimum applies when several
  are configured); use randomly generated high-entropy keys, not human-memorizable
  passwords. Validation checks configured `issuer`/`audience`,
  required `exp`, optional `nbf`, and nonnegative `clock_skew_seconds` (default
  `60`, with no arbitrary upper bound), then maps configured `claims`. The first
  eligible header occurrence in order is selected; non-textual/empty values and
  non-matching prefixes are skipped, an invalid selected assertion fails closed
  as generic `401` ProblemDetails without exposing token or claim details, and an
  absent header yields no identity. The configured assertion header is not
  stripped by trusted-header sanitization.
- An absent or unrecognized header/certificate claim produces no corresponding
  identity value. These mappings do not authenticate directory accounts or issue
  tokens/sessions; qid or another authority remains responsible for identity
  issuance, sessions, tokens, user-level policy decisions, and identity audit.
  Bearer sources use JWKS/introspection and the standard `Authorization` header,
  so static-key Bearer tokens and custom Bearer token headers remain outside
  qpx.

Example trusted-header configuration:

```yaml
security:
  identity_sources:
    - name: partner-gateway
      type: trusted_headers
      from:
        trusted_peers: ["10.20.0.0/16"]
      headers:
        user: x-authenticated-user
        groups: x-authenticated-groups
      strip_from_untrusted: true

edges:
  - kind: forward
    name: egress
    listen: "127.0.0.1:8080"
    default_action: { type: block }
    policy_context:
      identity_sources: [partner-gateway]
      decision_service: edge-policy
```

Define the referenced `edge-policy` service under
`security.decisions.services`; the snippet shows the identity source and edge
selection only.

Example external Bearer JWT source:

```yaml
security:
  identity_sources:
    - name: external-jwt
      type: bearer
      bearer:
        authority_timeout_ms: 5000
        source:
          mode: jwt
          issuer: "https://issuer.example"
          audience: "https://proxy.example"
          algorithms: ["RS256", "ES256"]
          jwks_url: "https://issuer.example/.well-known/jwks.json"
          clock_skew_seconds: 60
          jwks_refresh_cooldown_seconds: 30
        claims:
          user_from_sub: true
          groups: groups
          groups_separator: ","
          tenant: tenant
        # Optional RFC 9449 resource-server proof policy (defaults shown).
        dpop:
          required: true
          max_age_seconds: 300
          clock_skew_seconds: 5
          replay_cache_capacity: 8192
          algorithms: [ES256, ES384, RS256, RS384, RS512, EdDSA]
          # nonce: "server-issued-nonce"
```

For opaque tokens, use `mode: introspection` with `endpoint`, `client_id`,
`client_secret_env`, and the positive/negative cache TTL settings.

Example configured signed JWT assertion source:

```yaml
security:
  identity_sources:
    - name: edge-signed-assertion
      type: signed_assertion
      assertion:
        header: x-verified-jwt
        prefix: "Bearer "
        algorithms: ["HS256"]
        issuer: "https://idp.example"
        audience: "https://proxy.example"
        secret_env: QPX_SIGNED_ASSERTION_HMAC_SECRET
        # Or use public_key_env with PEM PUBLIC KEY/CERTIFICATE or base64 raw/SPKI.
        clock_skew_seconds: 60
        claims:
          user_from_sub: true
          groups: groups
          groups_separator: ","
```

### WebDAV and CalDAV origins

`origins.webdav` declares named origin servers that a reverse route serves with
a `webdav` target:

```yaml
origins:
  webdav:
  - name: documents
    root: /var/lib/qpx/dav
    metadata: /var/lib/qpx/dav.redb
    max_depth: 32                      # default
    max_multistatus_entries: 10000      # default
    max_lock_timeout_seconds: 86400     # default
edges:
- kind: reverse
  name: dav
  listen: 127.0.0.1:8080
  routes:
  - match:
      path:
      - /dav/**
    target:
      type: webdav
      origin: documents
```

`root` is the served collection tree. `metadata` is the Redb database for
properties, locks, and versions, and must stay outside `root`. The origin serves
RFC 4918 resources, properties, locks, and atomic COPY/MOVE with bounded
multistatus output, plus CalDAV (RFC 4791), versioning (RFC 3253), ACL
evaluation (RFC 3744, inherited from the nearest ancestor collection), Extended MKCOL (RFC 5689), BIND/UNBIND/REBIND (RFC 5842),
and bounded SEARCH (RFC 5323); [`docs/http-rfc-compliance.md`](http-rfc-compliance.md)
lists the contract per RFC. `max_depth` bounds PROPFIND depth,
`max_multistatus_entries` bounds one multistatus response, and
`max_lock_timeout_seconds` caps requested lock timeouts.

The filesystem store pins `root` at open and rejects symlinks during reads and
traversal. ACL evaluation uses only the verified request context its caller
supplies: the origin does not authenticate users, so user-specific WebDAV
access needs an identity-aware WebDAV backend or gateway in front of it.

Cache backends support `redis`, `http`, and `disk` kinds. `disk` backends use
`path`, `max_bytes`, and optional `sweep_interval_secs`; the path is created as
owner-only directories, symlinked path components are rejected, and objects are
stored under sharded SHA-256 filenames with atomic same-directory renames.
`writer_mode` is typed. `single_instance` is the default; process-local locking
alone is never treated as cross-process safety. Remote backends enforce one
writer per namespace with a backend lease during publication, independently of
that setting; `writer_mode: shared` stays rejected for them.
The configured or default cache namespace is a logical base: qpx may append
internal generation markers for incompatible cache modes or metadata
semantics. A new namespace generation does not read older entries; those objects
expire under their existing backend TTLs.

### Cache writeback concurrency

`runtime.cache_writeback_concurrency` defaults to `16`. The limit is shared
across cache backends in a runtime. When all slots are occupied, a cacheable
miss is forwarded as a miss without waiting for capacity or storing the
response. Admitted writebacks still use the backend's usual publication and
lease rules.

The setting must be a positive integer. Its inclusive upper bound is Tokio's
intrinsic `Semaphore::MAX_PERMITS` (`usize::MAX >> 3` for the target), not a
recommended operating limit.

### RFC 9213 targeted cache control

On forward and reverse cache policies, `target_cdn_cache_control` defaults to
`false`. The generic cache uses `Qpx-Cache-Control` when present; otherwise it
uses `Cache-Control` and `Expires`. `CDN-Cache-Control` has no effect and is
forwarded unchanged. Set `target_cdn_cache_control: true` only for a cache
acting as a CDN. It then checks `Qpx-Cache-Control` first, `CDN-Cache-Control`
second, and falls back to ordinary cache controls if neither is present.
The setting applies to storage, lookup, and 304 updates. CDN mode uses a
separate effective cache namespace; the generic cache refills entries written
before target mode was recorded rather than reusing freshness computed under
CDN rules.

### RFC 9875 Cache Groups

`CachePolicyConfig.enable_cache_groups` is opt-in and defaults to `false`.
Enable it only when origin tenants sharing a normalized origin are allowed to
invalidate one another's grouped responses: RFC 9875 group labels are not an
authorization boundary. With the option enabled, qpx uses a separate versioned
cache namespace, tracks stored `Cache-Groups` on Vary-specific responses, and
applies a valid `Cache-Group-Invalidation` list only to responses to
unsafe-method requests. Group identity is scoped to the normalized scheme and
authority plus the effective cache namespace; this does not synchronize
independent caches or origins. Cross-process behavior follows the selected
backend's writer coordination policy, and process-local-only coordination is
not a fleet-wide guarantee. Mutation routes returning
`Cache-Group-Invalidation` must use the same group-enabled cache policy, backend,
and namespace as the grouped responses. See
[`reverse-cache-groups.yaml`](../config/usecases/05-caching/reverse-cache-groups.yaml)
for an opt-in disk-cache example.

### Exact-match partial (206) caching

`CachePolicyConfig.enable_partial_responses` is opt-in and defaults to
`false`. With it enabled only, a complete origin `206` for a `GET` with a
single parsed `bytes` `Range` may be stored when its numeric `Content-Range:
bytes first-last/complete-length` resolves against that complete length to
exactly the requested interval (closed, open-ended, or suffix); if
`Content-Length` is declared it must match, and the actual body length must
equal the interval. The entry is a
private range-specific variant: `Range`/`If-Range` become canonical synthetic
selectors (`@range`, `@if-range`) in the variant key, never in origin `Vary`
nor replayed fields. Lookup serves the `206` only to a `GET` with the
identical canonical selectors; full-body or other-range requests never reuse
it, ranges are never combined, and full-`200` range slicing is unchanged. URI
matching follows the cache's exact-target default; only its existing strict
origin-declared No-Vary-Search secondary lookup may equate queries under the
existing scheme/authority/path/Vary rules.
Unsupported or malformed ranges, weak `If-Range` entity-tags, unknown totals (`*`),
mismatches, multi-range, non-`GET`, and existing `no-store`/`private`/`authorization`/
`Set-Cookie`/`Vary: *`/TTL/object-limit/digest exclusions bypass storage
without changing the client stream. A qualified `no-cache` or `private` field
list naming `Content-Range` also bypasses storage, because filtering that required
field would make the `206` incomplete; if a `304` adds such a qualifier, the
revalidated response is served once and the partial entry is retired. `304`
revalidation preserves the private selectors. The existing 256-variant cap and
most-recent-`Date` ordering remain.

Remote leases are bounded by `writer_lease_ttl_ms` (default `5000`, minimum
`30`). TTLs below `30` ms are rejected because one third of the TTL would be
shorter than the 10 ms heartbeat timer tick and the first renewal could be
scheduled after expiry. While a writer holds a lease it renews that lease every
third of the TTL with no timer floor, so every accepted TTL has renewal
headroom. A failed renewal revokes the lease in-process. The
authoritative variant-index and metadata mutations carry the holder token
inside the same backend operation: Redis runs a Lua `EVAL` that checks the lease
key and applies `SET`/`DEL` atomically, and the HTTP gateway must check
`X-Qpx-Writer-Lease` in the same object `PUT`/`DELETE`. A lease lost between the
pre-check and the mutation therefore cannot overwrite a successor's published
state. The pre- and post-publication ownership checks remain as early aborts and
diagnostics; they are not the fencing mechanism. Choose a TTL long enough to
tolerate normal backend latency between renewals.

- `redis`: the lease is a namespace-wide key `qpx:writer-lock:<namespace>` created
  with `SET NX PX <writer_lease_ttl_ms>` and released with a token-checked Lua
  compare-and-delete. A crashed writer's key expires within the TTL instead of
  blocking the namespace forever. Authoritative `SET` and `DEL` of index and
  metadata objects use `EVAL` scripts that compare the lease key to the holder
  token and apply the mutation only on a match; a stale writer cannot alter the
  successor's objects. A competing writer waits for the configured `timeout_ms`
  (at least 250 ms) and then fails the commit rather than writing unguarded.
  Redis `SET` must support `NX` and `PX`, and the server must allow `EVAL`.
- `http`: the gateway must implement `PUT /v1/cache/<namespace>/_writer_lock`
  with `If-None-Match: *`, a plain-text lease token body,
  `X-Qpx-Writer-Lease-Ttl-Ms` (the gateway expires the lease after that bound),
  `201 Created` on creation and `412 Precondition Failed` when held. The same
  path must also accept `PUT` with `If-Match: "<token>"` and
  `X-Qpx-Writer-Lease-Ttl-Ms` to renew one's own lease, returning `204 No
  Content` (or `200 OK`) only when the token still matches; a failed renewal
  revokes the holder. `GET /v1/cache/<namespace>/_writer_lock` returning the current plain-text
  token with `200 OK` (or `404 Not Found` when unheld); and
  `DELETE /v1/cache/<namespace>/_writer_lock` with `If-Match: "<token>"`,
  returning `204 No Content` (or `200 OK`) only when the token matches. Other
  responses fail the commit closed with a clear error. On authoritative object
  `PUT` and `DELETE` the gateway must also receive `X-Qpx-Writer-Lease:
  <token>`, compare it with the live lease value, and apply the object mutation
  only on a match, in one atomic gateway operation; reject a missing or stale
  token with `409 Conflict`. Conditional create/delete and these fenced object
  mutations must be atomic across clients; a gateway that merely accepts every
  PUT must not be used for cache writes. A gateway that returns `404` or
  `405` for the lease PUT is treated as a legacy backend only when
  `allow_local_only_remote_coordination` is explicitly set to `true` on that
  backend (default `false`): writes then continue with process-local
  coordination only, a warning is logged, and cross-instance exclusivity is
  not claimed. With the default, such a gateway fails the commit closed with
  a clear error. Enable the opt-in only when the namespace is written by a
  single process.

Both leases are namespace-wide, so differently named backends still contend for
the same remote namespace. Staged body I/O happens before the lease is taken.

The lease value is created with its token before the conditional create is sent.
A live client whose create was applied but whose reply is lost or times out
releases that exact token (`If-Match` DELETE / token-checked Lua compare-and-delete)
before reporting the error; if its acquisition future is cancelled before the
reply is seen, the same fenced release is attempted from the lease's drop path.
Ordinary contention (`412` / `SET NX` false) only retries and never deletes
another client's token, and a stale holder cannot release, retire, or publish
under a new owner's lease. Contention errors name the namespace and lease
key/URI, and
an operator can inspect a stuck lease with `GET` (HTTP) or `GET qpx:writer-lock:<namespace>`
(Redis); it clears itself within the configured TTL. A live client that lost
its lease fails the commit at the publication re-check.

Disk alone supports opt-in `writer_mode: shared` on Unix, provided the filesystem
honors process-shared advisory OS file locks. Other platforms reject shared mode;
lock setup/acquisition errors fail closed, not back to process-local locking.
All writers of the same root must use shared mode, the same user, and the same
`commit_lock_stripes` (>0, default 64). The root pins the stripe count: a mismatch
is rejected with the stored count, the expected count and the recovery options
(restore that count or use a fresh cache root). Change the count only with all
clients stopped and the lock directory reset.
Shared mode accepts only a pin of 16 hexadecimal digits followed by a newline.
Roots with a legacy decimal pin in `.qpx-commit-locks/stripes` will not open.
To upgrade, stop all writers and restart them with a fresh cache root. Cache
entries are disposable and rebuild on demand.
A complete pin is never rewritten: an interrupted update could erase the count
an already running writer uses. An unreadable pin fails closed until the layout
file is restored or the root is replaced.
The private `.qpx-commit-locks` directory holds two bounded stripe domains
(primary and object), at most twice that many stable lock files plus one layout file; never remove/replace this directory or its files while any
client uses the root. They live for the root's lifetime and are not cache objects
or eviction candidates. Simultaneous layout setup is retried within the lock
timeout before failing closed. The layout lock inode is never replaced; only
first initialization writes the pin.

The backend `timeout_ms` bounds primary/object lock contention (retries are spaced at
roughly 1/64 of that timeout, with a 1 ms minimum interval). Index publication,
legacy-304 retirement/publication, and
invalidation hold the same namespace/primary stripe lock; body staging/streaming
does not. A timed-out commit is not published, and a timed-out invalidation returns
an error. Shared reads bypass process-local hot/decoded response/index caches so
another instance's publication or invalidation is visible. Existing object format,
TTL and Vary stay unchanged. Object replacement, metadata retirement and deletion
also hold a stripe derived from the exact object file ID; nested acquisition is
always primary then object, never the reverse. Expiration/corruption cleanup
re-reads the current file under that lock, including during startup indexing.
Eviction checks device/inode/change-time identity under the lock and forgets stale
per-instance candidates rather than unlinking another writer's replacement.
Readers retain the file they validated, so unlink/rename cannot switch their body.
Eviction remains per-instance best-effort accounting, not a shared-root capacity
quota or remote-backend protocol. Malformed noncanonical object filenames are
ignored in shared mode because they have no valid object-lock identity.

ACME supports `challenge: http-01`, `tls-alpn-01`, or `dns-01`. HTTP-01 uses
`http01_listen`; TLS-ALPN-01 uses an ACME-managed reverse TLS certificate and
serves a temporary `acme-tls/1` challenge certificate; DNS-01 uses
`dns_hook.set_command` and `dns_hook.clear_command` with `QPX_ACME_DOMAIN` and
`QPX_ACME_TXT_VALUE` in the hook environment. Each hook invocation is bounded by
`dns_hook.timeout_secs` (default 60, minimum 1); this deadline is separate from
`propagation_wait_secs`. `renew_before_days` (default 30, minimum 1) stays the
operator's renewal lead, but the renewal point is bounded to the second half of
the leaf's observed `not_before..not_after` span. This guarantees no immediate
reissue when a short-lived leaf's validity begins at issuance and the configured
lead exceeds half its lifetime. The anchor is the certificate's `not_before`,
not qpx's receipt time: a directory that backdates validity can still hand qpx a
leaf that is already past its renewal point. A successful issuance that installs
such a due leaf records an in-memory per-SNI deferral of 24 hours, capped to one
hour before `not_after`; while it is active the hourly manager skips a new order
only if the persisted pair is still usable; missing, mismatched, future-dated,
expired or unreadable material still triggers immediate recovery. The deferral is
not persisted and is lost on restart. A failed certificate ensure records a separate
in-memory per-SNI failure backoff: the manager skips new orders for that SNI for one
hour measured from that failed attempt's completion, doubling after each consecutive
failure up to a 24-hour ceiling, and clears the streak after a successful issuance or
reuse. The initial interval and the ceiling are configurable with
`failure_backoff_initial_secs` (default 3600) and `failure_backoff_max_secs`
(default 86400); both must be at least 1 and the effective max must be at least the
effective initial, so an initial-only value above 86400 is rejected rather than
clamped. Local validation and reuse of a persisted pair remain available during that
backoff, so restoring a valid pair recovers without waiting for the deadline. Like the
post-success deferral, it is lost on restart.
When the ACME directory advertises Renewal Information (ARI, RFC 9773), qpx follows
the CA's suggested window instead of `renew_before_days` while that window still
leaves time before expiry: a window that has started renews immediately, a future one
at a stable point inside it. The poll interval honors the CA's `Retry-After` clamped
to between one minute and one day, and failed queries back off from five minutes up
to six hours; a directory without ARI keeps the lead schedule. The hourly manager
loop itself is not randomized, so these guards are not a general no-churn guarantee
for private or backdated profiles. A
timed-out set hook triggers the configured clear hook
before renewal moves on. On Unix, timeout/cancellation kills the hook's process
group; on Windows, the shell is assigned to a Job Object before it is resumed,
so descendants are covered as well. Windows hook startup fails closed if the
host's job policy refuses assignment. A hook that deliberately daemonizes outside
its Unix process group can still outlive the timeout; normal shell exit preserves
existing detached-child behavior.

## Validation Workflow

```bash
cargo run -p qpxd -- schema --format json
cargo run -p qpxd -- schema --format yaml
cargo run -p qpxd -- check --config config/qpx.example.yaml
cargo run -p qpxd -- explain --config config/qpx.example.yaml --format json
```

`run`, `check`, `explain`, and `match` accept repeated `--config` arguments.
Files are merged in order; later files override earlier scalar/object values,
while named collections append and are then validated for duplicate names.

See [`config/README.md`](../config/README.md) for the sample index and
configuration notes.
