# qpx edge scope

qpx is a fast HTTP proxy and server that processes traffic at the edge. It owns
HTTP protocol handling, routing, TLS, caching, shaping, and enforcement. qid
owns identity-provider and directory authentication, sessions, token issuance,
user-level policy decisions, and identity audit.

## Product boundary

qpx is a data plane and policy enforcement point for forward, reverse, and
transparent traffic; HTTP/1.1, HTTP/2, and HTTP/3; CONNECT and related tunnels;
TLS termination, passthrough, and inspection; routing, caching, header control,
rate limits, and traffic telemetry.

qpx can map identity context supplied by a trusted upstream, established by
verified TLS client authentication, verified from an external Bearer
credential, or verified from an explicitly configured signed identity
assertion. It does not issue identities, sessions, or tokens, run user
directories, or decide user policy locally. The current configuration supports
trusted-header mapping, reverse-edge mTLS subject mapping, JWT access-token
verification with configured JWKS, opaque-token OAuth introspection, optional
RFC 9449 DPoP proof verification, and configured signed JWT assertion
verification from static HMAC or public-key material. Token/session issuance,
local identity-based allow/deny rules, directory authentication, and identity
audit remain outside qpx. Optional local Basic authentication remains available
for small standalone deployments and tests; it is disabled unless qpxd is built
with `auth-basic`.

## Identity context at the edge

Identity sources are opt-in under `security.identity_sources` and selected by
`policy_context.identity_sources` on an edge or reverse route. When a
`decision_service` is selected, qpx sends the resulting identity context
through its existing signal; qpx does not use it for local identity-based
allow/deny rules. A
selected and usable source is required to derive identity from headers, client
certificates, a verified Bearer credential, or a verified signed assertion;
optional local Basic authentication is a separate source.

A `trusted_headers` source requires `from.trusted_peers` CIDRs and explicit
header-to-field mappings. Trust is based on the immediate peer address, not a
forwarded client address. By default (`strip_from_untrusted: true`), qpx removes
a mapped header before routing or forwarding when no source trusts the direct
peer for that header. If multiple sources map the same header, one source cannot
veto a peer trusted by another; identity resolution still checks the selected
source against its own CIDRs. Setting `strip_from_untrusted: false` preserves a
header as ordinary application data even for untrusted peers. Credential and
framing headers cannot be mapped as identity fields.

An `mtls_subject` source maps the suffix after a matching URI subjectAltName
prefix (`user_from_san_uri_prefix`) to `user`, optionally falling back to the
subject common name, and can attach configured authentication-strength and IdP
labels. It can be
selected only on a reverse edge with `tls.client_ca`; the TLS listener verifies
the client certificate before its subject is used. A missing certificate or
non-matching subject produces no user identity. This mapping does not replace
user authentication or a policy decision by qid or another authority.

A `bearer` source validates the standard `Authorization: Bearer` credential (or
`Authorization: DPoP` when the optional `bearer.dpop` policy is configured) and
maps configured claims into `ResolvedIdentity` fields. `mode: jwt` requires
issuer and audience, a configured `jwks_url` (HTTPS or loopback HTTP) and an
explicit allow-list of ring-supported asymmetric algorithms
(`RS256/384/512`, `ES256/384`, `EdDSA`; `none` and HMAC are never accepted).
It validates the signature, issuer, audience, required `exp`, and optional
`nbf` with nonnegative configured skew (default 60 seconds) and rejects
ambiguous keys. An unknown `kid` may refresh a reusable fresh JWKS at the
positive `jwks_refresh_cooldown_seconds` interval (default 30 seconds, without
an arbitrary upper bound); a miss before then is rejected without an authority
request, and a failed refresh
against a still-fresh key set remains an invalid credential. JWKS `no-store`,
`no-cache`, `private`, and zero-age responses are not retained; without reusable
keys each request consults the authority, and an actual failed fetch returns
`502`.
`mode: introspection` posts the opaque token to the
configured HTTPS/loopback-HTTP endpoint with OAuth `client_secret_basic`
credentials from `client_secret_env` and requires a boolean `active`. Both
modes use a bounded authority timeout and response body; required authority
failures return `502`, while invalid or inactive credentials return `401`.
Cached introspection state is a configured-capacity LRU keyed only by token
digest with configured TTLs; cache locks are not held across network awaits. A missing credential produces no
identity from this source, and a different `Authorization` scheme is not
claimed. A malformed, duplicate, or invalid Bearer credential returns `401`
with `WWW-Authenticate: Bearer error="invalid_token"`. Optional `bearer.dpop`
selects RFC 9449 resource-server verification: `required` (default `true`),
`max_age_seconds` (default `300`, positive), `clock_skew_seconds` (default
`5`, nonnegative), optional `nonce` (`1..512` ASCII non-control characters),
`replay_cache_capacity` (default `8192`, positive and used as the per-source
entry bound), and asymmetric
`algorithms` (default all six). Proofs must be a single compact `DPoP` field
with `typ: dpop+jwt`, an allowed asymmetric algorithm, an embedded public JWK
whose signature verifies, matching actual method and absolute request URI,
`iat`/`jti` within the configured window, required `ath` and access-token
`cnf.jkt` binding, and the configured nonce. Replay identifiers are retained
per source in a bounded expiring cache. A DPoP-bound token presented as Bearer
is rejected even in optional mode. DPoP failures return `401` with generic
`WWW-Authenticate: DPoP` challenges (`invalid_dpop_proof`, `invalid_token`, or
`use_dpop_nonce` with `DPoP-Nonce` where configured) without exposing token or
proof bytes. A valid request's `Authorization` header is not stripped before
forwarding. Bearer sources use JWKS/introspection and the standard
`Authorization` header, so static-key Bearer tokens and custom Bearer token
headers remain out of scope.

A `signed_assertion` source verifies a compact JWT assertion from the configured
header (with optional case-sensitive prefix) using static key material read from
environment variables: `secret_env` for HMAC HS256/384/512 and/or
`public_key_env` for RS256/384/512, ES256/384, or EdDSA (PEM PUBLIC KEY, PEM
CERTIFICATE, or base64 raw/SPKI public key). `algorithms` is optional; defaults
derive from the configured keys (HMAC secret to `HS256`, public key to
`RS256/384/512`, `ES256/384`, `EdDSA`, both to their union), and every
configured algorithm requires its key. It validates configured `issuer` and
`audience`, required `exp`, optional `nbf`, and nonnegative configured
`clock_skew_seconds` (default 60 seconds, without an arbitrary upper bound),
then maps only configured claims into `ResolvedIdentity`. Header occurrences are
inspected in order, skipping non-textual, empty, and non-matching-prefix values;
the first eligible value is selected, and a selected invalid assertion fails
closed as generic `401` ProblemDetails without exposing token or claim details.
An absent header yields no identity, and the configured assertion header is not
stripped by trusted-header sanitization. Token/session issuance, local identity
allow/deny rules, directory authentication, and identity audit remain out of
scope.

Mapped identity fields are part of qpx's existing request context and may be
included in structured access logs. Audit output remains the existing
traffic-policy record, with identity fields controlled by its explicit include
configuration; qpx does not create an identity-provider audit trail.

Example trusted-header source for a forward edge or reverse route:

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

Example reverse-edge client-certificate mapping:

```yaml
security:
  identity_sources:
    - name: partner-certificate
      type: mtls_subject
      map:
        user_from_san_uri_prefix: "spiffe://partners.example/workload/"
        user_from_subject_cn: true
        auth_strength: mTLS
        idp: partner-ca

edges:
  - kind: reverse
    name: partner-api
    listen: "0.0.0.0:443"
    tls:
      client_ca: "/etc/qpx/client-ca.pem"
      certificates:
        - sni: "partner-api.example.com"
          cert: "/etc/qpx/certs/partner-api.example.com.crt"
          key: "/etc/qpx/certs/partner-api.example.com.key"
    policy_context:
      identity_sources: [partner-certificate]
      decision_service: edge-policy
    routes:
      - match:
          host: ["partner-api.example.com"]
        target:
          type: upstream
          upstreams: ["http://127.0.0.1:8080"]
```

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

For opaque tokens, configure `mode: introspection` with `endpoint`,
`client_id`, `client_secret_env`, `positive_cache_seconds`, and
`negative_cache_seconds` instead of the JWT fields.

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

The examples select an external decision service named `edge-policy`; configure
its endpoint, contract, and response mapping under
`security.decisions.services`. The service remains the policy decision point.

## Policy enforcement

qpx's local rule engine evaluates traffic and protocol facts such as source IP,
destination, host, SNI, method, path, headers, protocol version, request and
response sizes, certificate facts, and RPC metadata. It enforces actions such
as allow, block, inspect, tunnel, proxy, or a local response.

An edge or route can call an external decision service using the `authzen` or
`schema_mapped_http` driver. qpx sends the configured PEP signal and enforces
the service's supported result. Service-to-service authentication under
`security.decisions.services[].auth` authenticates qpx to the decision service;
it is not validation of the requesting user's credentials. Incoming
`Authorization`, `Proxy-Authorization`, and `Cookie` values are excluded from
the signal; a configured `bearer` source validates the credential, and a
configured `signed_assertion` source validates its configured header; both
expose only mapped claims in identity context. Selected headers remain
caller-supplied facts unless configured as a trusted identity source.

The external service can be qid or another policy authority. qpx verifies only
the edge credentials it currently supports, maps the resulting identity
context, and enforces the external decision; identity issuance, account
management, session/token lifecycle, and user-level policy remain outside qpx.

## WebDAV

The embedded WebDAV origin does not authenticate users or apply per-user ACLs.
Although qpx can prepare identity context for its external decision-service
callout, that context is not automatically a WebDAV principal or ACL input.
Deployments requiring user-specific WebDAV access must use an identity-aware
WebDAV backend or gateway.

The canonical schema and current examples are documented in
[`config/README.md`](../config/README.md) and [`config/usecases/`](../config/usecases/).
